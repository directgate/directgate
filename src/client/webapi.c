/*!
 * @file directgate-agent/src/client/webapi.c
 * @brief Shared JSON-over-HTTPS helper for the client's control-plane calls.
 *
 *  Copyright (c) 2025-2026 DirectGate. All rights reserved.
 *  Author: Sandro Kalatozishvili (sandro@directgate.io)
 *
 *  This program is free software: you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License as published by
 *  the Free Software Foundation, either version 3 of the License, or
 *  (at your option) any later version.
 *
 *  This program is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU General Public License for more details.
 *
 *  You should have received a copy of the GNU General Public License
 *  along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

#include "includes.h"
#include "version.h"
#include "common.h"
#include "webapi.h"

#ifndef DIRECTGATE_WEBAPI_TIMEOUT
#define DIRECTGATE_WEBAPI_TIMEOUT   20
#endif

/* A connection left open is taken again within this long: well below what a server or a NAT on the way keeps an idle one
   for, and after a longer pause - a password typed in, a laptop asleep - it could be gone without this side knowing */
#define DIRECTGATE_WEBAPI_REUSE_MS  10000ULL

/* One request as it goes out: written again as a whole when it has to be sent a second time */
typedef struct {
    xhttp_method_t eMethod;
    xlink_t link;
    const char *pPath;
    const char *pBearer;
    const char *pApiKey;
    const char *pBody;
} directgate_webapi_req_t;

/* The connection the last answer left open. A connect asks the API two or three things in a row, and every connection of
   its own costs two round trips before the request leaves: this one spares the later requests those. One request at a time
   has it (nBusy); one that finds it taken - the relay link's worker may ask as well - makes a connection of its own. */
static struct {
    xatomic_t nBusy;
    xbool_t bOpen;
    xsock_t sock;
    xlink_t link;
    uint64_t nIdleMs;
} g_apiLink;

static const char g_sUnreserved[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.~";

size_t DirectGate_WebApi_UrlEncode(char *pOut, size_t nSize, const char *pInput)
{
    XCHECK((pOut != NULL && nSize > 0), XSTDNON);
    pOut[0] = XSTR_NUL;
    XCHECK_NL((pInput != NULL), XSTDNON);

    static const char sHex[] = "0123456789ABCDEF";
    size_t nPosit = 0;

    for (const unsigned char *pIt = (const unsigned char*)pInput; *pIt != '\0'; pIt++)
    {
        xbool_t bUnreserved = strchr(g_sUnreserved, (int)*pIt) != NULL ? XTRUE : XFALSE;
        size_t nNeeded = bUnreserved ? 2 : 4;

        /* Truncating a URL silently is worse than failing: leave nothing
         * behind so a caller that ignores the return value cannot send a
         * half-encoded redirect or challenge. */
        if (nPosit + nNeeded > nSize)
        {
            pOut[0] = XSTR_NUL;
            return XSTDNON;
        }

        if (bUnreserved)
        {
            pOut[nPosit++] = (char)*pIt;
            continue;
        }

        pOut[nPosit++] = '%';
        pOut[nPosit++] = sHex[(*pIt >> 4) & 0x0F];
        pOut[nPosit++] = sHex[*pIt & 0x0F];
    }

    pOut[nPosit] = XSTR_NUL;
    return nPosit;
}

void DirectGate_WebApi_Clear(directgate_webapi_res_t *pRes)
{
    XCHECK_VOID_NL((pRes != NULL));

    if (pRes->bParsed)
    {
        XJSON_Destroy(&pRes->json);
        pRes->bParsed = XFALSE;
    }

    pRes->pRoot = NULL;
}

size_t DirectGate_WebApi_FormatError(char *pOut, size_t nSize, xjson_obj_t *pRoot, uint16_t nStatusCode)
{
    XCHECK((pOut != NULL && nSize > 0), XSTDNON);
    pOut[0] = XSTR_NUL;

    static const char *pFields[] = {
        "message",
        "error_description",
        "msg",
        "error",
        NULL
    };

    for (int i = 0; pRoot != NULL && pFields[i] != NULL; i++)
    {
        xjson_obj_t *pField = XJSON_GetObject(pRoot, pFields[i]);
        if (pField == NULL) continue;

        if (pField->nType == XJSON_TYPE_ARRAY)
        {
            size_t nItems = XJSON_GetArrayLength(pField);

            for (size_t j = 0; j < nItems; j++)
            {
                const char *pItem = XJSON_GetString(XJSON_GetArrayItem(pField, j));
                if (!xstrused(pItem)) continue;

                size_t nUsed = strlen(pOut);
                if (nUsed + 2 >= nSize) break;

                xstrncatf(pOut, nSize - nUsed, "%s%s", nUsed ? ", " : "", pItem);
            }

            if (xstrused(pOut)) return strlen(pOut);
            continue;
        }

        const char *pText = XJSON_GetString(pField);
        if (!xstrused(pText)) continue;

        return xstrncpy(pOut, nSize, pText);
    }

    return xstrncpyf(pOut, nSize, "endpoint returned HTTP %u", nStatusCode);
}

static xbool_t DirectGate_WebApi_BuildRequest(xhttp_t *pHandle, const directgate_webapi_req_t *pReq)
{
    /* 1.1, which leaves the connection open for the next request; libxutils' default is 1.0, which ends it */
    XCHECK_NL((XHTTP_InitRequest(pHandle, pReq->eMethod, pReq->pPath, "1.1") >= 0), XFALSE);
    pHandle->nTimeout = DIRECTGATE_WEBAPI_TIMEOUT;

    /*
        XHTTP_Perform() does not synthesize request headers, so Host has
        to be set by hand or HTTP/1.1 servers and TLS edge routers reject
        the request outright. XLink_Parse() appends the default port to
        sHost; carrying that into the header makes the value differ from
        the certificate name that edge routers match on, so the port is
        only kept when it is real.
    */
    const xlink_t *pLink = &pReq->link;
    xbool_t bDefaultPort = (xstrcmp(pLink->sProtocol, "https") && pLink->nPort == 443) ||
                           (xstrcmp(pLink->sProtocol, "http") && pLink->nPort == 80);

    if (bDefaultPort) XHTTP_AddHeader(pHandle, "Host", "%s", pLink->sAddr);
    else XHTTP_AddHeader(pHandle, "Host", "%s:%d", pLink->sAddr, pLink->nPort);

    XHTTP_AddHeader(pHandle, "User-Agent", "directgate-client/%s", DirectGate_GetVersionShort());
    XHTTP_AddHeader(pHandle, "Accept", "application/json");

    if (xstrused(pReq->pBody)) XHTTP_AddHeader(pHandle, "Content-Type", "application/json");
    if (xstrused(pReq->pApiKey)) XHTTP_AddHeader(pHandle, "apikey", "%s", pReq->pApiKey);

    /* Asymmetrically signed access tokens run past a kilobyte; libxutils
     * keeps oversized header values intact, and client_webapi_smoke guards
     * that so a submodule bump cannot quietly clip credentials again. */
    if (xstrused(pReq->pBearer)) XHTTP_AddHeader(pHandle, "Authorization", "Bearer %s", pReq->pBearer);
    return XTRUE;
}

static xhttp_status_t DirectGate_WebApi_Send(xhttp_t *pHandle, const directgate_webapi_req_t *pReq, xsock_t *pSock)
{
    const uint8_t *pPayload = xstrused(pReq->pBody) ? (const uint8_t*)pReq->pBody : NULL;
    return XHTTP_Perform(pHandle, pSock, pPayload, pPayload != NULL ? strlen(pReq->pBody) : XSTDNON);
}

/* Nothing may wait in it: that would be the server's close, or an answer nobody asked for */
static xbool_t DirectGate_WebApi_IsQuiet(xsock_t *pSock)
{
    SSL *pSSL = XSock_GetSSL(pSock);
    if (pSSL != NULL && SSL_pending(pSSL)) return XFALSE;

#ifdef _WIN32
    WSAPOLLFD poller = { .fd = pSock->nFD, .events = POLLIN };
    return WSAPoll(&poller, 1, 0) == 0 ? XTRUE : XFALSE;
#else
    struct pollfd poller = { .fd = pSock->nFD, .events = POLLIN };
    return poll(&poller, 1, 0) == 0 ? XTRUE : XFALSE;
#endif
}

static xbool_t DirectGate_WebApi_CanReuse(const xlink_t *pLink)
{
    return (g_apiLink.bOpen &&
            XTime_GetMonoMs() - g_apiLink.nIdleMs < DIRECTGATE_WEBAPI_REUSE_MS &&
            g_apiLink.link.nPort == pLink->nPort &&
            xstrcmp(g_apiLink.link.sAddr, pLink->sAddr) &&
            xstrcmp(g_apiLink.link.sProtocol, pLink->sProtocol) &&
            DirectGate_WebApi_IsQuiet(&g_apiLink.sock)) ? XTRUE : XFALSE;
}

/* The server took the connection down before it could read the request, as it may with an idle one at any moment:
   it is sent again. One that was only not answered in time is not - the server may well be working on it. */
static xbool_t DirectGate_WebApi_WasDropped(const xhttp_t *pHandle, const xsock_t *pSock, xhttp_status_t eStatus)
{
    if (eStatus == XHTTP_EWRITE) return XTRUE;
    if (eStatus != XHTTP_EREAD || pHandle->rawData.nUsed) return XFALSE;
#ifdef _WIN32
    return (XSock_Status(pSock) == XSOCK_EOF || XSock_GetSysError(pSock) == WSAECONNRESET) ? XTRUE : XFALSE;
#else
    return (XSock_Status(pSock) == XSOCK_EOF || XSock_GetSysError(pSock) == ECONNRESET) ? XTRUE : XFALSE;
#endif
}

/* Whole, with an end of its own rather than the connection's, and with nothing behind it */
static xbool_t DirectGate_WebApi_CanKeep(xhttp_t *pHandle)
{
    const char *pConnection = XHTTP_GetHeader(pHandle, "Connection");
    return (pHandle->nComplete && xstrcmp(pHandle->sVersion, "1.1") &&
            pHandle->eFraming != XHTTP_FRAME_CLOSE && !XHTTP_GetExtraSize(pHandle) &&
            (pConnection == NULL || !xstrncasecmp(pConnection, "close", 5))) ? XTRUE : XFALSE;
}

static xhttp_status_t DirectGate_WebApi_Exchange(xhttp_t *pHandle, directgate_webapi_req_t *pReq)
{
    xbool_t bOwner = XSYNC_ATOMIC_CAS(&g_apiLink.nBusy, 0, 1) ? XTRUE : XFALSE;
    xhttp_status_t eStatus = XHTTP_EINIT;
    xbool_t bAnswered = XFALSE;

    if (bOwner && DirectGate_WebApi_CanReuse(&pReq->link) && DirectGate_WebApi_BuildRequest(pHandle, pReq))
    {
        eStatus = DirectGate_WebApi_Send(pHandle, pReq, &g_apiLink.sock);
        bAnswered = !DirectGate_WebApi_WasDropped(pHandle, &g_apiLink.sock, eStatus);
        if (!bAnswered) XHTTP_Clear(pHandle);
    }

    xsock_t other;
    xsock_t *pSock = bOwner ? &g_apiLink.sock : &other;

    if (!bAnswered)
    {
        if (bOwner && g_apiLink.bOpen) XSock_Close(pSock);
        XSock_Init(pSock, XSTDNON, XSOCK_INVALID);

        eStatus = DirectGate_WebApi_BuildRequest(pHandle, pReq) ? XHTTP_Connect(pHandle, pSock, &pReq->link) : XHTTP_EINIT;
        if (eStatus == XHTTP_CONNECTED) eStatus = DirectGate_WebApi_Send(pHandle, pReq, pSock);
    }

    /* The credentials a URL carries go into the request as its connection is made: that one is not used again */
    xbool_t bKeep = (bOwner && eStatus == XHTTP_COMPLETE && !xstrused(pReq->link.sUser) &&
                     DirectGate_WebApi_CanKeep(pHandle)) ? XTRUE : XFALSE;
    if (!bKeep) XSock_Close(pSock);

    if (bOwner)
    {
        g_apiLink.bOpen = bKeep;
        g_apiLink.link = pReq->link;
        g_apiLink.nIdleMs = XTime_GetMonoMs();
        XSYNC_ATOMIC_SET(&g_apiLink.nBusy, 0);
    }

    return eStatus;
}

void DirectGate_WebApi_Close(void)
{
    XCHECK_VOID_NL((XSYNC_ATOMIC_CAS(&g_apiLink.nBusy, 0, 1)));
    if (g_apiLink.bOpen) XSock_Close(&g_apiLink.sock);
    g_apiLink.bOpen = XFALSE;
    XSYNC_ATOMIC_SET(&g_apiLink.nBusy, 0);
}

xbool_t DirectGate_WebApi_Request(directgate_webapi_res_t *pRes,
                                  xhttp_method_t eMethod,
                                  const char *pBaseUrl,
                                  const char *pPath,
                                  const char *pBearer,
                                  const char *pApiKey,
                                  const char *pBody)
{
    XCHECK((pRes != NULL), XFALSE);
    memset(pRes, 0, sizeof(*pRes));
    xstrncpy(pRes->sError, sizeof(pRes->sError), "request was not attempted");

    XCHECK((xstrused(pBaseUrl) && xstrused(pPath)), XFALSE);

    if (!DirectGate_IsAPIEndpointAllowed(pBaseUrl))
    {
        xstrncpyf(pRes->sError, sizeof(pRes->sError), "invalid or unencrypted endpoint: %s", pBaseUrl);
        return XFALSE;
    }

    directgate_webapi_req_t req = {
        .eMethod = eMethod,
        .pPath = pPath,
        .pBearer = pBearer,
        .pApiKey = pApiKey,
        .pBody = pBody
    };

    if (XLink_Parse(&req.link, pBaseUrl) < 0)
    {
        xstrncpyf(pRes->sError, sizeof(pRes->sError), "malformed endpoint: %s", pBaseUrl);
        return XFALSE;
    }

    xhttp_t handle;
    xhttp_status_t status = DirectGate_WebApi_Exchange(&handle, &req);
    if (status != XHTTP_COMPLETE)
    {
        /* Name the host: a transport failure is almost always DNS, a proxy or a
         * firewall, and none of those are diagnosable from the status string alone. */
        xstrncpyf(pRes->sError, sizeof(pRes->sError), "%s (host %s, port %d)",
            XHTTP_GetStatusStr(status), req.link.sAddr, req.link.nPort);

        XHTTP_Clear(&handle);
        return XFALSE;
    }

    pRes->nStatusCode = handle.nStatusCode;

    const uint8_t *pRespBody = XHTTP_GetBody(&handle);
    size_t nRespSize = XHTTP_GetBodySize(&handle);

    if (pRespBody != NULL && nRespSize > 0 &&
        XJSON_Parse(&pRes->json, NULL, (const char*)pRespBody, nRespSize))
    {
        pRes->bParsed = XTRUE;
        pRes->pRoot = pRes->json.pRootObj;
    }
    else
    {
        /* XJSON_Parse() populates the context even on failure */
        if (pRespBody != NULL && nRespSize > 0) XJSON_Destroy(&pRes->json);
    }

    if (!XHTTP_IsSuccessCode(&handle))
    {
        DirectGate_WebApi_FormatError(pRes->sError, sizeof(pRes->sError), pRes->pRoot, pRes->nStatusCode);
        XHTTP_Clear(&handle);
        return XFALSE;
    }

    if (!pRes->bParsed)
    {
        xstrncpy(pRes->sError, sizeof(pRes->sError), "response body is not valid JSON");
        XHTTP_Clear(&handle);
        return XFALSE;
    }

    pRes->sError[0] = XSTR_NUL;
    XHTTP_Clear(&handle);
    return XTRUE;
}
