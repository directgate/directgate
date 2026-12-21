/*!
 * @file directgate-agent/src/agent/forward.c
 * @brief Port forwarding for "forward" sessions: the agent connects to what the client asks for, where it may.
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

#include "forward.h"
#include "session.h"
#include "webrtc.h"

/* A stream's nUser: the target's port, and whether a "localhost" target refused on 127.0.0.1 may still try ::1 */
#define DIRECTGATE_FORWARD_PORT_MASK        0xFFFFU
#define DIRECTGATE_FORWARD_FALLBACK         (1U << 16)

#ifdef _WIN32
#define DIRECTGATE_FORWARD_DIAL_FAILED      WSAECONNREFUSED
#else
#define DIRECTGATE_FORWARD_DIAL_FAILED      ECONNREFUSED
#endif

static int DirectGate_Forward_GetWsFd(const directgate_session_t *pSession)
{
    return (pSession != NULL && pSession->pWsSession != NULL) ?
                (int)pSession->pWsSession->sock.nFD : XSTDERR;
}

void DirectGate_Forward_Init(directgate_forward_t *pFwd)
{
    XCHECK_VOID_NL((pFwd != NULL));
    memset(pFwd, 0, sizeof(*pFwd));
    DirectGate_Tunnel_Init(&pFwd->tunnel);
}

void DirectGate_Forward_Clear(directgate_forward_t *pFwd)
{
    XCHECK_VOID_NL((pFwd != NULL));
    DirectGate_Tunnel_Clear(&pFwd->tunnel);
    pFwd->bStarted = XFALSE;
}

xbool_t DirectGate_Forward_IsActive(const directgate_forward_t *pFwd)
{
    XCHECK_NL((pFwd != NULL), XFALSE);
    return pFwd->bStarted;
}

/* A resumed session answers under its new id */
static directgate_tunnel_t* DirectGate_Forward_Tunnel(directgate_session_t *pSession)
{
    pSession->forward.tunnel.nSessionId = pSession->nSessionId;
    return &pSession->forward.tunnel;
}

/* What the session sends once it is live is bulk data on the one route its first message took (see CMD_Send) */
static int DirectGate_Forward_Send(directgate_session_t *pSession, xjson_obj_t *pHeader,
                                   const uint8_t *pData, size_t nLength)
{
    directgate_bulk_route_t eRoute = DirectGate_Session_GetBulkRoute(pSession, XTime_GetMonoMs());
    if (eRoute == DIRECTGATE_BULK_WAIT) return XSTDERR;

    /* A channel lost midway is the end of the session (DirectGate_Forward_Check), never a move to
       the relay - not even for the message that finds it gone (DirectGate_Session_SendStream) */
    if (pSession->eBulkPin == DIRECTGATE_BULK_CHANNEL && eRoute != DIRECTGATE_BULK_CHANNEL) return XSTDERR;

    return DirectGate_Session_SendStream(pSession, eRoute, pHeader, pData, nLength);
}

/* The session ends at its next pass (DirectGate_Forward_Check): never from a stream's own event,
   whose endpoint the session's teardown would close under the event loop's feet */
static void DirectGate_Forward_Break(directgate_session_t *pSession, const char *pReason)
{
    directgate_tunnel_t *pTunnel = &pSession->forward.tunnel;
    if (pTunnel->bBroken) return;

    xstrncpy(pTunnel->sError, sizeof(pTunnel->sError), pReason);
    pTunnel->bBroken = XTRUE;
}

static XSTATUS DirectGate_Forward_SendOpened(directgate_session_t *pSession, uint32_t nStream,
                                             const char *pStatus, const char *pReason, uint32_t nWindow)
{
    xjson_obj_t *pHeader = DirectGate_Proto_BuildForward("opened", nStream, pSession->nSessionId);
    XCHECK((pHeader != NULL), xthrowr(XSTDERR, "Proto: Failed to build forward opened header"));

    XJSON_AddString(pHeader, "status", pStatus);
    if (xstrused(pReason)) XJSON_AddString(pHeader, "reason", pReason);
    if (nWindow) XJSON_AddU32(pHeader, "window", nWindow);

    int nStatus = DirectGate_Forward_Send(pSession, pHeader, NULL, XSTDNON);
    XJSON_FreeObject(pHeader);

    if (nStatus >= 0) return XSTDOK;
    DirectGate_Forward_Break(pSession, "the transport failed");
    return XSTDERR;
}

/* Refusals are what a client may repeat at will: logged up to a burst per window, counted past it */
static void DirectGate_Forward_LogRefusal(directgate_session_t *pSession, const char *pAction, uint32_t nStream,
                                          const directgate_fwd_target_t *pTarget, xbool_t bParsed, const char *pReason)
{
    directgate_forward_t *pFwd = &pSession->forward;
    uint64_t nNowMs = XTime_GetMonoMs();

    if (!pFwd->nLogWindowMs || nNowMs - pFwd->nLogWindowMs >= DIRECTGATE_FORWARD_LOG_WINDOW_MS)
    {
        if (pFwd->nSuppressed)
        {
            xlogw("Forward refusals left out of the log: sid(%u), wsfd(%d), count(%u)",
                pSession->nSessionId, DirectGate_Forward_GetWsFd(pSession), pFwd->nSuppressed);
        }

        pFwd->nLogWindowMs = nNowMs;
        pFwd->nLogged = 0;
        pFwd->nSuppressed = 0;
    }

    if (pFwd->nLogged >= DIRECTGATE_FORWARD_LOG_BURST)
    {
        pFwd->nSuppressed++;
        return;
    }

    /* Only the address as the agent parsed it: the client's own text could be anything */
    pFwd->nLogged++;
    xlogw("Forward request refused: sid(%u), wsfd(%d), action(%s), stream(%u), target(%s), port(%u), reason(%s)",
        pSession->nSessionId, DirectGate_Forward_GetWsFd(pSession), pAction, nStream,
        bParsed ? pTarget->sAddr : "invalid", bParsed ? pTarget->nPort : 0, pReason);
}

/* What a client named, judged by the operator's list: NULL when the agent may dial it, the reason otherwise */
static const char* DirectGate_Forward_Judge(directgate_session_t *pSession, const directgate_pkg_forward_t *pPkg,
                                            directgate_fwd_target_t *pTarget, xbool_t *pParsed)
{
    const char *pReason = NULL;
    *pParsed = XFALSE;

    if (DirectGate_FwdPolicy_ParseTarget(pPkg->pHost, pPkg->nPort, pTarget, &pReason) != XSTDOK) return pReason;
    *pParsed = XTRUE;

    if (pSession->pCfg == NULL) return "denied";
    if (!DirectGate_FwdPolicy_Allows(&pSession->pCfg->forward, pTarget, &pReason)) return pReason;
    return NULL;
}

static void DirectGate_Forward_Label(const directgate_fwd_target_t *pTarget, char *pLabel, size_t nSize)
{
    if (pTarget->eKind == DIRECTGATE_FWD_IPV6) xstrncpyf(pLabel, nSize, "[%s]:%u", pTarget->sAddr, pTarget->nPort);
    else xstrncpyf(pLabel, nSize, "%s:%u", pTarget->sAddr, pTarget->nPort);
}

/* Starts a connect that does not block: its outcome comes as the socket turning writable,
   or failing. A refusal can come at once - a loopback target answers within connect() itself. */
static XSOCKET DirectGate_Forward_Dial(const directgate_fwd_target_t *pTarget, int *pError)
{
    xsock_t sock;
    XSOCKET nFd = XSock_Create(&sock, XSOCK_TCP_CLIENT | XSOCK_NB | XSOCK_ASYNC, pTarget->sAddr, pTarget->nPort);

    if (nFd == XSOCK_INVALID)
    {
        *pError = XSock_GetSysError(&sock);
        if (!*pError) *pError = DIRECTGATE_FORWARD_DIAL_FAILED;
        return XSOCK_INVALID;
    }

    /* What the application writes goes on at once: it does its own batching, if any */
    XSock_NoDelay(&sock, XTRUE);
    *pError = 0;
    return nFd;
}

static int DirectGate_Forward_Violation(directgate_session_t *pSession, const char *pReason)
{
    xlogw("Forward protocol violation, closing the session: sid(%u), wsfd(%d), reason(%s)",
        pSession->nSessionId, DirectGate_Forward_GetWsFd(pSession), pReason);

    DirectGate_Session_SendErrorMsg(pSession, "port forwarding protocol violation");
    return DirectGate_Session_Close(pSession, "forward protocol violation");
}

static int DirectGate_Forward_HandleCheck(directgate_session_t *pSession, const directgate_pkg_forward_t *pPkg)
{
    directgate_fwd_target_t target;
    xbool_t bParsed = XFALSE;

    const char *pReason = DirectGate_Forward_Judge(pSession, pPkg, &target, &bParsed);
    if (pReason != NULL) DirectGate_Forward_LogRefusal(pSession, "check", 0, &target, bParsed, pReason);

    xjson_obj_t *pHeader = DirectGate_Proto_BuildForward("checked", 0, pSession->nSessionId);
    XCHECK((pHeader != NULL), xthrowr(XAPI_CONTINUE, "Proto: Failed to build forward checked header"));

    XJSON_AddU32(pHeader, "ref", pPkg->nRef);
    XJSON_AddString(pHeader, "status", pReason == NULL ? "ok" : "failed");
    if (pReason != NULL) XJSON_AddString(pHeader, "reason", pReason);

    int nStatus = DirectGate_Forward_Send(pSession, pHeader, NULL, XSTDNON);
    XJSON_FreeObject(pHeader);

    if (nStatus < 0) return DirectGate_Session_Close(pSession, "forward answer failed");
    return XAPI_CONTINUE;
}

static int DirectGate_Forward_HandleOpen(directgate_session_t *pSession, const directgate_pkg_forward_t *pPkg)
{
    directgate_tunnel_t *pTunnel = DirectGate_Forward_Tunnel(pSession);
    uint32_t nId = pPkg->nStream;

    /* Ids are the client's: odd, each above the last. Any other is not a mistake a working client makes. */
    if (!(nId & 1U) || nId <= pTunnel->nHighestId) return DirectGate_Forward_Violation(pSession, "stream id out of turn");

    directgate_fwd_target_t target;
    xbool_t bParsed = XFALSE;

    const char *pReason = DirectGate_Forward_Judge(pSession, pPkg, &target, &bParsed);
    if (pReason == NULL && pTunnel->nCount >= DIRECTGATE_TUNNEL_STREAMS) pReason = "limit";

    if (pReason != NULL)
    {
        /* Spent as much as one that opened: the next must be above it, and what the client
           sent for it before the answer came is dropped as for any stream that ended */
        pTunnel->nHighestId = nId;
        DirectGate_Forward_LogRefusal(pSession, "open", nId, &target, bParsed, pReason);

        if (DirectGate_Forward_SendOpened(pSession, nId, "failed", pReason, 0) != XSTDOK)
            return DirectGate_Session_Close(pSession, "forward answer failed");

        return XAPI_CONTINUE;
    }

    /* "localhost" is 127.0.0.1 first: a service listening on ::1 alone is tried there once that is refused */
    directgate_fwd_target_t fallback;
    memset(&fallback, 0, sizeof(fallback));

    xbool_t bFallback = (pSession->pCfg != NULL &&
        DirectGate_FwdPolicy_LoopbackV6(&pSession->pCfg->forward, &target, &fallback)) ? XTRUE : XFALSE;

    int nError = 0;
    XSOCKET nFd = DirectGate_Forward_Dial(&target, &nError);

    if (nFd == XSOCK_INVALID && bFallback)
    {
        int nFallbackError = 0;
        nFd = DirectGate_Forward_Dial(&fallback, &nFallbackError);
        if (nFd != XSOCK_INVALID) target = fallback;
        bFallback = XFALSE;
    }

    if (nFd == XSOCK_INVALID)
    {
        pTunnel->nHighestId = nId;
        xlogi("Forward connect failed: sid(%u), wsfd(%d), stream(%u), target(%s), port(%u), errno(%d)",
            pSession->nSessionId, DirectGate_Forward_GetWsFd(pSession), nId, target.sAddr, target.nPort, nError);

        if (DirectGate_Forward_SendOpened(pSession, nId, "failed", DirectGate_Tunnel_ConnectReason(nError), 0) != XSTDOK)
            return DirectGate_Session_Close(pSession, "forward answer failed");

        return XAPI_CONTINUE;
    }

    char sLabel[XSTR_TINY];
    DirectGate_Forward_Label(&target, sLabel, sizeof(sLabel));

    directgate_tunnel_stream_t *pStream;
    pStream = DirectGate_Tunnel_Add(pTunnel, nId, nFd, DIRECTGATE_TUNNEL_CONNECTING, pPkg->nWindow, 0, sLabel);

    if (pStream == NULL)
    {
        xloge("Failed to register a forward stream: sid(%u), wsfd(%d), stream(%u)",
            pSession->nSessionId, DirectGate_Forward_GetWsFd(pSession), nId);

        if (DirectGate_Forward_SendOpened(pSession, nId, "failed", "failed", 0) != XSTDOK)
            return DirectGate_Session_Close(pSession, "forward answer failed");

        return XAPI_CONTINUE;
    }

    pStream->nUser = target.nPort | (bFallback ? DIRECTGATE_FORWARD_FALLBACK : 0);
    pSession->forward.nStreams++;

    xlogd("Forward stream connecting: sid(%u), wsfd(%d), stream(%u), target(%s)",
        pSession->nSessionId, DirectGate_Forward_GetWsFd(pSession), nId, sLabel);

    return XAPI_CONTINUE;
}

static int DirectGate_Forward_SendFn(void *pCtx, xjson_obj_t *pHeader, const uint8_t *pData, size_t nLength)
{
    return DirectGate_Forward_Send((directgate_session_t*)pCtx, pHeader, pData, nLength);
}

static xbool_t DirectGate_Forward_BlockedFn(void *pCtx, xbool_t bResume)
{
    directgate_session_t *pSession = (directgate_session_t*)pCtx;
    size_t nLimit = bResume ? DIRECTGATE_FORWARD_TX_LOW_WATER : DIRECTGATE_FORWARD_TX_HIGH_WATER;

    xbool_t bBacklogged = DirectGate_Session_IsBulkBacklogged(pSession, nLimit);
    pSession->forward.bPaced = (!bBacklogged && DirectGate_Session_IsBulkPaced(pSession)) ? XTRUE : XFALSE;
    return (bBacklogged || pSession->forward.bPaced) ? XTRUE : XFALSE;
}

static XSTATUS DirectGate_Forward_ConnectFn(void *pCtx, directgate_tunnel_stream_t *pStream, int nError, XSOCKET *pRetry)
{
    directgate_session_t *pSession = (directgate_session_t*)pCtx;

    if (nError && pRetry != NULL && (pStream->nUser & DIRECTGATE_FORWARD_FALLBACK))
    {
        pStream->nUser &= ~DIRECTGATE_FORWARD_FALLBACK;

        directgate_fwd_target_t target, fallback;
        memset(&target, 0, sizeof(target));
        memset(&fallback, 0, sizeof(fallback));
        target.bLocalhost = XTRUE;
        target.nPort = (uint16_t)(pStream->nUser & DIRECTGATE_FORWARD_PORT_MASK);

        int nRetryError = 0;
        if (pSession->pCfg != NULL && DirectGate_FwdPolicy_LoopbackV6(&pSession->pCfg->forward, &target, &fallback))
            *pRetry = DirectGate_Forward_Dial(&fallback, &nRetryError);

        if (*pRetry != XSOCK_INVALID)
        {
            DirectGate_Forward_Label(&fallback, pStream->sLabel, sizeof(pStream->sLabel));
            xlogd("Forward target refused on IPv4 loopback, trying IPv6: sid(%u), stream(%u), target(%s)",
                pSession->nSessionId, pStream->nId, pStream->sLabel);

            return XSTDOK;
        }
    }

    if (nError)
    {
        xlogi("Forward connect failed: sid(%u), wsfd(%d), stream(%u), target(%s), errno(%d)",
            pSession->nSessionId, DirectGate_Forward_GetWsFd(pSession), pStream->nId, pStream->sLabel, nError);

        return DirectGate_Forward_SendOpened(pSession, pStream->nId, "failed", DirectGate_Tunnel_ConnectReason(nError), 0);
    }

    uint32_t nWindow = DirectGate_Tunnel_InitialWindow(&pSession->forward.tunnel);
    pStream->nWindow = nWindow;

    xlogi("Forward stream open: sid(%u), wsfd(%d), stream(%u), target(%s)",
        pSession->nSessionId, DirectGate_Forward_GetWsFd(pSession), pStream->nId, pStream->sLabel);

    return DirectGate_Forward_SendOpened(pSession, pStream->nId, "ok", NULL, nWindow);
}

static void DirectGate_Forward_EndedFn(void *pCtx, const directgate_tunnel_stream_t *pStream, const char *pReason)
{
    directgate_session_t *pSession = (directgate_session_t*)pCtx;
    uint64_t nNowMs = XTime_GetMonoMs();

    xlogi("Forward stream closed: sid(%u), wsfd(%d), stream(%u), target(%s), sent(%llu), received(%llu), ms(%llu), reason(%s)",
        pSession->nSessionId, DirectGate_Forward_GetWsFd(pSession), pStream->nId, pStream->sLabel,
        (unsigned long long)pStream->nSent, (unsigned long long)pStream->nReceived,
        (unsigned long long)(nNowMs - pStream->nStartMs), pReason);
}

int DirectGate_Forward_Start(directgate_session_t *pSession)
{
    XCHECK((pSession != NULL), XAPI_DISCONNECT);
    directgate_forward_t *pFwd = &pSession->forward;

    if (pSession->pCfg == NULL || !pSession->pCfg->forward.bEnabled)
    {
        xlogw("Forward mode refused, port forwarding is turned off: sid(%u), wsfd(%d)",
            pSession->nSessionId, DirectGate_Forward_GetWsFd(pSession));

        DirectGate_Session_SendErrorMsg(pSession, "port forwarding is turned off on this device");
        return DirectGate_Session_Close(pSession, "port forwarding is turned off");
    }

    if (pSession->pWsSession == NULL || pSession->pWsSession->pApi == NULL)
    {
        DirectGate_Session_SendErrorMsg(pSession, "no event loop for port forwarding");
        return DirectGate_Session_Close(pSession, "no event loop for port forwarding");
    }

    directgate_tunnel_t *pTunnel = &pFwd->tunnel;
    pTunnel->pApi = pSession->pWsSession->pApi;
    pTunnel->pEndpointData = pSession;
    pTunnel->pCtx = pSession;
    pTunnel->sendFn = DirectGate_Forward_SendFn;
    pTunnel->blockedFn = DirectGate_Forward_BlockedFn;
    pTunnel->connectFn = DirectGate_Forward_ConnectFn;
    pTunnel->endedFn = DirectGate_Forward_EndedFn;
    pTunnel->nSessionId = pSession->nSessionId;
    pFwd->bStarted = XTRUE;

    /* Not bulk data: the route is not chosen yet, and nothing of the tunnel goes before the client has this */
    xjson_obj_t *pHeader = DirectGate_Proto_BuildForward("ready", 0, pSession->nSessionId);
    XCHECK((pHeader != NULL), xthrowr(XAPI_DISCONNECT, "Proto: Failed to build forward ready header"));

    XJSON_AddU32(pHeader, "streams", DIRECTGATE_TUNNEL_STREAMS);
    int nStatus = DirectGate_Session_Send(pSession, pHeader, NULL, XSTDNON);
    XJSON_FreeObject(pHeader);

    if (nStatus < 0) return DirectGate_Session_Close(pSession, "forward ready failed");

    xlogn("Forward mode activated: sid(%u), wsfd(%d), rules(%u)",
        pSession->nSessionId, DirectGate_Forward_GetWsFd(pSession), pSession->pCfg->forward.nRuleCount);

    return XAPI_CONTINUE;
}

int DirectGate_Forward_HandleMessage(directgate_session_t *pSession, const directgate_pkg_forward_t *pPkg)
{
    XCHECK((pSession != NULL), XAPI_CONTINUE);
    XCHECK((pPkg != NULL), XAPI_CONTINUE);

    /* Refused here may mean the session is already gone: nothing below may touch it then */
    if (DirectGate_Session_EnsureMode(pSession, DIRECTGATE_SESSION_MODE_FORWARD, "forward mode is not active") != XSTDOK)
        return XAPI_CONTINUE;

    directgate_forward_t *pFwd = &pSession->forward;
    XCHECK_NL((pFwd->bStarted), XAPI_CONTINUE);

    directgate_tunnel_t *pTunnel = DirectGate_Forward_Tunnel(pSession);
    if (pTunnel->bBroken) return XAPI_CONTINUE;
    if (pPkg->bBadNumber) return DirectGate_Forward_Violation(pSession, "malformed number");

    /* Everything a client sends comes once the route is known: nothing of the tunnel may go anywhere before */
    if (DirectGate_Session_GetBulkRoute(pSession, XTime_GetMonoMs()) == DIRECTGATE_BULK_WAIT)
        return DirectGate_Forward_Violation(pSession, "request before the data channel was settled");

    const char *pAction = pPkg->pAction;
    if (xstrcmp(pAction, "check")) return DirectGate_Forward_HandleCheck(pSession, pPkg);
    if (xstrcmp(pAction, "open")) return DirectGate_Forward_HandleOpen(pSession, pPkg);

    XSTATUS nStatus = DirectGate_Tunnel_HandleMessage(pTunnel, pPkg);
    if (nStatus == XSTDOK) return XAPI_CONTINUE;

    if (nStatus == XSTDNON)
    {
        /* A newer client's: nothing this agent knows how to answer, and nothing it needs to */
        xlogd("Unknown forward action ignored: sid(%u), wsfd(%d)", pSession->nSessionId, DirectGate_Forward_GetWsFd(pSession));
        return XAPI_CONTINUE;
    }

    /* A transport that failed under the tunnel is the next pass's to end; a peer that broke it, this message's */
    if (!xstrused(pTunnel->sError) || xstrcmp(pTunnel->sError, "the transport failed")) return XAPI_CONTINUE;
    return DirectGate_Forward_Violation(pSession, pTunnel->sError);
}

void DirectGate_Forward_OnRegistered(directgate_session_t *pSession, xapi_session_t *pApiSession)
{
    XCHECK_VOID_NL((pSession != NULL));
    DirectGate_Tunnel_OnRegistered(DirectGate_Forward_Tunnel(pSession), pApiSession);
}

int DirectGate_Forward_OnRead(directgate_session_t *pSession, xapi_session_t *pApiSession)
{
    XCHECK((pSession != NULL), XAPI_DISCONNECT);
    return DirectGate_Tunnel_OnRead(DirectGate_Forward_Tunnel(pSession), pApiSession);
}

int DirectGate_Forward_OnWrite(directgate_session_t *pSession, xapi_session_t *pApiSession)
{
    XCHECK((pSession != NULL), XAPI_DISCONNECT);
    return DirectGate_Tunnel_OnWrite(DirectGate_Forward_Tunnel(pSession), pApiSession);
}

void DirectGate_Forward_OnHangup(directgate_session_t *pSession, xapi_session_t *pApiSession)
{
    XCHECK_VOID_NL((pSession != NULL));
    DirectGate_Tunnel_OnHangup(DirectGate_Forward_Tunnel(pSession), pApiSession);
}

void DirectGate_Forward_OnClosed(directgate_session_t *pSession, xapi_session_t *pApiSession)
{
    XCHECK_VOID_NL((pSession != NULL));
    DirectGate_Tunnel_OnClosed(DirectGate_Forward_Tunnel(pSession), pApiSession);
}

int DirectGate_Forward_Check(directgate_session_t *pSession, uint64_t nNowMs)
{
    XCHECK_NL((pSession != NULL && !pSession->bClosing), XAPI_CONTINUE);
    directgate_forward_t *pFwd = &pSession->forward;
    XCHECK_NL((pFwd->bStarted), XAPI_CONTINUE);

    directgate_tunnel_t *pTunnel = DirectGate_Forward_Tunnel(pSession);

    /* What went over a data channel that is gone cannot be known to have arrived: the streams end here, as a
       command does (DirectGate_CMD_Check), rather than carry on with a gap neither end would see */
    if (pSession->eBulkPin == DIRECTGATE_BULK_CHANNEL && !DirectGate_WebRTC_IsConnected(&pSession->webrtc))
    {
        xlogi("Data channel lost during port forwarding: sid(%u), wsfd(%d), streams(%u)",
            pSession->nSessionId, DirectGate_Forward_GetWsFd(pSession), DirectGate_Tunnel_Count(pTunnel));

        DirectGate_Session_Close(pSession, "data channel lost during port forwarding");
        return XAPI_DISCONNECT;
    }

    DirectGate_Tunnel_CheckConnects(pTunnel, nNowMs, DIRECTGATE_FORWARD_CONNECT_MS);
    if (!pTunnel->bBroken) DirectGate_Tunnel_Pump(pTunnel);
    if (!pTunnel->bBroken) return XAPI_CONTINUE;

    xlogw("Port forwarding broke, closing the session: sid(%u), wsfd(%d), streams(%u), reason(%s)",
        pSession->nSessionId, DirectGate_Forward_GetWsFd(pSession), DirectGate_Tunnel_Count(pTunnel), pTunnel->sError);

    DirectGate_Session_SendErrorMsg(pSession, "port forwarding failed");
    DirectGate_Session_Close(pSession, "port forwarding failed");
    return XAPI_DISCONNECT;
}

uint32_t DirectGate_Forward_GetWaitMs(const directgate_session_t *pSession, uint64_t nNowMs)
{
    XCHECK_NL((pSession != NULL && pSession->forward.bStarted), DIRECTGATE_TUNNEL_WAIT_NONE);
    const directgate_forward_t *pFwd = &pSession->forward;

    /* Held below the relay's limit: due when the session's bucket says, not polled */
    if (pFwd->tunnel.bBlocked && pFwd->bPaced)
    {
        uint32_t nRelayMs = DirectGate_Session_GetRelayWaitMs(pSession, nNowMs);
        return nRelayMs ? nRelayMs : 1;
    }

    return DirectGate_Tunnel_GetWaitMs(&pFwd->tunnel);
}
