/*!
 * @file directgate-agent/src/client/forward.c
 * @brief dg forward: local ports that reach ports on a device, each connection a stream of the session's tunnel.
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

/* For O_PATH: a directory held open to look and remove in, with no right to read it needed */
#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif

#include "forward.h"
#include "common.h"

#ifndef _WIN32
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#endif

#define DIRECTGATE_FORWARD_FIELDS       4
#define DIRECTGATE_FORWARD_ADDR_MAX     128

/* What a message's header costs on the transport, beside its bytes: enough to count, not to be exact */
#define DIRECTGATE_FORWARD_HEADER_COST  128U

#define DIRECTGATE_FORWARD_SPEC_HELP \
    "expected <port>, <local port>:<port>, [<bind>:]<local port>:<host>:<port> or <path>:[<host>:]<port>"

typedef struct directgate_forward_field_ {
    char sText[DIRECTGATE_FORWARD_LISTEN_MAX];
    xbool_t bBracket;
} directgate_forward_field_t;

typedef struct directgate_forward_listener_ {
    XSOCKET nFd;                            /* Bound and listening; the event loop's once bHandedOff */
    xapi_session_t *pEvent;                 /* Its endpoint, while it has one */
    xbool_t bHandedOff;
    uint64_t nRestUntilMs;                  /* Out of descriptors: it takes connections again from then on */
    char sAddr[DIRECTGATE_FORWARD_ADDR_MAX];    /* Where it listens, as dg says it */
    char sTarget[DIRECTGATE_FORWARD_ADDR_MAX];  /* What it reaches on the device */
    char sRefusal[XSTR_MICRO];              /* The last refusal said for it: not said again before one opens */
#ifndef _WIN32
    xbool_t bUnlink;                        /* A socket file dg made: removed when it ends, if it is still that one */
    int nDirFd;                             /* ... the directory dg made it in, held open since */
    char sName[DIRECTGATE_FORWARD_LISTEN_MAX];  /* ... its name there */
    dev_t nDev;
    ino_t nIno;
#endif
} directgate_forward_listener_t;

struct directgate_forward_ {
    directgate_remote_t *pRemote;
    directgate_tunnel_t tunnel;
    directgate_forward_listener_t listeners[DIRECTGATE_REMOTE_FORWARDS_MAX];
    uint32_t nListeners;
    uint32_t nNextId;                       /* The next stream's id: odd, from 1 up */
    uint32_t nAnswered;                     /* The checks answered, a bit for each */
    uint32_t nRefused;                      /* ... and those the device refused */
    uint64_t nStartMs;                      /* When the route was decided: the device answers in time from then */
    size_t nQueued;                         /* What the transport held at the last pass */
    size_t nSentSince;                      /* ... and what went into it since */
    xbool_t bReady;                         /* The device said it forwards */
    xbool_t bStarted;                       /* The checks went out */
    xbool_t bListening;                     /* Every target was allowed: the listeners take connections */
    xbool_t bListened;                      /* ... once already: a new session's answer only lets them take more */
    xbool_t bRelaySaid;                     /* The relay route was said, and nothing since said otherwise */
    xbool_t bLimitSaid;
};

/* Splits a spec at the colons outside brackets, so "[::1]:22" is two fields. XSTDEXC for a field too long. */
static XSTATUS DirectGate_Forward_Split(const char *pArg, directgate_forward_field_t *pFields, int *pCount)
{
    const char *pChar = pArg;
    int nCount = 0;

    for (;;)
    {
        if (nCount >= DIRECTGATE_FORWARD_FIELDS) return XSTDERR;
        directgate_forward_field_t *pField = &pFields[nCount++];
        memset(pField, 0, sizeof(*pField));

        const char *pStart = pChar;
        const char *pEnd = NULL;

        if (*pChar == '[')
        {
            pEnd = strchr(pChar, ']');
            if (pEnd == NULL || (pEnd[1] != ':' && pEnd[1] != XSTR_NUL)) return XSTDERR;
            pField->bBracket = XTRUE;
            pStart = pChar + 1;
        }
        else
        {
            pEnd = strchr(pChar, ':');
            if (pEnd == NULL) pEnd = pChar + strlen(pChar);
        }

        size_t nLength = (size_t)(pEnd - pStart);
        if (nLength >= sizeof(pField->sText)) return XSTDEXC;

        memcpy(pField->sText, pStart, nLength);
        pField->sText[nLength] = XSTR_NUL;

        if (pField->bBracket) pEnd++;
        if (*pEnd == XSTR_NUL) break;
        pChar = pEnd + 1;
    }

    *pCount = nCount;
    return XSTDOK;
}

static XSTATUS DirectGate_Forward_ParsePort(const char *pText, xbool_t bAny, uint16_t *pPort)
{
    size_t nLength = strlen(pText);
    XCHECK_NL((nLength > 0 && nLength <= 5), XSTDERR);
    uint32_t nPort = 0;

    for (size_t i = 0; i < nLength; i++)
    {
        if (pText[i] < '0' || pText[i] > '9') return XSTDERR;
        nPort = nPort * 10U + (uint32_t)(pText[i] - '0');
    }

    XCHECK_NL((nPort <= 65535U && (nPort || bAny)), XSTDERR);
    *pPort = (uint16_t)nPort;
    return XSTDOK;
}

/* A dotted quad as the agent reads one (inet_pton): four numbers up to 255, none with a leading zero */
static xbool_t DirectGate_Forward_IsAddr4(const char *pText)
{
    const char *pChar = pText;

    for (int nPart = 0; nPart < 4; nPart++)
    {
        if (nPart > 0 && *pChar++ != '.') return XFALSE;

        uint32_t nValue = 0;
        int nDigits = 0;

        while (*pChar >= '0' && *pChar <= '9' && nDigits < 4)
        {
            nValue = nValue * 10U + (uint32_t)(*pChar++ - '0');
            nDigits++;
        }

        if (!nDigits || nDigits > 3 || nValue > 255U) return XFALSE;
        if (nDigits > 1 && *(pChar - nDigits) == '0') return XFALSE;
    }

    return *pChar == XSTR_NUL ? XTRUE : XFALSE;
}

static xbool_t DirectGate_Forward_IsLocalhost(const char *pText)
{
    return (strlen(pText) == 9 && xstrncasecmp(pText, "localhost", 9)) ? XTRUE : XFALSE;
}

/* What the device connects to: localhost, or an IP address - IPv6 in brackets */
static const char* DirectGate_Forward_TakeHost(const directgate_forward_field_t *pField, char *pHost, size_t nSize)
{
    if (!xstrused(pField->sText)) return "a host is empty";

    if (pField->bBracket)
    {
        if (!XSock_IsAddr6(pField->sText)) return "brackets hold an IPv6 address";
        xstrncpy(pHost, nSize, pField->sText);
        return NULL;
    }

    if (DirectGate_Forward_IsLocalhost(pField->sText))
    {
        xstrncpy(pHost, nSize, "localhost");
        return NULL;
    }

    if (!DirectGate_Forward_IsAddr4(pField->sText))
        return "the device connects to localhost or to an IP address, not a name";

    xstrncpy(pHost, nSize, pField->sText);
    return NULL;
}

/* Where dg listens: localhost, * for every address, or an IP address of this machine - IPv6 in brackets */
static const char* DirectGate_Forward_TakeBind(const directgate_forward_field_t *pField, char *pBind, size_t nSize)
{
    if (pField->bBracket)
    {
        if (!XSock_IsAddr6(pField->sText)) return "brackets hold an IPv6 address";
        xstrncpy(pBind, nSize, pField->sText);
        return NULL;
    }

    if (DirectGate_Forward_IsLocalhost(pField->sText)) xstrncpy(pBind, nSize, "127.0.0.1");
    else if (!strcmp(pField->sText, "*")) xstrncpy(pBind, nSize, "0.0.0.0");
    else if (DirectGate_Forward_IsAddr4(pField->sText)) xstrncpy(pBind, nSize, pField->sText);
    else return "dg listens on localhost, on *, or on an IP address of this machine";

    return NULL;
}

static xbool_t DirectGate_Forward_IsPath(const directgate_forward_field_t *pField)
{
    if (pField->bBracket) return XFALSE;
    return (strchr(pField->sText, '/') != NULL || strchr(pField->sText, '\\') != NULL) ? XTRUE : XFALSE;
}

XSTATUS DirectGate_Forward_ParseSpec(const char *pArg, directgate_forward_spec_t *pSpec, char *pError, size_t nSize)
{
    XCHECK_NL((pSpec != NULL && pError != NULL && nSize > 0), XSTDINV);
    memset(pSpec, 0, sizeof(*pSpec));
    pError[0] = XSTR_NUL;

    directgate_forward_field_t fields[DIRECTGATE_FORWARD_FIELDS];
    const char *pReason = NULL;
    int nCount = 0;

    do
    {
        XSTATUS nSplit = xstrused(pArg) ? DirectGate_Forward_Split(pArg, fields, &nCount) : XSTDERR;
        if (nSplit == XSTDEXC)
        {
            pReason = "a part of it is too long; a local socket's path holds 103 bytes at most";
            break;
        }

        if (nSplit != XSTDOK)
        {
            pReason = DIRECTGATE_FORWARD_SPEC_HELP;
            break;
        }

        /* A local socket: its path first, then what it reaches */
        if (DirectGate_Forward_IsPath(&fields[0]))
        {
#ifdef _WIN32
            pReason = "local sockets are forwarded on Linux and macOS, not on Windows";
            break;
#else
            if (nCount != 2 && nCount != 3)
            {
                pReason = "a local socket is <path>:<port> or <path>:<host>:<port>; its path has no colon";
                break;
            }

            pSpec->bUnix = XTRUE;
            xstrncpy(pSpec->sListen, sizeof(pSpec->sListen), fields[0].sText);
            xstrncpy(pSpec->sHost, sizeof(pSpec->sHost), "localhost");

            if (nCount == 3 && (pReason = DirectGate_Forward_TakeHost(&fields[1], pSpec->sHost, sizeof(pSpec->sHost))) != NULL)
                break;

            if (DirectGate_Forward_ParsePort(fields[nCount - 1].sText, XFALSE, &pSpec->nPort) != XSTDOK)
                pReason = "a port is a number from 1 to 65535";

            break;
#endif
        }

        /* As ssh's -L: [<bind>:]<local port>:<host>:<port>, and the shorter <local port>:<port> and <port> */
        int nField = 0;
        xstrncpy(pSpec->sListen, sizeof(pSpec->sListen), "127.0.0.1");
        xstrncpy(pSpec->sHost, sizeof(pSpec->sHost), "localhost");

        if (nCount == 4 && (pReason = DirectGate_Forward_TakeBind(&fields[nField++], pSpec->sListen,
            sizeof(pSpec->sListen))) != NULL) break;

        if (nCount > 1 && DirectGate_Forward_ParsePort(fields[nField++].sText, XTRUE, &pSpec->nListenPort) != XSTDOK)
        {
            pReason = "a local port is a number from 0 to 65535; 0 is one the system picks";
            break;
        }

        if (nCount >= 3 && (pReason = DirectGate_Forward_TakeHost(&fields[nField++], pSpec->sHost, sizeof(pSpec->sHost))) != NULL)
            break;

        if (fields[nField].bBracket || DirectGate_Forward_ParsePort(fields[nField].sText, XFALSE, &pSpec->nPort) != XSTDOK)
        {
            pReason = nCount == 1 ? DIRECTGATE_FORWARD_SPEC_HELP : "a port is a number from 1 to 65535";
            break;
        }

        if (nCount == 1) pSpec->nListenPort = pSpec->nPort;
    }
    while (0);

    if (pReason == NULL) return XSTDOK;
    xstrncpy(pError, nSize, pReason);
    return XSTDERR;
}

void DirectGate_Forward_FormatTarget(const directgate_forward_spec_t *pSpec, char *pOut, size_t nSize)
{
    XCHECK_VOID_NL((pSpec != NULL && pOut != NULL && nSize > 0));
    if (strchr(pSpec->sHost, ':') != NULL) xstrncpyf(pOut, nSize, "[%s]:%u", pSpec->sHost, (unsigned)pSpec->nPort);
    else xstrncpyf(pOut, nSize, "%s:%u", pSpec->sHost, (unsigned)pSpec->nPort);
}

static xbool_t DirectGate_Forward_IsLoopback(const directgate_forward_spec_t *pSpec)
{
    if (pSpec->bUnix) return XTRUE;
    return (!strncmp(pSpec->sListen, "127.", 4) || !strcmp(pSpec->sListen, "::1")) ? XTRUE : XFALSE;
}

static void DirectGate_Forward_FormatListen(const directgate_forward_spec_t *pSpec, uint16_t nPort, char *pOut, size_t nSize)
{
    if (pSpec->bUnix) xstrncpy(pOut, nSize, pSpec->sListen);
    else if (strchr(pSpec->sListen, ':') != NULL) xstrncpyf(pOut, nSize, "[%s]:%u", pSpec->sListen, (unsigned)nPort);
    else xstrncpyf(pOut, nSize, "%s:%u", pSpec->sListen, (unsigned)nPort);
}

/* Why a listener could not listen, in words: the ones people run into said plainly, the rest as the system says */
static void DirectGate_Forward_BindError(int nError, char *pOut, size_t nSize)
{
#ifdef _WIN32
    if (nError == WSAEADDRINUSE) xstrncpy(pOut, nSize, "the address is in use");
    else if (nError == WSAEACCES) xstrncpy(pOut, nSize, "permission denied");
    else if (nError == WSAEADDRNOTAVAIL) xstrncpy(pOut, nSize, "this machine has no such address");
#else
    if (nError == EADDRINUSE) xstrncpy(pOut, nSize, "the address is in use");
    else if (nError == EACCES) xstrncpy(pOut, nSize, "permission denied; ports below 1024 need privileges");
    else if (nError == EADDRNOTAVAIL) xstrncpy(pOut, nSize, "this machine has no such address");
#endif
    else if (!nError || !XSock_SysErrorStr(nError, pOut, nSize)) xstrncpy(pOut, nSize, "cannot listen there");
}

#ifndef _WIN32
/* A directory opened only to look and remove in, without the right to read it where the system allows that */
#if defined(O_PATH)
#define DIRECTGATE_FORWARD_DIR_FLAGS    (O_PATH | O_DIRECTORY | O_CLOEXEC)
#elif defined(O_SEARCH)
#define DIRECTGATE_FORWARD_DIR_FLAGS    (O_SEARCH | O_DIRECTORY | O_CLOEXEC)
#else
#define DIRECTGATE_FORWARD_DIR_FLAGS    (O_RDONLY | O_DIRECTORY | O_CLOEXEC)
#endif

/* A local socket: made where nothing is, private to the user from its first instant, and never
   over a file. Its directory is held open from before it is made, so the socket is looked at,
   and removed at the end, in that directory alone, whatever the path leads to by then. */
static XSOCKET DirectGate_Forward_ListenUnix(directgate_forward_listener_t *pListener,
                                            const char *pPath, char *pError, size_t nSize)
{
    /* The directory keeps its slash, so that a socket under the root is in "/"; a bare name is in the working one */
    const char *pSlash = strrchr(pPath, '/');
    const char *pName = pSlash != NULL ? pSlash + 1 : pPath;
    char sDir[DIRECTGATE_FORWARD_LISTEN_MAX];
    if (pSlash != NULL) xstrncpys(sDir, sizeof(sDir), pPath, (size_t)(pSlash - pPath) + 1);
    else xstrncpy(sDir, sizeof(sDir), ".");

    /* A path that ends in a slash names the directory itself, which is something already there */
    if (!*pName) pName = ".";

    int nDirFd = open(sDir, DIRECTGATE_FORWARD_DIR_FLAGS);
    if (nDirFd < 0)
    {
        DirectGate_Forward_BindError(errno, pError, nSize);
        return XSOCK_INVALID;
    }

    struct stat st;
    if (fstatat(nDirFd, pName, &st, AT_SYMLINK_NOFOLLOW) == 0 || errno != ENOENT)
    {
        xstrncpy(pError, nSize, "something is there already; dg makes the socket itself and replaces nothing");
        close(nDirFd);
        return XSOCK_INVALID;
    }

    xsock_t sock;
    mode_t nMask = umask(0177);
    XSOCKET nFd = XSock_Create(&sock, XSOCK_UNIX_SERVER | XSOCK_NB, pPath, 0);
    umask(nMask);

    if (nFd == XSOCK_INVALID)
    {
        DirectGate_Forward_BindError(XSock_GetSysError(&sock), pError, nSize);
        close(nDirFd);
        return XSOCK_INVALID;
    }

    /* What is removed at the end is this socket, and not whatever another took its place with */
    if (fstatat(nDirFd, pName, &st, AT_SYMLINK_NOFOLLOW) == 0 && S_ISSOCK(st.st_mode))
    {
        pListener->bUnlink = XTRUE;
        pListener->nDirFd = nDirFd;
        pListener->nDev = st.st_dev;
        pListener->nIno = st.st_ino;
        xstrncpy(pListener->sName, sizeof(pListener->sName), pName);
        nDirFd = -1;
    }

    if (nDirFd >= 0) close(nDirFd);
    return nFd;
}
#endif

static XSOCKET DirectGate_Forward_Listen(directgate_forward_listener_t *pListener,
                                         const directgate_forward_spec_t *pSpec,
                                         uint16_t *pPort, char *pError, size_t nSize)
{
    *pPort = pSpec->nListenPort;

#ifndef _WIN32
    if (pSpec->bUnix) return DirectGate_Forward_ListenUnix(pListener, pSpec->sListen, pError, nSize);
#else
    (void)pListener;
#endif

    /* The address to itself: a port of the system's choosing when 0, and on Windows one no other socket may share */
    uint32_t nFlags = XSOCK_TCP_SERVER | XSOCK_NB | XSOCK_REUSEADDR;
    if (!pSpec->nListenPort) nFlags |= XSOCK_ANYPORT;

    xsock_t sock;
    XSOCKET nFd = XSock_Create(&sock, nFlags, pSpec->sListen, pSpec->nListenPort);

    if (nFd == XSOCK_INVALID)
    {
        DirectGate_Forward_BindError(XSock_GetSysError(&sock), pError, nSize);
        return XSOCK_INVALID;
    }

    if (!*pPort) *pPort = XSock_GetLocalPort(&sock);
    return nFd;
}

XSTATUS DirectGate_Forward_Prepare(directgate_remote_t *pRemote)
{
    XCHECK_NL((pRemote != NULL && pRemote->pReq != NULL && pRemote->pForward == NULL), XSTDINV);
    const directgate_remote_req_t *pReq = pRemote->pReq;

    directgate_forward_t *pFwd = (directgate_forward_t*)calloc(1, sizeof(directgate_forward_t));
    if (pFwd == NULL)
    {
        DirectGate_Remote_Abort(pRemote, "out of memory");
        return XSTDERR;
    }

    pRemote->pForward = pFwd;
    pFwd->pRemote = pRemote;
    pFwd->nNextId = 1;
    DirectGate_Tunnel_Init(&pFwd->tunnel);

    for (uint32_t i = 0; i < DIRECTGATE_REMOTE_FORWARDS_MAX; i++) pFwd->listeners[i].nFd = XSOCK_INVALID;

    for (uint32_t i = 0; i < pReq->nForwards && i < DIRECTGATE_REMOTE_FORWARDS_MAX; i++)
    {
        const directgate_forward_spec_t *pSpec = &pReq->forwards[i];
        directgate_forward_listener_t *pListener = &pFwd->listeners[i];

        char sError[XSTR_MIN];
        uint16_t nPort = 0;

        DirectGate_Forward_FormatTarget(pSpec, pListener->sTarget, sizeof(pListener->sTarget));
        DirectGate_Forward_FormatListen(pSpec, pSpec->nListenPort, pListener->sAddr, sizeof(pListener->sAddr));

        pListener->nFd = DirectGate_Forward_Listen(pListener, pSpec, &nPort, sError, sizeof(sError));
        pFwd->nListeners = i + 1;

        if (pListener->nFd == XSOCK_INVALID)
        {
            char sReason[XSTR_MID];
            xstrncpyf(sReason, sizeof(sReason), "cannot listen on %s: %s", pListener->sAddr, sError);
            DirectGate_Remote_Abort(pRemote, sReason);
            return XSTDERR;
        }

        DirectGate_Forward_FormatListen(pSpec, nPort, pListener->sAddr, sizeof(pListener->sAddr));
    }

    return XSTDOK;
}

/* Nothing more goes to the device: the operation is over, or the session under it */
static void DirectGate_Forward_Stop(directgate_forward_t *pFwd)
{
    pFwd->tunnel.bBroken = XTRUE;
}

static void DirectGate_Forward_Fail(directgate_forward_t *pFwd, const char *pReason)
{
    DirectGate_Forward_Stop(pFwd);
    DirectGate_Remote_Abort(pFwd->pRemote, pReason);
}

/* The tunnel broke: under it the transport, or the device by what it sent */
static void DirectGate_Forward_Broken(directgate_forward_t *pFwd)
{
    if (pFwd->pRemote->bDone) return;
    const char *pError = pFwd->tunnel.sError;

    if (!xstrused(pError) || xstrcmp(pError, "the transport failed"))
    {
        DirectGate_Forward_Fail(pFwd, "the connection to the device failed");
        return;
    }

    char sReason[XSTR_MID];
    xstrncpyf(sReason, sizeof(sReason), "the device broke the forwarding protocol: %s", pError);
    DirectGate_Forward_Fail(pFwd, sReason);
}

/* The device's word on a target, said for a person. Its own words only when they are a few plain ones. */
static const char* DirectGate_Forward_Explain(const char *pReason)
{
    if (xstrcmp(pReason, "denied")) return "the device's forward allow list does not include it";
    if (xstrcmp(pReason, "invalid")) return "the device does not take that address";
    if (xstrcmp(pReason, "limit")) return "the device has as many forwarded connections open as it takes";
    if (xstrcmp(pReason, "refused")) return "refused; nothing listens there on the device";
    if (xstrcmp(pReason, "unreachable")) return "unreachable from the device";
    if (xstrcmp(pReason, "timeout")) return "the device's connect timed out";
    return "failed";
}

static int DirectGate_Forward_Send(directgate_forward_t *pFwd, xjson_obj_t *pHeader, const uint8_t *pData, size_t nLength)
{
    directgate_remote_t *pRemote = pFwd->pRemote;
    int nStatus = pRemote->sendFn(pHeader, pData, nLength, pRemote->pSendCtx);

    pFwd->nSentSince += nLength + DIRECTGATE_FORWARD_HEADER_COST;
    return nStatus < 0 ? XSTDERR : XSTDOK;
}

static int DirectGate_Forward_SendFn(void *pCtx, xjson_obj_t *pHeader, const uint8_t *pData, size_t nLength)
{
    return DirectGate_Forward_Send((directgate_forward_t*)pCtx, pHeader, pData, nLength);
}

/* What the transport held at the last pass, with all that went into it since: more than it holds, never less */
static xbool_t DirectGate_Forward_BlockedFn(void *pCtx, xbool_t bResume)
{
    const directgate_forward_t *pFwd = (const directgate_forward_t*)pCtx;
    size_t nLimit = bResume ? DIRECTGATE_FORWARD_TX_LOW_WATER : DIRECTGATE_FORWARD_TX_HIGH_WATER;
    return pFwd->nQueued + pFwd->nSentSince >= nLimit ? XTRUE : XFALSE;
}

static void DirectGate_Forward_EndedFn(void *pCtx, const directgate_tunnel_stream_t *pStream, const char *pReason)
{
    (void)pCtx;
    uint64_t nNowMs = XTime_GetMonoMs();

    xlogi("Forwarded connection closed: stream(%u), target(%s), sent(%llu), received(%llu), ms(%llu), reason(%s)",
        pStream->nId, pStream->sLabel, (unsigned long long)pStream->nSent, (unsigned long long)pStream->nReceived,
        (unsigned long long)(nNowMs - pStream->nStartMs), pReason);
}

static int DirectGate_Forward_SendCheck(directgate_forward_t *pFwd, uint32_t nIndex)
{
    const directgate_forward_spec_t *pSpec = &pFwd->pRemote->pReq->forwards[nIndex];

    xjson_obj_t *pHeader = DirectGate_Proto_BuildForward("check", 0, pFwd->pRemote->nSessionId);
    if (pHeader == NULL) return XSTDERR;

    XJSON_AddU32(pHeader, "ref", nIndex + 1);
    XJSON_AddString(pHeader, "host", pSpec->sHost);
    XJSON_AddU32(pHeader, "port", pSpec->nPort);

    int nStatus = DirectGate_Forward_Send(pFwd, pHeader, NULL, 0);
    XJSON_FreeObject(pHeader);
    return nStatus;
}

/* The device is ready and the route decided: every target is asked about before anything listens */
static void DirectGate_Forward_SendChecks(directgate_forward_t *pFwd)
{
    for (uint32_t i = 0; i < pFwd->nListeners; i++)
    {
        if (DirectGate_Forward_SendCheck(pFwd, i) == XSTDOK) continue;
        DirectGate_Forward_Fail(pFwd, "cannot send the request");
        return;
    }
}

XSTATUS DirectGate_Forward_Start(directgate_remote_t *pRemote)
{
    XCHECK_NL((pRemote != NULL && pRemote->pForward != NULL && pRemote->pApi != NULL), XSTDINV);
    directgate_forward_t *pFwd = pRemote->pForward;

    directgate_tunnel_t *pTunnel = &pFwd->tunnel;
    pTunnel->pApi = pRemote->pApi;
    pTunnel->pEndpointData = pFwd;
    pTunnel->pCtx = pFwd;
    pTunnel->sendFn = DirectGate_Forward_SendFn;
    pTunnel->blockedFn = DirectGate_Forward_BlockedFn;
    pTunnel->endedFn = DirectGate_Forward_EndedFn;
    pTunnel->nSessionId = pRemote->nSessionId;

    pFwd->bStarted = XTRUE;
    pFwd->nStartMs = XTime_GetMonoMs();

    if (pFwd->bReady) DirectGate_Forward_SendChecks(pFwd);
    return pRemote->bDone ? XSTDERR : XSTDOK;
}

/* Every target was allowed: the listeners go on the event loop - the kernel held what came meanwhile
   and what each one listens on goes to stdout, for whoever started dg to connect to */
static void DirectGate_Forward_Listening(directgate_forward_t *pFwd)
{
    directgate_remote_t *pRemote = pFwd->pRemote;
    const directgate_remote_req_t *pReq = pRemote->pReq;

    for (uint32_t i = 0; i < pFwd->nListeners; i++)
    {
        directgate_forward_listener_t *pListener = &pFwd->listeners[i];

        /* A new session's answer: the listener is the event loop's already, and takes connections again */
        if (pListener->bHandedOff)
        {
            if (pListener->pEvent != NULL) XAPI_EnableEvent(pListener->pEvent, XPOLLIN);
            continue;
        }

        xapi_endpoint_t endpt;
        XAPI_InitEndpoint(&endpt);
        endpt.eType = XAPI_EVENT;
        endpt.eRole = XAPI_CUSTOM;
        endpt.nEvents = XPOLLIN;
        endpt.bUnix = pReq->forwards[i].bUnix;
        endpt.nFD = pListener->nFd;
        endpt.pSessionData = pFwd;

        /* The descriptor is the event loop's from here on, whatever comes of it */
        pListener->bHandedOff = XTRUE;
        if (XAPI_AddEndpoint(pRemote->pApi, &endpt) < 0)
        {
            char sReason[XSTR_MID];
            xstrncpyf(sReason, sizeof(sReason), "cannot listen on %s: the event loop refused it", pListener->sAddr);
            DirectGate_Forward_Fail(pFwd, sReason);
            return;
        }
    }

    pFwd->bListening = XTRUE;
    xbool_t bAgain = pFwd->bListened;
    pFwd->bListened = XTRUE;

    if (bAgain) DirectGate_Remote_Tell(pRemote, "dg: forward: reconnected to the device\n");

    for (uint32_t i = 0; i < pFwd->nListeners && !bAgain; i++)
    {
        const directgate_forward_listener_t *pListener = &pFwd->listeners[i];

        /* A line of the log says what it is; stdout elsewhere gets it as it is, for a program to read */
        if (DirectGate_Remote_LogTakes(pRemote, XFALSE))
        {
            xlogn("Forward: listening on %s, connections go to %s on the device",
                pListener->sAddr, pListener->sTarget);
        }
        else
        {
            char sLine[DIRECTGATE_FORWARD_ADDR_MAX * 2 + 8];
            int nLength = snprintf(sLine, sizeof(sLine), "%s -> %s\n", pListener->sAddr, pListener->sTarget);
            if (nLength > 0 && (size_t)nLength < sizeof(sLine)) DirectGate_Remote_Say(pRemote, XFALSE, sLine, (size_t)nLength);
        }

        if (!DirectGate_Forward_IsLoopback(&pReq->forwards[i]))
        {
            DirectGate_Remote_Tell(pRemote, "dg: forward: %s takes connections from other machines too: "
                "whoever reaches it reaches %s on the device\n", pListener->sAddr, pListener->sTarget);
        }
    }

    /* Said when the route goes to the relay, not again for every session that stays there */
    if (pRemote->bRelayRoute && !pFwd->bRelaySaid)
    {
        DirectGate_Remote_Tell(pRemote, "dg: forward: no direct connection to the device; "
            "the data goes through the relay, slower and rate-limited\n");
    }

    pFwd->bRelaySaid = pRemote->bRelayRoute;
}

void DirectGate_Forward_Reset(directgate_remote_t *pRemote)
{
    XCHECK_VOID_NL((pRemote != NULL && pRemote->pForward != NULL && !pRemote->bDone));
    directgate_forward_t *pFwd = pRemote->pForward;
    uint32_t nStreams = DirectGate_Tunnel_Count(&pFwd->tunnel);
    xbool_t bWasListening = pFwd->bListening;

    /* What was open is reset, as an end that cannot be known to have come whole; the tunnel serves the next session */
    DirectGate_Tunnel_Clear(&pFwd->tunnel);
    pFwd->tunnel.bBroken = XFALSE;
    pFwd->tunnel.sError[0] = XSTR_NUL;

    /* The kernel holds the connections that come meanwhile, up to each listener's backlog */
    for (uint32_t i = 0; i < pFwd->nListeners; i++)
    {
        directgate_forward_listener_t *pListener = &pFwd->listeners[i];
        pListener->nRestUntilMs = 0;
        if (pListener->pEvent != NULL) XAPI_DisableEvent(pListener->pEvent, XPOLLIN);
    }

    pFwd->nAnswered = 0;
    pFwd->nRefused = 0;
    pFwd->nStartMs = 0;
    pFwd->nQueued = 0;
    pFwd->nSentSince = 0;
    pFwd->bReady = XFALSE;
    pFwd->bStarted = XFALSE;
    pFwd->bListening = XFALSE;
    pFwd->bLimitSaid = XFALSE;
    pRemote->bStarted = XFALSE;

    xlogn("Forwarding waits for a new session with the device: streamsReset(%u)", nStreams);

    /* Said once per loss: a session that fails again before the listeners took anything changes nothing for them */
    if (!bWasListening) return;
    DirectGate_Remote_Tell(pRemote, "dg: forward: the connection to the device was lost; %s"
        "new connections wait for the reconnect\n", nStreams ? "open connections were reset, " : "");
}

xbool_t DirectGate_Forward_IsListening(const directgate_remote_t *pRemote)
{
    return (pRemote != NULL && pRemote->pForward != NULL &&
            pRemote->pForward->bListened && !pRemote->bDone) ? XTRUE : XFALSE;
}

xbool_t DirectGate_Forward_IsIdle(const directgate_remote_t *pRemote)
{
    XCHECK_NL((DirectGate_Forward_IsListening(pRemote)), XFALSE);
    return DirectGate_Tunnel_Count(&pRemote->pForward->tunnel) == 0 ? XTRUE : XFALSE;
}

static int DirectGate_Forward_HandleChecked(directgate_forward_t *pFwd, const directgate_pkg_forward_t *pPkg)
{
    uint32_t nRef = pPkg->nRef;
    uint32_t nBit = nRef >= 1 && nRef <= pFwd->nListeners ? 1U << (nRef - 1) : 0;

    if (!nBit || (pFwd->nAnswered & nBit))
    {
        DirectGate_Forward_Fail(pFwd, "the device broke the forwarding protocol: an answer to no check");
        return XAPI_DISCONNECT;
    }

    pFwd->nAnswered |= nBit;
    if (!xstrcmp(pPkg->pStatus, "ok"))
    {
        directgate_forward_listener_t *pListener = &pFwd->listeners[nRef - 1];
        xstrncpy(pListener->sRefusal, sizeof(pListener->sRefusal), xstrused(pPkg->pReason) ? pPkg->pReason : "failed");
        pFwd->nRefused |= nBit;
    }

    uint32_t nAll = pFwd->nListeners >= 32 ? UINT32_MAX : (1U << pFwd->nListeners) - 1U;
    if (pFwd->nAnswered != nAll) return XAPI_CONTINUE;

    if (!pFwd->nRefused)
    {
        DirectGate_Forward_Listening(pFwd);
        return pFwd->pRemote->bDone ? XAPI_DISCONNECT : XAPI_CONTINUE;
    }

    /* One line for each target refused; the last ends the operation */
    uint32_t nLast = 0;
    for (uint32_t i = 0; i < pFwd->nListeners; i++)
        if (pFwd->nRefused & (1U << i)) nLast = i;

    for (uint32_t i = 0; i < pFwd->nListeners; i++)
    {
        if (!(pFwd->nRefused & (1U << i))) continue;

        char sReason[XSTR_MID];
        const directgate_forward_listener_t *pListener = &pFwd->listeners[i];
        xstrncpyf(sReason, sizeof(sReason), "%s: %s", pListener->sTarget, DirectGate_Forward_Explain(pListener->sRefusal));

        if (i == nLast) DirectGate_Forward_Fail(pFwd, sReason);
        else DirectGate_Remote_Tell(pFwd->pRemote, "dg: forward: %s\n", sReason);
    }

    return XAPI_DISCONNECT;
}

static int DirectGate_Forward_HandleOpened(directgate_forward_t *pFwd, const directgate_pkg_forward_t *pPkg)
{
    directgate_tunnel_t *pTunnel = &pFwd->tunnel;
    directgate_tunnel_stream_t *pStream = DirectGate_Tunnel_Find(pTunnel, pPkg->nStream);

    if (pStream == NULL)
    {
        /* Ended here before the answer came: the connection went away while the device connected */
        if ((pPkg->nStream & 1U) && pPkg->nStream <= pTunnel->nHighestId) return XAPI_CONTINUE;

        DirectGate_Forward_Fail(pFwd, "the device broke the forwarding protocol: an answer for no connection");
        return XAPI_DISCONNECT;
    }

    if (pStream->eState != DIRECTGATE_TUNNEL_OPENING)
    {
        DirectGate_Forward_Fail(pFwd, "the device broke the forwarding protocol: a connection opened twice");
        return XAPI_DISCONNECT;
    }

    directgate_forward_listener_t *pListener = &pFwd->listeners[pStream->nUser];
    if (xstrcmp(pPkg->pStatus, "ok"))
    {
        xlogd("Forwarded connection established: stream(%u), target(%s), ms(%llu)",
            pStream->nId, pStream->sLabel, (unsigned long long)(XTime_GetMonoMs() - pStream->nStartMs));

        pListener->sRefusal[0] = XSTR_NUL;
        DirectGate_Tunnel_Opened(pTunnel, pStream, pPkg->nWindow);
        return XAPI_CONTINUE;
    }

    /* The connection is reset: what was connecting to this end learns the far end would not have it. Said once,
       not again for every connection the same way, until one opens. */
    const char *pReason = xstrused(pPkg->pReason) ? pPkg->pReason : "failed";
    if (!xstrcmp(pListener->sRefusal, pReason))
    {
        xstrncpy(pListener->sRefusal, sizeof(pListener->sRefusal), pReason);
        DirectGate_Remote_Tell(pFwd->pRemote, "dg: forward: %s -> %s: %s\n",
            pListener->sAddr, pListener->sTarget, DirectGate_Forward_Explain(pReason));
    }

    DirectGate_Tunnel_Abort(pTunnel, pStream, "refused", XFALSE);
    return XAPI_CONTINUE;
}

int DirectGate_Forward_HandleMessage(directgate_remote_t *pRemote, const directgate_pkg_forward_t *pPkg)
{
    XCHECK_NL((pRemote != NULL && pRemote->pForward != NULL && pPkg != NULL), XAPI_DISCONNECT);
    directgate_forward_t *pFwd = pRemote->pForward;
    if (pRemote->bDone || pFwd->tunnel.bBroken) return XAPI_DISCONNECT;

    if (pPkg->bBadNumber)
    {
        DirectGate_Forward_Fail(pFwd, "the device broke the forwarding protocol: a malformed number");
        return XAPI_DISCONNECT;
    }

    /* The device's first word, which may come while the route is still being decided */
    if (xstrcmp(pPkg->pAction, "ready"))
    {
        if (pFwd->bReady) return XAPI_CONTINUE;
        pFwd->bReady = XTRUE;

        if (pFwd->bStarted) DirectGate_Forward_SendChecks(pFwd);
        return pRemote->bDone ? XAPI_DISCONNECT : XAPI_CONTINUE;
    }

    if (!pFwd->bStarted || !pFwd->bReady)
    {
        DirectGate_Forward_Fail(pFwd, "the device broke the forwarding protocol: a message before it was ready");
        return XAPI_DISCONNECT;
    }

    if (xstrcmp(pPkg->pAction, "checked")) return DirectGate_Forward_HandleChecked(pFwd, pPkg);

    /* Connections come only once the listeners listen */
    if (!pFwd->bListening)
    {
        DirectGate_Forward_Fail(pFwd, "the device broke the forwarding protocol: a connection before its check");
        return XAPI_DISCONNECT;
    }

    if (xstrcmp(pPkg->pAction, "opened")) return DirectGate_Forward_HandleOpened(pFwd, pPkg);

    XSTATUS nStatus = DirectGate_Tunnel_HandleMessage(&pFwd->tunnel, pPkg);
    if (nStatus == XSTDOK) return XAPI_CONTINUE;

    /* A newer agent's: nothing this dg knows, and nothing it has to answer */
    if (nStatus == XSTDNON)
    {
        xlogd("Unknown forward action ignored");
        return XAPI_CONTINUE;
    }

    DirectGate_Forward_Broken(pFwd);
    return XAPI_DISCONNECT;
}

/* Who connected, as the log names it: an address and port, the way dg writes a listener's */
static void DirectGate_Forward_PeerName(XSOCKET nFd, xbool_t bUnix, char *pOut, size_t nSize)
{
    xstrncpy(pOut, nSize, bUnix ? "local" : "unknown");
    if (bUnix) return;

    struct sockaddr_storage addr;
    socklen_t nLength = sizeof(addr);
    char sHost[INET6_ADDRSTRLEN];

    memset(&addr, 0, sizeof(addr));
    if (getpeername(nFd, (struct sockaddr*)&addr, &nLength) < 0) return;

    if (addr.ss_family == AF_INET)
    {
        const struct sockaddr_in *pAddr = (const struct sockaddr_in*)&addr;
        if (inet_ntop(AF_INET, &pAddr->sin_addr, sHost, sizeof(sHost)) != NULL)
            xstrncpyf(pOut, nSize, "%s:%u", sHost, (unsigned)ntohs(pAddr->sin_port));
    }
    else if (addr.ss_family == AF_INET6)
    {
        const struct sockaddr_in6 *pAddr = (const struct sockaddr_in6*)&addr;
        if (inet_ntop(AF_INET6, &pAddr->sin6_addr, sHost, sizeof(sHost)) != NULL)
            xstrncpyf(pOut, nSize, "[%s]:%u", sHost, (unsigned)ntohs(pAddr->sin6_port));
    }
}

static void DirectGate_Forward_Open(directgate_forward_t *pFwd, uint32_t nIndex, XSOCKET nFd)
{
    directgate_tunnel_t *pTunnel = &pFwd->tunnel;
    directgate_forward_listener_t *pListener = &pFwd->listeners[nIndex];
    const directgate_forward_spec_t *pSpec = &pFwd->pRemote->pReq->forwards[nIndex];

    if (pTunnel->nCount >= DIRECTGATE_TUNNEL_STREAMS || pFwd->nNextId > UINT32_MAX - 2U)
    {
        xclosesock(nFd);

        if (pFwd->bLimitSaid) return;
        pFwd->bLimitSaid = XTRUE;

        DirectGate_Remote_Tell(pFwd->pRemote, "dg: forward: %u connections are open; "
            "new ones are closed until one ends\n", DIRECTGATE_TUNNEL_STREAMS);

        return;
    }

    /* What the application writes goes on at once: it does its own batching, if any */
    if (!pSpec->bUnix)
    {
        xsock_t sock;
        XSock_Init(&sock, XSOCK_TCP | XSOCK_NB, nFd);
        XSock_NoDelay(&sock, XTRUE);
    }

    uint32_t nId = pFwd->nNextId;
    uint32_t nWindow = DirectGate_Tunnel_InitialWindow(pTunnel);

    directgate_tunnel_stream_t *pStream;
    pStream = DirectGate_Tunnel_Add(pTunnel, nId, nFd, DIRECTGATE_TUNNEL_OPENING, 0, nWindow, pListener->sTarget);
    if (pStream == NULL) return; /* Not taken on: its descriptor is closed already, and the connection with it */

    pFwd->nNextId += 2U;
    pStream->nUser = nIndex;

    xjson_obj_t *pHeader = DirectGate_Proto_BuildForward("open", nId, pFwd->pRemote->nSessionId);
    if (pHeader != NULL)
    {
        XJSON_AddString(pHeader, "host", pSpec->sHost);
        XJSON_AddU32(pHeader, "port", pSpec->nPort);
        XJSON_AddU32(pHeader, "window", nWindow);
    }

    XSTATUS nStatus = pHeader != NULL ? DirectGate_Forward_Send(pFwd, pHeader, NULL, 0) : XSTDERR;
    XJSON_FreeObject(pHeader);

    if (nStatus != XSTDOK)
    {
        DirectGate_Forward_Fail(pFwd, "the connection to the device failed");
        return;
    }

    if (XLog_IsEnabled(XLOG_INFO))
    {
        char sPeer[DIRECTGATE_FORWARD_ADDR_MAX];
        DirectGate_Forward_PeerName(nFd, pSpec->bUnix, sPeer, sizeof(sPeer));

        xlogi("Forwarded connection accepted: stream(%u), from(%s), listener(%s), target(%s)",
            nId, sPeer, pListener->sAddr, pListener->sTarget);
    }
}

static xbool_t DirectGate_Forward_AcceptAgain(int nError)
{
#ifdef _WIN32
    return (nError == WSAECONNRESET || nError == WSAEINTR) ? XTRUE : XFALSE;
#else
    return (nError == ECONNABORTED || nError == EINTR || nError == EPROTO) ? XTRUE : XFALSE;
#endif
}

static int DirectGate_Forward_Accept(directgate_forward_t *pFwd, uint32_t nIndex, xapi_session_t *pSession)
{
    directgate_forward_listener_t *pListener = &pFwd->listeners[nIndex];

    for (int i = 0; i < DIRECTGATE_FORWARD_ACCEPT_BUDGET && !pFwd->pRemote->bDone; i++)
    {
        XSOCKET nFd = XSock_AcceptNB(&pSession->sock);
        if (nFd != XSOCK_INVALID)
        {
            DirectGate_Forward_Open(pFwd, nIndex, nFd);
            continue;
        }

        if (pSession->sock.eStatus == XSOCK_WANT_READ) break;
        if (DirectGate_Forward_AcceptAgain(XSock_GetSysError(&pSession->sock))) continue;

        /* Out of descriptors, most likely: the connection waits in the backlog while the listener rests */
        xlogw("Forward listener rests: listener(%s), errno(%d)", pListener->sAddr, XSock_GetSysError(&pSession->sock));
        pListener->nRestUntilMs = XTime_GetMonoMs() + DIRECTGATE_FORWARD_ACCEPT_REST_MS;
        XAPI_DisableEvent(pSession, XPOLLIN);
        break;
    }

    return XAPI_CONTINUE;
}

xbool_t DirectGate_Forward_Owns(const directgate_remote_t *pRemote, const xapi_session_t *pSession)
{
    return (pRemote != NULL &&
            pRemote->pForward != NULL &&
            pSession != NULL &&
            pSession->pSessionData == (void*)pRemote->pForward) ?
            XTRUE : XFALSE;
}

/* The listener an endpoint is, or -1 for a stream's. One that is being registered is known by its descriptor. */
static int DirectGate_Forward_FindListener(const directgate_forward_t *pFwd, const xapi_session_t *pSession, xbool_t bNew)
{
    for (uint32_t i = 0; i < pFwd->nListeners; i++)
    {
        const directgate_forward_listener_t *pListener = &pFwd->listeners[i];
        if (pListener->pEvent == pSession) return (int)i;

        if (bNew && pListener->bHandedOff && pListener->pEvent == NULL &&
            pListener->nFd == pSession->sock.nFD) return (int)i;
    }

    return XSTDERR;
}

int DirectGate_Forward_OnEvent(directgate_remote_t *pRemote, const xapi_ctx_t *pCtx, xapi_session_t *pSession)
{
    XCHECK_NL((pRemote != NULL && pRemote->pForward != NULL && pCtx != NULL && pSession != NULL), XAPI_DISCONNECT);
    directgate_forward_t *pFwd = pRemote->pForward;
    directgate_tunnel_t *pTunnel = &pFwd->tunnel;

    /* Over: what closes now is torn down, and the device hears nothing of it */
    if (pRemote->bDone) DirectGate_Forward_Stop(pFwd);

    int nListener = DirectGate_Forward_FindListener(pFwd, pSession, pCtx->eCbType == XAPI_CB_REGISTERED ? XTRUE : XFALSE);
    if (nListener >= 0)
    {
        directgate_forward_listener_t *pListener = &pFwd->listeners[nListener];

        switch (pCtx->eCbType)
        {
            case XAPI_CB_REGISTERED:
                pListener->pEvent = pSession;
                return XAPI_CONTINUE;
            case XAPI_CB_READ:
                return DirectGate_Forward_Accept(pFwd, (uint32_t)nListener, pSession);
            case XAPI_CB_CLOSED:
            {
                pListener->pEvent = NULL;
                pListener->nFd = XSOCK_INVALID;
                if (pRemote->bDone) return XAPI_CONTINUE;

                char sReason[XSTR_MID];
                xstrncpyf(sReason, sizeof(sReason), "the listener on %s failed", pListener->sAddr);
                DirectGate_Forward_Fail(pFwd, sReason);
                return XAPI_CONTINUE;
            }
            default:
                break;
        }

        return XAPI_CONTINUE;
    }

    switch (pCtx->eCbType)
    {
        case XAPI_CB_REGISTERED:
            DirectGate_Tunnel_OnRegistered(pTunnel, pSession);
            break;
        case XAPI_CB_READ:
            return DirectGate_Tunnel_OnRead(pTunnel, pSession);
        case XAPI_CB_WRITE:
            return DirectGate_Tunnel_OnWrite(pTunnel, pSession);
        case XAPI_CB_STATUS:
            if (pCtx->eStatType == XAPI_SELF && pCtx->nStatus == XAPI_HUNGED) DirectGate_Tunnel_OnHangup(pTunnel, pSession);
            break;
        case XAPI_CB_CLOSED:
            DirectGate_Tunnel_OnClosed(pTunnel, pSession);
            break;
        default:
            break;
    }

    return XAPI_CONTINUE;
}

int DirectGate_Forward_Interrupt(directgate_remote_t *pRemote)
{
    XCHECK_NL((pRemote != NULL && pRemote->pForward != NULL), XAPI_DISCONNECT);
    DirectGate_Forward_Stop(pRemote->pForward);
    DirectGate_Remote_Finish(pRemote, 0);
    return XAPI_DISCONNECT;
}

void DirectGate_Forward_Pump(directgate_remote_t *pRemote, size_t nQueued)
{
    XCHECK_VOID_NL((pRemote != NULL && pRemote->pForward != NULL && !pRemote->bDone));
    directgate_forward_t *pFwd = pRemote->pForward;
    uint64_t nNowMs = XTime_GetMonoMs();

    pFwd->nQueued = nQueued;
    pFwd->nSentSince = 0;

    if (!pFwd->bListening)
    {
        if (pFwd->bStarted && nNowMs - pFwd->nStartMs >= DIRECTGATE_FORWARD_READY_MS)
        {
            DirectGate_Forward_Fail(pFwd, pFwd->bReady ?
                "the device did not answer the checks" :
                "the device did not get ready");
        }

        return;
    }

    for (uint32_t i = 0; i < pFwd->nListeners; i++)
    {
        directgate_forward_listener_t *pListener = &pFwd->listeners[i];
        if (!pListener->nRestUntilMs || nNowMs < pListener->nRestUntilMs || pListener->pEvent == NULL) continue;

        pListener->nRestUntilMs = 0;
        XAPI_EnableEvent(pListener->pEvent, XPOLLIN);
    }

    if (pFwd->tunnel.nCount < DIRECTGATE_TUNNEL_STREAMS) pFwd->bLimitSaid = XFALSE;
    if (DirectGate_Tunnel_Pump(&pFwd->tunnel) != XSTDOK) DirectGate_Forward_Broken(pFwd);
}

xbool_t DirectGate_Forward_IsBlocked(const directgate_remote_t *pRemote)
{
    XCHECK_NL((pRemote != NULL && pRemote->pForward != NULL), XFALSE);
    return DirectGate_Tunnel_GetWaitMs(&pRemote->pForward->tunnel) != DIRECTGATE_TUNNEL_WAIT_NONE ? XTRUE : XFALSE;
}

void DirectGate_Forward_Clear(directgate_remote_t *pRemote)
{
    XCHECK_VOID_NL((pRemote != NULL && pRemote->pForward != NULL));
    directgate_forward_t *pFwd = pRemote->pForward;

    /* The event loop is gone, and its endpoints with it: what is left here never reached it */
    DirectGate_Forward_Stop(pFwd);
    DirectGate_Tunnel_Clear(&pFwd->tunnel);

    for (uint32_t i = 0; i < pFwd->nListeners; i++)
    {
        directgate_forward_listener_t *pListener = &pFwd->listeners[i];
        if (!pListener->bHandedOff && pListener->nFd != XSOCK_INVALID) xclosesock(pListener->nFd);
        pListener->nFd = XSOCK_INVALID;

#ifndef _WIN32
        if (pListener->bUnlink)
        {
            /* In the directory it was made in. Only one that may write there can swap the name
               between the look and the removal, and that one could as well remove the socket itself. */
            struct stat st;
            if (fstatat(pListener->nDirFd, pListener->sName, &st, AT_SYMLINK_NOFOLLOW) == 0 && S_ISSOCK(st.st_mode) &&
                st.st_dev == pListener->nDev && st.st_ino == pListener->nIno) unlinkat(pListener->nDirFd, pListener->sName, 0);

            close(pListener->nDirFd);
            pListener->bUnlink = XFALSE;
        }
#endif
    }

    free(pFwd);
    pRemote->pForward = NULL;
}
