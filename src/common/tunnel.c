/*!
 * @file directgate-agent/src/common/tunnel.c
 * @brief The connections of a "forward" session: streams on one transport, each with flow control of its own.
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

#include "tunnel.h"

#ifdef _WIN32
#define DIRECTGATE_TUNNEL_ERRNO()       WSAGetLastError()
#define DIRECTGATE_TUNNEL_AGAIN(nErr)   ((nErr) == WSAEWOULDBLOCK)
#define DIRECTGATE_TUNNEL_INTR(nErr)    ((nErr) == WSAEINTR)
#else
#define DIRECTGATE_TUNNEL_ERRNO()       errno
#define DIRECTGATE_TUNNEL_AGAIN(nErr)   ((nErr) == EAGAIN || (nErr) == EWOULDBLOCK)
#define DIRECTGATE_TUNNEL_INTR(nErr)    ((nErr) == EINTR)
#endif

/* A queue that grew past this keeps its memory only while it holds something: idle streams hold none */
#define DIRECTGATE_TUNNEL_KEEP_BUFFER   (64U * 1024U)

/* Credit a peer may hand out in all, which only bounds the counter: more credit lets this side send no faster
   than its transport takes it */
#define DIRECTGATE_TUNNEL_CREDIT_CAP    (1ULL << 40)

void DirectGate_Tunnel_Init(directgate_tunnel_t *pTunnel)
{
    XCHECK_VOID_NL((pTunnel != NULL));
    memset(pTunnel, 0, sizeof(*pTunnel));
}

uint32_t DirectGate_Tunnel_Count(const directgate_tunnel_t *pTunnel)
{
    XCHECK_NL((pTunnel != NULL), 0);
    return pTunnel->nCount;
}

const char* DirectGate_Tunnel_ConnectReason(int nError)
{
#ifdef _WIN32
    if (nError == WSAECONNREFUSED) return "refused";
    if (nError == WSAENETUNREACH || nError == WSAEHOSTUNREACH || nError == WSAENETDOWN) return "unreachable";
    if (nError == WSAETIMEDOUT) return "timeout";
#else
    if (nError == ECONNREFUSED) return "refused";
    if (nError == ENETUNREACH || nError == EHOSTUNREACH || nError == ENETDOWN) return "unreachable";
    if (nError == ETIMEDOUT) return "timeout";
#endif
    return "failed";
}

static size_t DirectGate_Tunnel_Queued(const directgate_tunnel_stream_t *pStream)
{
    return pStream->queue.nUsed - pStream->nQueueOff;
}

static size_t DirectGate_Tunnel_Tailed(const directgate_tunnel_stream_t *pStream)
{
    return pStream->tail.nUsed - pStream->nTailOff;
}

/* Drops what was taken off the front of a buffer: all of it at once when nothing is left, otherwise by a move only
   once the taken part is half the buffer, so that a long queue is not moved again for every small write */
static void DirectGate_Tunnel_Consume(xbyte_buffer_t *pBuffer, size_t *pOffset, size_t nBytes)
{
    *pOffset += nBytes;

    if (*pOffset >= pBuffer->nUsed)
    {
        if (pBuffer->nSize > DIRECTGATE_TUNNEL_KEEP_BUFFER) XByteBuffer_Clear(pBuffer);
        else XByteBuffer_Reset(pBuffer);
        *pOffset = 0;
        return;
    }

    if (*pOffset < pBuffer->nUsed / 2) return;
    XByteBuffer_Advance(pBuffer, *pOffset);
    *pOffset = 0;
}

static directgate_tunnel_stream_t* DirectGate_Tunnel_FindFd(directgate_tunnel_t *pTunnel, XSOCKET nFd)
{
    XCHECK_NL((nFd != XSOCK_INVALID), NULL);

    for (uint32_t i = 0; i < pTunnel->nCount; i++)
        if (pTunnel->pStreams[i]->nFd == nFd) return pTunnel->pStreams[i];

    return NULL;
}

directgate_tunnel_stream_t* DirectGate_Tunnel_Find(directgate_tunnel_t *pTunnel, uint32_t nId)
{
    XCHECK_NL((pTunnel != NULL && nId), NULL);

    for (uint32_t i = 0; i < pTunnel->nCount; i++)
        if (pTunnel->pStreams[i]->nId == nId) return pTunnel->pStreams[i];

    return NULL;
}

static xbool_t DirectGate_Tunnel_Holds(const directgate_tunnel_t *pTunnel, const directgate_tunnel_stream_t *pStream)
{
    for (uint32_t i = 0; i < pTunnel->nCount; i++)
        if (pTunnel->pStreams[i] == pStream) return XTRUE;

    return XFALSE;
}

xbool_t DirectGate_Tunnel_OwnsFd(const directgate_tunnel_t *pTunnel, XSOCKET nFd)
{
    XCHECK_NL((pTunnel != NULL && nFd != XSOCK_INVALID), XFALSE);

    for (uint32_t i = 0; i < pTunnel->nCount; i++)
        if (pTunnel->pStreams[i]->nFd == nFd) return XTRUE;

    return XFALSE;
}

xbool_t DirectGate_Tunnel_IsNewId(const directgate_tunnel_t *pTunnel, uint32_t nId)
{
    XCHECK_NL((pTunnel != NULL), XFALSE);
    return ((nId & 1U) && nId > pTunnel->nHighestId && pTunnel->nCount < DIRECTGATE_TUNNEL_STREAMS) ? XTRUE : XFALSE;
}

/* The peer broke the protocol: nothing more of it is taken, and the side ends the session */
static XSTATUS DirectGate_Tunnel_Violation(directgate_tunnel_t *pTunnel, const char *pReason, uint32_t nStream)
{
    xstrncpyf(pTunnel->sError, sizeof(pTunnel->sError), "%s (stream %u)", pReason, nStream);
    pTunnel->bBroken = XTRUE;
    return XSTDERR;
}

static XSTATUS DirectGate_Tunnel_Send(directgate_tunnel_t *pTunnel, const char *pAction, uint32_t nStream,
                                      const char *pField, uint32_t nValue, const uint8_t *pData, size_t nLength)
{
    XCHECK_NL((!pTunnel->bBroken), XSTDERR);

    xjson_obj_t *pHeader = DirectGate_Proto_BuildForward(pAction, nStream, pTunnel->nSessionId);
    if (pHeader != NULL && pField != NULL) XJSON_AddU32(pHeader, pField, nValue);

    int nStatus = pHeader != NULL ? pTunnel->sendFn(pTunnel->pCtx, pHeader, pData, nLength) : XSTDERR;
    XJSON_FreeObject(pHeader);
    if (nStatus >= 0) return XSTDOK;

    xstrncpy(pTunnel->sError, sizeof(pTunnel->sError), "the transport failed");
    pTunnel->bBroken = XTRUE;
    return XSTDERR;
}

static XSTATUS DirectGate_Tunnel_SendClose(directgate_tunnel_t *pTunnel, uint32_t nStream, const char *pReason)
{
    XCHECK_NL((!pTunnel->bBroken), XSTDERR);

    xjson_obj_t *pHeader = DirectGate_Proto_BuildForward("close", nStream, pTunnel->nSessionId);
    if (pHeader != NULL && xstrused(pReason)) XJSON_AddString(pHeader, "reason", pReason);

    int nStatus = pHeader != NULL ? pTunnel->sendFn(pTunnel->pCtx, pHeader, NULL, 0) : XSTDERR;
    XJSON_FreeObject(pHeader);
    if (nStatus >= 0) return XSTDOK;

    xstrncpy(pTunnel->sError, sizeof(pTunnel->sError), "the transport failed");
    pTunnel->bBroken = XTRUE;
    return XSTDERR;
}

static void DirectGate_Tunnel_SetRead(directgate_tunnel_stream_t *pStream, xbool_t bRead)
{
    if (pStream->pEvent == NULL) return;

    if (bRead && pStream->bReadPaused && XAPI_EnableEvent(pStream->pEvent, XPOLLIN) >= 0) pStream->bReadPaused = XFALSE;
    else if (!bRead && !pStream->bReadPaused && XAPI_DisableEvent(pStream->pEvent, XPOLLIN) >= 0) pStream->bReadPaused = XTRUE;
}

static void DirectGate_Tunnel_SetWrite(directgate_tunnel_stream_t *pStream, xbool_t bWrite)
{
    if (pStream->pEvent == NULL || pStream->bWriteWait == bWrite) return;

    XSTATUS nStatus = bWrite ? XAPI_EnableEvent(pStream->pEvent, XPOLLOUT) : XAPI_DisableEvent(pStream->pEvent, XPOLLOUT);
    if (nStatus >= 0) pStream->bWriteWait = bWrite;
}

/* Takes the socket off the stream. The endpoint closes it - with a reset when bReset - unless it is pSelf, the one
   whose event is being handled: that one the caller closes by returning XAPI_DISCONNECT. */
static void DirectGate_Tunnel_Detach(directgate_tunnel_stream_t *pStream, xapi_session_t *pSelf, xbool_t bReset)
{
    xapi_session_t *pEvent = pStream->pEvent;
    pStream->pEvent = NULL;
    pStream->nFd = XSOCK_INVALID;
    pStream->bReadPaused = XTRUE;
    pStream->bWriteWait = XFALSE;

    if (pEvent == NULL) return;
    if (bReset) XSock_Linger(&pEvent->sock, 0);
    if (pEvent != pSelf) XAPI_Disconnect(pEvent);
}

/* Takes a stream off the table and frees it; its socket is detached already */
static void DirectGate_Tunnel_Free(directgate_tunnel_t *pTunnel, directgate_tunnel_stream_t *pStream, const char *pReason)
{
    for (uint32_t i = 0; i < pTunnel->nCount; i++)
    {
        if (pTunnel->pStreams[i] != pStream) continue;
        pTunnel->pStreams[i] = pTunnel->pStreams[pTunnel->nCount - 1];
        pTunnel->pStreams[pTunnel->nCount - 1] = NULL;
        pTunnel->nCount--;
        break;
    }

    if (pTunnel->endedFn != NULL)
        pTunnel->endedFn(pTunnel->pCtx, pStream, pReason);

    XByteBuffer_Clear(&pStream->queue);
    XByteBuffer_Clear(&pStream->tail);
    free(pStream);
}

static void DirectGate_Tunnel_End(directgate_tunnel_t *pTunnel, directgate_tunnel_stream_t *pStream,
                                  xapi_session_t *pSelf, const char *pReason, xbool_t bNotify)
{
    if (bNotify) DirectGate_Tunnel_SendClose(pTunnel, pStream->nId, pReason);
    DirectGate_Tunnel_Detach(pStream, pSelf, XTRUE);
    DirectGate_Tunnel_Free(pTunnel, pStream, pReason);
}

void DirectGate_Tunnel_Abort(directgate_tunnel_t *pTunnel, directgate_tunnel_stream_t *pStream,
                             const char *pReason, xbool_t bNotify)
{
    XCHECK_VOID_NL((pTunnel != NULL && pStream != NULL));
    DirectGate_Tunnel_End(pTunnel, pStream, NULL, pReason, bNotify);
}

void DirectGate_Tunnel_Clear(directgate_tunnel_t *pTunnel)
{
    XCHECK_VOID_NL((pTunnel != NULL));

    while (pTunnel->nCount)
        DirectGate_Tunnel_End(pTunnel, pTunnel->pStreams[pTunnel->nCount - 1], NULL, "session ended", XFALSE);

    pTunnel->bBlocked = XFALSE;
}

/* Both directions ended in order, and everything that came for the socket went into it */
static xbool_t DirectGate_Tunnel_IsDone(const directgate_tunnel_stream_t *pStream)
{
    return (pStream->eState == DIRECTGATE_TUNNEL_OPEN && pStream->bEofSent && pStream->bPeerEof &&
            !DirectGate_Tunnel_Queued(pStream) && (pStream->bShutWr || pStream->bHungUp)) ? XTRUE : XFALSE;
}

/* What a stream is granted at most while nOpen streams share the budget */
static uint32_t DirectGate_Tunnel_Target(const directgate_tunnel_t *pTunnel)
{
    uint32_t nOpen = pTunnel->nCount ? pTunnel->nCount : 1;
    uint32_t nTarget = DIRECTGATE_TUNNEL_BUDGET / nOpen;
    if (nTarget < DIRECTGATE_TUNNEL_WINDOW_MIN) nTarget = DIRECTGATE_TUNNEL_WINDOW_MIN;
    if (nTarget > DIRECTGATE_TUNNEL_WINDOW_MAX) nTarget = DIRECTGATE_TUNNEL_WINDOW_MAX;
    return nTarget;
}

/* What the peer may send this side, across every stream, and what came from it that no socket has taken yet */
static uint64_t DirectGate_Tunnel_Committed(const directgate_tunnel_t *pTunnel)
{
    uint64_t nCommitted = 0;

    for (uint32_t i = 0; i < pTunnel->nCount; i++)
    {
        const directgate_tunnel_stream_t *pStream = pTunnel->pStreams[i];
        nCommitted += (uint64_t)pStream->nWindow + DirectGate_Tunnel_Queued(pStream);
    }

    return nCommitted;
}

/* A grant of up to nWant as the budget stands now: never below the floor for a stream that has nothing left */
static uint32_t DirectGate_Tunnel_Grantable(const directgate_tunnel_t *pTunnel, uint32_t nWant, xbool_t bEmpty)
{
    uint64_t nCommitted = DirectGate_Tunnel_Committed(pTunnel);
    uint64_t nRoom = nCommitted < DIRECTGATE_TUNNEL_BUDGET ? DIRECTGATE_TUNNEL_BUDGET - nCommitted : 0;

    uint32_t nGrant = nWant;
    if (nGrant > nRoom) nGrant = (uint32_t)nRoom;
    if (bEmpty && nGrant < DIRECTGATE_TUNNEL_WINDOW_MIN) nGrant = DIRECTGATE_TUNNEL_WINDOW_MIN;
    return nGrant;
}

uint32_t DirectGate_Tunnel_InitialWindow(const directgate_tunnel_t *pTunnel)
{
    XCHECK_NL((pTunnel != NULL), DIRECTGATE_TUNNEL_WINDOW_MIN);
    return DirectGate_Tunnel_Grantable(pTunnel, DirectGate_Tunnel_Target(pTunnel), XTRUE);
}

/* Tops the peer's window up once what it may still send, with what waits for the socket, is down to half the
   stream's share - in one message for at least a chunk, not one for every write */
static XSTATUS DirectGate_Tunnel_Grant(directgate_tunnel_t *pTunnel, directgate_tunnel_stream_t *pStream)
{
    if (pStream->eState != DIRECTGATE_TUNNEL_OPEN || pStream->bPeerEof || pStream->bHungUp) return XSTDOK;

    uint64_t nOutstanding = (uint64_t)pStream->nWindow + DirectGate_Tunnel_Queued(pStream);
    uint32_t nTarget = DirectGate_Tunnel_Target(pTunnel);
    if (nOutstanding > nTarget / 2) return XSTDOK;

    uint32_t nGrant = DirectGate_Tunnel_Grantable(pTunnel, nTarget - (uint32_t)nOutstanding, nOutstanding ? XFALSE : XTRUE);
    if (!nGrant || (nOutstanding && nGrant < DIRECTGATE_TUNNEL_CHUNK)) return XSTDOK;

    if (DirectGate_Tunnel_Send(pTunnel, "window", pStream->nId, "bytes", nGrant, NULL, 0) != XSTDOK) return XSTDERR;
    pStream->nWindow += nGrant;
    return XSTDOK;
}

/* Hands the stream's descriptor to the event loop, which owns it from then on - also when this fails */
static XSTATUS DirectGate_Tunnel_Register(directgate_tunnel_t *pTunnel, directgate_tunnel_stream_t *pStream)
{
    xapi_endpoint_t endpt;
    XAPI_InitEndpoint(&endpt);

    /* A connect in progress is waited for as the socket turning writable; an OPENING stream registers to
       read and is paused at once (DirectGate_Tunnel_OnRegistered) - an endpoint asks for at least one event */
    endpt.eType = XAPI_EVENT;
    endpt.eRole = XAPI_CUSTOM;
    endpt.nEvents = pStream->eState == DIRECTGATE_TUNNEL_CONNECTING ? XPOLLOUT : XPOLLIN;
    endpt.nFD = pStream->nFd;
    endpt.pSessionData = pTunnel->pEndpointData;

    pStream->pEvent = NULL;
    pStream->nStartMs = XTime_GetMonoMs();
    pStream->bReadPaused = pStream->eState == DIRECTGATE_TUNNEL_OPEN ? XFALSE : XTRUE;
    pStream->bWriteWait = pStream->eState == DIRECTGATE_TUNNEL_CONNECTING ? XTRUE : XFALSE;

    return XAPI_AddEndpoint(pTunnel->pApi, &endpt) < 0 ? XSTDERR : XSTDOK;
}

directgate_tunnel_stream_t* DirectGate_Tunnel_Add(directgate_tunnel_t *pTunnel, uint32_t nId, XSOCKET nFd,
                                                 directgate_tunnel_state_t eState, uint32_t nCredit,
                                                 uint32_t nWindow, const char *pLabel)
{
    XCHECK_NL((nFd != XSOCK_INVALID), NULL);

    if (pTunnel == NULL || pTunnel->pApi == NULL || !DirectGate_Tunnel_IsNewId(pTunnel, nId))
    {
        xclosesock(nFd);
        return NULL;
    }

    directgate_tunnel_stream_t *pStream = (directgate_tunnel_stream_t*)calloc(1, sizeof(directgate_tunnel_stream_t));
    if (pStream == NULL)
    {
        xclosesock(nFd);
        return NULL;
    }

    XByteBuffer_Init(&pStream->queue, XSTDNON, XFALSE);
    XByteBuffer_Init(&pStream->tail, XSTDNON, XFALSE);
    xstrncpy(pStream->sLabel, sizeof(pStream->sLabel), xstrused(pLabel) ? pLabel : "-");

    pStream->nId = nId;
    pStream->eState = eState;
    pStream->nFd = nFd;
    pStream->nCredit = nCredit;
    pStream->nWindow = nWindow;

    pTunnel->pStreams[pTunnel->nCount++] = pStream;
    pTunnel->nHighestId = nId;

    if (DirectGate_Tunnel_Register(pTunnel, pStream) != XSTDOK)
    {
        /* The failed registration closed the descriptor - and the stream too,
           where it had got as far as the endpoint's close (DirectGate_Tunnel_OnClosed) */
        if (!DirectGate_Tunnel_Holds(pTunnel, pStream)) return NULL;

        pStream->pEvent = NULL;
        pStream->nFd = XSOCK_INVALID;
        DirectGate_Tunnel_Free(pTunnel, pStream, "event loop refused it");
        return NULL;
    }

    return pStream;
}

void DirectGate_Tunnel_OnRegistered(directgate_tunnel_t *pTunnel, xapi_session_t *pApiSession)
{
    XCHECK_VOID_NL((pTunnel != NULL && pApiSession != NULL));
    directgate_tunnel_stream_t *pStream = DirectGate_Tunnel_FindFd(pTunnel, pApiSession->sock.nFD);
    if (pStream == NULL) return;

    pStream->pEvent = pApiSession;
    if (pStream->eState != DIRECTGATE_TUNNEL_OPENING) return;

    if (XAPI_DisableEvent(pApiSession, XPOLLIN) < 0) pStream->bReadPaused = XFALSE;
}

void DirectGate_Tunnel_Opened(directgate_tunnel_t *pTunnel, directgate_tunnel_stream_t *pStream, uint32_t nCredit)
{
    XCHECK_VOID_NL((pTunnel != NULL && pStream != NULL));
    pStream->eState = DIRECTGATE_TUNNEL_OPEN;
    pStream->nCredit = nCredit;
    if (nCredit && !pTunnel->bBlocked) DirectGate_Tunnel_SetRead(pStream, XTRUE);
}

static xbool_t DirectGate_Tunnel_CanRead(const directgate_tunnel_t *pTunnel, const directgate_tunnel_stream_t *pStream)
{
    return (pStream->eState == DIRECTGATE_TUNNEL_OPEN && pStream->pEvent != NULL && !pStream->bLocalEof &&
            pStream->nCredit > 0 && !pTunnel->bBlocked && !DirectGate_Tunnel_Tailed(pStream)) ? XTRUE : XFALSE;
}

/* The socket's end of file: passed on now, or after what its hangup left once that is out */
static XSTATUS DirectGate_Tunnel_LocalEof(directgate_tunnel_t *pTunnel, directgate_tunnel_stream_t *pStream)
{
    pStream->bLocalEof = XTRUE;
    DirectGate_Tunnel_SetRead(pStream, XFALSE);
    if (pStream->bEofSent || DirectGate_Tunnel_Tailed(pStream)) return XSTDOK;

    if (DirectGate_Tunnel_Send(pTunnel, "eof", pStream->nId, NULL, 0, NULL, 0) != XSTDOK) return XSTDERR;
    pStream->bEofSent = XTRUE;
    return XSTDOK;
}

int DirectGate_Tunnel_OnRead(directgate_tunnel_t *pTunnel, xapi_session_t *pApiSession)
{
    XCHECK((pTunnel != NULL && pApiSession != NULL), XAPI_DISCONNECT);
    directgate_tunnel_stream_t *pStream = DirectGate_Tunnel_FindFd(pTunnel, pApiSession->sock.nFD);
    XCHECK_NL((pStream != NULL), XAPI_DISCONNECT);

    for (int nRound = 0; nRound < DIRECTGATE_TUNNEL_READ_BUDGET; nRound++)
    {
        /* The transport has enough queued: every stream waits for it to drain (DirectGate_Tunnel_Pump) */
        if (!pTunnel->bBlocked && pTunnel->blockedFn != NULL && pTunnel->blockedFn(pTunnel->pCtx, XFALSE))
            pTunnel->bBlocked = XTRUE;

        if (!DirectGate_Tunnel_CanRead(pTunnel, pStream))
        {
            DirectGate_Tunnel_SetRead(pStream, XFALSE);
            break;
        }

        uint8_t sBuffer[DIRECTGATE_TUNNEL_CHUNK];
        size_t nWant = pStream->nCredit < sizeof(sBuffer) ? (size_t)pStream->nCredit : sizeof(sBuffer);

#ifdef _WIN32
        int nRead = recv(pStream->nFd, (char*)sBuffer, (int)nWant, 0);
#else
        ssize_t nRead = recv(pStream->nFd, sBuffer, nWant, 0);
#endif
        int nError = nRead < 0 ? DIRECTGATE_TUNNEL_ERRNO() : 0;
        if (nRead < 0 && DIRECTGATE_TUNNEL_INTR(nError)) continue;
        if (nRead < 0 && DIRECTGATE_TUNNEL_AGAIN(nError)) break;

        if (nRead < 0)
        {
            xlogd("Forwarded connection broke: stream(%u), errno(%d)", pStream->nId, nError);
            DirectGate_Tunnel_End(pTunnel, pStream, pApiSession, "reset", XTRUE);
            return XAPI_DISCONNECT;
        }

        if (nRead == 0)
        {
            if (DirectGate_Tunnel_LocalEof(pTunnel, pStream) != XSTDOK) return XAPI_CONTINUE;
            if (!DirectGate_Tunnel_IsDone(pStream)) break;

            DirectGate_Tunnel_Detach(pStream, pApiSession, XFALSE);
            DirectGate_Tunnel_Free(pTunnel, pStream, "done");
            return XAPI_DISCONNECT;
        }

        if (DirectGate_Tunnel_Send(pTunnel, "data", pStream->nId, NULL, 0, sBuffer, (size_t)nRead) != XSTDOK)
            return XAPI_CONTINUE;

        pStream->nCredit -= (uint64_t)nRead;
        pStream->nSent += (uint64_t)nRead;
    }

    return XAPI_CONTINUE;
}

/* XSTDOK when everything queued is in the socket, XSTDNON when the socket is full, XSTDERR when it failed */
static XSTATUS DirectGate_Tunnel_Flush(directgate_tunnel_stream_t *pStream)
{
    while (DirectGate_Tunnel_Queued(pStream))
    {
        const uint8_t *pData = pStream->queue.pData + pStream->nQueueOff;
        size_t nLength = DirectGate_Tunnel_Queued(pStream);

#ifdef _WIN32
        int nSent = send(pStream->nFd, (const char*)pData, nLength > INT_MAX ? INT_MAX : (int)nLength, 0);
#else
        ssize_t nSent = send(pStream->nFd, pData, nLength, XMSG_NOSIGNAL);
#endif
        int nError = nSent < 0 ? DIRECTGATE_TUNNEL_ERRNO() : 0;
        if (nSent < 0 && DIRECTGATE_TUNNEL_INTR(nError)) continue;
        if (nSent < 0 && DIRECTGATE_TUNNEL_AGAIN(nError)) return XSTDNON;
        if (nSent <= 0) return XSTDERR;

        DirectGate_Tunnel_Consume(&pStream->queue, &pStream->nQueueOff, (size_t)nSent);
    }

    return XSTDOK;
}

/* Writes what waits for the socket and, once all of it is in, shuts the sending side the peer ended. XSTDERR when
   the socket failed: the caller resets the stream. */
static XSTATUS DirectGate_Tunnel_Deliver(directgate_tunnel_t *pTunnel, directgate_tunnel_stream_t *pStream)
{
    XSTATUS nStatus = DirectGate_Tunnel_Flush(pStream);
    if (nStatus == XSTDERR) return XSTDERR;

    DirectGate_Tunnel_SetWrite(pStream, nStatus == XSTDNON ? XTRUE : XFALSE);
    if (nStatus == XSTDNON) return XSTDOK;

    if (pStream->bPeerEof && !pStream->bShutWr)
    {
        shutdown(pStream->nFd, XSHUT_WR);
        pStream->bShutWr = XTRUE;
    }

    return DirectGate_Tunnel_Grant(pTunnel, pStream);
}

static int DirectGate_Tunnel_OnConnected(directgate_tunnel_t *pTunnel, directgate_tunnel_stream_t *pStream,
                                         xapi_session_t *pSelf, int nError)
{
    XSOCKET nRetry = XSOCK_INVALID;
    XSOCKET *pRetry = nError ? &nRetry : NULL;
    XSTATUS nStatus = pTunnel->connectFn != NULL ? pTunnel->connectFn(pTunnel->pCtx, pStream, nError, pRetry) : XSTDERR;

    /* The side tries another address for the same target: the stream stays, on the new socket */
    if (nError && nRetry != XSOCK_INVALID)
    {
        DirectGate_Tunnel_Detach(pStream, pSelf, XTRUE);
        pStream->nFd = nRetry;
        if (DirectGate_Tunnel_Register(pTunnel, pStream) == XSTDOK) return XAPI_DISCONNECT;

        /* Refused by the event loop, which closed the descriptor: the stream fails after all,
           and is answered so - unless the endpoint's close got as far as doing that already */
        if (!DirectGate_Tunnel_Holds(pTunnel, pStream)) return XAPI_DISCONNECT;
        pStream->pEvent = NULL;
        pStream->nFd = XSOCK_INVALID;

        pTunnel->connectFn(pTunnel->pCtx, pStream, nError, NULL);
        DirectGate_Tunnel_Free(pTunnel, pStream, DirectGate_Tunnel_ConnectReason(nError));
        return XAPI_DISCONNECT;
    }

    if (nError || nStatus != XSTDOK)
    {
        DirectGate_Tunnel_Detach(pStream, pSelf, XTRUE);
        DirectGate_Tunnel_Free(pTunnel, pStream, nError ? DirectGate_Tunnel_ConnectReason(nError) : "answer failed");
        return XAPI_DISCONNECT;
    }

    pStream->eState = DIRECTGATE_TUNNEL_OPEN;
    DirectGate_Tunnel_SetWrite(pStream, XFALSE);
    if (pStream->pEvent != NULL && XAPI_EnableEvent(pStream->pEvent, XPOLLIN) >= 0) pStream->bReadPaused = XFALSE;
    if (!DirectGate_Tunnel_CanRead(pTunnel, pStream)) DirectGate_Tunnel_SetRead(pStream, XFALSE);
    return XAPI_CONTINUE;
}

static int DirectGate_Tunnel_ConnectError(XSOCKET nFd)
{
    int nError = 0;
    xsocklen_t nLen = (xsocklen_t)sizeof(nError);
    if (getsockopt(nFd, SOL_SOCKET, SO_ERROR, (char*)&nError, &nLen) < 0) nError = DIRECTGATE_TUNNEL_ERRNO();
    return nError;
}

int DirectGate_Tunnel_OnWrite(directgate_tunnel_t *pTunnel, xapi_session_t *pApiSession)
{
    XCHECK((pTunnel != NULL && pApiSession != NULL), XAPI_DISCONNECT);
    directgate_tunnel_stream_t *pStream = DirectGate_Tunnel_FindFd(pTunnel, pApiSession->sock.nFD);
    XCHECK_NL((pStream != NULL), XAPI_DISCONNECT);

    if (pStream->eState == DIRECTGATE_TUNNEL_CONNECTING)
        return DirectGate_Tunnel_OnConnected(pTunnel, pStream, pApiSession, DirectGate_Tunnel_ConnectError(pStream->nFd));

    if (DirectGate_Tunnel_Deliver(pTunnel, pStream) != XSTDOK)
    {
        if (pTunnel->bBroken) return XAPI_CONTINUE;
        DirectGate_Tunnel_End(pTunnel, pStream, pApiSession, "reset", XTRUE);
        return XAPI_DISCONNECT;
    }

    if (!DirectGate_Tunnel_IsDone(pStream)) return XAPI_CONTINUE;

    DirectGate_Tunnel_Detach(pStream, pApiSession, XFALSE);
    DirectGate_Tunnel_Free(pTunnel, pStream, "done");
    return XAPI_DISCONNECT;
}

/* Reads out what a socket that hung up still holds. XSTDOK at its end of file, XSTDERR when it broke or held more
   than a tail may keep. */
static XSTATUS DirectGate_Tunnel_DrainTail(directgate_tunnel_stream_t *pStream)
{
    uint8_t sBuffer[DIRECTGATE_TUNNEL_CHUNK];

    for (;;)
    {
#ifdef _WIN32
        int nRead = recv(pStream->nFd, (char*)sBuffer, (int)sizeof(sBuffer), 0);
#else
        ssize_t nRead = recv(pStream->nFd, sBuffer, sizeof(sBuffer), 0);
#endif
        int nError = nRead < 0 ? DIRECTGATE_TUNNEL_ERRNO() : 0;
        if (nRead < 0 && DIRECTGATE_TUNNEL_INTR(nError)) continue;

        /* A hangup is the end of the connection: nothing more comes, even where the system says to try again */
        if (nRead == 0 || (nRead < 0 && DIRECTGATE_TUNNEL_AGAIN(nError))) return XSTDOK;
        if (nRead < 0) return XSTDERR;

        if (DirectGate_Tunnel_Tailed(pStream) + (size_t)nRead > DIRECTGATE_TUNNEL_TAIL_MAX) return XSTDERR;
        if (XByteBuffer_Add(&pStream->tail, sBuffer, (size_t)nRead) <= 0) return XSTDERR;
    }
}

void DirectGate_Tunnel_OnHangup(directgate_tunnel_t *pTunnel, xapi_session_t *pApiSession)
{
    XCHECK_VOID_NL((pTunnel != NULL && pApiSession != NULL));
    directgate_tunnel_stream_t *pStream = DirectGate_Tunnel_FindFd(pTunnel, pApiSession->sock.nFD);
    if (pStream == NULL) return;

    /* A refused connect is reported as a hangup: it is the connect's answer */
    if (pStream->eState == DIRECTGATE_TUNNEL_CONNECTING)
    {
        int nError = DirectGate_Tunnel_ConnectError(pStream->nFd);
#ifdef _WIN32
        DirectGate_Tunnel_OnConnected(pTunnel, pStream, pApiSession, nError ? nError : WSAECONNREFUSED);
#else
        DirectGate_Tunnel_OnConnected(pTunnel, pStream, pApiSession, nError ? nError : ECONNREFUSED);
#endif
        return;
    }

    /* A connection that ended in order is passed on in order: what it still held, then its end of file. Its sending
       side goes with the socket, so what waits for it is lost - a reset, as is what the peer sends from now on
       (DirectGate_Tunnel_HandleData) - but nothing may come: the peer ends too, and the stream with it. */
    xbool_t bOrderly = (pStream->eState == DIRECTGATE_TUNNEL_OPEN && !DirectGate_Tunnel_Queued(pStream)) ? XTRUE : XFALSE;
    if (bOrderly && !pStream->bLocalEof && DirectGate_Tunnel_DrainTail(pStream) != XSTDOK) bOrderly = XFALSE;

    if (!bOrderly)
    {
        DirectGate_Tunnel_End(pTunnel, pStream, pApiSession, "reset", XTRUE);
        return;
    }

    DirectGate_Tunnel_Detach(pStream, pApiSession, XFALSE);
    pStream->bHungUp = XTRUE;

    if (DirectGate_Tunnel_LocalEof(pTunnel, pStream) != XSTDOK) return;
    if (DirectGate_Tunnel_IsDone(pStream)) DirectGate_Tunnel_Free(pTunnel, pStream, "done");
}

void DirectGate_Tunnel_OnClosed(directgate_tunnel_t *pTunnel, xapi_session_t *pApiSession)
{
    XCHECK_VOID_NL((pTunnel != NULL && pApiSession != NULL));
    directgate_tunnel_stream_t *pStream = DirectGate_Tunnel_FindFd(pTunnel, pApiSession->sock.nFD);
    if (pStream == NULL) return;

    /* Closed by the event loop on its own - a socket error it reported as one, or the loop itself ending - and not by
       this code: whatever the stream was doing cannot go on */
    pStream->pEvent = NULL;
    pStream->nFd = XSOCK_INVALID;

    if (pStream->eState == DIRECTGATE_TUNNEL_CONNECTING)
    {
#ifdef _WIN32
        DirectGate_Tunnel_OnConnected(pTunnel, pStream, NULL, WSAECONNRESET);
#else
        DirectGate_Tunnel_OnConnected(pTunnel, pStream, NULL, ECONNRESET);
#endif
        return;
    }

    /* The loop closes the descriptor once this returns: with a reset, so that the application at its far end does
       not read a stream cut short as one that ended */
    XSock_Linger(&pApiSession->sock, 0);
    DirectGate_Tunnel_End(pTunnel, pStream, NULL, "reset", XTRUE);
}

static XSTATUS DirectGate_Tunnel_HandleData(directgate_tunnel_t *pTunnel, directgate_tunnel_stream_t *pStream,
                                            const directgate_pkg_forward_t *pFwd)
{
    size_t nLength = pFwd->data.nPayloadLength;
    const uint8_t *pData = pFwd->data.pPayload;

    if (pStream->eState != DIRECTGATE_TUNNEL_OPEN) return DirectGate_Tunnel_Violation(pTunnel, "data before open", pStream->nId);
    if (pStream->bPeerEof) return DirectGate_Tunnel_Violation(pTunnel, "data after eof", pStream->nId);
    if (nLength > DIRECTGATE_TUNNEL_CHUNK) return DirectGate_Tunnel_Violation(pTunnel, "data message too large", pStream->nId);
    if (nLength > pStream->nWindow) return DirectGate_Tunnel_Violation(pTunnel, "data beyond the window", pStream->nId);
    if (!nLength || pData == NULL) return XSTDOK;

    pStream->nWindow -= (uint32_t)nLength;
    pStream->nReceived += nLength;

    /* The socket is gone: what comes for it is what a closed socket answers with a reset */
    if (pStream->bHungUp)
    {
        DirectGate_Tunnel_End(pTunnel, pStream, NULL, "reset", XTRUE);
        return XSTDOK;
    }

    /* Bounded by the window: what was granted and has not reached the socket */
    if (XByteBuffer_Add(&pStream->queue, pData, nLength) <= 0)
    {
        DirectGate_Tunnel_End(pTunnel, pStream, NULL, "out of memory", XTRUE);
        return XSTDOK;
    }

    /* Something already waits for the socket to take it: this joins it */
    if (pStream->bWriteWait) return XSTDOK;

    if (DirectGate_Tunnel_Deliver(pTunnel, pStream) != XSTDOK && !pTunnel->bBroken)
        DirectGate_Tunnel_End(pTunnel, pStream, NULL, "reset", XTRUE);

    return pTunnel->bBroken ? XSTDERR : XSTDOK;
}

static XSTATUS DirectGate_Tunnel_HandleEof(directgate_tunnel_t *pTunnel, directgate_tunnel_stream_t *pStream)
{
    if (pStream->eState != DIRECTGATE_TUNNEL_OPEN) return DirectGate_Tunnel_Violation(pTunnel, "eof before open", pStream->nId);
    if (pStream->bPeerEof) return XSTDOK;

    pStream->bPeerEof = XTRUE;

    /* The socket's sending side shuts once what came before the end is in it */
    if (!pStream->bHungUp && !pStream->bWriteWait && DirectGate_Tunnel_Deliver(pTunnel, pStream) != XSTDOK)
    {
        if (!pTunnel->bBroken) DirectGate_Tunnel_End(pTunnel, pStream, NULL, "reset", XTRUE);
        return pTunnel->bBroken ? XSTDERR : XSTDOK;
    }

    if (DirectGate_Tunnel_IsDone(pStream))
    {
        DirectGate_Tunnel_Detach(pStream, NULL, XFALSE);
        DirectGate_Tunnel_Free(pTunnel, pStream, "done");
    }

    return XSTDOK;
}

/* The peer's word for why it closed a stream goes to logs and to a user's screen: a few lowercase words, or none */
static const char* DirectGate_Tunnel_PeerReason(const char *pReason)
{
    size_t nLength = pReason != NULL ? strlen(pReason) : 0;
    if (!nLength || nLength > 32) return "closed";

    for (size_t i = 0; i < nLength; i++)
        if ((pReason[i] < 'a' || pReason[i] > 'z') && pReason[i] != ' ') return "closed";

    return pReason;
}

XSTATUS DirectGate_Tunnel_HandleMessage(directgate_tunnel_t *pTunnel, const directgate_pkg_forward_t *pFwd)
{
    XCHECK_NL((pTunnel != NULL && pFwd != NULL), XSTDERR);
    XCHECK_NL((!pTunnel->bBroken), XSTDERR);

    const char *pAction = pFwd->pAction;
    xbool_t bData = xstrcmp(pAction, "data");
    xbool_t bWindow = xstrcmp(pAction, "window");
    xbool_t bEof = xstrcmp(pAction, "eof");
    xbool_t bClose = xstrcmp(pAction, "close");

    if (!bData && !bWindow && !bEof && !bClose) return XSTDNON;
    if (pFwd->bBadNumber) return DirectGate_Tunnel_Violation(pTunnel, "malformed number", pFwd->nStream);

    directgate_tunnel_stream_t *pStream = DirectGate_Tunnel_Find(pTunnel, pFwd->nStream);
    if (pStream == NULL)
    {
        /* A stream that ended here may still get what the peer sent before it learned so; any other is made up */
        xbool_t bEnded = (pFwd->nStream & 1U) && pFwd->nStream <= pTunnel->nHighestId ? XTRUE : XFALSE;
        if (bEnded || bWindow || bClose) return XSTDOK;
        return DirectGate_Tunnel_Violation(pTunnel, "unknown stream", pFwd->nStream);
    }

    if (bClose)
    {
        DirectGate_Tunnel_End(pTunnel, pStream, NULL, DirectGate_Tunnel_PeerReason(pFwd->pReason), XFALSE);
        return XSTDOK;
    }

    if (bWindow)
    {
        pStream->nCredit += pFwd->nBytes;
        if (pStream->nCredit > DIRECTGATE_TUNNEL_CREDIT_CAP) pStream->nCredit = DIRECTGATE_TUNNEL_CREDIT_CAP;
        if (DirectGate_Tunnel_CanRead(pTunnel, pStream)) DirectGate_Tunnel_SetRead(pStream, XTRUE);
        return XSTDOK;
    }

    if (bEof) return DirectGate_Tunnel_HandleEof(pTunnel, pStream);
    return DirectGate_Tunnel_HandleData(pTunnel, pStream, pFwd);
}

/* Sends what a hung-up socket left as far as the window and the transport allow, then its end of file */
static XSTATUS DirectGate_Tunnel_SendTail(directgate_tunnel_t *pTunnel, directgate_tunnel_stream_t *pStream)
{
    while (DirectGate_Tunnel_Tailed(pStream) && pStream->nCredit > 0 && !pTunnel->bBlocked)
    {
        size_t nLength = DirectGate_Tunnel_Tailed(pStream);
        if (nLength > DIRECTGATE_TUNNEL_CHUNK) nLength = DIRECTGATE_TUNNEL_CHUNK;
        if (nLength > pStream->nCredit) nLength = (size_t)pStream->nCredit;

        const uint8_t *pData = pStream->tail.pData + pStream->nTailOff;
        if (DirectGate_Tunnel_Send(pTunnel, "data", pStream->nId, NULL, 0, pData, nLength) != XSTDOK) return XSTDERR;

        DirectGate_Tunnel_Consume(&pStream->tail, &pStream->nTailOff, nLength);
        pStream->nCredit -= nLength;
        pStream->nSent += nLength;

        if (pTunnel->blockedFn != NULL && pTunnel->blockedFn(pTunnel->pCtx, XFALSE)) pTunnel->bBlocked = XTRUE;
    }

    if (DirectGate_Tunnel_Tailed(pStream) || !pStream->bLocalEof || pStream->bEofSent) return XSTDOK;
    if (DirectGate_Tunnel_Send(pTunnel, "eof", pStream->nId, NULL, 0, NULL, 0) != XSTDOK) return XSTDERR;

    pStream->bEofSent = XTRUE;
    return XSTDOK;
}

XSTATUS DirectGate_Tunnel_Pump(directgate_tunnel_t *pTunnel)
{
    XCHECK_NL((pTunnel != NULL), XSTDERR);
    XCHECK_NL((!pTunnel->bBroken), XSTDERR);
    XCHECK_NL((pTunnel->nCount), XSTDOK);

    /* Paused at the high water, resumed only below the low one */
    if (pTunnel->blockedFn != NULL) pTunnel->bBlocked = pTunnel->blockedFn(pTunnel->pCtx, pTunnel->bBlocked);
    else pTunnel->bBlocked = XFALSE;

    uint32_t i = 0;
    while (i < pTunnel->nCount && !pTunnel->bBroken)
    {
        directgate_tunnel_stream_t *pStream = pTunnel->pStreams[i];

        if (DirectGate_Tunnel_Tailed(pStream) || (pStream->bLocalEof && !pStream->bEofSent))
            DirectGate_Tunnel_SendTail(pTunnel, pStream);

        if (DirectGate_Tunnel_CanRead(pTunnel, pStream))
            DirectGate_Tunnel_SetRead(pStream, XTRUE);

        DirectGate_Tunnel_Grant(pTunnel, pStream);

        /* Freed here: the next stream takes its place in the table */
        if (DirectGate_Tunnel_IsDone(pStream))
        {
            DirectGate_Tunnel_Detach(pStream, NULL, XFALSE);
            DirectGate_Tunnel_Free(pTunnel, pStream, "done");
            continue;
        }

        i++;
    }

    return pTunnel->bBroken ? XSTDERR : XSTDOK;
}

void DirectGate_Tunnel_CheckConnects(directgate_tunnel_t *pTunnel, uint64_t nNowMs, uint32_t nTimeoutMs)
{
    XCHECK_VOID_NL((pTunnel != NULL));

    uint32_t i = 0;
    while (i < pTunnel->nCount)
    {
        directgate_tunnel_stream_t *pStream = pTunnel->pStreams[i];
        if (pStream->eState != DIRECTGATE_TUNNEL_CONNECTING)
        {
            i++;
            continue;
        }

        /* Windows' event engine may never report a refused connect (WSAPoll before Windows 10 2004): the
           system's own verdict is read on every pass, and a connect still undecided at the deadline times out */
        int nError = 0;
#ifdef _WIN32
        nError = DirectGate_Tunnel_ConnectError(pStream->nFd);
#endif
        /* A connect started after the caller read its clock has not waited at all */
        uint64_t nWaited = nNowMs > pStream->nStartMs ? nNowMs - pStream->nStartMs : 0;
        if (!nError && nWaited < nTimeoutMs)
        {
            i++;
            continue;
        }

#ifdef _WIN32
        if (!nError) nError = WSAETIMEDOUT;
#else
        nError = ETIMEDOUT;
#endif
        /* Answered and freed - the next stream takes its place in the table - or tried again on a new socket,
           which waits for a verdict of its own and is not looked at again in this pass */
        uint32_t nBefore = pTunnel->nCount;
        DirectGate_Tunnel_OnConnected(pTunnel, pStream, NULL, nError);
        if (pTunnel->nCount == nBefore) i++;
    }
}

uint32_t DirectGate_Tunnel_GetWaitMs(const directgate_tunnel_t *pTunnel)
{
    XCHECK_NL((pTunnel != NULL && pTunnel->nCount), DIRECTGATE_TUNNEL_WAIT_NONE);
    return pTunnel->bBlocked ? DIRECTGATE_TUNNEL_POLL_MS : DIRECTGATE_TUNNEL_WAIT_NONE;
}
