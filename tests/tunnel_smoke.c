/*
 * The tunnel that carries a "forward" session's connections, both ends of it, back to back.
 *
 * Two tunnels share one real event loop: a client side, which takes connections from applications, and a host
 * side, which connects to targets. What one side sends is built into a real protocol package, parsed back and
 * handed to the other - so every message crosses the wire format - and every connection is a real loopback TCP
 * socket, read and written as an application would. The cases: bulk data both ways past a slow reader, whose
 * queue the window bounds; half-closes passed on in order; a reset passed on as one; refused, timed out and
 * retried connects; a transport that backs up and drains; a socket that hangs up with data the transport could
 * not take yet; 64 streams at once and the 65th refused; a peer that breaks the protocol in each way it can; a
 * transport that fails; and a session that ends under its streams.
 */

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <unistd.h>

#include "src/common/tunnel.h"

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif

#define CHECK(cond, msg) \
    do { \
        if (!(cond)) { \
            fprintf(stderr, "tunnel_smoke: %s (line %d)\n", msg, __LINE__); \
            return 1; \
        } \
    } while (0)

/* Generous: what is waited for happens in milliseconds natively, and in seconds under valgrind on a slow runner */
#define WAIT_MS     30000U

typedef struct side_ side_t;

struct side_ {
    directgate_tunnel_t tunnel;
    side_t *pPeer;
    xbyte_buffer_t inbox;                   /* Packages from the peer, each after its length */
    const char *pName;
    xbool_t bBlock;                         /* The transport says it is backed up */
    xbool_t bFailSend;                      /* ... or that it failed */
    xbool_t bForceTimeout;                  /* Host: a connect is timed out the moment it starts */
    uint16_t nTargetPort;                   /* Host: where an open connects */
    uint16_t nRetryPort;                    /* Host: where a failed connect tries again once; 0 for nowhere */
    int nSendSmall;                         /* Host: SO_SNDBUF for the sockets it dials, 0 to leave it */
    uint32_t nNextId;                       /* Client: the next stream id */
    int nOpenedOk;
    int nOpenedFailed;
    int nEnded;
    int nViolations;
    int nWindowsSent;                       /* "window" messages sent: grants */
    char sOpenedReason[64];
    char sEnded[64];                        /* Why the last stream ended */
    uint64_t nEndedSent;
    uint64_t nEndedReceived;
};

static xapi_t g_api;
static side_t g_client;
static side_t g_host;

static void fill(uint8_t *pData, size_t nLength, size_t nOffset, uint32_t nSeed)
{
    for (size_t i = 0; i < nLength; i++) pData[i] = (uint8_t)(((nOffset + i) * 131U + nSeed) & 0xFFU);
}

static int matches(const uint8_t *pData, size_t nLength, size_t nOffset, uint32_t nSeed)
{
    for (size_t i = 0; i < nLength; i++)
        if (pData[i] != (uint8_t)(((nOffset + i) * 131U + nSeed) & 0xFFU)) return 0;
    return 1;
}

static void set_nonblock(int nFd)
{
    int nFlags = fcntl(nFd, F_GETFL, 0);
    fcntl(nFd, F_SETFL, nFlags | O_NONBLOCK);
}

static int accept_nb(int nListener)
{
    int nFd = accept(nListener, NULL, NULL);
    if (nFd >= 0) set_nonblock(nFd);
    return nFd;
}

/* --- The transport: a side's messages, built and parsed, into the other's inbox ---------------------------- */

static int side_send(void *pCtx, xjson_obj_t *pHeader, const uint8_t *pData, size_t nLength)
{
    side_t *pSide = (side_t*)pCtx;
    if (pSide->bFailSend) return XAPI_DISCONNECT;
    if (xstrcmp(XJSON_GetString(XJSON_GetObject(pHeader, "action")), "window")) pSide->nWindowsSent++;

    xbyte_buffer_t packet;
    XByteBuffer_Init(&packet, XSTDNON, XFALSE);
    if (!DirectGate_Proto_Build(&packet, pHeader, pData, nLength, XFALSE))
    {
        XByteBuffer_Clear(&packet);
        return XAPI_DISCONNECT;
    }

    uint32_t nSize = (uint32_t)packet.nUsed;
    XByteBuffer_Add(&pSide->pPeer->inbox, (const uint8_t*)&nSize, sizeof(nSize));
    XByteBuffer_Add(&pSide->pPeer->inbox, packet.pData, packet.nUsed);
    XByteBuffer_Clear(&packet);
    return XAPI_CONTINUE;
}

static xbool_t side_blocked(void *pCtx, xbool_t bResume)
{
    (void)bResume;
    return ((side_t*)pCtx)->bBlock;
}

static void side_ended(void *pCtx, const directgate_tunnel_stream_t *pStream, const char *pReason)
{
    side_t *pSide = (side_t*)pCtx;
    pSide->nEnded++;
    pSide->nEndedSent = pStream->nSent;
    pSide->nEndedReceived = pStream->nReceived;
    xstrncpy(pSide->sEnded, sizeof(pSide->sEnded), pReason);
}

static int send_opened(side_t *pHost, uint32_t nStream, const char *pStatus, const char *pReason, uint32_t nWindow)
{
    xjson_obj_t *pHeader = DirectGate_Proto_BuildForward("opened", nStream, 1);
    if (pHeader == NULL) return XAPI_DISCONNECT;

    XJSON_AddString(pHeader, "status", pStatus);
    if (pReason != NULL) XJSON_AddString(pHeader, "reason", pReason);
    if (nWindow) XJSON_AddU32(pHeader, "window", nWindow);

    int nStatus = side_send(pHost, pHeader, NULL, 0);
    XJSON_FreeObject(pHeader);
    return nStatus;
}

/* A non-blocking connect to a loopback port, as the agent dials a target */
static XSOCKET dial(uint16_t nPort, int nSendBuffer)
{
    int nFd = socket(AF_INET, SOCK_STREAM, 0);
    if (nFd < 0) return XSOCK_INVALID;

    set_nonblock(nFd);
    if (nSendBuffer) setsockopt(nFd, SOL_SOCKET, SO_SNDBUF, &nSendBuffer, sizeof(nSendBuffer));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(nPort);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    if (connect(nFd, (struct sockaddr*)&addr, sizeof(addr)) < 0 && errno != EINPROGRESS)
    {
        close(nFd);
        return XSOCK_INVALID;
    }

    return nFd;
}

static XSTATUS host_connected(void *pCtx, directgate_tunnel_stream_t *pStream, int nError, XSOCKET *pRetry)
{
    side_t *pHost = (side_t*)pCtx;

    if (nError && pRetry != NULL && pHost->nRetryPort)
    {
        *pRetry = dial(pHost->nRetryPort, pHost->nSendSmall);
        pHost->nRetryPort = 0;
        if (*pRetry != XSOCK_INVALID) return XSTDOK;
    }

    if (nError) return send_opened(pHost, pStream->nId, "failed", DirectGate_Tunnel_ConnectReason(nError), 0) < 0 ?
        XSTDERR : XSTDOK;

    pStream->nWindow = DirectGate_Tunnel_InitialWindow(&pHost->tunnel);
    return send_opened(pHost, pStream->nId, "ok", NULL, pStream->nWindow) < 0 ? XSTDERR : XSTDOK;
}

static void host_open(side_t *pHost, const directgate_pkg_forward_t *pPkg)
{
    XSOCKET nFd = dial(pHost->nTargetPort, pHost->nSendSmall);
    if (nFd == XSOCK_INVALID)
    {
        send_opened(pHost, pPkg->nStream, "failed", "refused", 0);
        return;
    }

    directgate_tunnel_stream_t *pStream = DirectGate_Tunnel_Add(&pHost->tunnel, pPkg->nStream, nFd,
                                                                DIRECTGATE_TUNNEL_CONNECTING, pPkg->nWindow, 0, "target");
    if (pStream == NULL)
    {
        send_opened(pHost, pPkg->nStream, "failed", "failed", 0);
        return;
    }

    if (pHost->bForceTimeout) DirectGate_Tunnel_CheckConnects(&pHost->tunnel, XTime_GetMonoMs() + 60000U, 1000U);
}

static void client_opened(side_t *pClient, const directgate_pkg_forward_t *pPkg)
{
    directgate_tunnel_stream_t *pStream = DirectGate_Tunnel_Find(&pClient->tunnel, pPkg->nStream);
    if (pStream == NULL) return;

    if (xstrcmp(pPkg->pStatus, "ok"))
    {
        pClient->nOpenedOk++;
        DirectGate_Tunnel_Opened(&pClient->tunnel, pStream, pPkg->nWindow);
        return;
    }

    pClient->nOpenedFailed++;
    xstrncpy(pClient->sOpenedReason, sizeof(pClient->sOpenedReason), xstrused(pPkg->pReason) ? pPkg->pReason : "");
    DirectGate_Tunnel_Abort(&pClient->tunnel, pStream, "refused", XFALSE);
}

/* Hands a side what its peer sent: the actions that are the sides' own, and the rest to the tunnel */
static void deliver(side_t *pSide)
{
    xbyte_buffer_t inbox = pSide->inbox;
    XByteBuffer_Init(&pSide->inbox, XSTDNON, XFALSE);
    size_t nOffset = 0;

    while (nOffset + sizeof(uint32_t) <= inbox.nUsed)
    {
        uint32_t nSize = 0;
        memcpy(&nSize, inbox.pData + nOffset, sizeof(nSize));
        nOffset += sizeof(nSize);

        directgate_pkg_t pkg;
        if (DirectGate_Package_Parse(&pkg, inbox.pData + nOffset, nSize))
        {
            const directgate_pkg_forward_t *pFwd = (const directgate_pkg_forward_t*)pkg.pPackage;
            if (pkg.header.eType != DIRECTGATE_PKG_FORWARD || pFwd == NULL) pSide->nViolations++;
            else if (xstrcmp(pFwd->pAction, "open")) host_open(pSide, pFwd);
            else if (xstrcmp(pFwd->pAction, "opened")) client_opened(pSide, pFwd);
            else if (!pSide->tunnel.bBroken && DirectGate_Tunnel_HandleMessage(&pSide->tunnel, pFwd) == XSTDERR)
                pSide->nViolations++;

            DirectGate_Package_Clear(&pkg);
        }
        else pSide->nViolations++;

        nOffset += nSize;
    }

    XByteBuffer_Clear(&inbox);
}

static int on_event(xapi_ctx_t *pCtx, xapi_session_t *pSession)
{
    if (pSession == NULL || pSession->pSessionData == NULL) return XAPI_CONTINUE;
    side_t *pSide = (side_t*)pSession->pSessionData;
    directgate_tunnel_t *pTunnel = &pSide->tunnel;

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

/* One pass of the loop, as a side's own loop runs it: events, what the peer sent, the tunnel's own pass */
static void turn(void)
{
    XAPI_Service(&g_api, 1);
    deliver(&g_host);
    deliver(&g_client);
    if (!g_client.tunnel.bBroken) DirectGate_Tunnel_Pump(&g_client.tunnel);
    if (!g_host.tunnel.bBroken) DirectGate_Tunnel_Pump(&g_host.tunnel);
    DirectGate_Tunnel_CheckConnects(&g_host.tunnel, XTime_GetMonoMs(), 10000U);
}

static void side_init(side_t *pSide, side_t *pPeer, const char *pName)
{
    DirectGate_Tunnel_Clear(&pSide->tunnel);
    XByteBuffer_Clear(&pSide->inbox);
    memset(pSide, 0, sizeof(*pSide));

    DirectGate_Tunnel_Init(&pSide->tunnel);
    XByteBuffer_Init(&pSide->inbox, XSTDNON, XFALSE);
    pSide->pPeer = pPeer;
    pSide->pName = pName;
    pSide->nNextId = 1;

    directgate_tunnel_t *pTunnel = &pSide->tunnel;
    pTunnel->pApi = &g_api;
    pTunnel->pEndpointData = pSide;
    pTunnel->pCtx = pSide;
    pTunnel->nSessionId = 1;
    pTunnel->sendFn = side_send;
    pTunnel->blockedFn = side_blocked;
    pTunnel->endedFn = side_ended;
    if (pName[0] == 'h') pTunnel->connectFn = host_connected;
}

static void reset_sides(uint16_t nTargetPort)
{
    side_init(&g_client, &g_host, "client");
    side_init(&g_host, &g_client, "host");
    g_host.nTargetPort = nTargetPort;
}

/* --- Applications ----------------------------------------------------------------------------------------- */

static int listen_on(uint16_t *pPort, int nReceiveBuffer)
{
    int nFd = socket(AF_INET, SOCK_STREAM, 0);
    if (nFd < 0) return -1;

    int nOne = 1;
    setsockopt(nFd, SOL_SOCKET, SO_REUSEADDR, &nOne, sizeof(nOne));
    if (nReceiveBuffer) setsockopt(nFd, SOL_SOCKET, SO_RCVBUF, &nReceiveBuffer, sizeof(nReceiveBuffer));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    socklen_t nLen = sizeof(addr);
    if (bind(nFd, (struct sockaddr*)&addr, sizeof(addr)) < 0 || listen(nFd, 128) < 0 ||
        getsockname(nFd, (struct sockaddr*)&addr, &nLen) < 0)
    {
        close(nFd);
        return -1;
    }

    set_nonblock(nFd);
    *pPort = ntohs(addr.sin_port);
    return nFd;
}

/* A port nothing listens on: bound, then let go */
static uint16_t free_port(void)
{
    uint16_t nPort = 0;
    int nFd = listen_on(&nPort, 0);
    if (nFd >= 0) close(nFd);
    return nPort;
}

/* An application connected to the client side: its end, and the client's end as a stream on its way. nSendBuffer, when
   not 0, sizes what the application's kernel holds; what the client's holds is the listener's (set before listen(): a
   receive buffer shrunk under a window already advertised drops what is in flight, and retransmits back off). */
static int app_connect(int nListener, uint16_t nPort, int nSendBuffer, int *pApp, directgate_tunnel_stream_t **ppStream)
{
    int nApp = socket(AF_INET, SOCK_STREAM, 0);
    if (nApp < 0) return -1;
    if (nSendBuffer) setsockopt(nApp, SOL_SOCKET, SO_SNDBUF, &nSendBuffer, sizeof(nSendBuffer));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(nPort);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    if (connect(nApp, (struct sockaddr*)&addr, sizeof(addr)) < 0)
    {
        close(nApp);
        return -1;
    }

    int nTunnelEnd = -1;
    uint64_t nDeadline = XTime_GetMonoMs() + WAIT_MS;
    while (nTunnelEnd < 0 && XTime_GetMonoMs() < nDeadline) nTunnelEnd = accept_nb(nListener);

    if (nTunnelEnd < 0)
    {
        close(nApp);
        return -1;
    }

    set_nonblock(nApp);
    *pApp = nApp;

    uint32_t nId = g_client.nNextId;
    g_client.nNextId += 2;

    uint32_t nWindow = DirectGate_Tunnel_InitialWindow(&g_client.tunnel);
    directgate_tunnel_stream_t *pStream = DirectGate_Tunnel_Add(&g_client.tunnel, nId, nTunnelEnd, DIRECTGATE_TUNNEL_OPENING,
                                                                0, nWindow, "app");
    if (ppStream != NULL) *ppStream = pStream;
    if (pStream == NULL) return -2;

    xjson_obj_t *pHeader = DirectGate_Proto_BuildForward("open", nId, 1);
    XJSON_AddString(pHeader, "host", "127.0.0.1");
    XJSON_AddU32(pHeader, "port", g_host.nTargetPort);
    XJSON_AddU32(pHeader, "window", nWindow);
    int nStatus = side_send(&g_client, pHeader, NULL, 0);
    XJSON_FreeObject(pHeader);
    return nStatus < 0 ? -1 : 0;
}

/* The target's end of a connection the host made: accepted from the target's listener */
static int target_accept(int nListener)
{
    uint64_t nDeadline = XTime_GetMonoMs() + WAIT_MS;
    while (XTime_GetMonoMs() < nDeadline)
    {
        int nFd = accept_nb(nListener);
        if (nFd >= 0) return nFd;
        turn();
    }

    return -1;
}

static int wait_open(directgate_tunnel_stream_t *pStream)
{
    uint64_t nDeadline = XTime_GetMonoMs() + WAIT_MS;
    while (pStream->eState != DIRECTGATE_TUNNEL_OPEN && XTime_GetMonoMs() < nDeadline) turn();
    return pStream->eState == DIRECTGATE_TUNNEL_OPEN;
}

/* Writes nLength patterned bytes from nOffset on, as fast as the socket takes them, turning the loop meanwhile */
static int app_write(int nFd, size_t nLength, uint32_t nSeed)
{
    uint8_t sBuffer[32768];
    size_t nDone = 0;
    uint64_t nDeadline = XTime_GetMonoMs() + WAIT_MS;

    while (nDone < nLength && XTime_GetMonoMs() < nDeadline)
    {
        size_t nChunk = nLength - nDone < sizeof(sBuffer) ? nLength - nDone : sizeof(sBuffer);
        fill(sBuffer, nChunk, nDone, nSeed);

        ssize_t nSent = send(nFd, sBuffer, nChunk, MSG_NOSIGNAL);
        if (nSent > 0) nDone += (size_t)nSent;
        else if (nSent < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) return -1;
        else turn();
    }

    return nDone == nLength ? 0 : -1;
}

/* Reads and checks nLength patterned bytes; with bEof, the end of file after them too */
static int app_read(int nFd, size_t nLength, uint32_t nSeed, xbool_t bEof)
{
    uint8_t sBuffer[32768];
    size_t nDone = 0;
    uint64_t nDeadline = XTime_GetMonoMs() + WAIT_MS;

    while (XTime_GetMonoMs() < nDeadline)
    {
        ssize_t nRead = recv(nFd, sBuffer, sizeof(sBuffer), 0);
        if (nRead > 0)
        {
            if (nDone + (size_t)nRead > nLength || !matches(sBuffer, (size_t)nRead, nDone, nSeed)) return -1;
            nDone += (size_t)nRead;
            if (nDone == nLength && !bEof) return 0;
            continue;
        }

        if (nRead == 0) return (bEof && nDone == nLength) ? 0 : -1;
        if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) return -1;
        turn();
    }

    return -1;
}

/* Writes nLength patterned bytes into one socket, from nWritten on, while the other reads and checks all of them */
static int move(int nWriter, int nReader, size_t nLength, uint32_t nSeed, size_t nWritten)
{
    uint8_t sBuffer[32768];
    size_t nRead = 0;
    uint64_t nDeadline = XTime_GetMonoMs() + WAIT_MS;

    while (nRead < nLength && XTime_GetMonoMs() < nDeadline)
    {
        if (nWritten < nLength)
        {
            size_t nChunk = nLength - nWritten < sizeof(sBuffer) ? nLength - nWritten : sizeof(sBuffer);
            fill(sBuffer, nChunk, nWritten, nSeed);
            ssize_t nSent = send(nWriter, sBuffer, nChunk, MSG_NOSIGNAL);
            if (nSent > 0) nWritten += (size_t)nSent;
            else if (nSent < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) return -1;
        }

        ssize_t nGot = recv(nReader, sBuffer, sizeof(sBuffer), 0);
        if (nGot > 0)
        {
            if (nRead + (size_t)nGot > nLength || !matches(sBuffer, (size_t)nGot, nRead, nSeed)) return -1;
            nRead += (size_t)nGot;
        }
        else if (nGot == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) return -1;

        turn();
    }

    return nRead == nLength ? 0 : -1;
}

/* What a socket says once its peer reset it: the error, or 0 for an orderly end of file */
static int app_outcome(int nFd)
{
    uint8_t sBuffer[4096];
    uint64_t nDeadline = XTime_GetMonoMs() + WAIT_MS;

    while (XTime_GetMonoMs() < nDeadline)
    {
        ssize_t nRead = recv(nFd, sBuffer, sizeof(sBuffer), 0);
        if (nRead == 0) return 0;
        if (nRead < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) return errno;
        turn();
    }

    return -1;
}

static int wait_count(const side_t *pSide, uint32_t nCount)
{
    uint64_t nDeadline = XTime_GetMonoMs() + WAIT_MS;
    while (pSide->tunnel.nCount != nCount && XTime_GetMonoMs() < nDeadline) turn();
    return pSide->tunnel.nCount == nCount;
}

static size_t queued(const directgate_tunnel_stream_t *pStream)
{
    return pStream->queue.nUsed - pStream->nQueueOff;
}

static uint64_t committed(const directgate_tunnel_t *pTunnel)
{
    uint64_t nCommitted = 0;
    for (uint32_t i = 0; i < pTunnel->nCount; i++)
        nCommitted += pTunnel->pStreams[i]->nWindow + queued(pTunnel->pStreams[i]);
    return nCommitted;
}

/* --- A peer that breaks the protocol --------------------------------------------------------------------- */

static XSTATUS inject(directgate_tunnel_t *pTunnel, const char *pAction, uint32_t nStream, const char *pField,
                      uint32_t nValue, const uint8_t *pData, size_t nLength)
{
    xjson_obj_t *pHeader = DirectGate_Proto_BuildForward(pAction, nStream, 1);
    if (pField != NULL) XJSON_AddU32(pHeader, pField, nValue);

    xbyte_buffer_t packet;
    XByteBuffer_Init(&packet, XSTDNON, XFALSE);
    DirectGate_Proto_Build(&packet, pHeader, pData, nLength, XFALSE);
    XJSON_FreeObject(pHeader);

    directgate_pkg_t pkg;
    XSTATUS nStatus = XSTDINV;
    if (DirectGate_Package_Parse(&pkg, packet.pData, packet.nUsed))
    {
        nStatus = DirectGate_Tunnel_HandleMessage(pTunnel, (const directgate_pkg_forward_t*)pkg.pPackage);
        DirectGate_Package_Clear(&pkg);
    }

    XByteBuffer_Clear(&packet);
    return nStatus;
}

/* A client side with one stream on a socket pair, fresh for each way of breaking it */
static directgate_tunnel_stream_t* fresh_stream(int *pOther, uint32_t nWindow)
{
    reset_sides(0);
    int nPair[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, nPair) < 0) return NULL;

    set_nonblock(nPair[0]);
    set_nonblock(nPair[1]);

    *pOther = nPair[1];
    g_client.nNextId = 3;
    return DirectGate_Tunnel_Add(&g_client.tunnel, 1, nPair[0], DIRECTGATE_TUNNEL_OPENING, 0, nWindow, "pair");
}

static int expect_violation(const char *pAction, uint32_t nStream, const char *pField, uint32_t nValue,
                            size_t nData, xbool_t bOpen, xbool_t bPeerEof, const char *pError)
{
    int nOther = -1;
    directgate_tunnel_stream_t *pStream = fresh_stream(&nOther, 65536);
    if (pStream == NULL) return 0;

    if (bOpen) DirectGate_Tunnel_Opened(&g_client.tunnel, pStream, 65536);
    if (bPeerEof && inject(&g_client.tunnel, "eof", 1, NULL, 0, NULL, 0) != XSTDOK) return 0;

    uint8_t *pData = nData ? (uint8_t*)calloc(1, nData) : NULL;
    XSTATUS nStatus = inject(&g_client.tunnel, pAction, nStream, pField, nValue, pData, nData);
    free(pData);

    int bOk = nStatus == XSTDERR && g_client.tunnel.bBroken && !strcmp(g_client.tunnel.sError, pError);
    if (!bOk) fprintf(stderr, "tunnel_smoke: %s on %u: status %d, error '%s'\n", pAction, nStream, (int)nStatus,
        g_client.tunnel.sError);

    /* Broken stays broken: nothing more is taken */
    if (bOk && inject(&g_client.tunnel, "window", 1, "bytes", 10, NULL, 0) != XSTDERR) bOk = 0;

    DirectGate_Tunnel_Clear(&g_client.tunnel);
    close(nOther);
    return bOk;
}

int main(void)
{
    signal(SIGPIPE, SIG_IGN);

    XAPI_Init(&g_api, on_event, NULL);
    XByteBuffer_Init(&g_client.inbox, XSTDNON, XFALSE);
    XByteBuffer_Init(&g_host.inbox, XSTDNON, XFALSE);
    DirectGate_Tunnel_Init(&g_client.tunnel);
    DirectGate_Tunnel_Init(&g_host.tunnel);

    /* Where applications connect to the client side, and the target the host side connects to. The target takes
       little at a time, so that what the host holds for it is the window's to bound, not the kernel's to hide. */
    uint16_t nFrontPort = 0, nSmallPort = 0, nLargePort = 0, nTargetPort = 0;
    int nFront = listen_on(&nFrontPort, 0);
    int nSmall = listen_on(&nSmallPort, 4096);
    int nLarge = listen_on(&nLargePort, 1024 * 1024);
    int nTarget = listen_on(&nTargetPort, 4096);
    CHECK(nFront >= 0 && nSmall >= 0 && nLarge >= 0 && nTarget >= 0, "loopback listeners");

    /* ---- bulk both ways, a slow reader, and an orderly end in both directions ------------------------------- */
    {
        reset_sides(nTargetPort);
        g_host.nSendSmall = 4096;

        int nApp = -1;
        directgate_tunnel_stream_t *pClientStream = NULL;
        CHECK(app_connect(nSmall, nSmallPort, 4096, &nApp, &pClientStream) == 0, "an application connects");
        CHECK(pClientStream->eState == DIRECTGATE_TUNNEL_OPENING && pClientStream->bReadPaused,
            "nothing is read from it before the host connected");

        int nServer = target_accept(nTarget);
        CHECK(nServer >= 0, "the host connects to the target");
        CHECK(wait_open(pClientStream), "the stream opens");
        CHECK(g_client.nOpenedOk == 1 && g_host.tunnel.nCount == 1, "one stream on either side");

        directgate_tunnel_stream_t *pHostStream = g_host.tunnel.pStreams[0];
        CHECK(pHostStream->nId == 1 && pHostStream->eState == DIRECTGATE_TUNNEL_OPEN, "the host's stream is open");

        /* The target reads nothing: the client sends what the host granted, and no more. What the host holds for the
           target never passes the window, and the application is held back by its own stream - not by memory. */
        const size_t nBulk = 2U * 1024U * 1024U;
        uint8_t sChunk[32768];
        size_t nWritten = 0;
        uint64_t nDeadline = XTime_GetMonoMs() + WAIT_MS;

        while (pClientStream->nCredit > 0 && XTime_GetMonoMs() < nDeadline)
        {
            size_t nChunk = nBulk - nWritten < sizeof(sChunk) ? nBulk - nWritten : sizeof(sChunk);
            fill(sChunk, nChunk, nWritten, 7);
            ssize_t nSent = nChunk ? send(nApp, sChunk, nChunk, MSG_NOSIGNAL) : 0;
            if (nSent > 0) nWritten += (size_t)nSent;

            turn();
            CHECK(queued(pHostStream) + pHostStream->nWindow <= DIRECTGATE_TUNNEL_WINDOW_MAX,
                "what the host holds and may still be sent never passes the window");
        }

        CHECK(pClientStream->nCredit == 0, "the client sent all the host granted");
        CHECK(queued(pHostStream) > DIRECTGATE_TUNNEL_WINDOW_MAX / 2, "the host holds it for the slow target");

        for (int i = 0; i < 20; i++)
        {
            fill(sChunk, sizeof(sChunk), nWritten, 7);
            ssize_t nSent = send(nApp, sChunk, sizeof(sChunk), MSG_NOSIGNAL);
            if (nSent > 0) nWritten += (size_t)nSent;
            turn();
        }

        CHECK(pClientStream->nCredit == 0 && pClientStream->bReadPaused, "the client reads no more of it");
        CHECK(nWritten < nBulk, "and the application is held back");

        /* Now the target reads all of it, as the application goes on writing; then the same the other way */
        CHECK(move(nApp, nServer, nBulk, 7, nWritten) == 0, "the target gets all the application's bytes, in order");

        /* A grant tops the window up once half of it is used, not for every chunk the socket takes: a few grants for
           megabytes, where one for each 16 KB would be a hundred */
        CHECK(g_host.nWindowsSent > 0 && g_host.nWindowsSent <= 8, "the host grants in large steps");
        CHECK(move(nServer, nApp, nBulk, 9, 0) == 0, "the application gets all the target's answer, in order");

        CHECK(shutdown(nApp, SHUT_WR) == 0, "the application ends its half");
        CHECK(app_read(nServer, 0, 0, XTRUE) == 0, "the target reads its end of file");
        CHECK(g_client.tunnel.nCount == 1, "the stream lives on for the other half");
        CHECK(app_write(nServer, 1000, 3) == 0, "the target still writes after the application's end");
        CHECK(app_read(nApp, 1000, 3, XFALSE) == 0, "and the application still reads it");

        CHECK(shutdown(nServer, SHUT_WR) == 0, "the target ends its half");
        CHECK(app_read(nApp, 0, 0, XTRUE) == 0, "the application reads its end of file");
        CHECK(wait_count(&g_client, 0) && wait_count(&g_host, 0), "both sides let the stream go");
        CHECK(!strcmp(g_client.sEnded, "done") && !strcmp(g_host.sEnded, "done"), "as done, on both sides");
        CHECK(g_client.nEndedSent == nBulk && g_client.nEndedReceived == nBulk + 1000,
            "what each side counted is what crossed");
        CHECK(g_client.nViolations == 0 && g_host.nViolations == 0, "neither side broke the protocol");

        close(nApp);
        close(nServer);
    }

    /* ---- a reset is passed on as one --------------------------------------------------------------------- */
    {
        reset_sides(nTargetPort);
        int nApp = -1;
        directgate_tunnel_stream_t *pClientStream = NULL;
        CHECK(app_connect(nFront, nFrontPort, 0, &nApp, &pClientStream) == 0, "an application connects");
        int nServer = target_accept(nTarget);
        CHECK(nServer >= 0 && wait_open(pClientStream), "the stream opens");

        struct linger hard = { 1, 0 };
        setsockopt(nServer, SOL_SOCKET, SO_LINGER, &hard, sizeof(hard));
        close(nServer);

        CHECK(app_outcome(nApp) == ECONNRESET, "the target's reset reaches the application as a reset");
        CHECK(wait_count(&g_client, 0) && wait_count(&g_host, 0), "both sides let the stream go");
        CHECK(!strcmp(g_host.sEnded, "reset") && !strcmp(g_client.sEnded, "reset"), "as a reset, on both sides");
        close(nApp);
    }

    /* ---- a target that refuses, one that times out, and a connect that tries again --------------------- */
    {
        reset_sides(free_port());
        int nApp = -1;
        directgate_tunnel_stream_t *pClientStream = NULL;
        CHECK(app_connect(nFront, nFrontPort, 0, &nApp, &pClientStream) == 0, "an application connects");

        int nOutcome = app_outcome(nApp);
        CHECK(nOutcome == ECONNRESET || nOutcome == 0, "a refused target closes the application's connection");
        CHECK(g_client.nOpenedFailed == 1 && !strcmp(g_client.sOpenedReason, "refused"), "the client hears refused");
        CHECK(g_client.tunnel.nCount == 0 && g_host.tunnel.nCount == 0, "and neither side keeps a stream for it");
        close(nApp);

        /* Timed out, with nowhere else to try. The connect goes to a decoy, never accepted from, so that what the
           timeout abandons cannot reach the target and be taken for a later stream's connection. */
        uint16_t nDecoyPort = 0;
        int nDecoy = listen_on(&nDecoyPort, 0);
        CHECK(nDecoy >= 0, "a decoy listener");

        reset_sides(nDecoyPort);
        g_host.bForceTimeout = XTRUE;
        CHECK(app_connect(nFront, nFrontPort, 0, &nApp, &pClientStream) == 0, "an application connects");
        nOutcome = app_outcome(nApp);
        CHECK(nOutcome == ECONNRESET || nOutcome == 0, "a target that never answers closes the connection");
        CHECK(g_client.nOpenedFailed == 1 && !strcmp(g_client.sOpenedReason, "timeout"), "the client hears timeout");
        CHECK(g_host.tunnel.nCount == 0 && !strcmp(g_host.sEnded, "timeout"), "the host lets the connect go");
        close(nApp);

        /* Timed out on one address, and tried again on another, where the target answers */
        reset_sides(nDecoyPort);
        g_host.bForceTimeout = XTRUE;
        g_host.nRetryPort = nTargetPort;
        CHECK(app_connect(nFront, nFrontPort, 0, &nApp, &pClientStream) == 0, "an application connects");
        int nServer = target_accept(nTarget);
        CHECK(nServer >= 0 && wait_open(pClientStream), "the stream opens on the address tried again");
        CHECK(g_client.nOpenedFailed == 0 && g_host.tunnel.nCount == 1, "nothing failed on the way");

        CHECK(app_write(nApp, 5000, 11) == 0 && app_read(nServer, 5000, 11, XFALSE) == 0, "and it carries data");
        close(nApp);
        CHECK(app_read(nServer, 0, 0, XTRUE) == 0, "and an end of file");
        close(nServer);
        CHECK(wait_count(&g_client, 0) && wait_count(&g_host, 0), "both sides let the stream go");
        close(nDecoy);
    }

    /* ---- a transport that backs up holds every stream back, and lets them go once it drains ---------------- */
    {
        reset_sides(nTargetPort);
        int nApp = -1;
        directgate_tunnel_stream_t *pClientStream = NULL;
        CHECK(app_connect(nFront, nFrontPort, 0, &nApp, &pClientStream) == 0, "an application connects");
        int nServer = target_accept(nTarget);
        CHECK(nServer >= 0 && wait_open(pClientStream), "the stream opens");

        g_client.bBlock = XTRUE;
        uint8_t sData[20000];
        fill(sData, sizeof(sData), 0, 5);
        CHECK(send(nApp, sData, sizeof(sData), MSG_NOSIGNAL) == (ssize_t)sizeof(sData), "the application writes");

        for (int i = 0; i < 50; i++) turn();
        CHECK(pClientStream->nSent == 0 && g_client.tunnel.bBlocked, "nothing is read while the transport is backed up");
        CHECK(DirectGate_Tunnel_GetWaitMs(&g_client.tunnel) == DIRECTGATE_TUNNEL_POLL_MS,
            "and the loop looks again soon, as the drain tells nobody");

        g_client.bBlock = XFALSE;
        CHECK(app_read(nServer, sizeof(sData), 5, XFALSE) == 0, "once it drains, the bytes go");
        CHECK(DirectGate_Tunnel_GetWaitMs(&g_client.tunnel) == DIRECTGATE_TUNNEL_WAIT_NONE, "and the loop sleeps again");

        close(nApp);
        CHECK(app_read(nServer, 0, 0, XTRUE) == 0, "an end of file follows");
        close(nServer);
        CHECK(wait_count(&g_client, 0) && wait_count(&g_host, 0), "both sides let the stream go");
    }

    /* ---- a socket that hangs up with what the transport could not take yet: its tail goes after it --------- */
    {
        reset_sides(nTargetPort);
        int nApp = -1;
        directgate_tunnel_stream_t *pClientStream = NULL;
        CHECK(app_connect(nLarge, nLargePort, 1024 * 1024, &nApp, &pClientStream) == 0, "an application connects");
        int nServer = target_accept(nTarget);
        CHECK(nServer >= 0 && wait_open(pClientStream), "the stream opens");

        /* The target ends its half first: the client shuts the application's receiving side */
        CHECK(shutdown(nServer, SHUT_WR) == 0, "the target ends its half");
        CHECK(app_read(nApp, 0, 0, XTRUE) == 0, "the application reads the end of file");

        /* The transport backs up, the application writes and goes: its socket hangs up holding the bytes */
        g_client.bBlock = XTRUE;
        for (int i = 0; i < 10; i++) turn();

        /* Small enough for the kernel to hold whole, with the end of file behind it: the client reads none of it */
        const size_t nTail = 100000;
        CHECK(app_write(nApp, nTail, 13) == 0, "the application writes");
        close(nApp);

        uint64_t nDeadline = XTime_GetMonoMs() + WAIT_MS;
        while (!pClientStream->bHungUp && XTime_GetMonoMs() < nDeadline) turn();
        CHECK(pClientStream->bHungUp, "the client sees the hangup");
        CHECK(pClientStream->tail.nUsed - pClientStream->nTailOff == nTail, "and keeps every byte the socket held");

        g_client.bBlock = XFALSE;
        CHECK(app_read(nServer, nTail, 13, XTRUE) == 0, "the tail and then the end of file reach the target");
        CHECK(wait_count(&g_client, 0) && wait_count(&g_host, 0), "both sides let the stream go");
        CHECK(!strcmp(g_client.sEnded, "done"), "in order");
        close(nServer);
    }

    /* ---- 64 streams at once share the budget, and the 65th is not taken ------------------------------------ */
    {
        reset_sides(nTargetPort);
        int nApps[DIRECTGATE_TUNNEL_STREAMS];
        int nServers[DIRECTGATE_TUNNEL_STREAMS];
        directgate_tunnel_stream_t *pStreams[DIRECTGATE_TUNNEL_STREAMS];

        for (uint32_t i = 0; i < DIRECTGATE_TUNNEL_STREAMS; i++)
        {
            CHECK(app_connect(nFront, nFrontPort, 0, &nApps[i], &pStreams[i]) == 0, "an application connects");
            nServers[i] = target_accept(nTarget);
            CHECK(nServers[i] >= 0, "the host connects for it");
        }

        for (uint32_t i = 0; i < DIRECTGATE_TUNNEL_STREAMS; i++) CHECK(wait_open(pStreams[i]), "every stream opens");

        int nExtra = -1;
        directgate_tunnel_stream_t *pExtra = NULL;
        CHECK(app_connect(nFront, nFrontPort, 0, &nExtra, &pExtra) == -2 && pExtra == NULL, "the 65th is not taken");
        CHECK(app_outcome(nExtra) >= 0, "and its connection is closed");
        close(nExtra);

        uint64_t nBound = (uint64_t)DIRECTGATE_TUNNEL_BUDGET + (uint64_t)DIRECTGATE_TUNNEL_STREAMS * DIRECTGATE_TUNNEL_WINDOW_MIN;
        CHECK(committed(&g_client.tunnel) <= nBound && committed(&g_host.tunnel) <= nBound,
            "what all streams were granted stays within the budget and the floors");

        for (uint32_t i = 0; i < DIRECTGATE_TUNNEL_STREAMS; i++)
        {
            CHECK(send(nApps[i], "ping", 4, MSG_NOSIGNAL) == 4, "each application writes");
            CHECK(send(nServers[i], "pong", 4, MSG_NOSIGNAL) == 4, "and each target");
        }

        for (uint32_t i = 0; i < DIRECTGATE_TUNNEL_STREAMS; i++)
        {
            char sIn[8];
            uint64_t nDeadline = XTime_GetMonoMs() + WAIT_MS;
            ssize_t nGot = -1;
            while (nGot != 4 && XTime_GetMonoMs() < nDeadline)
            {
                nGot = recv(nServers[i], sIn, sizeof(sIn), 0);
                if (nGot != 4) turn();
            }

            CHECK(nGot == 4 && !memcmp(sIn, "ping", 4), "each target gets its own application's bytes");

            nGot = -1;
            nDeadline = XTime_GetMonoMs() + WAIT_MS;
            while (nGot != 4 && XTime_GetMonoMs() < nDeadline)
            {
                nGot = recv(nApps[i], sIn, sizeof(sIn), 0);
                if (nGot != 4) turn();
            }

            CHECK(nGot == 4 && !memcmp(sIn, "pong", 4), "and each application its own target's");
        }

        for (uint32_t i = 0; i < DIRECTGATE_TUNNEL_STREAMS; i++)
        {
            close(nApps[i]);
            close(nServers[i]);
        }

        CHECK(wait_count(&g_client, 0) && wait_count(&g_host, 0), "both sides let every stream go");
    }

    /* ---- a socket the event loop closes on its own, and a session that ends under its streams ------------- */
    {
        reset_sides(nTargetPort);
        int nApp = -1;
        directgate_tunnel_stream_t *pClientStream = NULL;
        CHECK(app_connect(nFront, nFrontPort, 0, &nApp, &pClientStream) == 0, "an application connects");
        int nServer = target_accept(nTarget);
        CHECK(nServer >= 0 && wait_open(pClientStream), "the stream opens");

        XAPI_Disconnect(g_host.tunnel.pStreams[0]->pEvent);
        CHECK(g_host.tunnel.nCount == 0 && !strcmp(g_host.sEnded, "reset"), "the host's stream ends as a reset");
        CHECK(app_outcome(nApp) == ECONNRESET, "and the application learns it as one");
        CHECK(app_outcome(nServer) == ECONNRESET, "so does the target, whose socket the loop closed: not an end of file");
        CHECK(wait_count(&g_client, 0), "the client lets the stream go");
        close(nApp);
        close(nServer);

        CHECK(app_connect(nFront, nFrontPort, 0, &nApp, &pClientStream) == 0, "an application connects");
        nServer = target_accept(nTarget);
        CHECK(nServer >= 0 && wait_open(pClientStream), "the stream opens");

        DirectGate_Tunnel_Clear(&g_client.tunnel);
        DirectGate_Tunnel_Clear(&g_host.tunnel);
        CHECK(!strcmp(g_client.sEnded, "session ended") && !strcmp(g_host.sEnded, "session ended"),
            "a session that ends ends its streams");
        CHECK(app_outcome(nApp) == ECONNRESET && app_outcome(nServer) == ECONNRESET,
            "as resets: an application must not take a cut stream for a finished one");
        close(nApp);
        close(nServer);
    }

    /* ---- a transport that fails breaks the tunnel ----------------------------------------------------------- */
    {
        reset_sides(nTargetPort);
        int nApp = -1;
        directgate_tunnel_stream_t *pClientStream = NULL;
        CHECK(app_connect(nFront, nFrontPort, 0, &nApp, &pClientStream) == 0, "an application connects");
        int nServer = target_accept(nTarget);
        CHECK(nServer >= 0 && wait_open(pClientStream), "the stream opens");

        g_client.bFailSend = XTRUE;
        CHECK(send(nApp, "x", 1, MSG_NOSIGNAL) == 1, "the application writes");

        uint64_t nDeadline = XTime_GetMonoMs() + WAIT_MS;
        while (!g_client.tunnel.bBroken && XTime_GetMonoMs() < nDeadline) turn();
        CHECK(g_client.tunnel.bBroken && !strcmp(g_client.tunnel.sError, "the transport failed"),
            "a send that fails breaks the tunnel");
        CHECK(DirectGate_Tunnel_Pump(&g_client.tunnel) == XSTDERR, "and its pass says so");

        DirectGate_Tunnel_Clear(&g_client.tunnel);
        DirectGate_Tunnel_Clear(&g_host.tunnel);
        close(nApp);
        close(nServer);
    }

    /* ---- a peer that breaks the protocol ------------------------------------------------------------------- */
    CHECK(expect_violation("data", 2, NULL, 0, 10, XTRUE, XFALSE, "unknown stream (stream 2)"), "a stream never opened");
    CHECK(expect_violation("eof", 9, NULL, 0, 0, XTRUE, XFALSE, "unknown stream (stream 9)"), "an id never used");
    CHECK(expect_violation("data", 1, NULL, 0, 10, XFALSE, XFALSE, "data before open (stream 1)"), "data before open");
    CHECK(expect_violation("eof", 1, NULL, 0, 0, XFALSE, XFALSE, "eof before open (stream 1)"), "eof before open");
    CHECK(expect_violation("data", 1, NULL, 0, DIRECTGATE_TUNNEL_CHUNK + 1, XTRUE, XFALSE,
        "data message too large (stream 1)"), "a data message past the chunk size");
    CHECK(expect_violation("data", 1, NULL, 0, 10, XTRUE, XTRUE, "data after eof (stream 1)"), "data after eof");

    {
        /* Past the window: a byte more than the stream granted */
        int nOther = -1;
        directgate_tunnel_stream_t *pStream = fresh_stream(&nOther, 1000);
        CHECK(pStream != NULL, "a stream to overrun");
        DirectGate_Tunnel_Opened(&g_client.tunnel, pStream, 65536);

        uint8_t sData[1001];
        memset(sData, 'a', sizeof(sData));
        CHECK(inject(&g_client.tunnel, "data", 1, NULL, 0, sData, sizeof(sData)) == XSTDERR &&
            !strcmp(g_client.tunnel.sError, "data beyond the window (stream 1)"), "bytes beyond what was granted");
        DirectGate_Tunnel_Clear(&g_client.tunnel);
        close(nOther);

        /* Exactly the window is fine */
        pStream = fresh_stream(&nOther, 1000);
        CHECK(pStream != NULL, "a stream to fill");
        DirectGate_Tunnel_Opened(&g_client.tunnel, pStream, 65536);
        CHECK(inject(&g_client.tunnel, "data", 1, NULL, 0, sData, 1000) == XSTDOK && !g_client.tunnel.bBroken,
            "bytes up to what was granted");
        CHECK(recv(nOther, sData, sizeof(sData), 0) == 1000, "go to the socket");
        DirectGate_Tunnel_Clear(&g_client.tunnel);
        close(nOther);
    }

    {
        /* A number that is not one */
        int nOther = -1;
        directgate_tunnel_stream_t *pStream = fresh_stream(&nOther, 65536);
        CHECK(pStream != NULL, "a stream for a malformed message");

        xjson_obj_t *pHeader = DirectGate_Proto_BuildForward("window", 1, 1);
        XJSON_AddString(pHeader, "bytes", "lots");
        xbyte_buffer_t packet;
        XByteBuffer_Init(&packet, XSTDNON, XFALSE);
        DirectGate_Proto_Build(&packet, pHeader, NULL, 0, XFALSE);
        XJSON_FreeObject(pHeader);

        directgate_pkg_t pkg;
        CHECK(DirectGate_Package_Parse(&pkg, packet.pData, packet.nUsed), "a malformed number still parses");
        CHECK(DirectGate_Tunnel_HandleMessage(&g_client.tunnel, (const directgate_pkg_forward_t*)pkg.pPackage) == XSTDERR &&
            !strcmp(g_client.tunnel.sError, "malformed number (stream 1)"), "and breaks the protocol");
        DirectGate_Package_Clear(&pkg);
        XByteBuffer_Clear(&packet);
        DirectGate_Tunnel_Clear(&g_client.tunnel);
        close(nOther);
    }

    {
        /* What a peer may still send for a stream this side ended, and actions that are not the tunnel's */
        int nOther = -1;
        directgate_tunnel_stream_t *pStream = fresh_stream(&nOther, 65536);
        CHECK(pStream != NULL, "a stream to end");
        DirectGate_Tunnel_Opened(&g_client.tunnel, pStream, 65536);
        DirectGate_Tunnel_Abort(&g_client.tunnel, pStream, "gone", XFALSE);

        CHECK(inject(&g_client.tunnel, "data", 1, NULL, 0, (const uint8_t*)"late", 4) == XSTDOK,
            "data for a stream that ended here is dropped, not a violation");
        CHECK(inject(&g_client.tunnel, "eof", 1, NULL, 0, NULL, 0) == XSTDOK, "so is its end of file");
        CHECK(inject(&g_client.tunnel, "window", 40, "bytes", 100, NULL, 0) == XSTDOK, "a window for no stream is dropped");
        CHECK(inject(&g_client.tunnel, "window", 1, "bytes", 0, NULL, 0) == XSTDOK, "and a window of nothing");
        CHECK(inject(&g_client.tunnel, "close", 40, NULL, 0, NULL, 0) == XSTDOK, "so is a close");
        CHECK(inject(&g_client.tunnel, "open", 3, NULL, 0, NULL, 0) == XSTDNON, "open is the side's to handle");
        CHECK(inject(&g_client.tunnel, "ready", 0, NULL, 0, NULL, 0) == XSTDNON, "and so is ready");
        CHECK(inject(&g_client.tunnel, "shrug", 1, NULL, 0, NULL, 0) == XSTDNON, "and anything newer");
        CHECK(!g_client.tunnel.bBroken, "none of it breaks the tunnel");
        close(nOther);
    }

    {
        /* A close's reason reaches logs and screens only when it is a few plain words */
        const char *pReasons[][2] = {
            { "idle timeout", "idle timeout" },
            { "Gone!", "closed" },
            { "a reason far too long to be shown to anyone", "closed" },
            { "", "closed" }
        };

        for (size_t i = 0; i < sizeof(pReasons) / sizeof(pReasons[0]); i++)
        {
            int nOther = -1;
            directgate_tunnel_stream_t *pStream = fresh_stream(&nOther, 65536);
            CHECK(pStream != NULL, "a stream to close");
            DirectGate_Tunnel_Opened(&g_client.tunnel, pStream, 65536);

            xjson_obj_t *pHeader = DirectGate_Proto_BuildForward("close", 1, 1);
            XJSON_AddString(pHeader, "reason", pReasons[i][0]);
            xbyte_buffer_t packet;
            XByteBuffer_Init(&packet, XSTDNON, XFALSE);
            DirectGate_Proto_Build(&packet, pHeader, NULL, 0, XFALSE);
            XJSON_FreeObject(pHeader);

            directgate_pkg_t pkg;
            CHECK(DirectGate_Package_Parse(&pkg, packet.pData, packet.nUsed), "a close parses");
            XSTATUS nStatus = DirectGate_Tunnel_HandleMessage(&g_client.tunnel, (const directgate_pkg_forward_t*)pkg.pPackage);
            DirectGate_Package_Clear(&pkg);
            XByteBuffer_Clear(&packet);

            CHECK(nStatus == XSTDOK && g_client.tunnel.nCount == 0, "a close ends the stream");
            CHECK(!strcmp(g_client.sEnded, pReasons[i][1]), "with its reason only when that is a few plain words");
            CHECK(app_outcome(nOther) == 0, "and closes its socket");
            close(nOther);
        }
    }

    /* ---- the ids a new stream may take, and the words for a failed connect -------------------------------- */
    {
        reset_sides(0);
        CHECK(DirectGate_Tunnel_IsNewId(&g_client.tunnel, 1) && !DirectGate_Tunnel_IsNewId(&g_client.tunnel, 2),
            "a stream id is odd");
        CHECK(!DirectGate_Tunnel_IsNewId(&g_client.tunnel, 0), "and never 0");

        int nPair[2];
        CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, nPair) == 0, "a socket pair");
        CHECK(DirectGate_Tunnel_Add(&g_client.tunnel, 5, nPair[0], DIRECTGATE_TUNNEL_OPENING, 0, 1000, NULL) != NULL,
            "stream 5 is taken");
        CHECK(!DirectGate_Tunnel_IsNewId(&g_client.tunnel, 3) && !DirectGate_Tunnel_IsNewId(&g_client.tunnel, 5),
            "an id at or below the last is not a new one");
        CHECK(DirectGate_Tunnel_IsNewId(&g_client.tunnel, 7), "one above it is");
        CHECK(DirectGate_Tunnel_OwnsFd(&g_client.tunnel, nPair[0]) && !DirectGate_Tunnel_OwnsFd(&g_client.tunnel, nPair[1]),
            "the tunnel knows its own descriptors");
        CHECK(DirectGate_Tunnel_Add(&g_client.tunnel, 5, nPair[1], DIRECTGATE_TUNNEL_OPENING, 0, 1000, NULL) == NULL,
            "an id out of turn is refused, and its descriptor closed");
        CHECK(fcntl(nPair[1], F_GETFD) < 0 && errno == EBADF, "closed indeed");
        DirectGate_Tunnel_Clear(&g_client.tunnel);

        /* A connect's deadline counts from when it started: a clock read before that has not reached it */
        CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, nPair) == 0, "a socket pair");
        directgate_tunnel_stream_t *pConnecting = DirectGate_Tunnel_Add(&g_host.tunnel, 1, nPair[0],
            DIRECTGATE_TUNNEL_CONNECTING, 65536, 0, "target");
        CHECK(pConnecting != NULL, "a connect under way");

        uint64_t nStartMs = pConnecting->nStartMs;
        DirectGate_Tunnel_CheckConnects(&g_host.tunnel, nStartMs - 1, 1000);
        CHECK(g_host.tunnel.nCount == 1, "a clock read before the connect started does not time it out");
        DirectGate_Tunnel_CheckConnects(&g_host.tunnel, nStartMs + 999, 1000);
        CHECK(g_host.tunnel.nCount == 1, "nor one short of the deadline");
        DirectGate_Tunnel_CheckConnects(&g_host.tunnel, nStartMs + 1000, 1000);
        CHECK(g_host.tunnel.nCount == 0 && !strcmp(g_host.sEnded, "timeout"), "the deadline does");
        close(nPair[1]);

        CHECK(!strcmp(DirectGate_Tunnel_ConnectReason(ECONNREFUSED), "refused"), "refused");
        CHECK(!strcmp(DirectGate_Tunnel_ConnectReason(EHOSTUNREACH), "unreachable"), "unreachable");
        CHECK(!strcmp(DirectGate_Tunnel_ConnectReason(ENETUNREACH), "unreachable"), "unreachable network");
        CHECK(!strcmp(DirectGate_Tunnel_ConnectReason(ETIMEDOUT), "timeout"), "timeout");
        CHECK(!strcmp(DirectGate_Tunnel_ConnectReason(EACCES), "failed"), "anything else failed");
    }

    reset_sides(0);
    close(nFront);
    close(nSmall);
    close(nLarge);
    close(nTarget);
    XByteBuffer_Clear(&g_client.inbox);
    XByteBuffer_Clear(&g_host.inbox);
    XAPI_Destroy(&g_api);

    printf("tunnel_smoke: ok\n");
    return 0;
}
