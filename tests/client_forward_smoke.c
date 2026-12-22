/*
 * dg forward's own side, against a device played by the agent's tunnel code, on one real event loop.
 *
 * What dg sends is built into a real protocol package, parsed back and handed to the device, and the device's
 * answers come back the same way, through dg's own message dispatch. Every connection is a real socket: the
 * applications connect to dg's listeners, the device connects to a loopback target. The cases: every form of a
 * spec and everything wrong in one; listeners that cannot listen; the checks before anything is taken, and the
 * lines on stdout once they passed; connections both ways over TCP and over a local socket; refusals said once;
 * a transport that backs up and drains; the stream limit; a device that breaks the protocol in each way it can;
 * a transport that fails; deadlines for the device's answers; a listener out of descriptors; the socket file
 * removed at the end only when it is still dg's, and only in the directory it was made in; and what dg's log
 * says: its own words, from -v 2 lines of the log, and each connection with who made it.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <poll.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>

#include "src/client/forward.h"

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif

#define CHECK(cond, msg) \
    do { \
        if (!(cond)) { \
            fprintf(stderr, "client_forward_smoke: %s (line %d)\n", msg, __LINE__); \
            return 1; \
        } \
    } while (0)

/* Generous: what is waited for happens in milliseconds natively, and in seconds under valgrind on a slow runner */
#define WAIT_MS     30000U

#define SESSION_ID  7U

/* The clock dg reads, moved on where a deadline is the case. Linked with --wrap where the linker has it. */
#ifdef FWD_SMOKE_CLOCK
static uint64_t g_nSkewMs;
uint64_t __real_XTime_GetMonoMs(void);
uint64_t __wrap_XTime_GetMonoMs(void);
uint64_t __wrap_XTime_GetMonoMs(void) { return __real_XTime_GetMonoMs() + g_nSkewMs; }
#endif

/* The device: the agent's tunnel, its allow list a port, and what the case makes of its answers */
typedef struct host_ {
    directgate_tunnel_t tunnel;
    xbyte_buffer_t inbox;                   /* dg's packages, each after its length */
    uint16_t nAllowed;                      /* The one port a check may name; 0 for any */
    xbool_t bManualChecks;                  /* Checks are not answered: the case answers them */
    xbool_t bHoldOpens;                     /* Opens are taken and not answered */
    const char *pRefuseOpen;                /* Opens are refused with this reason; "" for none */
    int nChecks;
    int nOpens;
    int nViolations;
    int nCmds;
    char sMode[32];                         /* The mode the last "cmd" started */
} host_t;

static xapi_t g_api;
static host_t g_host;
static directgate_remote_req_t g_req;
static directgate_remote_t g_rem;
static xbyte_buffer_t g_toDg;               /* The device's packages, each after its length */
static xbyte_buffer_t g_out;                /* What dg says on stdout, and on stderr */
static xbyte_buffer_t g_err;
static xbool_t g_bFailSend;                 /* dg's transport fails */
static size_t g_nQueued;                    /* What dg's transport holds, as its loop says */
static xapi_session_t *g_pListener;         /* dg's listener, once the loop has it */
static char g_sDir[64];
static xbool_t g_bLoop;                     /* dg's loop is up */

/* --- Text ------------------------------------------------------------------------------------------------------- */

static int count_of(const xbyte_buffer_t *pBuffer, const char *pText)
{
    size_t nLength = strlen(pText);
    int nCount = 0;

    for (size_t i = 0; pBuffer->pData != NULL && i + nLength <= pBuffer->nUsed; i++)
        if (!memcmp(pBuffer->pData + i, pText, nLength)) nCount++;

    return nCount;
}

static int has(const xbyte_buffer_t *pBuffer, const char *pText)
{
    return count_of(pBuffer, pText) > 0;
}

/* --- The transport: each side's messages, built and parsed, into the other's inbox ------------------------------ */

static xbool_t queue_packet(xbyte_buffer_t *pInbox, xjson_obj_t *pHeader, const uint8_t *pData, size_t nLength)
{
    xbyte_buffer_t packet;
    XByteBuffer_Init(&packet, XSTDNON, XFALSE);

    xbool_t bBuilt = DirectGate_Proto_Build(&packet, pHeader, pData, nLength, XFALSE);
    uint32_t nSize = (uint32_t)packet.nUsed;

    if (bBuilt)
    {
        XByteBuffer_Add(pInbox, (const uint8_t*)&nSize, sizeof(nSize));
        XByteBuffer_Add(pInbox, packet.pData, packet.nUsed);
    }

    XByteBuffer_Clear(&packet);
    return bBuilt;
}

static int dg_send(xjson_obj_t *pHeader, const uint8_t *pPayload, size_t nLength, void *pCtx)
{
    (void)pCtx;
    if (g_bFailSend) return XSTDERR;
    return queue_packet(&g_host.inbox, pHeader, pPayload, nLength) ? XSTDOK : XSTDERR;
}

static int host_send(void *pCtx, xjson_obj_t *pHeader, const uint8_t *pData, size_t nLength)
{
    (void)pCtx;
    return queue_packet(&g_toDg, pHeader, pData, nLength) ? XAPI_CONTINUE : XAPI_DISCONNECT;
}

/* The device's word to dg; nStream, nRef and nWindow of 0 and NULL strings are left out */
static void device_says(const char *pAction, uint32_t nStream, uint32_t nRef, const char *pStatus, const char *pReason,
                        uint32_t nWindow)
{
    xjson_obj_t *pHeader = DirectGate_Proto_BuildForward(pAction, nStream, SESSION_ID);
    if (pHeader == NULL) return;

    if (nRef) XJSON_AddU32(pHeader, "ref", nRef);
    if (pStatus != NULL) XJSON_AddString(pHeader, "status", pStatus);
    if (pReason != NULL) XJSON_AddString(pHeader, "reason", pReason);
    if (nWindow) XJSON_AddU32(pHeader, "window", nWindow);
    if (xstrcmp(pAction, "ready")) XJSON_AddU32(pHeader, "streams", DIRECTGATE_TUNNEL_STREAMS);

    queue_packet(&g_toDg, pHeader, NULL, 0);
    XJSON_FreeObject(pHeader);
}

static void device_data(uint32_t nStream, const char *pText)
{
    xjson_obj_t *pHeader = DirectGate_Proto_BuildForward("data", nStream, SESSION_ID);
    if (pHeader == NULL) return;

    queue_packet(&g_toDg, pHeader, (const uint8_t*)pText, strlen(pText));
    XJSON_FreeObject(pHeader);
}

/* --- The device ------------------------------------------------------------------------------------------------- */

static XSOCKET dial(uint16_t nPort)
{
    int nFd = socket(AF_INET, SOCK_STREAM, 0);
    if (nFd < 0) return XSOCK_INVALID;

    int nFlags = fcntl(nFd, F_GETFL, 0);
    fcntl(nFd, F_SETFL, nFlags | O_NONBLOCK);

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
    (void)pCtx;
    (void)pRetry;

    if (nError)
    {
        device_says("opened", pStream->nId, 0, "failed", DirectGate_Tunnel_ConnectReason(nError), 0);
        return XSTDOK;
    }

    pStream->nWindow = DirectGate_Tunnel_InitialWindow(&g_host.tunnel);
    device_says("opened", pStream->nId, 0, "ok", NULL, pStream->nWindow);
    return XSTDOK;
}

static void host_forward(const directgate_pkg_forward_t *pFwd)
{
    if (xstrcmp(pFwd->pAction, "check"))
    {
        g_host.nChecks++;
        if (g_host.bManualChecks) return;

        xbool_t bAllowed = (!g_host.nAllowed || pFwd->nPort == g_host.nAllowed) ? XTRUE : XFALSE;
        device_says("checked", 0, pFwd->nRef, bAllowed ? "ok" : "failed", bAllowed ? NULL : "denied", 0);
        return;
    }

    if (xstrcmp(pFwd->pAction, "open"))
    {
        g_host.nOpens++;
        if (g_host.bHoldOpens) return;

        if (g_host.pRefuseOpen != NULL)
        {
            device_says("opened", pFwd->nStream, 0, "failed", xstrused(g_host.pRefuseOpen) ? g_host.pRefuseOpen : NULL, 0);
            return;
        }

        XSOCKET nFd = dial((uint16_t)pFwd->nPort);
        if (nFd == XSOCK_INVALID || DirectGate_Tunnel_Add(&g_host.tunnel, pFwd->nStream, nFd, DIRECTGATE_TUNNEL_CONNECTING,
            pFwd->nWindow, 0, "target") == NULL) device_says("opened", pFwd->nStream, 0, "failed", "failed", 0);
        return;
    }

    if (DirectGate_Tunnel_HandleMessage(&g_host.tunnel, pFwd) == XSTDERR) g_host.nViolations++;
}

static void deliver_to_host(void)
{
    xbyte_buffer_t inbox = g_host.inbox;
    XByteBuffer_Init(&g_host.inbox, XSTDNON, XFALSE);
    size_t nOffset = 0;

    while (nOffset + sizeof(uint32_t) <= inbox.nUsed)
    {
        uint32_t nSize = 0;
        memcpy(&nSize, inbox.pData + nOffset, sizeof(nSize));
        nOffset += sizeof(nSize);

        directgate_pkg_t pkg;
        if (DirectGate_Package_Parse(&pkg, inbox.pData + nOffset, nSize))
        {
            if (pkg.header.eType == DIRECTGATE_PKG_CMD)
            {
                const char *pMode = XJSON_GetString(XJSON_GetObject(pkg.jsonHeader.pRootObj, "mode"));
                xstrncpy(g_host.sMode, sizeof(g_host.sMode), pMode != NULL ? pMode : "");
                g_host.nCmds++;
            }
            else if (pkg.header.eType == DIRECTGATE_PKG_FORWARD && pkg.pPackage != NULL)
            {
                host_forward((const directgate_pkg_forward_t*)pkg.pPackage);
            }
            else g_host.nViolations++;

            DirectGate_Package_Clear(&pkg);
        }
        else g_host.nViolations++;

        nOffset += nSize;
    }

    XByteBuffer_Clear(&inbox);
}

/* What the device sent, through dg's own dispatch */
static void deliver_to_dg(void)
{
    xbyte_buffer_t inbox = g_toDg;
    XByteBuffer_Init(&g_toDg, XSTDNON, XFALSE);
    size_t nOffset = 0;

    while (nOffset + sizeof(uint32_t) <= inbox.nUsed)
    {
        uint32_t nSize = 0;
        memcpy(&nSize, inbox.pData + nOffset, sizeof(nSize));
        nOffset += sizeof(nSize);

        directgate_pkg_t pkg;
        if (DirectGate_Package_Parse(&pkg, inbox.pData + nOffset, nSize))
        {
            DirectGate_Remote_HandleMessage(&g_rem, &pkg);
            DirectGate_Package_Clear(&pkg);
        }

        nOffset += nSize;
    }

    XByteBuffer_Clear(&inbox);
}

static int host_event(xapi_ctx_t *pCtx, xapi_session_t *pSession)
{
    directgate_tunnel_t *pTunnel = &g_host.tunnel;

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

static xbool_t is_listener(int nFd)
{
    int nListening = 0;
    socklen_t nLen = sizeof(nListening);
    return (getsockopt(nFd, SOL_SOCKET, SO_ACCEPTCONN, &nListening, &nLen) == 0 && nListening) ? XTRUE : XFALSE;
}

static int on_event(xapi_ctx_t *pCtx, xapi_session_t *pSession)
{
    if (pSession == NULL) return XAPI_CONTINUE;

    if (DirectGate_Forward_Owns(&g_rem, pSession))
    {
        if (pCtx->eCbType == XAPI_CB_REGISTERED && is_listener((int)pSession->sock.nFD)) g_pListener = pSession;
        if (pCtx->eCbType == XAPI_CB_CLOSED && pSession == g_pListener) g_pListener = NULL;
        return DirectGate_Forward_OnEvent(&g_rem, pCtx, pSession);
    }

    if (pSession->pSessionData == &g_host) return host_event(pCtx, pSession);
    return XAPI_CONTINUE;
}

/* One pass of dg's loop, and of the device's: events, what each side sent, then each side's own pass */
static void turn(void)
{
    XAPI_Service(&g_api, 1);
    deliver_to_host();
    deliver_to_dg();

    if (g_rem.pForward != NULL && !g_rem.bDone) DirectGate_Remote_Pump(&g_rem, g_nQueued);
    if (!g_host.tunnel.bBroken) DirectGate_Tunnel_Pump(&g_host.tunnel);
    DirectGate_Tunnel_CheckConnects(&g_host.tunnel, XTime_GetMonoMs(), 10000U);
}

#define RUN_UNTIL(cond) \
    do { \
        uint64_t nUntilMs = XTime_GetMonoMs() + WAIT_MS; \
        while (!(cond) && XTime_GetMonoMs() < nUntilMs) turn(); \
    } while (0)

/* --- A forward from start to end -------------------------------------------------------------------------------- */

/* Parses the specs, as the command line gives them, and binds their listeners. XSTDOK, or what Prepare said. */
static XSTATUS fwd_begin(const char **ppSpecs, int nSpecs, xbool_t bRelay)
{
    XAPI_Init(&g_api, on_event, NULL);
    g_bLoop = XTRUE;
    XByteBuffer_Init(&g_toDg, XSTDNON, XFALSE);
    XByteBuffer_Init(&g_out, XSTDNON, XFALSE);
    XByteBuffer_Init(&g_err, XSTDNON, XFALSE);
    g_bFailSend = XFALSE;
    g_nQueued = 0;
    g_pListener = NULL;

    memset(&g_host, 0, sizeof(g_host));
    XByteBuffer_Init(&g_host.inbox, XSTDNON, XFALSE);
    DirectGate_Tunnel_Init(&g_host.tunnel);
    g_host.tunnel.pApi = &g_api;
    g_host.tunnel.pEndpointData = &g_host;
    g_host.tunnel.pCtx = &g_host;
    g_host.tunnel.nSessionId = SESSION_ID;
    g_host.tunnel.sendFn = host_send;
    g_host.tunnel.connectFn = host_connected;

    memset(&g_req, 0, sizeof(g_req));
    g_req.eOp = DIRECTGATE_REMOTE_FORWARD;

    for (int i = 0; i < nSpecs; i++)
    {
        char sError[XSTR_MIN];
        if (DirectGate_Forward_ParseSpec(ppSpecs[i], &g_req.forwards[i], sError, sizeof(sError)) != XSTDOK)
        {
            fprintf(stderr, "client_forward_smoke: spec %s: %s\n", ppSpecs[i], sError);
            return XSTDINV;
        }
    }

    g_req.nForwards = (uint32_t)nSpecs;
    DirectGate_Remote_Init(&g_rem, &g_req, dg_send, NULL);
    g_rem.pOutCapture = &g_out;
    g_rem.pErrCapture = &g_err;
    g_rem.nCaptureMax = 1024U * 1024U;
    g_rem.nSessionId = SESSION_ID;
    g_rem.pApi = &g_api;
    g_rem.bRelayRoute = bRelay;

    return DirectGate_Remote_Prepare(&g_rem);
}

/* The route is decided and the device says it is ready: dg checks every target, and listens once all passed */
static void fwd_start(xbool_t bReadyFirst)
{
    if (bReadyFirst)
    {
        device_says("ready", 0, 0, NULL, NULL, 0);
        deliver_to_dg();
    }

    DirectGate_Remote_Start(&g_rem);
    if (!bReadyFirst) device_says("ready", 0, 0, NULL, NULL, 0);
}

static int lines_of(const xbyte_buffer_t *pBuffer)
{
    return count_of(pBuffer, "\n");
}

/* The port dg said it listens on, from its nth line on stdout */
static uint16_t said_port(int nLine)
{
    const char *pText = (const char*)g_out.pData;
    size_t nOffset = 0;

    for (int i = 0; i < nLine && pText != NULL; i++)
    {
        const char *pEnd = memchr(pText + nOffset, '\n', g_out.nUsed - nOffset);
        if (pEnd == NULL) return 0;
        nOffset = (size_t)(pEnd - pText) + 1;
    }

    const char *pColon = pText != NULL ? memchr(pText + nOffset, ':', g_out.nUsed - nOffset) : NULL;
    return pColon != NULL ? (uint16_t)atoi(pColon + 1) : 0;
}

/* As dg ends: the operation over first, then its loop */
static void fwd_stop_loop(void)
{
    if (!g_bLoop) return;
    if (!g_rem.bDone) DirectGate_Remote_Finish(&g_rem, 0);
    XAPI_Destroy(&g_api);
    g_bLoop = XFALSE;
}

/* ... then what it holds */
static void fwd_end(void)
{
    fwd_stop_loop();
    DirectGate_Remote_Clear(&g_rem);
    DirectGate_Tunnel_Clear(&g_host.tunnel);

    XByteBuffer_Clear(&g_host.inbox);
    XByteBuffer_Clear(&g_toDg);
    XByteBuffer_Clear(&g_out);
    XByteBuffer_Clear(&g_err);
}

/* --- Applications and targets ----------------------------------------------------------------------------------- */

static int listen_on(uint16_t *pPort)
{
    int nFd = socket(AF_INET, SOCK_STREAM, 0);
    if (nFd < 0) return -1;

    int nOne = 1;
    setsockopt(nFd, SOL_SOCKET, SO_REUSEADDR, &nOne, sizeof(nOne));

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

    int nFlags = fcntl(nFd, F_GETFL, 0);
    fcntl(nFd, F_SETFL, nFlags | O_NONBLOCK);
    *pPort = ntohs(addr.sin_port);
    return nFd;
}

static int app_tcp(uint16_t nPort)
{
    int nFd = socket(AF_INET, SOCK_STREAM, 0);
    if (nFd < 0) return -1;

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(nPort);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    if (connect(nFd, (struct sockaddr*)&addr, sizeof(addr)) == 0) return nFd;
    close(nFd);
    return -1;
}

static int app_tcp6(uint16_t nPort)
{
    int nFd = socket(AF_INET6, SOCK_STREAM, 0);
    if (nFd < 0) return -1;

    struct sockaddr_in6 addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin6_family = AF_INET6;
    addr.sin6_port = htons(nPort);
    addr.sin6_addr = in6addr_loopback;

    if (connect(nFd, (struct sockaddr*)&addr, sizeof(addr)) == 0) return nFd;
    close(nFd);
    return -1;
}

static int app_unix(const char *pPath)
{
    int nFd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (nFd < 0) return -1;

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    xstrncpy(addr.sun_path, sizeof(addr.sun_path), pPath);

    if (connect(nFd, (struct sockaddr*)&addr, sizeof(addr)) == 0) return nFd;
    close(nFd);
    return -1;
}

/* A local socket of another program's, bound at pPath */
static int other_unix(const char *pPath)
{
    int nFd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (nFd < 0) return -1;

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    xstrncpy(addr.sun_path, sizeof(addr.sun_path), pPath);

    if (bind(nFd, (struct sockaddr*)&addr, sizeof(addr)) == 0) return nFd;
    close(nFd);
    return -1;
}

/* The lowest descriptor free: a case that leaves one open moves it up */
static int lowest_free_fd(void)
{
    int nFd = open("/dev/null", O_RDONLY | O_CLOEXEC);
    if (nFd >= 0) close(nFd);
    return nFd;
}

#define FD_SCAN 1024

static xbool_t is_dir_fd(int nFd)
{
    struct stat st;
    return (fstat(nFd, &st) == 0 && S_ISDIR(st.st_mode)) ? XTRUE : XFALSE;
}

/* The directories held open now and not at the mark, and whether a program started meanwhile gets any of them */
static int new_dir_fds(const xbool_t *pMark, xbool_t *pCloseOnExec)
{
    int nCount = 0;
    *pCloseOnExec = XTRUE;

    for (int nFd = 0; nFd < FD_SCAN; nFd++)
    {
        if (pMark[nFd] || !is_dir_fd(nFd)) continue;
        if (!(fcntl(nFd, F_GETFD) & FD_CLOEXEC)) *pCloseOnExec = XFALSE;
        nCount++;
    }

    return nCount;
}

/* The target's end of a connection the device made */
static int target_accept(int nListener)
{
    int nFd = -1;
    RUN_UNTIL((nFd = accept(nListener, NULL, NULL)) >= 0);
    return nFd;
}

/* Reads exactly pText, then with bEof the end of file, while both loops run */
static int expect(int nFd, const char *pText, xbool_t bEof)
{
    size_t nLength = strlen(pText), nDone = 0;
    uint64_t nDeadline = XTime_GetMonoMs() + WAIT_MS;
    char sBuffer[256];

    while (XTime_GetMonoMs() < nDeadline)
    {
        turn();
        ssize_t nRead = recv(nFd, sBuffer, nDone < nLength ? nLength - nDone : sizeof(sBuffer), MSG_DONTWAIT);
        if (nRead < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) continue;
        if (nRead == 0) return bEof && nDone == nLength;
        if (nRead < 0 || nDone + (size_t)nRead > nLength || memcmp(sBuffer, pText + nDone, (size_t)nRead)) return 0;

        nDone += (size_t)nRead;
        if (nDone == nLength && !bEof) return 1;
    }

    return 0;
}

/* The connection ends without a byte: a reset (bReset), or a plain close */
static int expect_end(int nFd, xbool_t bReset)
{
    uint64_t nDeadline = XTime_GetMonoMs() + WAIT_MS;
    char sByte;

    while (XTime_GetMonoMs() < nDeadline)
    {
        turn();
        ssize_t nRead = recv(nFd, &sByte, 1, MSG_DONTWAIT);
        if (nRead < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) continue;
        if (nRead == 0) return !bReset;
        return nRead < 0 && errno == ECONNRESET && bReset;
    }

    return 0;
}

/* The connection was reset, once dg's loop is gone: nothing of it is waited for any more */
static int reset_seen(int nFd)
{
    struct pollfd pfd = { nFd, POLLIN, 0 };
    char sByte;
    if (poll(&pfd, 1, (int)WAIT_MS) <= 0) return 0;
    return recv(nFd, &sByte, 1, MSG_DONTWAIT) < 0 && errno == ECONNRESET;
}

static int nothing_waiting(int nFd)
{
    char sByte;
    ssize_t nRead = recv(nFd, &sByte, 1, MSG_DONTWAIT);
    return nRead < 0 && (errno == EAGAIN || errno == EWOULDBLOCK);
}

/* --- The cases -------------------------------------------------------------------------------------------------- */

typedef struct spec_case_ {
    const char *pArg;
    const char *pListen;                    /* NULL: the spec is refused, with pError in what is said */
    uint16_t nListenPort;
    const char *pHost;
    uint16_t nPort;
    xbool_t bUnix;
    const char *pError;
} spec_case_t;

static int check_specs(void)
{
    static const spec_case_t cases[] = {
        { "5432", "127.0.0.1", 5432, "localhost", 5432, XFALSE, NULL },
        { "15432:5432", "127.0.0.1", 15432, "localhost", 5432, XFALSE, NULL },
        { "0:localhost:22", "127.0.0.1", 0, "localhost", 22, XFALSE, NULL },
        { "0:LocalHost:22", "127.0.0.1", 0, "localhost", 22, XFALSE, NULL },
        { "8080:10.0.0.5:80", "127.0.0.1", 8080, "10.0.0.5", 80, XFALSE, NULL },
        { "8080:[fd00::1]:80", "127.0.0.1", 8080, "fd00::1", 80, XFALSE, NULL },
        { "localhost:8080:localhost:80", "127.0.0.1", 8080, "localhost", 80, XFALSE, NULL },
        { "*:8080:localhost:80", "0.0.0.0", 8080, "localhost", 80, XFALSE, NULL },
        { "[::1]:8080:localhost:80", "::1", 8080, "localhost", 80, XFALSE, NULL },
        { "192.168.1.2:65535:255.255.255.255:65535", "192.168.1.2", 65535, "255.255.255.255", 65535, XFALSE, NULL },
        { "/tmp/db.sock:5432", "/tmp/db.sock", 0, "localhost", 5432, XTRUE, NULL },
        { "/tmp/db.sock:10.1.1.1:5432", "/tmp/db.sock", 0, "10.1.1.1", 5432, XTRUE, NULL },
        { "./run/db.sock:[::1]:5432", "./run/db.sock", 0, "::1", 5432, XTRUE, NULL },
        { "", NULL, 0, NULL, 0, XFALSE, "expected <port>" },
        { "db.internal", NULL, 0, NULL, 0, XFALSE, "expected <port>" },
        { "1:2:3:4:5", NULL, 0, NULL, 0, XFALSE, "expected <port>" },
        { "0:[::1:22", NULL, 0, NULL, 0, XFALSE, "expected <port>" },
        { "0:[::1]x:22", NULL, 0, NULL, 0, XFALSE, "expected <port>" },
        { "[5432]", NULL, 0, NULL, 0, XFALSE, "expected <port>" },
        { "0:db.internal:5432", NULL, 0, NULL, 0, XFALSE, "not a name" },
        { "0:01.2.3.4:22", NULL, 0, NULL, 0, XFALSE, "not a name" },
        { "0:1.2.3.256:22", NULL, 0, NULL, 0, XFALSE, "not a name" },
        { "0:1.2.3:22", NULL, 0, NULL, 0, XFALSE, "not a name" },
        { "0:1.2.3.4.5:22", NULL, 0, NULL, 0, XFALSE, "not a name" },
        { "0:1.2.3.4444:22", NULL, 0, NULL, 0, XFALSE, "not a name" },
        { "0::22", NULL, 0, NULL, 0, XFALSE, "a host is empty" },
        { "0:[db]:22", NULL, 0, NULL, 0, XFALSE, "brackets hold an IPv6 address" },
        { "[db]:0:localhost:22", NULL, 0, NULL, 0, XFALSE, "brackets hold an IPv6 address" },
        { "host.example:0:localhost:22", NULL, 0, NULL, 0, XFALSE, "dg listens on localhost, on *" },
        { "0:localhost:0", NULL, 0, NULL, 0, XFALSE, "a port is a number from 1 to 65535" },
        { "0:localhost:65536", NULL, 0, NULL, 0, XFALSE, "a port is a number from 1 to 65535" },
        { "0:localhost:[22]", NULL, 0, NULL, 0, XFALSE, "a port is a number from 1 to 65535" },
        { "0:localhost:2x", NULL, 0, NULL, 0, XFALSE, "a port is a number from 1 to 65535" },
        { "70000:22", NULL, 0, NULL, 0, XFALSE, "a local port is a number from 0 to 65535" },
        { "123456:22", NULL, 0, NULL, 0, XFALSE, "a local port is a number from 0 to 65535" },
        { ":22", NULL, 0, NULL, 0, XFALSE, "a local port is a number from 0 to 65535" },
        { "/tmp/a.sock", NULL, 0, NULL, 0, XFALSE, "its path has no colon" },
        { "/tmp/a:b:c:22", NULL, 0, NULL, 0, XFALSE, "its path has no colon" },
        { "/tmp/a.sock:db.internal:22", NULL, 0, NULL, 0, XFALSE, "not a name" },
        { "/tmp/a.sock:0", NULL, 0, NULL, 0, XFALSE, "a port is a number from 1 to 65535" }
    };

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++)
    {
        const spec_case_t *pCase = &cases[i];
        directgate_forward_spec_t spec;
        char sError[XSTR_MIN];
        char sWhat[XSTR_MID];
        snprintf(sWhat, sizeof(sWhat), "the spec \"%s\"", pCase->pArg);

        XSTATUS nStatus = DirectGate_Forward_ParseSpec(pCase->pArg, &spec, sError, sizeof(sError));
        if (pCase->pListen == NULL)
        {
            if (nStatus != XSTDERR || strstr(sError, pCase->pError) == NULL) fprintf(stderr, "%s: %s\n", sWhat, sError);
            CHECK(nStatus == XSTDERR && strstr(sError, pCase->pError) != NULL, "a spec is refused, and why is said");
            continue;
        }

        if (nStatus != XSTDOK) fprintf(stderr, "%s: %s\n", sWhat, sError);
        CHECK(nStatus == XSTDOK && !sError[0], "a spec is taken");
        CHECK(!strcmp(spec.sListen, pCase->pListen) && spec.nListenPort == pCase->nListenPort &&
            !strcmp(spec.sHost, pCase->pHost) && spec.nPort == pCase->nPort && spec.bUnix == pCase->bUnix,
            "and read as ssh reads it");
    }

    /* A part longer than a local socket's path holds, and the arguments a caller must give */
    char sLong[160];
    memset(sLong, 'a', sizeof(sLong) - 1);
    sLong[0] = '/';
    sLong[sizeof(sLong) - 1] = '\0';

    directgate_forward_spec_t spec;
    char sError[XSTR_MIN];
    CHECK(DirectGate_Forward_ParseSpec(sLong, &spec, sError, sizeof(sError)) == XSTDERR && strstr(sError, "too long") != NULL,
        "a part too long is refused");
    CHECK(DirectGate_Forward_ParseSpec(NULL, &spec, sError, sizeof(sError)) == XSTDERR && strstr(sError, "expected") != NULL,
        "no spec at all is refused");
    CHECK(DirectGate_Forward_ParseSpec("22", NULL, sError, sizeof(sError)) == XSTDINV &&
          DirectGate_Forward_ParseSpec("22", &spec, NULL, 1) == XSTDINV &&
          DirectGate_Forward_ParseSpec("22", &spec, sError, 0) == XSTDINV, "a spec needs somewhere to go");

    /* What dg says it reaches */
    char sTarget[64];
    CHECK(DirectGate_Forward_ParseSpec("0:[fd00::1]:22", &spec, sError, sizeof(sError)) == XSTDOK, "an IPv6 target");
    DirectGate_Forward_FormatTarget(&spec, sTarget, sizeof(sTarget));
    CHECK(!strcmp(sTarget, "[fd00::1]:22"), "an IPv6 target is said in brackets");
    CHECK(DirectGate_Forward_ParseSpec("5432", &spec, sError, sizeof(sError)) == XSTDOK, "a port");
    DirectGate_Forward_FormatTarget(&spec, sTarget, sizeof(sTarget));
    CHECK(!strcmp(sTarget, "localhost:5432"), "and localhost as it is");
    DirectGate_Forward_FormatTarget(NULL, sTarget, sizeof(sTarget));
    return 0;
}

/* Listeners that cannot listen: dg fails before anything goes to the device, and says which and why */
static int check_listen_failures(void)
{
    uint16_t nTaken = 0;
    int nTakenFd = listen_on(&nTaken);
    CHECK(nTakenFd >= 0, "a port another program listens on");

    char sSpec[64], sSaid[128];
    snprintf(sSpec, sizeof(sSpec), "%u:22", (unsigned)nTaken);
    const char *taken[] = { "0:22", sSpec };
    CHECK(fwd_begin(taken, 2, XFALSE) == XSTDERR && g_rem.bDone && DirectGate_Remote_ExitCode(&g_rem) == 255,
        "a port in use fails the forward");
    snprintf(sSaid, sizeof(sSaid), "dg: forward: cannot listen on 127.0.0.1:%u: the address is in use\n", (unsigned)nTaken);
    CHECK(has(&g_err, sSaid), "and says where, and that the address is in use");
    CHECK(g_host.nChecks == 0 && g_host.inbox.nUsed == 0, "nothing went to the device");
    fwd_end();
    close(nTakenFd);

    const char *noAddress[] = { "192.0.2.1:0:localhost:22" };
    CHECK(fwd_begin(noAddress, 1, XFALSE) == XSTDERR && has(&g_err, "this machine has no such address"),
        "an address this machine does not have is said to be one");
    fwd_end();

    /* A local socket dg would make over something already there - a file of the user's - is refused, the file left */
    int nFree = lowest_free_fd();
    char sPath[128], sArg[160];
    snprintf(sPath, sizeof(sPath), "%s/taken", g_sDir);
    FILE *pFile = fopen(sPath, "w");
    CHECK(pFile != NULL && fputs("keep me\n", pFile) >= 0 && fclose(pFile) == 0, "a file of the user's");
    snprintf(sArg, sizeof(sArg), "%s:22", sPath);
    const char *there[] = { sArg };
    CHECK(fwd_begin(there, 1, XFALSE) == XSTDERR && has(&g_err, "something is there already; dg makes the socket itself"),
        "a path where something is fails");
    fwd_end();

    struct stat st;
    CHECK(stat(sPath, &st) == 0 && S_ISREG(st.st_mode) && st.st_size == 8, "and what is there is left as it was");
    unlink(sPath);

    snprintf(sArg, sizeof(sArg), "%s/no/such/dir.sock:22", g_sDir);
    const char *noDir[] = { sArg };
    CHECK(fwd_begin(noDir, 1, XFALSE) == XSTDERR && has(&g_err, "dg: forward: cannot listen on ") && has(&g_err, "dir.sock: "),
        "a path that cannot be made fails, with the system's word for it");
    fwd_end();

    snprintf(sArg, sizeof(sArg), "%s/:22", g_sDir);
    const char *slash[] = { sArg };
    CHECK(fwd_begin(slash, 1, XFALSE) == XSTDERR && has(&g_err, "something is there already"),
        "a path that ends in a slash names its directory, which is there already");
    fwd_end();

    /* A directory dg may look in but not make anything in; root makes it anywhere */
    snprintf(sPath, sizeof(sPath), "%s/ro", g_sDir);
    snprintf(sArg, sizeof(sArg), "%s/ro/x.sock:22", g_sDir);
    const char *readOnly[] = { sArg };
    CHECK(mkdir(sPath, 0500) == 0, "a directory that cannot be written");
    if (geteuid() != 0)
    {
        CHECK(fwd_begin(readOnly, 1, XFALSE) == XSTDERR && has(&g_err, "ro/x.sock: permission denied"),
            "a socket that cannot be made there fails");
        fwd_end();
    }

    rmdir(sPath);
    CHECK(lowest_free_fd() == nFree, "a local socket that failed leaves no descriptor open");
    return 0;
}

/* The whole way: checks, the lines on stdout, connections both ways over TCP and a local socket, the transport
   backing up, Ctrl-C, and the socket file gone at the end */
static int check_forwarding(int nTarget, uint16_t nTargetPort)
{
    char sTcp[64], sAny[64], sUnixSpec[160], sPath[128];
    snprintf(sTcp, sizeof(sTcp), "0:localhost:%u", (unsigned)nTargetPort);
    snprintf(sAny, sizeof(sAny), "*:0:127.0.0.1:%u", (unsigned)nTargetPort);
    snprintf(sPath, sizeof(sPath), "%s/fwd.sock", g_sDir);
    snprintf(sUnixSpec, sizeof(sUnixSpec), "%s:%u", sPath, (unsigned)nTargetPort);
    const char *specs[] = { sTcp, sUnixSpec, sAny };

    CHECK(fwd_begin(specs, 3, XTRUE) == XSTDOK, "three listeners bind");
    g_host.nAllowed = nTargetPort;

    struct stat st;
    CHECK(lstat(sPath, &st) == 0 && S_ISSOCK(st.st_mode) && (st.st_mode & 0777) == 0600,
        "the local socket is made private to the user");

    /* Ready before the route is decided: nothing is checked until it is */
    device_says("ready", 0, 0, NULL, NULL, 0);
    turn();
    CHECK(!g_rem.bDone && g_host.nChecks == 0, "the device's ready is kept until dg starts");
    DirectGate_Remote_Start(&g_rem);
    RUN_UNTIL(lines_of(&g_out) == 3 || g_rem.bDone);
    CHECK(g_host.nChecks == 3 && !g_rem.bDone, "every target is checked, and all pass");

    uint16_t nPort = said_port(0), nAnyPort = said_port(2);
    char sLine[160];
    snprintf(sLine, sizeof(sLine), "127.0.0.1:%u -> localhost:%u\n", (unsigned)nPort, (unsigned)nTargetPort);
    CHECK(nPort && has(&g_out, sLine), "stdout says where dg listens, the port the system chose, and the target");
    snprintf(sLine, sizeof(sLine), "%s -> localhost:%u\n", sPath, (unsigned)nTargetPort);
    CHECK(has(&g_out, sLine), "the local socket is said by its path");
    snprintf(sLine, sizeof(sLine), "0.0.0.0:%u -> 127.0.0.1:%u\n", (unsigned)nAnyPort, (unsigned)nTargetPort);
    CHECK(nAnyPort && has(&g_out, sLine), "and every address is said as it is");
    CHECK(count_of(&g_err, "takes connections from other machines too") == 1 && has(&g_err, "dg: forward: 0.0.0.0:"),
        "a listener open to other machines is said to be, and only that one");
    CHECK(has(&g_err, "no direct connection to the device; the data goes through the relay"), "the relay is said");

    /* Over TCP: bytes both ways, each end of file passed on, the other direction going on after one */
    int nApp = app_tcp(nPort);
    CHECK(nApp >= 0, "an application connects");
    int nConn = target_accept(nTarget);
    CHECK(nConn >= 0, "the device connects to the target");
    CHECK(send(nApp, "ping", 4, MSG_NOSIGNAL) == 4 && expect(nConn, "ping", XFALSE), "the application's bytes arrive");
    CHECK(send(nConn, "pong", 4, MSG_NOSIGNAL) == 4 && expect(nApp, "pong", XFALSE), "and the answer comes back");

    /* The transport holds as much as stops reading: nothing more is taken from the application until it drains
       below the low water - what pauses reading and what resumes it are two levels, not one */
    g_nQueued = DIRECTGATE_FORWARD_TX_HIGH_WATER;
    turn();
    CHECK(DirectGate_Remote_IsSending(&g_rem) && DirectGate_Forward_IsBlocked(&g_rem), "a full transport holds the streams");
    CHECK(send(nApp, "held", 4, MSG_NOSIGNAL) == 4, "the application writes meanwhile");
    for (int i = 0; i < 20; i++) turn();
    CHECK(nothing_waiting(nConn), "and nothing of it goes while the transport is full");
    g_nQueued = DIRECTGATE_FORWARD_TX_LOW_WATER;
    turn();
    CHECK(DirectGate_Forward_IsBlocked(&g_rem), "draining to the low water is not enough");
    g_nQueued = DIRECTGATE_FORWARD_TX_LOW_WATER - 1;
    turn();
    CHECK(!DirectGate_Forward_IsBlocked(&g_rem) && expect(nConn, "held", XFALSE), "below it, reading resumes");
    g_nQueued = 0;

    CHECK(shutdown(nApp, SHUT_WR) == 0 && expect(nConn, "", XTRUE), "the application's end of file reaches the target");
    CHECK(send(nConn, "late", 4, MSG_NOSIGNAL) == 4 && expect(nApp, "late", XFALSE), "the other way goes on");
    close(nConn);
    CHECK(expect(nApp, "", XTRUE), "and the target's end of file reaches the application");
    close(nApp);
    RUN_UNTIL(g_host.tunnel.nCount == 0);
    CHECK(g_host.tunnel.nCount == 0 && g_host.nViolations == 0, "the stream ended in order on both sides");

    /* Over the local socket */
    nApp = app_unix(sPath);
    CHECK(nApp >= 0, "an application connects to the local socket");
    nConn = target_accept(nTarget);
    CHECK(nConn >= 0, "the device connects to the target for it");
    CHECK(send(nApp, "local", 5, MSG_NOSIGNAL) == 5 && expect(nConn, "local", XFALSE), "its bytes arrive");
    CHECK(send(nConn, "reply", 5, MSG_NOSIGNAL) == 5 && expect(nApp, "reply", XFALSE), "and the answer comes back");
    close(nConn);
    CHECK(expect(nApp, "", XTRUE), "the target's end reaches it");
    close(nApp);

    /* Messages that are not the forward's, and those after the device's first ready, change nothing */
    device_says("ready", 0, 0, NULL, NULL, 0);
    device_says("rewind", 0, 0, NULL, NULL, 0);
    xjson_obj_t *pManager = DirectGate_Proto_NewHeader("manager", SESSION_ID);
    XJSON_AddString(pManager, "action", "list");
    queue_packet(&g_toDg, pManager, NULL, 0);
    XJSON_FreeObject(pManager);
    for (int i = 0; i < 3; i++) turn();
    CHECK(!g_rem.bDone && g_host.nChecks == 3,
        "another ready - the targets not checked again - an unknown action and a manager message are passed over");

    /* Ctrl-C: the end it was meant to have */
    CHECK(DirectGate_Remote_Interrupt(&g_rem, XFALSE) == XAPI_DISCONNECT && g_rem.bDone &&
          DirectGate_Remote_ExitCode(&g_rem) == 0, "Ctrl-C ends forwarding with 0");
    device_says("rewind", 0, 0, NULL, NULL, 0);
    deliver_to_dg();
    CHECK(DirectGate_Remote_ExitCode(&g_rem) == 0, "and nothing the device says afterwards changes that");
    fwd_stop_loop();
    CHECK(DirectGate_Remote_ExitCode(&g_rem) == 0, "nor its listeners going with the loop");

    fwd_end();
    CHECK(lstat(sPath, &st) != 0 && errno == ENOENT, "the socket file dg made is gone at the end");
    return 0;
}

/* --- dg's log ------------------------------------------------------------------------------------------------- */

static xbyte_buffer_t g_log;                /* What dg logged, each line as the log has it */
static uint32_t g_nLogFlags;                /* The levels it logged them at */

static int capture_log(const char *pLog, size_t nLength, xlog_flag_t eFlag, void *pCtx)
{
    (void)pCtx;
    g_nLogFlags |= (uint32_t)eFlag;
    XByteBuffer_Add(&g_log, (const uint8_t*)pLog, nLength);
    return 0; /* Nothing of it on the test's own screen */
}

/* The log on, as -v sets it, into g_log alone */
static void log_on(uint16_t nFlags)
{
    xlog_defaults();
    xlog_setfl(nFlags);
    xlog_screen(XTRUE);
    xlog_stderr(XTRUE);
    XLog_CallbackSet(capture_log, NULL);
    XByteBuffer_Init(&g_log, XSTDNON, XFALSE);
    g_nLogFlags = 0;
}

static void log_off(void)
{
    XLog_CallbackSet(NULL, NULL);
    XLog_Destroy();
    XByteBuffer_Clear(&g_log);
}

static size_t read_all(int nFd, char *pText, size_t nSize)
{
    ssize_t nRead = read(nFd, pText, nSize - 1);
    pText[nRead > 0 ? nRead : 0] = '\0';
    return nRead > 0 ? (size_t)nRead : 0;
}

/* From -v 2, stderr is dg's log and dg's own words are lines of it; elsewhere, and below that, they go as they are */
static int check_log_words(void)
{
    int pipeFds[2];
    CHECK(pipe(pipeFds) == 0, "a pipe to stand in for a stream that is not the terminal");

    directgate_remote_req_t req;
    memset(&req, 0, sizeof(req));
    req.eOp = DIRECTGATE_REMOTE_FORWARD;

    directgate_remote_t rem;
    DirectGate_Remote_Init(&rem, &req, dg_send, NULL);

    log_on(XLOG_DEFAULT | XLOG_NOTE);
    CHECK(DirectGate_Remote_LogsOnScreen(), "-v 2 puts dg's log on the screen");
    DirectGate_Remote_Say(&rem, XTRUE, "dg: one\n\ndg: two", 16);
    CHECK(count_of(&g_log, "\n") == 2 && has(&g_log, "dg: one\n") && has(&g_log, "dg: two\n"),
        "each line of dg's words is a line of the log, an empty one none, the last one without its line end too");
    CHECK(g_nLogFlags == XLOG_NOTE, "a note of it, tagged as the steps around it are");

    /* An operation's words go under its name there, as the log's own lines go under theirs */
    static const char *ops[][2] = {
        { "forward", "Forward" },
        { "exec", "Exec" },
        { "cp", "Copy" },
        { "mv", "Move" },
        { "rm", "Remove" },
        { "mkdir", "Mkdir" },
        { "ls", "List" },
        { "session", "Session" }
    };

    for (size_t i = 0; i < sizeof(ops) / sizeof(ops[0]); i++)
    {
        char sWords[32], sLine[64];
        snprintf(sWords, sizeof(sWords), "dg: %s:", ops[i][0]);
        snprintf(sLine, sizeof(sLine), "%s: the device refused it\n", ops[i][1]);

        DirectGate_Remote_Tell(&rem, "dg: %s: %s\n", ops[i][0], "the device refused it");
        CHECK(has(&g_log, sLine) && !has(&g_log, sWords), "an operation's words are a line of the log under its name");
    }

    /* Words that name no operation, or nothing after it, stay as they are */
    DirectGate_Remote_Tell(&rem, "dg: remote: %s\n", "unknown");
    DirectGate_Remote_Tell(&rem, "dg: exec: \n");
    CHECK(count_of(&g_log, "\n") == 12 && has(&g_log, "dg: remote: unknown\n") && has(&g_log, "dg: exec: \n"),
        "and the rest of dg's words keep their own");

    /* stdout here is not the terminal the log is on: a program may read it */
    char sText[64];
    rem.nOutFd = pipeFds[1];
    CHECK(!DirectGate_Remote_LogTakes(&rem, XFALSE) && DirectGate_Remote_LogTakes(&rem, XTRUE),
        "the log takes dg's stderr, not a stdout that is not its terminal");
    DirectGate_Remote_Say(&rem, XFALSE, "127.0.0.1:1 -> localhost:2\n", 27);
    CHECK(read_all(pipeFds[0], sText, sizeof(sText)) == 27 && !strcmp(sText, "127.0.0.1:1 -> localhost:2\n") &&
        count_of(&g_log, "\n") == 12, "what goes elsewhere than stderr and the terminal goes as it is");
    rem.nOutFd = 1;

    xbyte_buffer_t capture;
    XByteBuffer_Init(&capture, XSTDNON, XFALSE);
    rem.pErrCapture = &capture;
    rem.nCaptureMax = 1024;
    DirectGate_Remote_Tell(&rem, "dg: forward: %s\n", "captured");
    CHECK(capture.nUsed == 22 && count_of(&g_log, "\n") == 12, "and so does what a session captures");
    rem.pErrCapture = NULL;
    XByteBuffer_Clear(&capture);

    rem.nErrFd = pipeFds[1];
    DirectGate_Remote_Tell(&rem, "dg: forward: %s\n", "elsewhere");
    CHECK(read_all(pipeFds[0], sText, sizeof(sText)) == 23 && !strcmp(sText, "dg: forward: elsewhere\n") &&
        count_of(&g_log, "\n") == 12, "and what goes to a stream that is not dg's stderr, in its own words");
    log_off();

    log_on(XLOG_DEFAULT);
    CHECK(!DirectGate_Remote_LogsOnScreen(), "-v 1 is what dg shows anyway: errors and warnings, its words as they are");
    DirectGate_Remote_Tell(&rem, "dg: forward: %s\n", "plain");
    CHECK(read_all(pipeFds[0], sText, sizeof(sText)) == 19 && !strcmp(sText, "dg: forward: plain\n") && !g_log.nUsed,
        "so they go to stderr as they are");
    log_off();

    DirectGate_Remote_Clear(&rem);
    close(pipeFds[0]);
    close(pipeFds[1]);
    return 0;
}

/* Each connection is logged with who made it - an address and port, in brackets for IPv6, or a local socket - and
   once the device made its own, with how long that took */
static int check_log_connections(int nTarget, uint16_t nTargetPort)
{
    char sTcp[64], sTcp6[64], sUnixSpec[160], sPath[128];
    snprintf(sTcp, sizeof(sTcp), "0:localhost:%u", (unsigned)nTargetPort);
    snprintf(sTcp6, sizeof(sTcp6), "[::1]:0:localhost:%u", (unsigned)nTargetPort);
    snprintf(sPath, sizeof(sPath), "%s/log.sock", g_sDir);
    snprintf(sUnixSpec, sizeof(sUnixSpec), "%s:%u", sPath, (unsigned)nTargetPort);
    const char *specs[] = { sTcp, sTcp6, sUnixSpec };

    log_on(XLOG_DEFAULT | XLOG_NOTE | XLOG_INFO | XLOG_DEBUG);
    CHECK(fwd_begin(specs, 3, XFALSE) == XSTDOK, "three listeners bind, one of them on the IPv6 loopback");
    g_host.nAllowed = nTargetPort;
    fwd_start(XTRUE);
    RUN_UNTIL(lines_of(&g_out) == 3 || g_rem.bDone);
    CHECK(!g_rem.bDone && lines_of(&g_out) == 3, "all three listen");

    /* The IPv6 listener is said in brackets: its port follows them */
    const char *pBracket = g_out.pData != NULL ? strstr((const char*)g_out.pData, "[::1]:") : NULL;
    uint16_t nPort6 = pBracket != NULL ? (uint16_t)atoi(pBracket + 6) : 0;
    CHECK(nPort6 > 0, "the IPv6 listener says its port");

    int nApps[3] = { app_tcp(said_port(0)), app_tcp6(nPort6), app_unix(sPath) };
    for (int i = 0; i < 3; i++)
    {
        CHECK(nApps[i] >= 0, "an application connects to each");
        int nConn = target_accept(nTarget);
        CHECK(nConn >= 0, "and the device connects to the target for it");

        /* Closed only once dg has the device's answer: before it, the stream is reset, not established */
        RUN_UNTIL(count_of(&g_log, "Forwarded connection established: stream(") > i);
        CHECK(count_of(&g_log, "Forwarded connection established: stream(") > i, "the device's answer comes first");
        close(nConn);
        close(nApps[i]);
    }

    RUN_UNTIL(count_of(&g_log, "Forwarded connection closed: stream(") == 3 && g_host.tunnel.nCount == 0);
    CHECK(has(&g_log, "Forwarded connection accepted: stream(1), from(127.0.0.1:") &&
          has(&g_log, "Forwarded connection accepted: stream(3), from([::1]:") &&
          has(&g_log, "Forwarded connection accepted: stream(5), from(local), listener("),
        "each connection is logged with who made it");
    CHECK(count_of(&g_log, "Forwarded connection established: stream(") == 3 &&
          count_of(&g_log, "Forwarded connection closed: stream(") == 3,
        "and with the device's connect, and its end");

    CHECK(DirectGate_Remote_Interrupt(&g_rem, XFALSE) == XAPI_DISCONNECT && DirectGate_Remote_ExitCode(&g_rem) == 0,
        "Ctrl-C ends it");
    fwd_end();
    log_off();
    return 0;
}

/* The device refusing connections: each reason said once, and again only after one opened */
static int check_refusals(int nTarget, uint16_t nTargetPort)
{
    char sSpec[64];
    snprintf(sSpec, sizeof(sSpec), "0:localhost:%u", (unsigned)nTargetPort);
    const char *specs[] = { sSpec, sSpec };
    CHECK(fwd_begin(specs, 2, XFALSE) == XSTDOK, "two listeners bind");
    fwd_start(XTRUE);
    RUN_UNTIL(lines_of(&g_out) == 2 || g_rem.bDone);
    CHECK(lines_of(&g_out) == 2 && !has(&g_err, "relay"), "listening, with no word of the relay on a direct route");
    uint16_t nPort = said_port(0), nOtherPort = said_port(1);

    static const struct {
        const char *pReason;
        const char *pSaid;
    } reasons[] = {
        { "refused", "refused; nothing listens there on the device" },
        { "timeout", "the device's connect timed out" },
        { "unreachable", "unreachable from the device" },
        { "limit", "the device has as many forwarded connections open as it takes" },
        { "invalid", "the device does not take that address" },
        { "denied", "the device's forward allow list does not include it" },
        { "Bad\x1b[2Jthing", "failed" },
        { "", "failed" }
    };

    char sPrefix[96], sSaid[192];
    snprintf(sPrefix, sizeof(sPrefix), "dg: forward: 127.0.0.1:%u -> localhost:%u: ", (unsigned)nPort, (unsigned)nTargetPort);

    for (size_t i = 0; i < sizeof(reasons) / sizeof(reasons[0]); i++)
    {
        g_host.pRefuseOpen = reasons[i].pReason;
        int nApp = app_tcp(nPort);
        CHECK(nApp >= 0, "an application connects");
        CHECK(expect_end(nApp, XTRUE), "a connection the device refuses is reset");
        close(nApp);

        snprintf(sSaid, sizeof(sSaid), "%s%s\n", sPrefix, reasons[i].pSaid);
        CHECK(has(&g_err, sSaid), "and why is said in words");
    }

    CHECK(!has(&g_err, "\x1b"), "nothing the device says reaches the terminal as it is");

    /* The same refusal again is not said again; one connection that opens lets it be said once more */
    g_host.pRefuseOpen = "refused";
    snprintf(sSaid, sizeof(sSaid), "%srefused; nothing listens there on the device\n", sPrefix);
    int nBefore = count_of(&g_err, sSaid);
    for (int i = 0; i < 2; i++)
    {
        int nApp = app_tcp(nPort);
        CHECK(nApp >= 0 && expect_end(nApp, XTRUE), "refused again");
        close(nApp);
    }
    CHECK(count_of(&g_err, sSaid) == nBefore + 1, "a refusal said once, not for every connection");

    g_host.pRefuseOpen = NULL;
    int nApp = app_tcp(nPort);
    int nConn = nApp >= 0 ? target_accept(nTarget) : -1;
    CHECK(nConn >= 0 && send(nApp, "ok", 2, MSG_NOSIGNAL) == 2 && expect(nConn, "ok", XFALSE), "one opens");
    close(nConn);
    close(nApp);

    g_host.pRefuseOpen = "refused";
    nApp = app_tcp(nPort);
    CHECK(nApp >= 0 && expect_end(nApp, XTRUE), "and the next is refused");
    close(nApp);
    CHECK(count_of(&g_err, sSaid) == nBefore + 2, "which is said again");

    /* A refusal is said for the listener the connection came to, which has its own */
    nApp = app_tcp(nOtherPort);
    CHECK(nApp >= 0 && expect_end(nApp, XTRUE), "a connection to the other listener is refused");
    close(nApp);
    snprintf(sSaid, sizeof(sSaid), "dg: forward: 127.0.0.1:%u -> localhost:%u: refused; nothing listens there on the device\n",
        (unsigned)nOtherPort, (unsigned)nTargetPort);
    CHECK(has(&g_err, sSaid), "and said for that listener");

    /* An answer for a connection that ended here already is no answer to anything: passed over */
    uint32_t nEnded = (uint32_t)(g_host.nOpens * 2 - 1);
    device_says("opened", nEnded, 0, "ok", NULL, 65536);
    turn();
    CHECK(!g_rem.bDone && DirectGate_Remote_ExitCode(&g_rem) == 255, "a late answer is passed over, and forwarding goes on");
    CHECK(g_host.nViolations == 0, "dg kept to the protocol");

    fwd_end();
    return 0;
}

/* A forward that runs up to the limit, and one that ends forwarding when it breaks */
static int check_limit(uint16_t nTargetPort)
{
    char sSpec[64];
    snprintf(sSpec, sizeof(sSpec), "0:localhost:%u", (unsigned)nTargetPort);
    const char *specs[] = { sSpec };
    CHECK(fwd_begin(specs, 1, XFALSE) == XSTDOK, "a listener binds");
    fwd_start(XFALSE);
    RUN_UNTIL(lines_of(&g_out) == 1 || g_rem.bDone);
    CHECK(lines_of(&g_out) == 1, "listening, with ready coming after the start");
    uint16_t nPort = said_port(0);

    /* The device takes every open and answers none: each is a stream on its way */
    g_host.bHoldOpens = XTRUE;
    int apps[DIRECTGATE_TUNNEL_STREAMS + 4];
    for (uint32_t i = 0; i < DIRECTGATE_TUNNEL_STREAMS; i++)
    {
        apps[i] = app_tcp(nPort);
        CHECK(apps[i] >= 0, "an application connects");
    }

    RUN_UNTIL(g_host.nOpens == (int)DIRECTGATE_TUNNEL_STREAMS);
    CHECK(g_host.nOpens == (int)DIRECTGATE_TUNNEL_STREAMS, "every one is asked for");

    const char *pLimit = "dg: forward: 64 connections are open; new ones are closed until one ends\n";
    for (int i = 0; i < 2; i++)
    {
        int nApp = app_tcp(nPort);
        CHECK(nApp >= 0 && expect_end(nApp, XFALSE), "past the limit a connection is closed");
        close(nApp);
    }
    CHECK(count_of(&g_err, pLimit) == 1 && g_host.nOpens == (int)DIRECTGATE_TUNNEL_STREAMS,
        "the limit is said once, and nothing more is asked of the device");

    /* One ends: the next is taken, and the limit is said again when it is reached again */
    device_says("opened", 1, 0, "failed", "refused", 0);
    CHECK(expect_end(apps[0], XTRUE), "a stream the device refused is reset");
    close(apps[0]);
    apps[0] = app_tcp(nPort);
    RUN_UNTIL(g_host.nOpens == (int)DIRECTGATE_TUNNEL_STREAMS + 1);
    CHECK(apps[0] >= 0 && g_host.nOpens == (int)DIRECTGATE_TUNNEL_STREAMS + 1, "a free place takes the next connection");
    int nApp = app_tcp(nPort);
    CHECK(nApp >= 0 && expect_end(nApp, XFALSE) && count_of(&g_err, pLimit) == 2, "and the limit is said again");
    close(nApp);

    for (uint32_t i = 0; i < DIRECTGATE_TUNNEL_STREAMS; i++) close(apps[i]);
    fwd_end();
    return 0;
}

/* The device's checks: refused targets are each said, and the last ends the forward before anything listens */
static int check_checks(void)
{
    const char *specs[] = { "0:localhost:1001", "0:localhost:1002", "0:localhost:1003" };
    CHECK(fwd_begin(specs, 3, XFALSE) == XSTDOK, "three listeners bind");
    g_host.bManualChecks = XTRUE;
    fwd_start(XTRUE);
    turn();
    CHECK(g_host.nChecks == 3, "each target is checked");

    device_says("checked", 0, 2, "failed", "invalid", 0);
    device_says("checked", 0, 1, "ok", NULL, 0);
    turn();
    CHECK(!g_rem.bDone && g_out.nUsed == 0, "nothing listens before every check is answered");
    device_says("checked", 0, 3, "failed", NULL, 0);
    turn();
    CHECK(g_rem.bDone && DirectGate_Remote_ExitCode(&g_rem) == 255 && g_out.nUsed == 0, "a refused target fails the forward");
    CHECK(has(&g_err, "dg: forward: localhost:1002: the device does not take that address\n") &&
          has(&g_err, "dg: forward: localhost:1003: failed\n") && !has(&g_err, "localhost:1001"),
        "each refused target is said, with why, and the allowed one is not");
    fwd_end();
    return 0;
}

typedef enum break_kind_ {
    BREAK_REF_ZERO = 0,
    BREAK_REF_BEYOND,
    BREAK_REF_TWICE,
    BREAK_BEFORE_READY,
    BREAK_BEFORE_START,
    BREAK_BEFORE_LISTENING,
    BREAK_DATA_BEFORE_LISTENING,
    BREAK_BAD_NUMBER,
    BREAK_NO_CONNECTION,
    BREAK_EVEN_ANSWER,
    BREAK_OPENED_TWICE,
    BREAK_TUNNEL
} break_kind_t;

/* A device that breaks the protocol ends the forward, saying how; each way of breaking it on a forward of its own */
static int check_breaks(int nTarget, uint16_t nTargetPort)
{
    static const struct {
        break_kind_t eKind;
        const char *pSaid;
    } breaks[] = {
        { BREAK_REF_ZERO, "an answer to no check" },
        { BREAK_REF_BEYOND, "an answer to no check" },
        { BREAK_REF_TWICE, "an answer to no check" },
        { BREAK_BEFORE_READY, "a message before it was ready" },
        { BREAK_BEFORE_START, "a message before it was ready" },
        { BREAK_BEFORE_LISTENING, "a connection before its check" },
        { BREAK_DATA_BEFORE_LISTENING, "a connection before its check" },
        { BREAK_BAD_NUMBER, "a malformed number" },
        { BREAK_NO_CONNECTION, "an answer for no connection" },
        { BREAK_EVEN_ANSWER, "an answer for no connection" },
        { BREAK_OPENED_TWICE, "a connection opened twice" },
        { BREAK_TUNNEL, "the device broke the forwarding protocol: " }
    };

    char sSpec[64];
    snprintf(sSpec, sizeof(sSpec), "0:localhost:%u", (unsigned)nTargetPort);
    const char *specs[] = { sSpec, "0:localhost:22" };

    for (size_t i = 0; i < sizeof(breaks) / sizeof(breaks[0]); i++)
    {
        break_kind_t eKind = breaks[i].eKind;
        int nApp = -1;
        CHECK(fwd_begin(specs, 2, XFALSE) == XSTDOK, "listeners bind");
        g_host.bManualChecks = XTRUE;

        if (eKind == BREAK_BEFORE_READY)
        {
            DirectGate_Remote_Start(&g_rem);
            device_says("checked", 0, 1, "ok", NULL, 0);
        }
        else if (eKind == BREAK_BEFORE_START)
        {
            /* Ready, and an answer to a check dg has not sent: it has not started */
            device_says("ready", 0, 0, NULL, NULL, 0);
            device_says("checked", 0, 1, "ok", NULL, 0);
        }
        else
        {
            fwd_start(XTRUE);
            turn();
        }

        if (eKind == BREAK_REF_ZERO) device_says("checked", 0, 0, "ok", NULL, 0);
        if (eKind == BREAK_REF_BEYOND) device_says("checked", 0, 3, "ok", NULL, 0);
        if (eKind == BREAK_REF_TWICE)
        {
            device_says("checked", 0, 1, "ok", NULL, 0);
            device_says("checked", 0, 1, "ok", NULL, 0);
        }
        if (eKind == BREAK_BEFORE_LISTENING) device_says("opened", 1, 0, "ok", NULL, 65536);
        if (eKind == BREAK_DATA_BEFORE_LISTENING) device_data(1, "early");
        if (eKind == BREAK_BAD_NUMBER)
        {
            xjson_obj_t *pHeader = DirectGate_Proto_BuildForward("checked", 0, SESSION_ID);
            XJSON_AddString(pHeader, "ref", "one");
            XJSON_AddString(pHeader, "status", "ok");
            queue_packet(&g_toDg, pHeader, NULL, 0);
            XJSON_FreeObject(pHeader);
        }

        if (eKind >= BREAK_NO_CONNECTION)
        {
            /* Listening, with one connection on its way */
            device_says("checked", 0, 1, "ok", NULL, 0);
            device_says("checked", 0, 2, "ok", NULL, 0);
            RUN_UNTIL(lines_of(&g_out) == 2);
            CHECK(lines_of(&g_out) == 2, "listening");

            g_host.bHoldOpens = XTRUE;
            nApp = app_tcp(said_port(0));
            RUN_UNTIL(g_host.nOpens == 1);
            CHECK(nApp >= 0 && g_host.nOpens == 1, "a connection is asked for");

            if (eKind == BREAK_NO_CONNECTION) device_says("opened", 3, 0, "ok", NULL, 65536);
            if (eKind == BREAK_EVEN_ANSWER) device_says("opened", 2, 0, "ok", NULL, 65536);
            if (eKind == BREAK_OPENED_TWICE)
            {
                device_says("opened", 1, 0, "ok", NULL, 65536);
                device_says("opened", 1, 0, "ok", NULL, 65536);
            }
            if (eKind == BREAK_TUNNEL) device_data(9, "stray");
        }

        turn();
        if (!g_rem.bDone || !has(&g_err, breaks[i].pSaid)) fprintf(stderr, "case %zu: %.*s\n", i, (int)g_err.nUsed, g_err.pData);
        CHECK(g_rem.bDone && DirectGate_Remote_ExitCode(&g_rem) == 255, "a device that breaks the protocol ends the forward");
        CHECK(has(&g_err, "dg: forward: the device broke the forwarding protocol: ") && has(&g_err, breaks[i].pSaid),
            "and how it broke it is said");
        fwd_end();

        /* What dg had open is cut short: the application reads a reset, never an end of file */
        if (nApp >= 0) CHECK(reset_seen(nApp), "a connection open when the forward ended is reset");
        if (nApp >= 0) close(nApp);
    }

    (void)nTarget;
    return 0;
}

/* dg's transport failing, at each place it is used */
static int check_transport(int nTarget, uint16_t nTargetPort)
{
    char sSpec[64];
    snprintf(sSpec, sizeof(sSpec), "0:localhost:%u", (unsigned)nTargetPort);
    const char *specs[] = { sSpec };

    /* The checks cannot go */
    CHECK(fwd_begin(specs, 1, XFALSE) == XSTDOK, "a listener binds");
    device_says("ready", 0, 0, NULL, NULL, 0);
    deliver_to_dg();
    g_bFailSend = XTRUE;
    CHECK(DirectGate_Remote_Start(&g_rem) == XSTDERR && g_rem.bDone && has(&g_err, "dg: forward: cannot send the request\n"),
        "checks that cannot be sent fail the forward");
    fwd_end();

    /* ... nor can a connection's open */
    CHECK(fwd_begin(specs, 1, XFALSE) == XSTDOK, "a listener binds");
    fwd_start(XTRUE);
    RUN_UNTIL(lines_of(&g_out) == 1);
    g_bFailSend = XTRUE;
    int nApp = app_tcp(said_port(0));
    RUN_UNTIL(g_rem.bDone);
    CHECK(nApp >= 0 && g_rem.bDone && has(&g_err, "dg: forward: the connection to the device failed\n"),
        "an open that cannot be sent fails the forward");
    close(nApp);
    fwd_end();

    /* ... nor a stream's bytes, once it is open */
    CHECK(fwd_begin(specs, 1, XFALSE) == XSTDOK, "a listener binds");
    fwd_start(XTRUE);
    RUN_UNTIL(lines_of(&g_out) == 1);
    nApp = app_tcp(said_port(0));
    int nConn = target_accept(nTarget);
    CHECK(nApp >= 0 && nConn >= 0 && send(nApp, "a", 1, MSG_NOSIGNAL) == 1 && expect(nConn, "a", XFALSE), "a stream is open");
    g_bFailSend = XTRUE;
    CHECK(send(nApp, "b", 1, MSG_NOSIGNAL) == 1, "the application writes");
    RUN_UNTIL(g_rem.bDone);
    CHECK(g_rem.bDone && has(&g_err, "dg: forward: the connection to the device failed\n") &&
          !has(&g_err, "broke the forwarding protocol"), "bytes that cannot be sent fail the forward, as the transport's fault");
    close(nApp);
    close(nConn);
    fwd_end();

    /* The session under it closes, with a stream open: what dg holds is torn down without a word to the device, and
       the application reads a reset */
    CHECK(fwd_begin(specs, 1, XFALSE) == XSTDOK, "a listener binds");
    fwd_start(XTRUE);
    RUN_UNTIL(lines_of(&g_out) == 1);
    nApp = app_tcp(said_port(0));
    nConn = target_accept(nTarget);
    CHECK(nApp >= 0 && nConn >= 0 && send(nApp, "c", 1, MSG_NOSIGNAL) == 1 && expect(nConn, "c", XFALSE), "a stream is open");
    DirectGate_Remote_HandleClosed(&g_rem);
    CHECK(g_rem.bDone && DirectGate_Remote_ExitCode(&g_rem) == 255 &&
        has(&g_err, "dg: forward: the session with the device closed\n"), "a session that closes under the forward fails it");
    deliver_to_host();
    fwd_stop_loop();
    CHECK(g_host.inbox.nUsed == 0, "nothing more goes to the device as the streams are torn down");
    CHECK(reset_seen(nApp), "and the application reads a reset");
    close(nApp);
    close(nConn);
    fwd_end();

    /* The listener's endpoint goes */
    CHECK(fwd_begin(specs, 1, XFALSE) == XSTDOK, "a listener binds");
    fwd_start(XTRUE);
    RUN_UNTIL(lines_of(&g_out) == 1);
    CHECK(g_pListener != NULL, "the listener is on the loop");
    char sSaid[96];
    snprintf(sSaid, sizeof(sSaid), "dg: forward: the listener on 127.0.0.1:%u failed\n", (unsigned)said_port(0));
    XAPI_Disconnect(g_pListener);
    CHECK(g_rem.bDone && has(&g_err, sSaid), "a listener the loop lost fails the forward, and says which");
    fwd_end();
    return 0;
}

/* The mode is asked for only of an agent that offers it */
static int check_mode(void)
{
    const char *specs[] = { "0:22" };
    CHECK(fwd_begin(specs, 1, XFALSE) == XSTDOK, "a listener binds");
    CHECK(DirectGate_Remote_OpenMode(&g_rem, SESSION_ID, XTRUE, XTRUE, XFALSE) == XSTDERR && g_rem.bDone &&
          DirectGate_Remote_ExitCode(&g_rem) == 255, "an agent that cannot forward fails the forward");
    CHECK(has(&g_err, "dg: forward: the agent on this device cannot forward ports; update it to a newer version\n"),
        "and says to update it");
    deliver_to_host();
    CHECK(g_host.nCmds == 0, "nothing was asked of it");
    fwd_end();

    CHECK(fwd_begin(specs, 1, XFALSE) == XSTDOK, "a listener binds");
    CHECK(DirectGate_Remote_OpenMode(&g_rem, SESSION_ID, XFALSE, XFALSE, XTRUE) == XSTDOK && !g_rem.bDone,
        "an agent that forwards is asked to");
    deliver_to_host();
    CHECK(g_host.nCmds == 1 && !strcmp(g_host.sMode, "forward"), "for forward mode");
    fwd_end();

    /* An operation that is not a forward has no use for its messages */
    directgate_remote_req_t req;
    memset(&req, 0, sizeof(req));
    req.eOp = DIRECTGATE_REMOTE_EXEC;
    directgate_remote_t exec;
    DirectGate_Remote_Init(&exec, &req, dg_send, NULL);

    xbyte_buffer_t packet;
    XByteBuffer_Init(&packet, XSTDNON, XFALSE);
    xjson_obj_t *pHeader = DirectGate_Proto_BuildForward("ready", 0, SESSION_ID);
    directgate_pkg_t pkg;
    CHECK(pHeader != NULL && DirectGate_Proto_Build(&packet, pHeader, NULL, 0, XFALSE) &&
          DirectGate_Package_Parse(&pkg, packet.pData, packet.nUsed), "a forward message");
    CHECK(DirectGate_Remote_HandleMessage(&exec, &pkg) == XAPI_CONTINUE && !exec.bDone, "is passed over by a command");
    DirectGate_Package_Clear(&pkg);
    XJSON_FreeObject(pHeader);
    XByteBuffer_Clear(&packet);
    DirectGate_Remote_Clear(&exec);

    CHECK(DirectGate_Forward_HandleMessage(NULL, NULL) == XAPI_DISCONNECT &&
        DirectGate_Forward_Interrupt(NULL) == XAPI_DISCONNECT && DirectGate_Forward_Start(NULL) == XSTDINV &&
        DirectGate_Forward_Prepare(NULL) == XSTDINV && !DirectGate_Forward_IsBlocked(NULL) &&
        !DirectGate_Forward_Owns(NULL, NULL), "nothing to forward, nothing done");
    DirectGate_Forward_Pump(NULL, 0);
    DirectGate_Forward_Clear(NULL);
    return 0;
}

/* A socket file another program put in dg's place is not dg's to remove */
static int check_socket_file(void)
{
    char sPath[128], sArg[160];
    snprintf(sPath, sizeof(sPath), "%s/replaced.sock", g_sDir);
    snprintf(sArg, sizeof(sArg), "%s:22", sPath);
    const char *specs[] = { sArg };
    CHECK(fwd_begin(specs, 1, XFALSE) == XSTDOK, "a local socket binds");

    CHECK(unlink(sPath) == 0, "something removes dg's socket file");
    FILE *pFile = fopen(sPath, "w");
    CHECK(pFile != NULL && fclose(pFile) == 0, "and puts a file of its own there");
    fwd_end();

    struct stat st;
    CHECK(stat(sPath, &st) == 0 && S_ISREG(st.st_mode), "which dg leaves alone at the end");
    unlink(sPath);

    /* ... and a socket of another program's, which is a socket all the same */
    CHECK(fwd_begin(specs, 1, XFALSE) == XSTDOK, "a local socket binds again");
    CHECK(unlink(sPath) == 0, "something removes dg's socket file");
    int nOther = other_unix(sPath);
    CHECK(nOther >= 0, "and binds a socket of its own there");
    fwd_end();

    CHECK(lstat(sPath, &st) == 0 && S_ISSOCK(st.st_mode), "which dg leaves alone at the end too");
    close(nOther);
    unlink(sPath);
    return 0;
}

/* dg's socket file is looked at and removed in the directory it was made in, whatever its path leads to by then */
static int check_socket_dir(void)
{
    char sDir[96], sMoved[96], sOther[96], sPath[128], sArg[160];
    snprintf(sDir, sizeof(sDir), "%s/sub", g_sDir);
    snprintf(sMoved, sizeof(sMoved), "%s/sub.moved", g_sDir);
    snprintf(sOther, sizeof(sOther), "%s/other", g_sDir);
    CHECK(mkdir(sDir, 0700) == 0 && mkdir(sOther, 0700) == 0, "directories for local sockets");

    xbool_t held[FD_SCAN], bCloseOnExec = XFALSE;
    for (int nFd = 0; nFd < FD_SCAN; nFd++) held[nFd] = is_dir_fd(nFd);
    int nFree = lowest_free_fd();

    snprintf(sArg, sizeof(sArg), "%s/s.sock:22", sDir);
    const char *specs[] = { sArg };
    CHECK(fwd_begin(specs, 1, XFALSE) == XSTDOK, "a local socket binds");
    CHECK(new_dir_fds(held, &bCloseOnExec) == 1 && bCloseOnExec,
        "dg holds its directory open, and a program started meanwhile does not get it");

    /* The directory moves, and its old path leads through a link to another one, with a socket of the same name */
    CHECK(rename(sDir, sMoved) == 0 && symlink("other", sDir) == 0, "the socket's directory is moved and its path linked");
    snprintf(sPath, sizeof(sPath), "%s/s.sock", sOther);
    int nOther = other_unix(sPath);
    CHECK(nOther >= 0, "another program's socket where the path leads now");
    fwd_end();

    struct stat st;
    CHECK(lstat(sPath, &st) == 0 && S_ISSOCK(st.st_mode), "dg leaves the socket its path leads to now");
    snprintf(sPath, sizeof(sPath), "%s/s.sock", sMoved);
    CHECK(lstat(sPath, &st) != 0 && errno == ENOENT, "and removes its own, in the directory it made it in");
    CHECK(lowest_free_fd() == nFree, "which it holds no more");

    close(nOther);
    snprintf(sPath, sizeof(sPath), "%s/s.sock", sOther);
    unlink(sPath);
    unlink(sDir);
    rmdir(sMoved);
    rmdir(sOther);

    /* A bare name is in the working directory */
    char sCwd[4096];
    CHECK(getcwd(sCwd, sizeof(sCwd)) != NULL && chdir(g_sDir) == 0, "dg runs in the sockets' directory");
    const char *bare[] = { "bare\\name.sock:22" };
    CHECK(fwd_begin(bare, 1, XFALSE) == XSTDOK, "a local socket by a bare name binds");
    CHECK(lstat("bare\\name.sock", &st) == 0 && S_ISSOCK(st.st_mode), "in the working directory");
    fwd_end();
    CHECK(lstat("bare\\name.sock", &st) != 0 && errno == ENOENT, "and is removed there at the end");
    CHECK(chdir(sCwd) == 0, "dg goes back where it ran");

#ifdef __linux__
    /* A directory the user may write and search, but not read, is held open all the same */
    snprintf(sDir, sizeof(sDir), "%s/wx", g_sDir);
    snprintf(sPath, sizeof(sPath), "%s/s.sock", sDir);
    snprintf(sArg, sizeof(sArg), "%s:22", sPath);
    CHECK(mkdir(sDir, 0300) == 0, "a directory that cannot be read");
    CHECK(fwd_begin(specs, 1, XFALSE) == XSTDOK && lstat(sPath, &st) == 0 && S_ISSOCK(st.st_mode),
        "a local socket binds in it");
    fwd_end();
    CHECK(lstat(sPath, &st) != 0 && errno == ENOENT, "and is removed from it at the end");
    rmdir(sDir);
#endif

    return 0;
}

#ifdef FWD_SMOKE_CLOCK
/* The device's answers have a deadline; a listener out of descriptors rests, then takes the connection */
static int check_clock(uint16_t nTargetPort)
{
    const char *specs[] = { "0:22" };
    CHECK(fwd_begin(specs, 1, XFALSE) == XSTDOK, "a listener binds");
    DirectGate_Remote_Start(&g_rem);
    turn();
    g_nSkewMs = DIRECTGATE_FORWARD_READY_MS - 1000U;
    turn();
    CHECK(!g_rem.bDone, "a device not ready yet has its time");
    g_nSkewMs = DIRECTGATE_FORWARD_READY_MS;
    turn();
    CHECK(g_rem.bDone && has(&g_err, "dg: forward: the device did not get ready\n"), "and fails the forward past it");
    g_nSkewMs = 0;
    fwd_end();

    CHECK(fwd_begin(specs, 1, XFALSE) == XSTDOK, "a listener binds");
    g_host.bManualChecks = XTRUE;
    fwd_start(XTRUE);
    turn();
    g_nSkewMs = DIRECTGATE_FORWARD_READY_MS;
    turn();
    CHECK(g_rem.bDone && has(&g_err, "dg: forward: the device did not answer the checks\n"), "so do checks never answered");
    g_nSkewMs = 0;
    fwd_end();

    /* No descriptor for the connection: it waits in the backlog while the listener rests, then is taken */
    char sSpec[64];
    snprintf(sSpec, sizeof(sSpec), "0:localhost:%u", (unsigned)nTargetPort);
    const char *one[] = { sSpec };
    CHECK(fwd_begin(one, 1, XFALSE) == XSTDOK, "a listener binds");
    g_host.bHoldOpens = XTRUE;
    fwd_start(XTRUE);
    RUN_UNTIL(lines_of(&g_out) == 1);
    int nApp = app_tcp(said_port(0));
    CHECK(nApp >= 0, "an application connects");

    struct rlimit saved, low;
    int nProbe = dup(0);
    CHECK(nProbe >= 0 && getrlimit(RLIMIT_NOFILE, &saved) == 0, "the descriptor limit");
    close(nProbe);
    low = saved;
    low.rlim_cur = (rlim_t)nProbe;
    CHECK(setrlimit(RLIMIT_NOFILE, &low) == 0, "no descriptor left");

    for (int i = 0; i < 5; i++) turn();
    CHECK(setrlimit(RLIMIT_NOFILE, &saved) == 0, "the limit back");
    CHECK(g_host.nOpens == 0 && !g_rem.bDone, "a connection dg cannot take waits, and the forward goes on");

    for (int i = 0; i < 5; i++) turn();
    CHECK(g_host.nOpens == 0, "while the listener rests");

    /* Rested, it takes connections again: the one that waited, and the next. Valgrind refuses a descriptor past the
       limit only after the kernel gave it, and so loses the one that waited: the next is what is waited for. */
    g_nSkewMs = DIRECTGATE_FORWARD_ACCEPT_REST_MS;
    int nNext = app_tcp(said_port(0));
    CHECK(nNext >= 0, "another application connects");
    RUN_UNTIL(g_host.nOpens >= 1);
    CHECK(g_host.nOpens >= 1 && !g_rem.bDone, "then the listener takes connections again");
    g_nSkewMs = 0;
    close(nNext);
    close(nApp);
    fwd_end();
    return 0;
}
#endif

/* The session under the forward is lost and a new one comes: the connections it carried are reset, the listeners
   stay and take nothing meanwhile, and the new session's checks let them take connections again - said once each */
static int check_restart(int nTarget, uint16_t nTargetPort)
{
    char sSpec[64];
    snprintf(sSpec, sizeof(sSpec), "0:localhost:%u", (unsigned)nTargetPort);
    const char *specs[] = { sSpec };

    CHECK(!DirectGate_Forward_IsListening(NULL) && !DirectGate_Forward_IsIdle(NULL), "no forward listens or idles");
    DirectGate_Forward_Reset(NULL);

    CHECK(fwd_begin(specs, 1, XFALSE) == XSTDOK, "the restarted forward's listener binds");
    g_host.nAllowed = nTargetPort;
    CHECK(!DirectGate_Forward_IsListening(&g_rem), "a forward that never listened is not one to start over");

    fwd_start(XTRUE);
    RUN_UNTIL(lines_of(&g_out) == 1 || g_rem.bDone);
    uint16_t nPort = said_port(0);
    CHECK(nPort && DirectGate_Forward_IsListening(&g_rem) && DirectGate_Forward_IsIdle(&g_rem),
        "listening, with nothing open through it");

    int nApp = app_tcp(nPort);
    CHECK(nApp >= 0, "an application connects");
    int nConn = target_accept(nTarget);
    CHECK(nConn >= 0 && send(nApp, "one", 3, MSG_NOSIGNAL) == 3 && expect(nConn, "one", XFALSE),
        "and its bytes reach the target");
    CHECK(!DirectGate_Forward_IsIdle(&g_rem), "an open connection is something in flight");

    /* The session goes, and with it the device's side - its tunnel and whatever was on the way from either end. On
       dg's side the connection is reset, and that is said once */
    int nChecks = g_host.nChecks;
    DirectGate_Tunnel_Clear(&g_host.tunnel);
    XByteBuffer_Clear(&g_toDg);
    XByteBuffer_Clear(&g_host.inbox);
    DirectGate_Forward_Reset(&g_rem);
    CHECK(expect_end(nApp, XTRUE), "the application's connection is reset");
    close(nApp);
    close(nConn);
    CHECK(has(&g_err, "dg: forward: the connection to the device was lost; open connections were reset, "
        "new connections wait for the reconnect\n"), "dg says the connection was lost, and what became of the open ones");
    CHECK(DirectGate_Forward_IsListening(&g_rem) && DirectGate_Forward_IsIdle(&g_rem) && !g_rem.bDone,
        "the forward goes on, listening, with nothing open");

    DirectGate_Forward_Reset(&g_rem);
    CHECK(count_of(&g_err, "was lost") == 1, "a session lost again before the next was up is not said again");

    /* Meanwhile a connection waits in the backlog: nothing takes it */
    int nWaiting = app_tcp(nPort);
    CHECK(nWaiting >= 0, "an application connects meanwhile");
    for (int i = 0; i < 20; i++) turn();
    CHECK(DirectGate_Forward_IsIdle(&g_rem) && g_host.tunnel.nCount == 0 && nothing_waiting(nWaiting),
        "and is not taken while there is no session");

    /* The new session: the device's tunnel is a new one, its checks pass, the listener takes what waited */
    DirectGate_Tunnel_Clear(&g_host.tunnel);
    DirectGate_Tunnel_Init(&g_host.tunnel);
    g_host.tunnel.pApi = &g_api;
    g_host.tunnel.pEndpointData = &g_host;
    g_host.tunnel.pCtx = &g_host;
    g_host.tunnel.nSessionId = SESSION_ID;
    g_host.tunnel.sendFn = host_send;
    g_host.tunnel.connectFn = host_connected;

    fwd_start(XTRUE);
    RUN_UNTIL(has(&g_err, "reconnected to the device") || g_rem.bDone);
    CHECK(g_host.nChecks == nChecks + 1 && has(&g_err, "dg: forward: reconnected to the device\n"),
        "the new session checks the target again, and dg says it is back");
    CHECK(lines_of(&g_out) == 1, "where dg listens is not said again: it is where it was");

    nConn = target_accept(nTarget);
    CHECK(nConn >= 0, "the connection that waited reaches the target now");
    CHECK(send(nWaiting, "two", 3, MSG_NOSIGNAL) == 3 && expect(nConn, "two", XFALSE) &&
        send(nConn, "back", 4, MSG_NOSIGNAL) == 4 && expect(nWaiting, "back", XFALSE), "and carries bytes both ways");
    close(nWaiting);
    close(nConn);

    CHECK(DirectGate_Remote_Interrupt(&g_rem, XFALSE) == XAPI_DISCONNECT && DirectGate_Remote_ExitCode(&g_rem) == 0,
        "Ctrl-C ends it with 0, as any forward");
    CHECK(!DirectGate_Forward_IsListening(&g_rem), "and one that ended is not started over");
    fwd_end();
    return 0;
}

int main(void)
{
    signal(SIGPIPE, SIG_IGN);

    xstrncpy(g_sDir, sizeof(g_sDir), "/tmp/dg_fwd_smoke.XXXXXX");
    CHECK(mkdtemp(g_sDir) != NULL, "a directory for local sockets");

    uint16_t nTargetPort = 0;
    int nTarget = listen_on(&nTargetPort);
    CHECK(nTarget >= 0, "a target on the device");

    int nFailed = check_specs() || check_listen_failures() || check_forwarding(nTarget, nTargetPort) ||
        check_refusals(nTarget, nTargetPort) || check_limit(nTargetPort) || check_checks() ||
        check_breaks(nTarget, nTargetPort) || check_transport(nTarget, nTargetPort) || check_mode() || check_socket_file() ||
        check_socket_dir() || check_log_words() || check_log_connections(nTarget, nTargetPort) ||
        check_restart(nTarget, nTargetPort);
#ifdef FWD_SMOKE_CLOCK
    if (!nFailed) nFailed = check_clock(nTargetPort);
#endif

    close(nTarget);
    rmdir(g_sDir);
    if (nFailed) return 1;

    puts("client_forward_smoke: OK");
    return 0;
}
