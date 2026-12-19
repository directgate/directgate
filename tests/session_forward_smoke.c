/*
 * Port forwarding ("forward" sessions) across the dispatch layer.
 *
 * A client asks for forward mode; the agent answers "ready", judges targets against the operator's list, connects
 * to the ones it allows and carries their bytes as streams. Every message here goes through
 * DirectGate_TestHandleTransportMessage sealed with the client half of the E2E context, and every answer is read
 * back off the relay socket's send buffer and opened with it: the assertions are about what crossed the wire. The
 * targets are real loopback listeners, the streams real sockets behind the agent's real event loop.
 */

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>

#include "src/agent/directgate.h"
#include "webrtc_teardown.h"

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif

#define CHECK(cond, msg) \
    do { \
        if (!(cond)) { \
            fprintf(stderr, "session_forward_smoke: %s (line %d)\n", msg, __LINE__); \
            return 1; \
        } \
    } while (0)

/* Generous: what is waited for takes milliseconds natively, and seconds under valgrind on a slow runner */
#define WAIT_MS         30000U
#define STREAMS_SEEN    160U

/* DIRECTGATE_EVENT_LOOP_WAIT_MS: what the agent's loop sleeps when nothing asks for a sooner pass */
#define LOOP_WAIT_MS    100U

/* A relay limit so low that one chunk puts the session's bucket in debt for well over a minute */
#define PACED_RATE      160U
#define PACED_BURST     2000U

int DirectGate_ServiceCallback(xapi_ctx_t *pCtx, xapi_session_t *pApiSession);

/* Not in api.h: creates the event loop without registering anything on it. */
xevents_t* XAPI_GetOrCreateEvents(xapi_t *pApi);

typedef struct {
    directgate_cfg_t cfg;
    directgate_conn_t conn;
    xapi_session_t api;
    directgate_e2e_t peer;
} fixture_t;

/* What came back for one stream */
typedef struct {
    xbool_t bOpened;
    char sStatus[16];
    char sReason[32];
    uint32_t nWindow;
    uint64_t nGranted;
    xbyte_buffer_t data;
    xbool_t bEof;
    xbool_t bClosed;
    char sClose[40];
} stream_reply_t;

/* What came back for the sessions, gathered across however many frames the agent queued */
typedef struct {
    xbool_t bForwardCap;                    /* auth/result offers "forward" */
    xbool_t bExecCap;
    xbool_t bReady;
    uint32_t nReadyStreams;
    xbool_t bClosed;                        /* status: closed */
    xbool_t bPlainForward;                  /* a forward message in the clear */
    int nForward;                           /* forward messages, all told */
    char sError[256];
    char sChecked[8][2][32];                /* By ref: status, reason */
    stream_reply_t streams[STREAMS_SEEN];   /* By stream id, (id - 1) / 2 */
} replies_t;

static int g_nUnreadable;

static void replies_init(replies_t *pReplies)
{
    memset(pReplies, 0, sizeof(*pReplies));
    for (size_t i = 0; i < STREAMS_SEEN; i++) XByteBuffer_Init(&pReplies->streams[i].data, XSTDNON, XFALSE);
}

static void replies_clear(replies_t *pReplies)
{
    for (size_t i = 0; i < STREAMS_SEEN; i++) XByteBuffer_Clear(&pReplies->streams[i].data);
    replies_init(pReplies);
}

static stream_reply_t* stream_of(replies_t *pReplies, uint32_t nStream)
{
    if (!(nStream & 1U) || (nStream - 1) / 2 >= STREAMS_SEEN) return NULL;
    return &pReplies->streams[(nStream - 1) / 2];
}

static void copy_str(char *pDst, size_t nSize, xjson_obj_t *pRoot, const char *pName)
{
    const char *pValue = XJSON_GetString(XJSON_GetObject(pRoot, pName));
    xstrncpy(pDst, nSize, pValue != NULL ? pValue : "");
}

static void note_package(replies_t *pReplies, directgate_pkg_t *pPkg)
{
    xjson_obj_t *pRoot = pPkg->jsonHeader.pRootObj;
    const char *pType = pPkg->header.pType;

    if (xstrcmp(pType, "status"))
    {
        if (xstrcmp(XJSON_GetString(XJSON_GetObject(pRoot, "status")), "closed")) pReplies->bClosed = XTRUE;
        return;
    }

    if (xstrcmp(pType, "error"))
    {
        copy_str(pReplies->sError, sizeof(pReplies->sError), pRoot, "reason");
        return;
    }

    if (xstrcmp(pType, "auth"))
    {
        pReplies->bForwardCap = XJSON_GetBool(XJSON_GetObject(pRoot, "forward"));
        pReplies->bExecCap = XJSON_GetBool(XJSON_GetObject(pRoot, "exec"));
        return;
    }

    if (!xstrcmp(pType, "forward")) return;
    const directgate_pkg_forward_t *pFwd = (const directgate_pkg_forward_t*)pPkg->pPackage;
    pReplies->nForward++;

    if (xstrcmp(pFwd->pAction, "ready"))
    {
        pReplies->bReady = XTRUE;
        pReplies->nReadyStreams = pFwd->nStreams;
        return;
    }

    if (xstrcmp(pFwd->pAction, "checked"))
    {
        if (pFwd->nRef < 8)
        {
            copy_str(pReplies->sChecked[pFwd->nRef][0], sizeof(pReplies->sChecked[0][0]), pRoot, "status");
            copy_str(pReplies->sChecked[pFwd->nRef][1], sizeof(pReplies->sChecked[0][1]), pRoot, "reason");
        }

        return;
    }

    stream_reply_t *pStream = stream_of(pReplies, pFwd->nStream);
    if (pStream == NULL) return;

    if (xstrcmp(pFwd->pAction, "opened"))
    {
        pStream->bOpened = XTRUE;
        pStream->nWindow = pFwd->nWindow;
        copy_str(pStream->sStatus, sizeof(pStream->sStatus), pRoot, "status");
        copy_str(pStream->sReason, sizeof(pStream->sReason), pRoot, "reason");
    }
    else if (xstrcmp(pFwd->pAction, "data") && pFwd->data.nPayloadLength)
        XByteBuffer_Add(&pStream->data, pFwd->data.pPayload, pFwd->data.nPayloadLength);
    else if (xstrcmp(pFwd->pAction, "window")) pStream->nGranted += pFwd->nBytes;
    else if (xstrcmp(pFwd->pAction, "eof")) pStream->bEof = XTRUE;
    else if (xstrcmp(pFwd->pAction, "close"))
    {
        pStream->bClosed = XTRUE;
        copy_str(pStream->sClose, sizeof(pStream->sClose), pRoot, "reason");
    }
}

/* Parses every frame the agent queued on the relay socket, opening the encrypted ones, and empties the queue */
static void collect_down_to(fixture_t *pFix, replies_t *pReplies, size_t nKeep)
{
    size_t nOffset = 0;
    xbyte_buffer_t *pTx = &pFix->api.txBuffer;

    while (nOffset < pTx->nUsed && pTx->nUsed - nOffset > nKeep)
    {
        xws_frame_t frame;
        if (XWebFrame_ParseData(&frame, pTx->pData + nOffset, pTx->nUsed - nOffset) != XWS_FRAME_COMPLETE)
        {
            XWebFrame_Clear(&frame);
            g_nUnreadable++;
            break;
        }

        size_t nFrame = XWebFrame_GetFrameLength(&frame);
        xbyte_buffer_t outer, inner;
        XByteBuffer_Init(&outer, XSTDNON, XFALSE);
        XByteBuffer_Init(&inner, XSTDNON, XFALSE);
        XByteBuffer_Add(&outer, XWebFrame_GetPayload(&frame), XWebFrame_GetPayloadLength(&frame));
        XWebFrame_Clear(&frame);

        directgate_pkg_t pkg;
        if (DirectGate_Package_Parse(&pkg, outer.pData, outer.nUsed))
        {
            if (pkg.header.eType == DIRECTGATE_PKG_ENCRYPTED)
            {
                directgate_pkg_t innerPkg;
                if (DirectGate_Proto_DecryptPackage(&inner, &pkg, &pFix->peer) &&
                    DirectGate_Package_Parse(&innerPkg, inner.pData, inner.nUsed))
                {
                    note_package(pReplies, &innerPkg);
                    DirectGate_Package_Clear(&innerPkg);
                }
                else g_nUnreadable++;
            }
            else
            {
                if (pkg.header.eType == DIRECTGATE_PKG_FORWARD) pReplies->bPlainForward = XTRUE;
                note_package(pReplies, &pkg);
            }

            DirectGate_Package_Clear(&pkg);
        }
        else g_nUnreadable++;

        XByteBuffer_Clear(&outer);
        XByteBuffer_Clear(&inner);
        if (!nFrame) break;
        nOffset += nFrame;
    }

    /* What was asked to be left stays queued, as the relay socket would hold what it had not sent yet */
    if (nKeep && nOffset < pTx->nUsed)
    {
        XByteBuffer_Advance(pTx, nOffset);
        return;
    }

    XByteBuffer_Clear(pTx);
    XByteBuffer_Init(pTx, XSTDNON, XFALSE);
}

static void collect(fixture_t *pFix, replies_t *pReplies)
{
    collect_down_to(pFix, pReplies, 0);
}

static int deliver(fixture_t *pFix, xjson_obj_t *pHeader, xbool_t bSeal, const uint8_t *pPayload, size_t nPayload)
{
    xbyte_buffer_t packet;
    XByteBuffer_Init(&packet, XSTDNON, XFALSE);
    if (pHeader == NULL) return XSTDERR;

    uint32_t nSessionId = XJSON_GetU32(XJSON_GetObject(pHeader, "sessionId"));
    if (bSeal) DirectGate_Proto_AddCC(pHeader, &pFix->peer, 0);

    int nStatus = XSTDERR;
    if (DirectGate_Proto_Build(&packet, pHeader, pPayload, nPayload, XFALSE) &&
        (!bSeal || DirectGate_Proto_EncryptPackage(&packet, &pFix->peer, nSessionId)))
        nStatus = DirectGate_TestHandleTransportMessage(&pFix->api, packet.pData, packet.nUsed);

    XJSON_FreeObject(pHeader);
    XByteBuffer_Clear(&packet);
    return nStatus;
}

static int seal_session(fixture_t *pFix, directgate_session_t *pSession)
{
    uint8_t sKey[32], sAgentNonce[DIRECTGATE_SRP_NONCE_SIZE], sClientNonce[DIRECTGATE_SRP_NONCE_SIZE];
    for (size_t i = 0; i < sizeof(sKey); i++) sKey[i] = (uint8_t)(i + 17);
    for (size_t i = 0; i < sizeof(sAgentNonce); i++) sAgentNonce[i] = (uint8_t)(0x31 + i);
    for (size_t i = 0; i < sizeof(sClientNonce); i++) sClientNonce[i] = (uint8_t)(0x71 + i);

    DirectGate_E2E_Init(&pFix->peer);
    return DirectGate_E2E_DeriveFromSRP(&pSession->e2e, sKey, sizeof(sKey), sAgentNonce, sClientNonce,
               DIRECTGATE_SRP_NONCE_SIZE, "dev-forward", XTRUE) &&
           DirectGate_E2E_DeriveFromSRP(&pFix->peer, sKey, sizeof(sKey), sAgentNonce, sClientNonce,
               DIRECTGATE_SRP_NONCE_SIZE, "dev-forward", XFALSE);
}

/* An authenticated, sealed session that has asked for forward mode */
static directgate_session_t* forward_session(fixture_t *pFix, uint32_t nSessionId, uint8_t nKeyScope)
{
    directgate_session_t *pSession = DirectGate_SessionMgr_Create(&pFix->conn.mgr, nSessionId);
    if (pSession == NULL) return NULL;

    pSession->pWsSession = &pFix->api;
    pSession->bAuthenticated = XTRUE;
    pSession->nKeyScope = nKeyScope;
    if (!seal_session(pFix, pSession)) return NULL;

    deliver(pFix, DirectGate_Proto_BuildCmd("start", NULL, NULL, "forward", nSessionId), XTRUE, NULL, 0);
    return DirectGate_SessionMgr_Find(&pFix->conn.mgr, nSessionId);
}

/* ... and that has no data channel coming: its client said so, and the relay carries its streams */
static directgate_session_t* relay_session(fixture_t *pFix, uint32_t nSessionId)
{
    directgate_session_t *pSession = forward_session(pFix, nSessionId, DIRECTGATE_KEY_SCOPE_FULL);
    if (pSession == NULL || pSession->eActiveMode != DIRECTGATE_SESSION_MODE_FORWARD) return NULL;
    if (deliver(pFix, DirectGate_Proto_BuildWebRTC("unavailable", nSessionId), XTRUE, NULL, 0) != XAPI_CONTINUE) return NULL;
    return pSession;
}

static xjson_obj_t* fwd_msg(const char *pAction, uint32_t nStream, uint32_t nSessionId)
{
    return DirectGate_Proto_BuildForward(pAction, nStream, nSessionId);
}

static xjson_obj_t* fwd_check(uint32_t nSessionId, uint32_t nRef, const char *pHost, uint32_t nPort)
{
    xjson_obj_t *pHeader = DirectGate_Proto_BuildForward("check", 0, nSessionId);
    if (pHeader == NULL) return NULL;

    XJSON_AddU32(pHeader, "ref", nRef);
    XJSON_AddString(pHeader, "host", pHost);
    XJSON_AddU32(pHeader, "port", nPort);
    return pHeader;
}

static xjson_obj_t* fwd_open(uint32_t nSessionId, uint32_t nStream, const char *pHost, uint32_t nPort)
{
    xjson_obj_t *pHeader = DirectGate_Proto_BuildForward("open", nStream, nSessionId);
    if (pHeader == NULL) return NULL;

    XJSON_AddString(pHeader, "host", pHost);
    XJSON_AddU32(pHeader, "port", nPort);
    XJSON_AddU32(pHeader, "window", 1024U * 1024U);
    return pHeader;
}

/* Turns the event loop, gathering replies, until the condition holds or the wait runs out */
#define RUN_UNTIL(pFix, pApi, pReplies, cond) \
    do { \
        uint64_t nUntil_ = XTime_GetMonoMs() + WAIT_MS; \
        collect((pFix), (pReplies)); \
        while (!(cond) && XTime_GetMonoMs() < nUntil_) \
        { \
            XAPI_Service((pApi), 10); \
            collect((pFix), (pReplies)); \
        } \
    } while (0)

static void set_nonblock(int nFd)
{
    int nFlags = fcntl(nFd, F_GETFL, 0);
    fcntl(nFd, F_SETFL, nFlags | O_NONBLOCK);
}

/* A loopback listener on a port of the system's choosing, IPv4 or ::1 alone */
static int listen_on(int nFamily, uint16_t *pPort)
{
    int nFd = socket(nFamily, SOCK_STREAM, 0);
    if (nFd < 0) return -1;

    int nOne = 1;
    setsockopt(nFd, SOL_SOCKET, SO_REUSEADDR, &nOne, sizeof(nOne));

    struct sockaddr_storage addr;
    memset(&addr, 0, sizeof(addr));
    socklen_t nLen = 0;

    if (nFamily == AF_INET6)
    {
        struct sockaddr_in6 *pAddr = (struct sockaddr_in6*)&addr;
        setsockopt(nFd, IPPROTO_IPV6, IPV6_V6ONLY, &nOne, sizeof(nOne));
        pAddr->sin6_family = AF_INET6;
        pAddr->sin6_addr = in6addr_loopback;
        nLen = sizeof(*pAddr);
    }
    else
    {
        struct sockaddr_in *pAddr = (struct sockaddr_in*)&addr;
        pAddr->sin_family = AF_INET;
        pAddr->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        nLen = sizeof(*pAddr);
    }

    if (bind(nFd, (struct sockaddr*)&addr, nLen) < 0 || listen(nFd, 128) < 0 ||
        getsockname(nFd, (struct sockaddr*)&addr, &nLen) < 0)
    {
        close(nFd);
        return -1;
    }

    set_nonblock(nFd);
    *pPort = nFamily == AF_INET6 ? ntohs(((struct sockaddr_in6*)&addr)->sin6_port) :
        ntohs(((struct sockaddr_in*)&addr)->sin_port);
    return nFd;
}

static int accept_target(xapi_t *pApi, fixture_t *pFix, replies_t *pReplies, int nListener)
{
    uint64_t nDeadline = XTime_GetMonoMs() + WAIT_MS;

    while (XTime_GetMonoMs() < nDeadline)
    {
        int nFd = accept(nListener, NULL, NULL);
        if (nFd >= 0)
        {
            set_nonblock(nFd);
            return nFd;
        }

        XAPI_Service(pApi, 10);
        collect(pFix, pReplies);
    }

    return -1;
}

/* Reads exactly nLength bytes from a target, turning the loop meanwhile; with bEof, its end of file after them */
static int target_read(xapi_t *pApi, fixture_t *pFix, replies_t *pReplies, int nFd, const char *pExpected, xbool_t bEof)
{
    size_t nLength = strlen(pExpected), nDone = 0;
    char sBuffer[4096];
    uint64_t nDeadline = XTime_GetMonoMs() + WAIT_MS;

    while (XTime_GetMonoMs() < nDeadline)
    {
        ssize_t nRead = recv(nFd, sBuffer, sizeof(sBuffer), 0);
        if (nRead > 0)
        {
            if (nDone + (size_t)nRead > nLength || memcmp(sBuffer, pExpected + nDone, (size_t)nRead)) return -1;
            nDone += (size_t)nRead;
            if (nDone == nLength && !bEof) return 0;
            continue;
        }

        if (nRead == 0) return (bEof && nDone == nLength) ? 0 : -1;
        if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) return -errno;

        XAPI_Service(pApi, 10);
        collect(pFix, pReplies);
    }

    return -1;
}

static int data_is(const xbyte_buffer_t *pBuffer, const char *pExpected)
{
    size_t nLen = strlen(pExpected);
    return pBuffer->nUsed == nLen && (nLen == 0 || memcmp(pBuffer->pData, pExpected, nLen) == 0);
}

static void end_session(fixture_t *pFix, replies_t *pReplies, uint32_t nSessionId)
{
    directgate_session_t *pSession = DirectGate_SessionMgr_Find(&pFix->conn.mgr, nSessionId);
    if (pSession != NULL) DirectGate_SessionMgr_Remove(&pFix->conn.mgr, pSession);
    collect(pFix, pReplies);
    replies_clear(pReplies);
}

#ifdef SESSION_FWD_CLOCK
/* The agent's clock: held where the test needs a minute's edge, and moved on past it once let go */
static uint64_t g_nSkewMs;
static uint64_t g_nHeldMs;
uint64_t __real_XTime_GetMonoMs(void);
uint64_t __wrap_XTime_GetMonoMs(void) { return g_nHeldMs ? g_nHeldMs : __real_XTime_GetMonoMs() + g_nSkewMs; }
#endif

/* What the agent logged while the test listened */
static char g_sLogged[16384];
static size_t g_nLogged;

static int collect_log(const char *pLog, size_t nLength, xlog_flag_t eFlag, void *pCtx)
{
    (void)eFlag;
    (void)pCtx;

    if (g_nLogged + nLength < sizeof(g_sLogged))
    {
        memcpy(g_sLogged + g_nLogged, pLog, nLength);
        g_nLogged += nLength;
        g_sLogged[g_nLogged] = '\0';
    }

    return 0;
}

static int count_of(const char *pText, const char *pNeedle)
{
    int nCount = 0;
    for (const char *p = strstr(pText, pNeedle); p != NULL; p = strstr(p + 1, pNeedle)) nCount++;
    return nCount;
}

/* Feeds a target's bytes to the agent without taking what it queues on the relay, until the tunnel holds back */
static int push_until_held(xapi_t *pApi, directgate_session_t *pSession, int nFd, size_t nBytes)
{
    static uint8_t sChunk[64 * 1024];
    memset(sChunk, 'q', sizeof(sChunk));

    uint64_t nDeadline = XTime_GetMonoMs() + WAIT_MS;
    size_t nSent = 0;

    while (!pSession->forward.tunnel.bBlocked && XTime_GetMonoMs() < nDeadline)
    {
        size_t nWant = nBytes - nSent < sizeof(sChunk) ? nBytes - nSent : sizeof(sChunk);
        ssize_t nDone = nWant ? send(nFd, sChunk, nWant, MSG_NOSIGNAL) : 0;
        if (nDone > 0) nSent += (size_t)nDone;
        XAPI_Service(pApi, 10);
    }

    return pSession->forward.tunnel.bBlocked ? 0 : -1;
}

int main(void)
{
    signal(SIGPIPE, SIG_IGN);

    fixture_t fix;
    memset(&fix, 0, sizeof(fix));
    xstrncpy(fix.cfg.auth.sSaltHex, sizeof(fix.cfg.auth.sSaltHex),
        "0000000000000000000000000000000000000000000000000000000000000000");
    xstrncpy(fix.cfg.auth.sVerifierHex, sizeof(fix.cfg.auth.sVerifierHex), "configured");
    xstrncpy(fix.cfg.sDeviceId, sizeof(fix.cfg.sDeviceId), "dev-forward");
    fix.cfg.nKAInterval = 25;
    DirectGate_FwdPolicy_Init(&fix.cfg.forward);

    fix.conn.pCfg = &fix.cfg;
    DirectGate_SessionMgr_Init(&fix.conn.mgr, &fix.cfg);

    fix.api.pSessionData = &fix.conn;
    fix.api.sock.nFD = XSOCK_INVALID;
    fix.api.eRole = XAPI_CLIENT;
    fix.api.nEvents = XPOLLOUT;
    XByteBuffer_Init(&fix.api.txBuffer, XSTDNON, XFALSE);
    fix.conn.pWsSession = &fix.api;

    xapi_t api;
    XAPI_Init(&api, DirectGate_ServiceCallback, &fix.conn);
    CHECK(XAPI_GetOrCreateEvents(&api) != NULL, "an event loop for the streams");
    fix.api.pApi = &api;

    static replies_t replies;
    replies_init(&replies);

    uint16_t nEchoPort = 0, nClosedPort = 0;
    int nEcho = listen_on(AF_INET, &nEchoPort);
    int nClosed = listen_on(AF_INET, &nClosedPort);
    CHECK(nEcho >= 0 && nClosed >= 0, "loopback listeners");
    close(nClosed);

    /* ---- the capability is offered where the operator allows forwarding, and only there ------------------- */
    {
        directgate_session_t *pSession = DirectGate_SessionMgr_Create(&fix.conn.mgr, 10);
        CHECK(pSession != NULL, "a session to answer authentication on");
        pSession->pWsSession = &fix.api;

        CHECK(DirectGate_Session_SendAuthResp(pSession, "ok", "00", NULL) >= 0, "an auth result is sent");
        collect(&fix, &replies);
        CHECK(replies.bForwardCap && replies.bExecCap, "a successful auth result tells the client the agent forwards ports");
        replies_clear(&replies);

        fix.cfg.forward.bEnabled = XFALSE;
        CHECK(DirectGate_Session_SendAuthResp(pSession, "ok", "00", NULL) >= 0, "an auth result is sent");
        collect(&fix, &replies);
        CHECK(!replies.bForwardCap && replies.bExecCap, "an operator who turned forwarding off is not offered it");
        fix.cfg.forward.bEnabled = XTRUE;
        replies_clear(&replies);

        CHECK(DirectGate_Session_SendAuthResp(pSession, "failed", NULL, "bad proof") >= 0, "a failed auth result is sent");
        collect(&fix, &replies);
        CHECK(!replies.bForwardCap, "a failed auth result offers nothing");
        replies_clear(&replies);

        pSession->bDesktopShare = XTRUE;
        CHECK(DirectGate_Session_SendAuthResp(pSession, "ok", "00", NULL) >= 0, "a share's auth result is sent");
        collect(&fix, &replies);
        CHECK(!replies.bForwardCap, "a temporary desktop share is never offered forwarding");
        pSession->bDesktopShare = XFALSE;
        replies_clear(&replies);

        DirectGate_Session_SetPreLogon(XTRUE);
        CHECK(DirectGate_Session_SendAuthResp(pSession, "ok", "00", NULL) >= 0, "a pre-logon auth result is sent");
        DirectGate_Session_SetPreLogon(XFALSE);
        collect(&fix, &replies);
        CHECK(!replies.bForwardCap, "an agent with nobody logged on offers no forwarding");
        end_session(&fix, &replies, 10);
    }

    /* ---- the gates in front of the mode: the operator's switch, the key's scope, a share, pre-logon ------- */
    {
        fix.cfg.forward.bEnabled = XFALSE;
        directgate_session_t *pSession = forward_session(&fix, 11, DIRECTGATE_KEY_SCOPE_FULL);
        collect(&fix, &replies);
        CHECK(pSession == NULL && replies.bClosed && !replies.bReady, "forwarding turned off ends the session that asks");
        CHECK(!strcmp(replies.sError, "port forwarding is turned off on this device"), "and tells its client why");
        fix.cfg.forward.bEnabled = XTRUE;
        end_session(&fix, &replies, 11);

        pSession = forward_session(&fix, 12, DIRECTGATE_KEY_SCOPE_EXEC | DIRECTGATE_KEY_SCOPE_FILES);
        collect(&fix, &replies);
        CHECK(pSession == NULL && replies.bClosed && !replies.bReady, "a key scoped to other things cannot forward");
        CHECK(!strcmp(replies.sError, "this key may not open that on this device"), "and is told so");
        end_session(&fix, &replies, 12);

        pSession = forward_session(&fix, 13, DIRECTGATE_KEY_SCOPE_FORWARD);
        collect(&fix, &replies);
        CHECK(pSession != NULL && pSession->eActiveMode == DIRECTGATE_SESSION_MODE_FORWARD && replies.bReady,
            "a key scoped to forwarding opens it");
        CHECK(replies.nReadyStreams == DIRECTGATE_TUNNEL_STREAMS && !replies.bPlainForward,
            "ready says how many streams the session may have, sealed");
        end_session(&fix, &replies, 13);

        pSession = forward_session(&fix, 14, DIRECTGATE_KEY_SCOPE_FORWARD);
        CHECK(pSession != NULL, "a forwarding key's session");
        deliver(&fix, DirectGate_Proto_BuildCmd("start", NULL, NULL, "exec", 14), XTRUE, NULL, 0);
        collect(&fix, &replies);
        CHECK(DirectGate_SessionMgr_Find(&fix.conn.mgr, 14) == NULL && replies.bClosed,
            "a forwarding key runs no command");
        end_session(&fix, &replies, 14);

        pSession = DirectGate_SessionMgr_Create(&fix.conn.mgr, 15);
        CHECK(pSession != NULL, "a temporary share's session");
        pSession->pWsSession = &fix.api;
        pSession->bAuthenticated = XTRUE;
        pSession->bDesktopShare = XTRUE;
        CHECK(seal_session(&fix, pSession), "the share gets its E2E keys");
        deliver(&fix, DirectGate_Proto_BuildCmd("start", NULL, NULL, "forward", 15), XTRUE, NULL, 0);
        collect(&fix, &replies);
        CHECK(DirectGate_SessionMgr_Find(&fix.conn.mgr, 15) == NULL && !replies.bReady, "a temporary share cannot forward");
        end_session(&fix, &replies, 15);

        DirectGate_Session_SetPreLogon(XTRUE);
        pSession = forward_session(&fix, 16, DIRECTGATE_KEY_SCOPE_FULL);
        DirectGate_Session_SetPreLogon(XFALSE);
        collect(&fix, &replies);
        CHECK(!replies.bReady && (pSession == NULL || pSession->eActiveMode != DIRECTGATE_SESSION_MODE_FORWARD),
            "nor can a pre-logon agent");
        end_session(&fix, &replies, 16);

        /* A forward message on a session in another mode, and one in the clear */
        pSession = DirectGate_SessionMgr_Create(&fix.conn.mgr, 17);
        CHECK(pSession != NULL, "an exec session");
        pSession->pWsSession = &fix.api;
        pSession->bAuthenticated = XTRUE;
        CHECK(seal_session(&fix, pSession), "the exec session gets its E2E keys");
        deliver(&fix, DirectGate_Proto_BuildCmd("start", NULL, NULL, "exec", 17), XTRUE, NULL, 0);
        deliver(&fix, fwd_open(17, 1, "localhost", nEchoPort), XTRUE, NULL, 0);
        collect(&fix, &replies);
        CHECK(!strcmp(replies.sError, "forward mode is not active"), "a forward message outside forward mode is refused");
        CHECK(pSession->forward.tunnel.nCount == 0 && pSession->forward.nStreams == 0, "and connects nothing");
        end_session(&fix, &replies, 17);

        pSession = relay_session(&fix, 18);
        CHECK(pSession != NULL, "a forward session");
        deliver(&fix, fwd_open(18, 1, "localhost", nEchoPort), XFALSE, NULL, 0);
        collect(&fix, &replies);
        pSession = DirectGate_SessionMgr_Find(&fix.conn.mgr, 18);
        CHECK(pSession == NULL || (pSession->forward.tunnel.nCount == 0 && pSession->forward.nStreams == 0),
            "an open in the clear after authentication connects nothing");
        CHECK(!replies.streams[0].bOpened, "and is never answered");
        end_session(&fix, &replies, 18);
    }

    /* ---- what the list allows, and the streams it lets through --------------------------------------------- */
    {
        directgate_session_t *pSession = relay_session(&fix, 20);
        CHECK(pSession != NULL, "a forward session on the relay");
        collect(&fix, &replies);
        CHECK(replies.bReady, "the session is ready");

        deliver(&fix, fwd_check(20, 1, "localhost", nEchoPort), XTRUE, NULL, 0);
        deliver(&fix, fwd_check(20, 2, "10.1.2.3", 22), XTRUE, NULL, 0);
        deliver(&fix, fwd_check(20, 3, "db.internal", 5432), XTRUE, NULL, 0);
        deliver(&fix, fwd_check(20, 4, "localhost", 0), XTRUE, NULL, 0);
        deliver(&fix, fwd_check(20, 5, "::1", 22), XTRUE, NULL, 0);
        deliver(&fix, fwd_check(20, 6, "127.0.0.2", 80), XTRUE, NULL, 0);
        collect(&fix, &replies);

        CHECK(!strcmp(replies.sChecked[1][0], "ok") && !replies.sChecked[1][1][0], "localhost is on the default list");
        CHECK(!strcmp(replies.sChecked[2][0], "failed") && !strcmp(replies.sChecked[2][1], "denied"),
            "another machine is not");
        CHECK(!strcmp(replies.sChecked[3][0], "failed") && !strcmp(replies.sChecked[3][1], "invalid"),
            "a name is never resolved");
        CHECK(!strcmp(replies.sChecked[4][1], "invalid"), "port 0 is no port");
        CHECK(!strcmp(replies.sChecked[5][0], "ok"), "::1 is localhost too");
        CHECK(!strcmp(replies.sChecked[6][0], "ok"), "so is all of 127.0.0.0/8");
        CHECK(DirectGate_SessionMgr_Find(&fix.conn.mgr, 20) == pSession && !replies.bClosed, "refused checks end nothing");
        CHECK(pSession->eBulkPin == DIRECTGATE_BULK_RELAY, "the session's streams are pinned to the relay");
        replies_clear(&replies);

        /* A stream to a real target: bytes both ways, then an orderly end of each direction */
        deliver(&fix, fwd_open(20, 1, "localhost", nEchoPort), XTRUE, NULL, 0);
        int nTarget = accept_target(&api, &fix, &replies, nEcho);
        CHECK(nTarget >= 0, "the agent connects to the target");
        RUN_UNTIL(&fix, &api, &replies, replies.streams[0].bOpened);
        CHECK(!strcmp(replies.streams[0].sStatus, "ok") && replies.streams[0].nWindow > 0, "the stream opens, with a window");

        deliver(&fix, fwd_msg("data", 1, 20), XTRUE, (const uint8_t*)"hello", 5);
        CHECK(target_read(&api, &fix, &replies, nTarget, "hello", XFALSE) == 0, "the target gets the client's bytes");

        CHECK(send(nTarget, "world", 5, MSG_NOSIGNAL) == 5, "the target answers");
        RUN_UNTIL(&fix, &api, &replies, replies.streams[0].data.nUsed >= 5);
        CHECK(data_is(&replies.streams[0].data, "world"), "the client gets the target's bytes");

        deliver(&fix, fwd_msg("eof", 1, 20), XTRUE, NULL, 0);
        CHECK(target_read(&api, &fix, &replies, nTarget, "", XTRUE) == 0, "the client's end of file reaches the target");
        CHECK(pSession->forward.tunnel.nCount == 1, "the stream lives on for the other direction");

        close(nTarget);
        RUN_UNTIL(&fix, &api, &replies, replies.streams[0].bEof && pSession->forward.tunnel.nCount == 0);
        CHECK(replies.streams[0].bEof && !replies.streams[0].bClosed, "the target's end of file reaches the client");
        CHECK(pSession->forward.tunnel.nCount == 0, "and the agent lets the stream go");

        /* A target that refuses, and one the list does not allow: answered, nothing else ends */
        deliver(&fix, fwd_open(20, 3, "localhost", nClosedPort), XTRUE, NULL, 0);
        RUN_UNTIL(&fix, &api, &replies, replies.streams[1].bOpened);
        CHECK(!strcmp(replies.streams[1].sStatus, "failed") && !strcmp(replies.streams[1].sReason, "refused"),
            "a refused connect is answered refused");

        deliver(&fix, fwd_open(20, 5, "10.1.2.3", 22), XTRUE, NULL, 0);
        collect(&fix, &replies);
        CHECK(!strcmp(replies.streams[2].sStatus, "failed") && !strcmp(replies.streams[2].sReason, "denied"),
            "an open the list does not allow is answered denied, at once");
        CHECK(pSession->forward.nStreams == 2, "and the agent connected to nothing for it");

        deliver(&fix, fwd_open(20, 7, "db.internal", 5432), XTRUE, NULL, 0);
        collect(&fix, &replies);
        CHECK(!strcmp(replies.streams[3].sReason, "invalid"), "a name is answered invalid");

        /* Late messages for a stream that ended are not the client's fault */
        deliver(&fix, fwd_msg("window", 1, 20), XTRUE, NULL, 0);
        deliver(&fix, fwd_msg("close", 3, 20), XTRUE, NULL, 0);
        collect(&fix, &replies);
        CHECK(DirectGate_SessionMgr_Find(&fix.conn.mgr, 20) == pSession && !replies.bClosed && !replies.sError[0],
            "the session goes on");

        /* "localhost" served on ::1 alone: 127.0.0.1 refuses, and the agent tries ::1 */
        uint16_t nV6Port = 0;
        int nV6 = listen_on(AF_INET6, &nV6Port);
        if (nV6 >= 0)
        {
            /* Nothing may answer on 127.0.0.1 at that port for the fallback to be the one that connects */
            int nProbe = socket(AF_INET, SOCK_STREAM, 0);
            struct sockaddr_in v4;
            memset(&v4, 0, sizeof(v4));
            v4.sin_family = AF_INET;
            v4.sin_port = htons(nV6Port);
            v4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            int bTaken = nProbe >= 0 && connect(nProbe, (struct sockaddr*)&v4, sizeof(v4)) == 0;
            if (nProbe >= 0) close(nProbe);

            if (!bTaken)
            {
                deliver(&fix, fwd_open(20, 9, "localhost", nV6Port), XTRUE, NULL, 0);
                int nV6Target = accept_target(&api, &fix, &replies, nV6);
                CHECK(nV6Target >= 0, "the agent connects on ::1");
                RUN_UNTIL(&fix, &api, &replies, replies.streams[4].bOpened);
                CHECK(!strcmp(replies.streams[4].sStatus, "ok"), "the stream opens on ::1");

                deliver(&fix, fwd_msg("data", 9, 20), XTRUE, (const uint8_t*)"six", 3);
                CHECK(target_read(&api, &fix, &replies, nV6Target, "six", XFALSE) == 0, "and carries bytes");
                close(nV6Target);
                deliver(&fix, fwd_msg("close", 9, 20), XTRUE, NULL, 0);
                RUN_UNTIL(&fix, &api, &replies, pSession->forward.tunnel.nCount == 0);
            }
            else fprintf(stderr, "session_forward_smoke: 127.0.0.1:%u is taken, the ::1 fallback is not tested\n", nV6Port);

            close(nV6);
        }
        else fprintf(stderr, "session_forward_smoke: no IPv6 loopback, the ::1 fallback is not tested\n");

        /* 64 streams at once, and the 65th answered "limit" */
        int nTargets[DIRECTGATE_TUNNEL_STREAMS];
        uint32_t nFirst = 11;
        for (uint32_t i = 0; i < DIRECTGATE_TUNNEL_STREAMS; i++)
        {
            deliver(&fix, fwd_open(20, nFirst + i * 2, "localhost", nEchoPort), XTRUE, NULL, 0);
            nTargets[i] = accept_target(&api, &fix, &replies, nEcho);
            CHECK(nTargets[i] >= 0, "the agent connects for each stream");
        }

        RUN_UNTIL(&fix, &api, &replies, replies.streams[(nFirst + 2 * (DIRECTGATE_TUNNEL_STREAMS - 1) - 1) / 2].bOpened);
        for (uint32_t i = 0; i < DIRECTGATE_TUNNEL_STREAMS; i++)
            CHECK(!strcmp(stream_of(&replies, nFirst + i * 2)->sStatus, "ok"), "every stream opens");

        uint32_t nExtra = nFirst + DIRECTGATE_TUNNEL_STREAMS * 2;
        deliver(&fix, fwd_open(20, nExtra, "localhost", nEchoPort), XTRUE, NULL, 0);
        collect(&fix, &replies);
        CHECK(!strcmp(stream_of(&replies, nExtra)->sStatus, "failed") && !strcmp(stream_of(&replies, nExtra)->sReason, "limit"),
            "the 65th is answered limit");
        CHECK(DirectGate_SessionMgr_Find(&fix.conn.mgr, 20) == pSession, "and the session goes on");

        /* The client closes them: each target sees a reset */
        for (uint32_t i = 0; i < DIRECTGATE_TUNNEL_STREAMS; i++)
            deliver(&fix, fwd_msg("close", nFirst + i * 2, 20), XTRUE, NULL, 0);
        RUN_UNTIL(&fix, &api, &replies, pSession->forward.tunnel.nCount == 0);
        CHECK(pSession->forward.tunnel.nCount == 0, "a close ends each stream");

        CHECK(target_read(&api, &fix, &replies, nTargets[0], "", XTRUE) == -ECONNRESET, "as a reset at its target");
        for (uint32_t i = 0; i < DIRECTGATE_TUNNEL_STREAMS; i++) close(nTargets[i]);

        /* A session that ends takes its streams with it: their targets see resets, not ends of file */
        deliver(&fix, fwd_open(20, nExtra + 2, "localhost", nEchoPort), XTRUE, NULL, 0);
        int nLast = accept_target(&api, &fix, &replies, nEcho);
        CHECK(nLast >= 0, "one more stream");
        RUN_UNTIL(&fix, &api, &replies, stream_of(&replies, nExtra + 2)->bOpened);
        CHECK(!strcmp(stream_of(&replies, nExtra + 2)->sStatus, "ok"), "it opens");

        DirectGate_SessionMgr_Remove(&fix.conn.mgr, pSession);
        CHECK(target_read(&api, &fix, &replies, nLast, "", XTRUE) == -ECONNRESET, "the session's end resets its streams");
        close(nLast);
        collect(&fix, &replies);
        CHECK(g_nUnreadable == 0, "every frame the agent sent could be read");
        replies_clear(&replies);
    }

    /* ---- a client that breaks the protocol loses the session --------------------------------------------- */
    {
        /* Before the route is known, nothing of the tunnel may go anywhere: a request then is out of turn */
        directgate_session_t *pSession = forward_session(&fix, 30, DIRECTGATE_KEY_SCOPE_FULL);
        CHECK(pSession != NULL && pSession->eActiveMode == DIRECTGATE_SESSION_MODE_FORWARD, "a forward session");
        deliver(&fix, fwd_check(30, 1, "localhost", 22), XTRUE, NULL, 0);
        collect(&fix, &replies);
        CHECK(DirectGate_SessionMgr_Find(&fix.conn.mgr, 30) == NULL && replies.bClosed, "a request before the route ends it");
        CHECK(!strcmp(replies.sError, "port forwarding protocol violation"), "as a protocol violation");
        end_session(&fix, &replies, 30);

        const struct {
            const char *pAction;
            uint32_t nStream;
            const char *pWhat;
        } cases[] = {
            { "open", 2, "an even stream id" },
            { "open", 0, "stream id 0" },
            { "data", 4, "data for a stream that never was" },
            { "eof", 7, "an end of file for a stream never opened" }
        };

        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++)
        {
            pSession = relay_session(&fix, 31);
            CHECK(pSession != NULL, "a forward session");
            xjson_obj_t *pHeader = xstrcmp(cases[i].pAction, "open") ? fwd_open(31, cases[i].nStream, "localhost", nEchoPort) :
                fwd_msg(cases[i].pAction, cases[i].nStream, 31);
            deliver(&fix, pHeader, XTRUE, (const uint8_t*)"x", xstrcmp(cases[i].pAction, "data") ? 1 : 0);
            collect(&fix, &replies);
            if (DirectGate_SessionMgr_Find(&fix.conn.mgr, 31) != NULL || !replies.bClosed)
                fprintf(stderr, "session_forward_smoke: %s did not end the session\n", cases[i].pWhat);
            CHECK(DirectGate_SessionMgr_Find(&fix.conn.mgr, 31) == NULL && replies.bClosed, "a violation ends the session");
            CHECK(!strcmp(replies.sError, "port forwarding protocol violation"), "and says so");
            end_session(&fix, &replies, 31);
        }

        /* An id that is not above the last one: the last one counts even where it was refused */
        pSession = relay_session(&fix, 32);
        CHECK(pSession != NULL, "a forward session");
        deliver(&fix, fwd_open(32, 5, "10.1.2.3", 22), XTRUE, NULL, 0);
        collect(&fix, &replies);
        CHECK(!strcmp(replies.streams[2].sReason, "denied"), "a refused open");
        deliver(&fix, fwd_msg("data", 5, 32), XTRUE, (const uint8_t*)"x", 1);
        collect(&fix, &replies);
        CHECK(DirectGate_SessionMgr_Find(&fix.conn.mgr, 32) == pSession && !replies.bClosed,
            "what the client sent for it before the answer came is dropped");
        deliver(&fix, fwd_open(32, 3, "localhost", nEchoPort), XTRUE, NULL, 0);
        collect(&fix, &replies);
        CHECK(DirectGate_SessionMgr_Find(&fix.conn.mgr, 32) == NULL && replies.bClosed, "an id out of turn ends the session");
        CHECK(!replies.streams[1].bOpened, "and opens nothing");
        end_session(&fix, &replies, 32);

        /* A number that is not one */
        pSession = relay_session(&fix, 33);
        CHECK(pSession != NULL, "a forward session");
        xjson_obj_t *pBad = DirectGate_Proto_BuildForward("open", 1, 33);
        XJSON_AddString(pBad, "host", "localhost");
        XJSON_AddString(pBad, "port", "22");
        deliver(&fix, pBad, XTRUE, NULL, 0);
        collect(&fix, &replies);
        CHECK(DirectGate_SessionMgr_Find(&fix.conn.mgr, 33) == NULL && replies.bClosed, "a malformed number ends the session");
        CHECK(!strcmp(replies.sError, "port forwarding protocol violation"), "as a violation");
        end_session(&fix, &replies, 33);

        pSession = relay_session(&fix, 34);
        CHECK(pSession != NULL, "a forward session");
        deliver(&fix, fwd_check(34, 1, "localhost", 70000), XTRUE, NULL, 0);
        collect(&fix, &replies);
        CHECK(DirectGate_SessionMgr_Find(&fix.conn.mgr, 34) == NULL && replies.bClosed, "a port past 65535 is malformed");
        end_session(&fix, &replies, 34);

        /* Newer actions are dropped, not fatal */
        pSession = relay_session(&fix, 35);
        CHECK(pSession != NULL, "a forward session");
        deliver(&fix, fwd_msg("rewind", 1, 35), XTRUE, NULL, 0);
        collect(&fix, &replies);
        CHECK(DirectGate_SessionMgr_Find(&fix.conn.mgr, 35) == pSession && !replies.bClosed && !replies.sError[0],
            "an action this agent does not know is ignored");
        end_session(&fix, &replies, 35);

        /* A send that fails under a client's message is the transport failing, not the client: the session ends at
           its next pass, as forwarding that failed - never as a protocol violation the client did not commit */
        pSession = relay_session(&fix, 36);
        CHECK(pSession != NULL, "a forward session");
        deliver(&fix, fwd_open(36, 1, "localhost", nEchoPort), XTRUE, NULL, 0);
        int nTarget = accept_target(&api, &fix, &replies, nEcho);
        CHECK(nTarget >= 0, "the agent connects to the target");
        RUN_UNTIL(&fix, &api, &replies, replies.streams[0].bOpened);
        CHECK(!strcmp(replies.streams[0].sStatus, "ok"), "the stream opens");

        /* The target resets the connection, and the relay link is gone before the agent learns of either */
        struct linger hard = { 1, 0 };
        setsockopt(nTarget, SOL_SOCKET, SO_LINGER, &hard, sizeof(hard));
        close(nTarget);
        pSession->pWsSession = NULL;

        deliver(&fix, fwd_msg("data", 1, 36), XTRUE, (const uint8_t*)"x", 1);
        CHECK(DirectGate_SessionMgr_Find(&fix.conn.mgr, 36) == pSession && pSession->forward.tunnel.bBroken &&
            !strcmp(pSession->forward.tunnel.sError, "the transport failed"), "the failed send breaks the tunnel");

        pSession->pWsSession = &fix.api;
        RUN_UNTIL(&fix, &api, &replies, DirectGate_SessionMgr_Find(&fix.conn.mgr, 36) == NULL);
        CHECK(DirectGate_SessionMgr_Find(&fix.conn.mgr, 36) == NULL && replies.bClosed, "the next pass ends the session");
        CHECK(!strcmp(replies.sError, "port forwarding failed"), "as forwarding that failed");
        end_session(&fix, &replies, 36);
    }

    /* ---- streams pinned to a data channel that goes: the session ends, never moving to the relay ------------ */
    {
        directgate_session_t *pSession = forward_session(&fix, 40, DIRECTGATE_KEY_SCOPE_FULL);
        CHECK(pSession != NULL && pSession->eActiveMode == DIRECTGATE_SESSION_MODE_FORWARD, "a forward session");
        collect(&fix, &replies);
        CHECK(replies.bReady, "ready, on the relay: the route is not chosen yet");
        int nBefore = replies.nForward;

        /* A data channel that fails at once, as one lost midway does */
        pSession->webrtc.bConnected = XTRUE;
        pSession->webrtc.nDataChannelID = 1;
        deliver(&fix, fwd_check(40, 1, "localhost", nEchoPort), XTRUE, NULL, 0);
        RUN_UNTIL(&fix, &api, &replies, DirectGate_SessionMgr_Find(&fix.conn.mgr, 40) == NULL);
        CHECK(DirectGate_SessionMgr_Find(&fix.conn.mgr, 40) == NULL && replies.bClosed,
            "forwarding whose data channel is lost ends with its session");
        CHECK(replies.nForward == nBefore, "and nothing of it is carried on over the relay");
        end_session(&fix, &replies, 40);

        /* The channel goes under a stream's own event - its answer, once the target took the connection - so it is the
           session's next pass that finds it gone, and ends it as a lost channel rather than as forwarding that broke */
        pSession = forward_session(&fix, 41, DIRECTGATE_KEY_SCOPE_FULL);
        CHECK(pSession != NULL && pSession->eActiveMode == DIRECTGATE_SESSION_MODE_FORWARD, "a forward session");
        collect(&fix, &replies);
        nBefore = replies.nForward;

        pSession->webrtc.bConnected = XTRUE;
        pSession->webrtc.nDataChannelID = 1;
        deliver(&fix, fwd_open(41, 1, "localhost", nEchoPort), XTRUE, NULL, 0);
        int nTarget = accept_target(&api, &fix, &replies, nEcho);
        CHECK(nTarget >= 0, "the agent connects to the target over the channel's route");
        RUN_UNTIL(&fix, &api, &replies, DirectGate_SessionMgr_Find(&fix.conn.mgr, 41) == NULL);
        CHECK(DirectGate_SessionMgr_Find(&fix.conn.mgr, 41) == NULL && replies.bClosed,
            "streams whose data channel is lost end with their session");
        CHECK(replies.nForward == nBefore && !replies.sError[0], "as a lost channel: nothing of it goes over the relay");
        close(nTarget);
        end_session(&fix, &replies, 41);
    }

    /* ---- the session's own refusals: nothing it cannot answer, nothing the system will not connect ----------- */
    {
        /* Forwarding needs the event loop the streams live on. A session never comes to be without one - its first
           sealed message puts its WebRTC pipe on it - so the start is called as the mode switch calls it. */
        directgate_session_t *pSession = DirectGate_SessionMgr_Create(&fix.conn.mgr, 42);
        CHECK(pSession != NULL, "a session");
        pSession->pWsSession = &fix.api;
        pSession->bAuthenticated = XTRUE;
        CHECK(seal_session(&fix, pSession), "the session gets its E2E keys");

        fix.api.pApi = NULL;
        DirectGate_Forward_Start(pSession);
        fix.api.pApi = &api;
        collect(&fix, &replies);
        CHECK(DirectGate_SessionMgr_Find(&fix.conn.mgr, 42) == NULL && replies.bClosed && !replies.bReady,
            "a session with no event loop cannot forward");
        CHECK(!strcmp(replies.sError, "no event loop for port forwarding"), "and its client is told why");
        end_session(&fix, &replies, 42);

        /* A refusal that cannot be answered: the session cannot go on without its client learning of it */
        pSession = relay_session(&fix, 43);
        CHECK(pSession != NULL, "a forward session");
        pSession->pWsSession = NULL;
        deliver(&fix, fwd_open(43, 1, "10.1.2.3", 22), XTRUE, NULL, 0);
        CHECK(DirectGate_SessionMgr_Find(&fix.conn.mgr, 43) == NULL, "a refusal whose answer fails ends the session");
        end_session(&fix, &replies, 43);

        /* No descriptor left for the connect: refused at once, on 127.0.0.1 and ::1 both, and the id is spent */
        pSession = relay_session(&fix, 44);
        CHECK(pSession != NULL, "a forward session");
        collect(&fix, &replies);

        struct rlimit saved, low;
        CHECK(getrlimit(RLIMIT_NOFILE, &saved) == 0, "the descriptor limit");
        int nFree = dup(0);
        CHECK(nFree >= 0, "the lowest free descriptor");
        close(nFree);

        low = saved;
        low.rlim_cur = (rlim_t)nFree;
        CHECK(setrlimit(RLIMIT_NOFILE, &low) == 0, "no descriptor is left");
        deliver(&fix, fwd_open(44, 1, "localhost", nEchoPort), XTRUE, NULL, 0);
        CHECK(setrlimit(RLIMIT_NOFILE, &saved) == 0, "the descriptor limit is restored");

        collect(&fix, &replies);
        CHECK(!strcmp(replies.streams[0].sStatus, "failed") && !strcmp(replies.streams[0].sReason, "failed"),
            "a connect the system will not start is answered failed, at once");
        CHECK(pSession->forward.tunnel.nCount == 0 && pSession->forward.nStreams == 0, "and nothing is connected");

        deliver(&fix, fwd_open(44, 1, "localhost", nEchoPort), XTRUE, NULL, 0);
        collect(&fix, &replies);
        CHECK(DirectGate_SessionMgr_Find(&fix.conn.mgr, 44) == NULL && replies.bClosed, "its id is spent like any other");
        end_session(&fix, &replies, 44);

        /* A connect whose answer the relay cannot take: the stream's own event is no place to end the session, so
           its next pass does */
        pSession = relay_session(&fix, 45);
        CHECK(pSession != NULL, "a forward session");
        collect(&fix, &replies);
        deliver(&fix, fwd_open(45, 1, "localhost", nEchoPort), XTRUE, NULL, 0);
        pSession->pWsSession = NULL;
        RUN_UNTIL(&fix, &api, &replies, DirectGate_SessionMgr_Find(&fix.conn.mgr, 45) == NULL);
        CHECK(DirectGate_SessionMgr_Find(&fix.conn.mgr, 45) == NULL, "an answer that cannot be sent ends the session");

        int nStale = accept(nEcho, NULL, NULL);
        CHECK(nStale >= 0, "the target had taken the connection");
        close(nStale);
        end_session(&fix, &replies, 45);
    }

    /* ---- how long the loop may sleep: for good while nothing is held, until the relay's bucket allows while the
       streams keep below its limit, and a short poll while the relay's queue drains ------------------------------- */
    {
        CHECK(DirectGate_Forward_GetWaitMs(NULL, XTime_GetMonoMs()) == DIRECTGATE_TUNNEL_WAIT_NONE, "no session asks for none");
        directgate_session_t *pIdle = DirectGate_SessionMgr_Create(&fix.conn.mgr, 49);
        CHECK(pIdle != NULL, "a session that does not forward");
        CHECK(DirectGate_Forward_GetWaitMs(pIdle, XTime_GetMonoMs()) == DIRECTGATE_TUNNEL_WAIT_NONE,
            "nor does one that does not forward");

        /* The bulk helpers forwards share with commands: nothing to judge holds nothing, and no route pins nothing */
        CHECK(!DirectGate_Session_IsBulkBacklogged(NULL, 0) && !DirectGate_Session_IsBulkPaced(NULL), "no session is held");
        CHECK(pIdle->pWsSession == NULL && !DirectGate_Session_IsBulkBacklogged(pIdle, 0),
            "with neither a relay socket nor a channel nothing waits in a queue");
        CHECK(DirectGate_Session_SendStream(NULL, DIRECTGATE_BULK_CHANNEL, NULL, NULL, 0) == XAPI_DISCONNECT,
            "a stream message without a session is refused");

        xjson_obj_t *pData = fwd_msg("data", 1, 49);
        pIdle->pWsSession = &fix.api;
        CHECK(DirectGate_Session_SendStream(pIdle, DIRECTGATE_BULK_WAIT, pData, NULL, 0) == XAPI_DISCONNECT &&
            pIdle->eBulkPin == DIRECTGATE_BULK_WAIT, "a route not yet known is refused, and pins nothing");
        pIdle->pWsSession = NULL;
        XJSON_FreeObject(pData);

        struct directgate_session_mgr_ *pMgr = pIdle->pMgr;
        pIdle->eBulkPin = DIRECTGATE_BULK_RELAY;
        pIdle->pMgr = NULL;
        CHECK(!DirectGate_Session_IsBulkPaced(pIdle), "a session out of its manager has no relay limit to keep");
        pIdle->pMgr = pMgr;
        pIdle->eBulkPin = DIRECTGATE_BULK_WAIT;
        end_session(&fix, &replies, 49);

        directgate_session_t *pSession = relay_session(&fix, 50);
        CHECK(pSession != NULL, "a forward session on the relay");
        collect(&fix, &replies);
        CHECK(DirectGate_Forward_GetWaitMs(pSession, XTime_GetMonoMs()) == DIRECTGATE_TUNNEL_WAIT_NONE &&
            DirectGate_TestGetServiceWaitMs(&fix.conn) == LOOP_WAIT_MS, "a session with no streams asks for no pass");

        /* Paced: a relay link with a limit comes once the stream is open, so the bucket starts full. One chunk empties
           it - the target's bytes are all there before the agent reads - and the rest waits until it would allow. */
        deliver(&fix, fwd_open(50, 1, "localhost", nEchoPort), XTRUE, NULL, 0);
        int nTarget = accept_target(&api, &fix, &replies, nEcho);
        CHECK(nTarget >= 0, "the agent connects to the target");
        RUN_UNTIL(&fix, &api, &replies, replies.streams[0].bOpened);
        CHECK(!strcmp(replies.streams[0].sStatus, "ok"), "the stream opens");
        DirectGate_SessionMgr_SetRelayLimit(&fix.conn.mgr, PACED_RATE, PACED_BURST);

        static char sPaced[48 * 1024];
        memset(sPaced, 'p', sizeof(sPaced));
        int nFlags = fcntl(nTarget, F_GETFL, 0);
        fcntl(nTarget, F_SETFL, nFlags & ~O_NONBLOCK);
        CHECK(send(nTarget, sPaced, sizeof(sPaced), MSG_NOSIGNAL) == (ssize_t)sizeof(sPaced), "the target sends");
        fcntl(nTarget, F_SETFL, nFlags);
        RUN_UNTIL(&fix, &api, &replies, pSession->forward.tunnel.bBlocked && replies.streams[0].data.nUsed > 0);
        CHECK(pSession->forward.tunnel.bBlocked && pSession->forward.bPaced, "the bucket holds the streams back");

        size_t nFirst = replies.streams[0].data.nUsed;
        CHECK(nFirst > 0 && nFirst <= DIRECTGATE_TUNNEL_CHUNK, "after no more than one chunk");

        uint64_t nHoldUntil = XTime_GetMonoMs() + 300;
        while (XTime_GetMonoMs() < nHoldUntil)
        {
            XAPI_Service(&api, 10);
            collect(&fix, &replies);
        }

        CHECK(replies.streams[0].data.nUsed == nFirst, "and nothing more goes while the bucket is in debt");

        uint64_t nNow = XTime_GetMonoMs();
        uint32_t nWaitMs = DirectGate_Forward_GetWaitMs(pSession, nNow);
        CHECK(nWaitMs > DIRECTGATE_TUNNEL_POLL_MS && nWaitMs == DirectGate_Session_GetRelayWaitMs(pSession, nNow),
            "the loop's next pass for it is when the bucket says, not a poll");
        CHECK(DirectGate_TestGetServiceWaitMs(&fix.conn) == LOOP_WAIT_MS, "so the loop sleeps as it would anyway");

        /* The relay link that set the limit is gone: the held streams go on at the next pass */
        DirectGate_SessionMgr_SetRelayLimit(&fix.conn.mgr, 0, 0);
        CHECK(DirectGate_Forward_GetWaitMs(pSession, XTime_GetMonoMs()) == 1,
            "a bucket that no longer holds asks for a pass at once");
        RUN_UNTIL(&fix, &api, &replies, replies.streams[0].data.nUsed == sizeof(sPaced));
        CHECK(replies.streams[0].data.nUsed == sizeof(sPaced) && !memcmp(replies.streams[0].data.pData, sPaced, sizeof(sPaced)),
            "and every byte the target sent follows");
        CHECK(!pSession->forward.tunnel.bBlocked &&
            DirectGate_Forward_GetWaitMs(pSession, XTime_GetMonoMs()) == DIRECTGATE_TUNNEL_WAIT_NONE,
            "once nothing is held, nothing is waited for");

        deliver(&fix, fwd_msg("close", 1, 50), XTRUE, NULL, 0);
        RUN_UNTIL(&fix, &api, &replies, pSession->forward.tunnel.nCount == 0);
        close(nTarget);

        /* Backlogged: the relay's queue past its high water holds the streams, and the loop polls until it drains */
        deliver(&fix, fwd_open(50, 3, "localhost", nEchoPort), XTRUE, NULL, 0);
        nTarget = accept_target(&api, &fix, &replies, nEcho);
        CHECK(nTarget >= 0, "the agent connects to the target");
        RUN_UNTIL(&fix, &api, &replies, replies.streams[1].bOpened);
        CHECK(!strcmp(replies.streams[1].sStatus, "ok"), "the stream opens");

        CHECK(push_until_held(&api, pSession, nTarget, DIRECTGATE_TUNNEL_WINDOW_MAX + 64U * 1024U) == 0,
            "a relay queue that is not drained holds the streams back");
        CHECK(!pSession->forward.bPaced && fix.api.txBuffer.nUsed > DIRECTGATE_FORWARD_TX_HIGH_WATER,
            "held by the queue past its high water, not by the bucket");
        CHECK(DirectGate_Forward_GetWaitMs(pSession, XTime_GetMonoMs()) == DIRECTGATE_TUNNEL_POLL_MS &&
            DirectGate_TestGetServiceWaitMs(&fix.conn) == DIRECTGATE_TUNNEL_POLL_MS, "and the loop polls for it to drain");

        /* Below the high water is not enough: the streams go on only once the queue is under the low one */
        collect_down_to(&fix, &replies, DIRECTGATE_FORWARD_TX_HIGH_WATER - DIRECTGATE_TUNNEL_CHUNK);
        CHECK(fix.api.txBuffer.nUsed > DIRECTGATE_FORWARD_TX_LOW_WATER &&
            fix.api.txBuffer.nUsed <= DIRECTGATE_FORWARD_TX_HIGH_WATER - DIRECTGATE_TUNNEL_CHUNK, "the queue drains partly");
        size_t nPartly = replies.streams[1].data.nUsed;
        XAPI_Service(&api, 10);
        CHECK(pSession->forward.tunnel.bBlocked && fix.api.txBuffer.nUsed <= DIRECTGATE_FORWARD_TX_HIGH_WATER,
            "a queue below the high water but above the low one still holds the streams");

        collect(&fix, &replies);
        CHECK(replies.streams[1].data.nUsed > nPartly, "what was queued reaches the client");
        RUN_UNTIL(&fix, &api, &replies,
            !pSession->forward.tunnel.bBlocked && replies.streams[1].data.nUsed == DIRECTGATE_TUNNEL_WINDOW_MAX);
        CHECK(!pSession->forward.tunnel.bBlocked && DirectGate_TestGetServiceWaitMs(&fix.conn) == LOOP_WAIT_MS,
            "a drained queue lets the streams go, and the loop sleep");
        CHECK(replies.streams[1].data.nUsed == DIRECTGATE_TUNNEL_WINDOW_MAX, "with never more than the client's window sent");

        close(nTarget);
        end_session(&fix, &replies, 50);
    }

    /* ---- refusals a client may repeat at will reach the log a burst a minute, the rest as a count --------------- */
    {
        xlog_init("session_forward_smoke", XLOG_DEFAULT, XFALSE);
        xlog_screen(XFALSE);
        xlog_coloring(XLOG_COLORING_DISABLE);
        xlog_callback(collect_log, NULL);
        g_nLogged = 0;
        g_sLogged[0] = '\0';

        directgate_session_t *pSession = relay_session(&fix, 51);
        CHECK(pSession != NULL, "a forward session");

        /* What the agent parsed, never the client's own text */
        deliver(&fix, fwd_check(51, 1, "db.internal\x1b[2J", 5432), XTRUE, NULL, 0);
        CHECK(count_of(g_sLogged, "Forward request refused") == 1 && strstr(g_sLogged, "target(invalid), port(0)") != NULL,
            "a refusal is logged");
        CHECK(strstr(g_sLogged, "db.internal") == NULL && strchr(g_sLogged, '\x1b') == NULL, "without the name the client sent");

        for (uint32_t i = 0; i < DIRECTGATE_FORWARD_LOG_BURST + 1; i++)
            deliver(&fix, fwd_check(51, 2, "10.1.2.3", 22), XTRUE, NULL, 0);
        collect(&fix, &replies);
        CHECK(!strcmp(replies.sChecked[2][1], "denied") && DirectGate_SessionMgr_Find(&fix.conn.mgr, 51) == pSession,
            "every one is answered");
        CHECK(count_of(g_sLogged, "Forward request refused") == DIRECTGATE_FORWARD_LOG_BURST,
            "but no more than a burst of them reach the log");
        CHECK(strstr(g_sLogged, "left out of the log") == NULL, "and the rest are not reported yet");

#ifdef SESSION_FWD_CLOCK
        /* The clock held a moment short of a minute since the first refusal, then at the minute */
        g_nHeldMs = pSession->forward.nLogWindowMs + DIRECTGATE_FORWARD_LOG_WINDOW_MS - 1;
        deliver(&fix, fwd_check(51, 3, "10.1.2.3", 22), XTRUE, NULL, 0);
        CHECK(count_of(g_sLogged, "Forward request refused") == DIRECTGATE_FORWARD_LOG_BURST,
            "a moment short of a minute, still none");

        g_nHeldMs++;
        deliver(&fix, fwd_check(51, 4, "10.1.2.3", 22), XTRUE, NULL, 0);
        CHECK(strstr(g_sLogged, "Forward refusals left out of the log: sid(51)") != NULL && strstr(g_sLogged, "count(3)") != NULL,
            "a minute on, the ones left out are counted");
        CHECK(count_of(g_sLogged, "Forward request refused") == DIRECTGATE_FORWARD_LOG_BURST + 1, "and the next burst starts");

        /* Let go a minute ahead, so that it never runs back */
        g_nSkewMs = DIRECTGATE_FORWARD_LOG_WINDOW_MS;
        g_nHeldMs = 0;
#endif

        end_session(&fix, &replies, 51);
        xlog_callback(NULL, NULL);
        xlog_destroy();
    }

    close(nEcho);
    XAPI_Destroy(&api);
    fix.api.pApi = NULL;

    DirectGate_SessionMgr_Destroy(&fix.conn.mgr);
    webrtc_cleanup_settled();
    XByteBuffer_Clear(&fix.api.txBuffer);
    replies_clear(&replies);
    for (size_t i = 0; i < STREAMS_SEEN; i++) XByteBuffer_Clear(&replies.streams[i].data);

    puts("session_forward_smoke: OK");
    return 0;
}
