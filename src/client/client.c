/*!
 * @file directgate-agent/src/client/client.c
 * @brief Client-side WS terminal frontend.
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
#include "protocol.h"
#include "transfer.h"
#include "keyauth.h"
#include "common.h"
#include "config.h"
#include "devices.h"
#include "websock.h"
#include "webrtc.h"
#include "remote.h"
#include "forward.h"
#include "login.h"
#include "worker.h"
#include "relay.h"
#include "relink.h"
#include "channel.h"
#include "e2e.h"
#include "srp.h"
#include "mcp.h"

/* The event loop's longest sleep, and its pace while an upload drains into the data channel */
#define DIRECTGATE_CLIENT_LOOP_WAIT_MS      100
#define DIRECTGATE_CLIENT_TRANSFER_WAIT_MS  5

/* The relay link, as the agent watches its own: data the kernel cannot deliver for this long gives the link up, and
   a link that brought nothing for this long is asked whether it lives - at once when the data channel went down - and
   given this long to answer when nothing queued ahead of the question */
#define DIRECTGATE_CLIENT_RELAY_USER_TIMEOUT_MS 20000U
#define DIRECTGATE_CLIENT_RELAY_PROBE_MS        20000ULL
#define DIRECTGATE_CLIENT_RELAY_ANSWER_MS       8000ULL

/* A relay link lost under a session that goes on is made again on the workspace's schedule. A session that lived
   this long was a healthy one, and losing it starts the schedule over; one that keeps dying sooner is a flap, and
   so many in a row, or this long without a link, ends it. */
#define DIRECTGATE_CLIENT_RELINK_STABLE_MS      15000ULL
#define DIRECTGATE_CLIENT_RELINK_FLAPS          5U
#define DIRECTGATE_CLIENT_RELINK_GIVE_UP_MS     (10ULL * 60ULL * 1000ULL)

/* How long the agent keeps a session whose relay link went (DIRECTGATE_SESSION_DETACHED_MAX_MS on its side): past
   it no resume is asked, and only a forward goes on, with a session of its own */
#define DIRECTGATE_CLIENT_RESUME_MS             60000ULL

/* An attempt that has not brought the session back on a new link in this long is given up for the next one */
#define DIRECTGATE_CLIENT_RELINK_ATTEMPT_MS     15000ULL

/* A worker on the relay moves to a channel once the agent answers the ping sent behind all it put there. One left
   unanswered this long - an agent that does not echo its seq - has the channel offered afresh while it is idle. */
#define DIRECTGATE_CLIENT_MARK_MS               10000ULL

/* Whether the relay connect returns before its TCP connect and TLS handshake are done, as on the agent: only where
   both halves are known to hold. Elsewhere a new link holds the loop for its connect. */
#ifdef __linux__
#define DIRECTGATE_CLIENT_ASYNC_CONNECT         XTRUE
#else
#define DIRECTGATE_CLIENT_ASYNC_CONNECT         XFALSE
#endif

static const uint32_t g_nRelinkDelays[] = { 250, 1000, 2000, 4000, 8000, 15000 };

static xbool_t g_bFinish = XFALSE;

/* A remote command gets the first Ctrl-C or SIGTERM as a signal of its own, and its exit is still waited for;
   the next one ends dg. Armed while a remote command runs, the signal waits here for the event loop. */
static volatile sig_atomic_t g_bRemoteSignals = 0;
static volatile sig_atomic_t g_nRemoteSignal = 0;

#ifndef _WIN32
static volatile sig_atomic_t g_bWinch = 0;
#endif

#ifdef _WIN32
/* Console fds for the CRT write()/read() compatibility calls */
#ifndef STDIN_FILENO
#define STDIN_FILENO  0
#endif
#ifndef STDOUT_FILENO
#define STDOUT_FILENO 1
#endif

/*
    WSAPoll (the Windows event engine in libxutils) handles only sockets,
    so console input cannot sit in the event loop directly. A pump thread
    blocks on the console and forwards every chunk into a private socket
    pair; the event loop polls the other end like a regular socket.
    [0]=event loop (non-blocking), [1]=pump thread (blocking).
*/
static XSOCKET g_nStdinBridge[2] = { XSOCK_INVALID, XSOCK_INVALID };

typedef struct directgate_client_io_ {
    DWORD nSavedInMode;
    DWORD nSavedOutMode;
    xbool_t bSavedIn;
    xbool_t bSavedOut;
    xbool_t bRaw;
} directgate_client_io_t;
#else
typedef struct directgate_client_io_ {
    struct termios saved;
    xbool_t bRaw;
} directgate_client_io_t;
#endif

/* A relay link lost under a session that goes on, and the new one on its way */
typedef enum {
    DIRECTGATE_RELINK_NONE = 0,     /* The link is up, or there is none to make again */
    DIRECTGATE_RELINK_WAIT,         /* Lost: the next attempt starts at nRelinkDueMs */
    DIRECTGATE_RELINK_PREPARE,      /* The job renews the envelope when it has to, and looks the relay up */
    DIRECTGATE_RELINK_LINK,         /* The socket connects; the relay, then the agent, are told who this is */
    DIRECTGATE_RELINK_RESUME        /* The resume went out, and its answer is awaited */
} directgate_relink_t;

typedef struct directgate_client_ctx_ {
    const directgate_cfg_t *pCfg;
    struct winsize lastSize;

    directgate_webrtc_t webrtc;
    directgate_transfer_t transfer;
    directgate_srp_client_t srp;
    directgate_client_io_t io;
    directgate_e2e_t e2e;

    /* Public-key auth, attempted before the password when a key is usable */
    directgate_keyauth_t keyauth;
    directgate_client_key_t key;
    char sAgentPub[DIRECTGATE_KEYAUTH_PUB_B64_SIZE];
    xbool_t bUseKeyAuth;
    xbool_t bKeyAuthFailed;

    /* -a: authorize a client key on the device instead of opening a shell */
    char sAddKeyPub[DIRECTGATE_KEYAUTH_PUB_B64_SIZE];
    xbool_t bAddKeyMode;
    xbool_t bAddKeyDone;
    xbool_t bAddKeyProbing;     /* -S/-L: list-keys is out, to learn the device keeps scopes before it is given one */

    xapi_session_t *pPipeSession;
    xapi_session_t *pWsSession;
    uint32_t nSessionId;

    xbool_t bRoleSent;
    xbool_t bLogMuted;
    xbool_t bHaveSize;
    xbool_t bAuthDone;
    xbool_t bInputBlocked;

    /* Ended in a way a script has to be able to see even after a login: the
       host could not give what was asked for, or broke the protocol. */
    xbool_t bSessionFailed;

    /* A remote operation (exec, dir, get, put, ...) instead of a terminal; owned by main, so a key-auth retry
       that resets this context keeps what the operation prepared. NULL for a terminal session. */
    directgate_remote_t *pRemote;

    /* The data channel: offered, offered again when a kept session lost it, moved to a direct route when one comes
       up (channel.h). What the session sends while a move drains the old channel waits here: length, header, payload. */
    directgate_channel_t channel;
    xbyte_buffer_t held;

    /* The relay link, watched, and made again under a session that goes on without it (relink.h) */
    xapi_t *pApi;
    directgate_relink_job_t *pRelinkJob;
    directgate_relink_t eRelink;
    xbool_t bAgentResumes;          /* The agent's auth result said a session may be resumed on a new link */
    xbool_t bRelinkFresh;           /* The next link signs in afresh: a forward whose session could not be resumed */
    xbool_t bRelinkGaveUp;          /* The link was made again and again, and never came back: the session ended */
    xbool_t bAuthRefused;           /* The device refused the sign-in: no new session can come of another try */
    xbool_t bDropLink;              /* The link is closed at the next pass, outside of any of its own events */
    uint32_t nResumeSid;            /* The id the session had on the link that was lost */
    uint32_t nResumeNewSid;         /* ... and the one the new link was given */
    uint32_t nRelinkAttempt;
    uint32_t nRelinkFlaps;
    uint64_t nRelinkLostMs;         /* When the session was last on a link of its own */
    uint64_t nRelinkDueMs;
    uint64_t nRelinkAttemptMs;      /* When the attempt underway began */
    uint64_t nLinkUpMs;             /* When the session came up on the link it has */
    uint64_t nRelayHeardMs;
    uint64_t nRelayProbeMs;
    uint64_t nRelayProbeDueMs;      /* When the probe out has to be answered by; 0 when none is owed */
    char sRelinkAddr[XSOCK_ADDR_MAX];

    /* A forward's password, as SRP derives it: a new session signs in with it once the password itself is gone */
    directgate_srp_cred_t srpCred;

    /* Its data takes the WebRTC data channel, and the relay only once WebRTC proved impossible */
    uint64_t nChannelWaitMs;        /* When it began waiting for the channel */
    xbool_t bChannelWait;           /* Authenticated, not started yet: the channel is coming */
    xbool_t bChannelUsed;           /* Started on the channel: losing it ends the operation */
    xbool_t bRelayOnly;             /* WebRTC is impossible: everything goes on the relay */

    /* dg session: requests on stdin, one operation at a time on this one connection (pRemote is the operation
       of the moment), each answered on stdout */
    xbool_t bServe;
    xbool_t bServeReady;            /* Its mode is open and its route decided: requests are taken */
    xbool_t bServeBusy;             /* An operation runs */
    xbool_t bServeEof;              /* stdin ended: no request will come */
    xbool_t bServeDone;             /* It ended by its own rule (requests over, idle, lifetime), not by a failure */
    int nServeExit;                 /* How dg exits: 0 when the session simply ended, 255 when it broke */
    uint64_t nServeStartMs;
    uint64_t nServeIdleMs;          /* When the last operation ended, or the session became ready */
    uint64_t nServeIdleLimitMs;     /* How long it may stay idle: DIRECTGATE_REMOTE_IDLE_MS, or less with -t */
    char sServeDevice[XSTR_MID];    /* The device as named: every request names the same one */
    xbyte_buffer_t serveIn;         /* Request bytes read, not handled yet */
    xbyte_buffer_t serveOut;
    xbyte_buffer_t serveErr;
    xbyte_buffer_t serveStdin;
    directgate_remote_req_t serveReq;
    XSOCKET nStdinFd;               /* The event loop's copy of stdin, while registered */
    xbool_t bStdinDirect;           /* stdin the event loop cannot watch (a file, /dev/null): read on its passes instead */

    /* An operation on a worker's connection (worker.h): pWsSession is then the link to that process, which
       adds the counter, encrypts and routes. Everything else is as on a connection of its own. */
    xbool_t bLink;
    xbool_t bEnvelopeReady;         /* Fetched for a worker that found no place: the next connection takes it */
    uint64_t nLinkDoneMs;           /* When the worker was told the operation is over: it hangs up in answer */

    /* This process is the worker: the connection is kept for operations that other dg runs attach. Owned by main. */
    directgate_worker_t *pWorker;

    /* A worker that took the relay offers a channel again while it is idle, and moves to one that came up once the
       device has taken all it sent on the relay: the offer, or a marked ping, went out behind it (ServiceRelayWorker) */
    uint32_t nOfferLetIn;           /* The worker's operations let in when the channel was last offered */
    xbool_t bOfferLetIn;            /* ... counted: an offer went out since it took the relay */
    uint32_t nPingSeq;              /* The last marked ping's seq */
    uint32_t nMarkSeq;              /* The marked ping out, 0 when none is */
    uint32_t nMarkLetIn;            /* The worker's operations let in when it went */
    uint64_t nMarkMs;
    xbool_t bMarkAnswered;          /* The agent's pong for it came, on either route */
    const uint8_t *pMessage;        /* The message being dispatched, whole: what goes on to the operation attached */
    size_t nMessage;
    xbool_t bNoSessions;            /* The device's agent takes one operation per connection */
    xbool_t bRouteClosed;           /* The relay connection was made, and ended */
    char sRefusal[XSTR_MIN];        /* What the relay or the device gave as the reason, before the connection was open */
#ifdef _WIN32
    HANDLE hStdinPump;
#endif
} directgate_ctx_t;

static int DirectGate_Client_SendAuthHello(directgate_ctx_t *pCli);
static int DirectGate_Client_SendMsg(directgate_ctx_t *pCli, xjson_obj_t *pHeader, const uint8_t *pPayload, size_t nLen);
static int DirectGate_Client_ChannelSignal(void *pCtx, xjson_obj_t *pHeader);
static int DirectGate_Client_RestartForward(directgate_ctx_t *pCli, const char *pReason);
static int DirectGate_Client_SendResume(directgate_ctx_t *pCli, uint32_t nNewSid);
static int DirectGate_Client_HandleResumed(directgate_ctx_t *pCli, directgate_pkg_t *pMsg);
static int DirectGate_Client_SendResize(directgate_ctx_t *pCli);
static int DirectGate_Client_SendCmdStart(directgate_ctx_t *pCli, const char *pMode);
static void DirectGate_Client_WebRTC_DataCb(const uint8_t *pData, size_t nLen, void *pCtx);
static int DirectGate_Client_HandleMessage(directgate_ctx_t *pCli, const uint8_t *pPayload, size_t nPayload, const char *pTransport);

static void DirectGate_Client_SignalCallback(int sig)
{
#ifndef _WIN32
    if (sig == SIGWINCH)
    {
        g_bWinch = 1;
        return;
    }

    if (sig == SIGPIPE) return;
#endif

    if (g_bRemoteSignals && (sig == SIGINT || sig == SIGTERM))
    {
        g_bRemoteSignals = 0;
        g_nRemoteSignal = sig;
        return;
    }

    g_bFinish = XTRUE;
}

static void DirectGate_Client_CleanseSecret(directgate_cfg_t *pCfg)
{
    XCHECK_VOID_NL((pCfg != NULL));
    OPENSSL_cleanse(pCfg->sSecret, sizeof(pCfg->sSecret));
    pCfg->sSecret[0] = XSTR_NUL;
}

/* What DirectGate_Client_Init allocates, and the key material a run may have loaded. A connection
   that closes releases the SRP state itself; a command that ends before any connection - -g, -i,
   login, devices, a refused -k - left the bignums behind and the client key in memory. */
static void DirectGate_Client_Release(directgate_ctx_t *pCli)
{
    XCHECK_VOID_NL((pCli != NULL));
    DirectGate_SRP_ClientCleanse(&pCli->srp);
    DirectGate_SRP_CredCleanse(&pCli->srpCred);
    DirectGate_KeyAuth_Cleanse(&pCli->keyauth);
    DirectGate_KeyAuth_KeyCleanse(&pCli->key);

    DirectGate_Relink_Release(pCli->pRelinkJob);
    pCli->pRelinkJob = NULL;

    XByteBuffer_Clear(&pCli->held);
    XByteBuffer_Clear(&pCli->serveIn);
    XByteBuffer_Clear(&pCli->serveOut);
    XByteBuffer_Clear(&pCli->serveErr);
    XByteBuffer_Clear(&pCli->serveStdin);
    DirectGate_Remote_ReqClear(&pCli->serveReq);
}

static void DirectGate_Client_CleanseSecretCtx(directgate_ctx_t *pCli)
{
    XCHECK_VOID_NL((pCli != NULL));
    XCHECK_VOID_NL((pCli->pCfg != NULL));
    DirectGate_Client_CleanseSecret((directgate_cfg_t*)pCli->pCfg);
}

static int DirectGate_Client_LogStatus(xapi_ctx_t *pCtx, xapi_session_t *pSession)
{
    int nFD = pSession ? (int)pSession->sock.nFD : XSTDERR;

    char sStatus[XSTR_MIN] = "Invalid API context";
    XAPI_DescribeStatus(pCtx, sStatus, sizeof(sStatus));

    xbool_t nDestroyEvent = pCtx && pCtx->eStatType == XAPI_SELF &&
                            pCtx->nStatus == XAPI_DESTROY ? XTRUE : XFALSE;

    if (nDestroyEvent) xlogd("%s", sStatus);
    else
    {
        xbool_t bRelay = (pSession != NULL && pSession->eRole == XAPI_CLIENT) ? XTRUE : XFALSE;
        xlogfl(bRelay ? XLOG_NOTE : XLOG_DEBUG, "%s: fd(%d)", sStatus, nFD);
    }

    return XAPI_CONTINUE;
}

static int DirectGate_Client_LogError(xapi_ctx_t *pCtx, xapi_session_t *pSession)
{
    int nFD = pSession ? (int)pSession->sock.nFD : XSTDERR;

    /* With the system error saved by the failed call, not errno after the cleanup */
    char sStatus[XSTR_MIN] = "Invalid API context";
    XAPI_DescribeStatus(pCtx, sStatus, sizeof(sStatus));

    /* An attempt at a new relay link fails quietly, under a session that goes on: the next attempt is scheduled */
    const directgate_ctx_t *pCli = (pCtx != NULL && pCtx->pApi != NULL) ? (const directgate_ctx_t*)pCtx->pApi->pUserCtx : NULL;
    if (pCli != NULL && pCli->eRelink != DIRECTGATE_RELINK_NONE) xlogn("%s: fd(%d)", sStatus, nFD);
    else xloge("%s: fd(%d)", sStatus, nFD);

    return XAPI_CONTINUE;
}

void DirectGate_Client_Init(directgate_ctx_t *pClient)
{
    memset(pClient, 0, sizeof(directgate_ctx_t));
    pClient->nStdinFd = XSOCK_INVALID;
    pClient->io.bRaw = XFALSE;
    pClient->nSessionId = 0;

    DirectGate_E2E_Init(&pClient->e2e);
    DirectGate_KeyAuth_Init(&pClient->keyauth);
    DirectGate_SRP_ClientCleanse(&pClient->srp);

    if (!DirectGate_SRP_ClientInit(&pClient->srp))
        xloge("Failed to initialize SRP client context");

    DirectGate_WebRTC_Init(&pClient->webrtc);
    DirectGate_Transfer_Init(&pClient->transfer);
    DirectGate_Channel_Init(&pClient->channel, &pClient->webrtc, DirectGate_Client_ChannelSignal, pClient);
    XByteBuffer_Init(&pClient->held, XSTDNON, XFALSE);
}

#ifdef _WIN32
static DWORD WINAPI DirectGate_Client_StdinPump(LPVOID pArg)
{
    (void)pArg;
    HANDLE hStdin = GetStdHandle(STD_INPUT_HANDLE);
    char sBuffer[XSTR_BIG];
    DWORD nRead = 0;

    while (ReadFile(hStdin, sBuffer, sizeof(sBuffer), &nRead, NULL) && nRead > 0)
    {
        size_t nSent = 0;
        while (nSent < (size_t)nRead)
        {
            int nRet = send(g_nStdinBridge[1], sBuffer + nSent, (int)(nRead - nSent), 0);
            if (nRet <= 0) return 0;
            nSent += (size_t)nRet;
        }
    }

    /* Console EOF (Ctrl-Z + Enter or closed input): recv reports 0 */
    shutdown(g_nStdinBridge[1], SD_SEND);
    return 0;
}

static XSTATUS DirectGate_Client_EnableRawIO(directgate_client_io_t *pIO)
{
    XCHECK((pIO != NULL), XSTDINV);
    if (pIO->bRaw) return XSTDOK;

    HANDLE hStdin = GetStdHandle(STD_INPUT_HANDLE);
    HANDLE hStdout = GetStdHandle(STD_OUTPUT_HANDLE);

    if (!GetConsoleMode(hStdin, &pIO->nSavedInMode))
    {
        xloge("Failed to read console input mode: error(%lu)", GetLastError());
        return XSTDERR;
    }
    pIO->bSavedIn = XTRUE;

    if (!GetConsoleMode(hStdout, &pIO->nSavedOutMode))
    {
        xloge("Failed to read console output mode: error(%lu)", GetLastError());
        return XSTDERR;
    }
    pIO->bSavedOut = XTRUE;

    /*
        Raw mode, SSH-like: no line buffering, no local echo and no local
        Ctrl-C handling - VT input mode turns every key (including arrows
        and Ctrl sequences) into bytes the remote PTY understands.
    */
    if (!SetConsoleMode(hStdin, ENABLE_VIRTUAL_TERMINAL_INPUT))
    {
        xloge("Failed to set console raw input mode: error(%lu)", GetLastError());
        return XSTDERR;
    }

    /* VT output processing renders the remote escape sequences */
    DWORD nOutMode = pIO->nSavedOutMode |
        ENABLE_PROCESSED_OUTPUT | ENABLE_VIRTUAL_TERMINAL_PROCESSING;

    if (!SetConsoleMode(hStdout, nOutMode))
    {
        SetConsoleMode(hStdin, pIO->nSavedInMode);
        xloge("Failed to set console VT output mode: error(%lu)", GetLastError());
        return XSTDERR;
    }

    /* The remote PTY speaks UTF-8 in both directions */
    SetConsoleCP(CP_UTF8);
    SetConsoleOutputCP(CP_UTF8);

    pIO->bRaw = XTRUE;
    return XSTDOK;
}

static void DirectGate_Client_RestoreIO(directgate_client_io_t *pIO)
{
    XCHECK_VOID((pIO != NULL));
    XCHECK_VOID_NL(pIO->bRaw);

    if (pIO->bSavedIn) SetConsoleMode(GetStdHandle(STD_INPUT_HANDLE), pIO->nSavedInMode);
    if (pIO->bSavedOut) SetConsoleMode(GetStdHandle(STD_OUTPUT_HANDLE), pIO->nSavedOutMode);
    pIO->bRaw = XFALSE;
}
#else
static XSTATUS DirectGate_Client_SetNonBlock(int nFd, xbool_t bNonblock)
{
    int nFlags = fcntl(nFd, F_GETFL, 0);
    XCHECK((nFlags >= 0), xthrow("Failed to get fd flags: errno(%d)", errno));

    if (bNonblock) nFlags |= O_NONBLOCK;
    else nFlags &= ~O_NONBLOCK;

    int nStatus = fcntl(nFd, F_SETFL, nFlags);
    XCHECK((nStatus >= 0), xthrow("Failed to set fd flags: errno(%d)", errno));

    return XSTDOK;
}

static XSTATUS DirectGate_Client_EnableRawIO(directgate_client_io_t *pIO)
{
    XCHECK((pIO != NULL), XSTDINV);
    if (pIO->bRaw) return XSTDOK;

    if (tcgetattr(STDIN_FILENO, &pIO->saved) != 0)
    {
        xloge("Failed to read tty attrs: errno(%d)", errno);
        return XSTDERR;
    }

    struct termios raw = pIO->saved;
    cfmakeraw(&raw);

    /* Do NOT set ISIG: forward Ctrl-C, Ctrl-Z, etc. to remote shell
       (same behavior as SSH). The client exits when the remote closes. */
    /* Keep output post-processing for clean prompt rendering. */
#ifdef OPOST
    raw.c_oflag |= OPOST;
#endif
#ifdef ONLCR
    raw.c_oflag |= ONLCR;
#endif

    if (tcsetattr(STDIN_FILENO, TCSANOW, &raw) != 0)
    {
        xloge("Failed to set tty raw mode: errno(%d)", errno);
        return XSTDERR;
    }

    if (DirectGate_Client_SetNonBlock(STDIN_FILENO, XTRUE) < 0)
    {
        xloge("Failed to set stdin non-blocking: errno(%d)", errno);
        return XSTDERR;
    }

    pIO->bRaw = XTRUE;
    return XSTDOK;
}

static void DirectGate_Client_RestoreIO(directgate_client_io_t *pIO)
{
    XCHECK_VOID((pIO != NULL));
    XCHECK_VOID_NL(pIO->bRaw);
    tcsetattr(STDIN_FILENO, TCSANOW, &pIO->saved);
    DirectGate_Client_SetNonBlock(STDIN_FILENO, XFALSE);
    pIO->bRaw = XFALSE;
}
#endif /* _WIN32 */

static ssize_t DirectGate_Client_WriteAll(int nFd, const void *pBuff, size_t nSize)
{
    XCHECK((pBuff != NULL), XSTDERR);
    XCHECK((nSize > 0), XSTDNON);

    const uint8_t *pData = (const uint8_t*)pBuff;
    size_t nLeft = nSize;

    while (nLeft)
    {
        ssize_t nWritten = write(nFd, pData, nLeft);
        if (nWritten > 0)
        {
            pData += (size_t)nWritten;
            nLeft -= (size_t)nWritten;
            continue;
        }

        if (nWritten < 0 && errno == EINTR) continue;

#ifndef _WIN32
        /* A terminal's stdin and stdout are one open file description, so raw mode's O_NONBLOCK on stdin lands
           on stdout too. A full terminal is backpressure, not a reason to drop the rest of the remote output:
           wait for room, and give up only when the client is shutting down. */
        if (nWritten < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
        {
            struct pollfd pfd = { .fd = nFd, .events = POLLOUT, .revents = 0 };
            int nReady = poll(&pfd, 1, -1);

            if (nReady > 0 && !(pfd.revents & (POLLERR | POLLNVAL))) continue;
            if (nReady < 0 && errno == EINTR && !g_bFinish) continue;
        }
#endif

        return XSTDERR;
    }

    return (ssize_t)nSize;
}

static int DirectGate_Client_SendFrame(xapi_session_t *pSession, const uint8_t *pPayload,
                                       size_t nLength, xws_frame_type_t eType)
{
    /* Written straight into the tx buffer, with no frame of its own to copy */
    xws_status_t status = XWS_WriteFrame(&pSession->txBuffer, pPayload, nLength, eType, XTRUE, XTRUE);
    if (status != XWS_ERR_NONE)
    {
        xloge("Failed to create WS frame: %s", XWebSock_GetStatusStr(status));
        return XAPI_DISCONNECT;
    }

    return XAPI_EnableEvent(pSession, XPOLLOUT);
}

/* To the worker that keeps the connection, as the message is: that side does what is left of sending it */
static int DirectGate_Client_SendLink(directgate_ctx_t *pCli, xjson_obj_t *pHeader, const uint8_t *pPayload, size_t nLen)
{
    XCHECK_NL((pCli->pWsSession != NULL), XAPI_DISCONNECT);

    xbyte_buffer_t msg;
    XByteBuffer_Init(&msg, XSTDNON, XFALSE);

    xbool_t bAdded = (DirectGate_Proto_Build(&msg, pHeader, pPayload, nLen, XFALSE) &&
        DirectGate_Worker_AddFrame(&pCli->pWsSession->txBuffer, DIRECTGATE_WORKER_PACKAGE, msg.pData, msg.nUsed) == XSTDOK) ?
        XTRUE : XFALSE;

    XByteBuffer_Clear(&msg);
    return bAdded ? XAPI_EnableEvent(pCli->pWsSession, XPOLLOUT) : XAPI_DISCONNECT;
}

/* To the relay as it is, never sealed: the relay's own messages, and what a resume sends before the session is back */
static int DirectGate_Client_SendPlain(directgate_ctx_t *pCli, xjson_obj_t *pHeader)
{
    XCHECK_NL((pCli->pWsSession != NULL), XAPI_DISCONNECT);

    xbyte_buffer_t msg;
    XByteBuffer_Init(&msg, XSTDNON, XFALSE);

    int nStatus = DirectGate_Proto_Build(&msg, pHeader, NULL, 0, XFALSE) ?
        DirectGate_Client_SendFrame(pCli->pWsSession, msg.pData, msg.nUsed, XWS_BINARY) : XAPI_DISCONNECT;

    XByteBuffer_Clear(&msg);
    return nStatus;
}

/* The relay link carries the session's messages: it is up, and the session is on it - not one being resumed there */
static xbool_t DirectGate_Client_RelayUsable(const directgate_ctx_t *pCli)
{
    return (pCli->pWsSession != NULL && (pCli->eRelink == DIRECTGATE_RELINK_NONE || !pCli->bAuthDone)) ? XTRUE : XFALSE;
}

/* Signed in, and on a route still: the relay link, or the data channel while the link is made again */
static xbool_t DirectGate_Client_IsLive(const directgate_ctx_t *pCli)
{
    return (pCli->bAuthDone && (pCli->pWsSession != NULL || pCli->eRelink != DIRECTGATE_RELINK_NONE)) ? XTRUE : XFALSE;
}

/* Held as it came, header and all, and sealed only once the move is made: under the new channel's counter scope,
   which the agent takes up at the move. Bounded by what holds it: every pump counts it as queued (GetQueued). */
static int DirectGate_Client_Hold(directgate_ctx_t *pCli, xjson_obj_t *pHeader, const uint8_t *pPayload, size_t nLen)
{
    size_t nJson = 0;
    char *pJson = XJSON_DumpObj(pHeader, 0, &nJson);
    XCHECK((pJson != NULL), XAPI_DISCONNECT);

    /* In this process's own byte order: the lengths never leave it */
    uint32_t nLengths[2] = { (uint32_t)nJson, (uint32_t)nLen };
    uint8_t sLengths[sizeof(nLengths)];
    memcpy(sLengths, nLengths, sizeof(sLengths));

    xbool_t bHeld = (nJson <= UINT32_MAX && nLen <= UINT32_MAX &&
                     XByteBuffer_Add(&pCli->held, sLengths, sizeof(sLengths)) > 0 &&
                     XByteBuffer_Add(&pCli->held, (const uint8_t*)pJson, nJson) > 0 &&
                     (!nLen || XByteBuffer_Add(&pCli->held, pPayload, nLen) > 0)) ? XTRUE : XFALSE;

    free(pJson);
    XCHECK((bHeld), xthrowr(XAPI_DISCONNECT, "Failed to hold a message while the data channel moves"));
    return XAPI_CONTINUE;
}

/* The move is made, or given up: what waited goes out, in the order it was sent, on whatever route is the session's */
static int DirectGate_Client_FlushHeld(directgate_ctx_t *pCli)
{
    XCHECK_NL((pCli->held.nUsed > 0), XAPI_CONTINUE);
    xbyte_buffer_t held = pCli->held;
    XByteBuffer_Init(&pCli->held, XSTDNON, XFALSE);

    /* An operation that started on the channel goes on over it or not at all: with the channel gone, what it held
       would reach the device by the relay, behind a gap - it ends instead (ServiceRemote), and this goes with it */
    if (pCli->bChannelUsed && pCli->pRemote != NULL && !DirectGate_WebRTC_IsConnected(&pCli->webrtc))
    {
        xlogd("RTC: Dropped what waited for a move that lost the channel: bytes(%zu)", held.nUsed);
        XByteBuffer_Clear(&held);
        return XAPI_CONTINUE;
    }

    size_t nOffset = 0;
    size_t nCount = 0;
    int nStatus = XAPI_CONTINUE;

    while (nStatus >= 0 && held.nUsed - nOffset >= 8)
    {
        uint32_t nLengths[2];
        memcpy(nLengths, held.pData + nOffset, sizeof(nLengths));

        size_t nJson = nLengths[0];
        size_t nLen = nLengths[1];
        const char *pJson = (const char*)held.pData + nOffset + 8;
        const uint8_t *pPayload = nLen ? held.pData + nOffset + 8 + nJson : NULL;
        nOffset += 8 + nJson + nLen;

        xjson_t json;
        if (!XJSON_Parse(&json, NULL, pJson, nJson))
        {
            xloge("Failed to take back a message held while the data channel moved");
            nStatus = XAPI_DISCONNECT;
            break;
        }

        nStatus = DirectGate_Client_SendMsg(pCli, json.pRootObj, pPayload, nLen);
        XJSON_Destroy(&json);
        nCount++;
    }

    xlogd("RTC: Sent what waited for the move: messages(%zu), bytes(%zu)", nCount, held.nUsed);
    XByteBuffer_Clear(&held);
    return nStatus;
}

static int DirectGate_Client_SendMsg(directgate_ctx_t *pCli, xjson_obj_t *pHeader,
                                     const uint8_t *pPayload, size_t nLen)
{
    XCHECK((pCli != NULL), XAPI_DISCONNECT);
    XCHECK((pHeader != NULL), XAPI_DISCONNECT);
    if (pCli->bLink) return DirectGate_Client_SendLink(pCli, pHeader, pPayload, nLen);

    /*
        The relay disconnects an unauthenticated client the moment it sends
        anything other than role or auth. Dropping such a message here costs
        nothing - every one of them is a periodic or event-driven update that
        is resent once the session is up - and it keeps a single stray send
        from tearing down the whole connection.
    */
    if (!pCli->bAuthDone)
    {
        const char *pType = XJSON_GetString(XJSON_GetObject(pHeader, "type"));
        if (!DirectGate_Proto_IsClientPreAuthType(pType))
        {
            xlogw("Suppressed pre-authentication message: type(%s)", xstrused(pType) ? pType : "none");
            return XAPI_CONTINUE;
        }
    }

    /* The old channel drains: nothing new goes into it, and the agent takes the rest on the new one */
    if (pCli->bAuthDone && DirectGate_Channel_IsHolding(&pCli->channel))
        return DirectGate_Client_Hold(pCli, pHeader, pPayload, nLen);

    /* A session resumed on a new relay link has a new id, whatever id its parts were built with */
    if (pCli->bAuthDone && pCli->nSessionId && !DirectGate_Proto_SetSessionId(pHeader, pCli->nSessionId))
        return XAPI_DISCONNECT;

    xbool_t bChannel = (!pCli->bRelayOnly && DirectGate_WebRTC_IsConnected(&pCli->webrtc)) ? XTRUE : XFALSE;
    if (!bChannel && !DirectGate_Client_RelayUsable(pCli))
    {
        /* Neither route: the relay link is being made again, and the channel went too. What decides on the
           session next decides on this message with it. */
        if (pCli->eRelink != DIRECTGATE_RELINK_NONE) return XAPI_CONTINUE;
        return XAPI_DISCONNECT;
    }

    /* Add packet counter for authenticated sessions */
    if (pCli->bAuthDone && DirectGate_E2E_IsInitialized(&pCli->e2e))
        DirectGate_Proto_AddCC(pHeader, &pCli->e2e,
            pCli->webrtc.nSignalGeneration);

    xbyte_buffer_t msg;
    XByteBuffer_Init(&msg, XSTDNON, XFALSE);

    if (!DirectGate_Proto_Build(&msg, pHeader, pPayload, nLen, XFALSE))
    {
        XByteBuffer_Clear(&msg);
        return XAPI_DISCONNECT;
    }

    if (pCli->bAuthDone && DirectGate_E2E_IsInitialized(&pCli->e2e))
    {
        if (!DirectGate_Proto_EncryptPackage(&msg, &pCli->e2e, pCli->nSessionId))
        {
            xloge("Failed to encrypt message");
            XByteBuffer_Clear(&msg);
            return XAPI_DISCONNECT;
        }
    }

    int nStatus;
    if (bChannel)
    {
        nStatus = DirectGate_WebRTC_Send(&pCli->webrtc, msg.pData, msg.nUsed);
        nStatus = (nStatus == XSTDOK) ? XAPI_CONTINUE : XAPI_DISCONNECT;
        DirectGate_Channel_OnSent(&pCli->channel, XTime_GetMonoMs());
    }
    else
    {
        nStatus = DirectGate_Client_SendFrame(pCli->pWsSession, msg.pData, msg.nUsed, XWS_BINARY);
    }

    XByteBuffer_Clear(&msg);
    return nStatus;
}

/* What the channel sends of its own accord - a move's commit, a probe - on the session's route */
static int DirectGate_Client_ChannelSignal(void *pCtx, xjson_obj_t *pHeader)
{
    directgate_ctx_t *pCli = (directgate_ctx_t*)pCtx;
    XCHECK((pCli != NULL && pHeader != NULL), XAPI_DISCONNECT);
    return DirectGate_Client_SendMsg(pCli, pHeader, NULL, 0);
}

/* File transfer send callback: header comes from transfer.c, we handle cc/build/encrypt/route */
static int DirectGate_Client_Transfer_SendCb(xjson_obj_t *pHeader, const uint8_t *pPayload,
                                             size_t nLen, void *pCtx)
{
    directgate_ctx_t *pCli = (directgate_ctx_t*)pCtx;
    XCHECK((pCli != NULL), XSTDERR);
    XCHECK((pHeader != NULL), XSTDERR);

    /* Forwarded streams that started on the data channel go over it or not at all: carried by the relay once the
       channel went, a message could reach the device ahead of bytes lost with the channel - a hole in a stream,
       or an end of file that cuts it short unnoticed. The agent holds its side to the same rule. What is sent
       once the channel went is lost with it, and fails nothing: the next pass resets the streams it was for,
       and the forward goes on with a new session (DirectGate_Client_ServiceRemote). */
    xbool_t bPinned = (pCli->bChannelUsed && pCli->pRemote != NULL && pCli->pRemote->pForward != NULL) ? XTRUE : XFALSE;
    if (bPinned && !DirectGate_WebRTC_IsConnected(&pCli->webrtc)) return XSTDOK;

    int nStatus = DirectGate_Client_SendMsg(pCli, pHeader, pPayload, nLen);
    if (nStatus >= 0) return XSTDOK;
    if (!bPinned) return XSTDERR;

    /* The channel closed under the send, ahead of its word that it did: the same loss.
       A send that failed on a channel still open fails the forward. */
    DirectGate_WebRTC_NoteSendFailure(&pCli->webrtc);
    return DirectGate_WebRTC_IsConnected(&pCli->webrtc) ? XSTDERR : XSTDOK;
}

/* WebRTC signaling callback: parse enqueued JSON string and relay via unified send */
static void DirectGate_Client_WebRTC_SignalCb(const char *pJson, size_t nLen, void *pCtx)
{
    directgate_ctx_t *pCli = (directgate_ctx_t*)pCtx;
    XCHECK_VOID((pCli != NULL));
    XCHECK_VOID((pJson != NULL));
    XCHECK_VOID((nLen > 0));

    xjson_t json;
    if (!XJSON_Parse(&json, NULL, pJson, nLen))
    {
        xloge("RTC: Failed to parse signaling JSON");
        return;
    }

    DirectGate_Client_SendMsg(pCli, json.pRootObj, NULL, 0);
    XJSON_Destroy(&json);
}

/*
 * Hands the client key to the device for authorization. This is the whole
 * point of -a: one admin message on an authenticated, encrypted session, the
 * same thing the workspace UI does when you add a key from the browser.
 */
static int DirectGate_Client_SendAddKeyRequest(directgate_ctx_t *pCli)
{
    xjson_obj_t *pHeader = DirectGate_Proto_BuildAdmin("add-key", pCli->sAddKeyPub, NULL, NULL, pCli->nSessionId);
    XCHECK((pHeader != NULL), XAPI_DISCONNECT);

    /* Only what -S and -L name: a key already there keeps the rest as it is */
    const directgate_cfg_t *pCfg = pCli->pCfg;
    xbool_t bOk = !pCfg->bAddKeyScope || DirectGate_KeyScope_AddJson(pHeader, "scope", pCfg->nAddKeyScope);
    if (bOk && pCfg->bAddKeyLabel) bOk = XJSON_AddString(pHeader, "label", pCfg->sAddKeyLabel) == XJSON_ERR_NONE;

    if (!bOk)
    {
        XJSON_FreeObject(pHeader);
        return XAPI_DISCONNECT;
    }

    int nStatus = DirectGate_Client_SendMsg(pCli, pHeader, NULL, 0);
    XJSON_FreeObject(pHeader);

    if (nStatus >= 0) xlogi("Sent the key authorization request");
    return nStatus;
}

/*
 * A scope or a label goes only to a device that keeps them. One whose agent
 * predates them would ignore the scope and authorize a full key, so it is
 * asked first, inside the encrypted session where nothing between can answer
 * for it: an agent that knows list-keys knows scopes.
 */
static int DirectGate_Client_SendAddKey(directgate_ctx_t *pCli)
{
    if (!pCli->pCfg->bAddKeyScope && !pCli->pCfg->bAddKeyLabel) return DirectGate_Client_SendAddKeyRequest(pCli);

    xjson_obj_t *pHeader = DirectGate_Proto_BuildAdmin("list-keys", NULL, NULL, NULL, pCli->nSessionId);
    XCHECK((pHeader != NULL), XAPI_DISCONNECT);

    int nStatus = DirectGate_Client_SendMsg(pCli, pHeader, NULL, 0);
    XJSON_FreeObject(pHeader);

    pCli->bAddKeyProbing = nStatus >= 0 ? XTRUE : XFALSE;
    return nStatus;
}

/* The answer to the list-keys a scope or a label waits on: the add-key goes out, or the session ends with why not */
static int DirectGate_Client_HandleKeyProbe(directgate_ctx_t *pCli, const directgate_pkg_admin_t *pAdmin)
{
    pCli->bAddKeyProbing = XFALSE;

    if (xstrcmp(pAdmin->pAction, "list-keys-result") && xstrcmp(pAdmin->pStatus, "ok"))
        return DirectGate_Client_SendAddKeyRequest(pCli);

    if (xstrcmp(pAdmin->pReason, "unknown-action"))
    {
        xloge("The device's agent predates key scopes and labels: update it, or authorize the key without -S and -L");
    }
    else
    {
        char sReason[XSTR_MID];
        DirectGate_CopyDisplaySafe(sReason, sizeof(sReason), xstrused(pAdmin->pReason) ? pAdmin->pReason : "unknown reason");
        xloge("Device refused the key: %s", sReason);
    }

    pCli->bAddKeyDone = XFALSE;
    g_bFinish = XTRUE;
    return XAPI_DISCONNECT;
}

/*
 * The device answers add-key with ok, already or error. Any of the three ends
 * the session: -a authorizes a key and stops, it never opens a shell.
 */
static int DirectGate_Client_HandleAdminMsg(directgate_ctx_t *pCli, directgate_pkg_t *pMsg)
{
    directgate_pkg_admin_t *pAdmin = (directgate_pkg_admin_t*)pMsg->pPackage;
    XCHECK((pAdmin != NULL), XAPI_DISCONNECT);

    /* While the probe is out, its answer - or the refusal an agent without list-keys gives it - is the one awaited */
    if (pCli->bAddKeyProbing && (xstrcmp(pAdmin->pAction, "list-keys-result") || xstrcmp(pAdmin->pAction, "admin-result")))
        return DirectGate_Client_HandleKeyProbe(pCli, pAdmin);

    if (!xstrused(pAdmin->pAction) || !xstrcmp(pAdmin->pAction, "add-key-result") || pCli->bAddKeyProbing)
    {
        xlogw("Ignoring unexpected admin response: action(%s)", xstrused(pAdmin->pAction) ? pAdmin->pAction : "N/A");
        return XAPI_CONTINUE;
    }

    const char *pStatus = xstrused(pAdmin->pStatus) ? pAdmin->pStatus : "error";

    char sScope[XSTR_TINY];
    DirectGate_KeyScope_Format(pCli->pCfg->nAddKeyScope, sScope, sizeof(sScope));

    if (xstrcmp(pStatus, "ok") && pCli->pCfg->bAddKeyScope && pCli->pCfg->nAddKeyScope != DIRECTGATE_KEY_SCOPE_FULL)
        printf("\n  Key authorized for %s only. It connects without the password, for that alone.\n\n", sScope);
    else if (xstrcmp(pStatus, "ok")) printf("\n  Key authorized. You can now connect without the password.\n\n");
    else if (xstrcmp(pStatus, "updated") && pCli->pCfg->bAddKeyScope)
        printf("\n  Key was already authorized; it opens %s now. Sessions it had open under another scope were ended.\n\n",
            sScope);
    else if (xstrcmp(pStatus, "updated")) printf("\n  Key was already authorized; its label is updated.\n\n");
    else if (xstrcmp(pStatus, "already")) printf("\n  Key was already authorized on this device.\n\n");
    else
    {
        char sReason[XSTR_MID];
        DirectGate_CopyDisplaySafe(sReason, sizeof(sReason), xstrused(pAdmin->pReason) ? pAdmin->pReason : "unknown reason");
        xloge("Device refused the key: %s", sReason);
        pCli->bAddKeyDone = XFALSE;
        g_bFinish = XTRUE;
        return XAPI_DISCONNECT;
    }

    pCli->bAddKeyDone = XTRUE;
    g_bFinish = XTRUE;
    return XAPI_DISCONNECT;
}

/* Terminal session is up: bring the P2P data channel online.
 * Shared by both authentication methods so they cannot drift apart. */
static XSTATUS DirectGate_Client_StartWebRTC(directgate_ctx_t *pCli)
{
    pCli->webrtc.signalCb = DirectGate_Client_WebRTC_SignalCb;
    pCli->webrtc.pSignalCtx = pCli;
    pCli->webrtc.dataCb = DirectGate_Client_WebRTC_DataCb;
    pCli->webrtc.pDataCtx = pCli;

    if (pCli->pCfg != NULL && pCli->pCfg->nIceSrvCount > 0)
        DirectGate_WebRTC_SetIceServers(&pCli->webrtc, pCli->pCfg->sIceServers, pCli->pCfg->nIceSrvCount);

    if (DirectGate_Channel_Offer(&pCli->channel, XTime_GetMonoMs()) < 0)
    {
        /* A remote operation's stderr is its command's: there it is a notice, for the log only */
        if (pCli->pRemote == NULL) xlogw("RTC: Offer failed, continuing with WebSocket relay");
        else xlogn("RTC: Offer failed, continuing with WebSocket relay");
        return XSTDERR;
    }

    xlogn("RTC: P2P offer sent, waiting for answer");
    return XSTDOK;
}

static XSTATUS DirectGate_Client_OpenStdin(directgate_ctx_t *pCli, xapi_t *pApi);

/* The session is open and its route decided: from here on its requests are read */
static int DirectGate_Client_ServeReady(directgate_ctx_t *pCli)
{
    pCli->bServeReady = XTRUE;
    pCli->nServeStartMs = XTime_GetMonoMs();
    pCli->nServeIdleMs = pCli->nServeStartMs;

    /* The first line it writes: from here on a request is taken. A session that ends before this ran nothing. */
    if (DirectGate_Remote_WriteReady(STDOUT_FILENO) != XSTDOK ||
        DirectGate_Client_OpenStdin(pCli, pCli->pApi) != XSTDOK)
    {
        xloge("Cannot read the session's requests");
        pCli->nServeExit = DIRECTGATE_REMOTE_EXIT_FAILED;
        g_bFinish = XTRUE;
        return XAPI_DISCONNECT;
    }

    return XAPI_CONTINUE;
}

/* The operation is over, and dg with it. On a worker's connection the worker is told so first - and whether anything of the
   operation may be left on the device - and hangs up in answer: the next dg finds the connection free, not busy. */
static int DirectGate_Client_EndRemote(directgate_ctx_t *pCli)
{
    if (pCli->bLink && pCli->pWsSession != NULL && !g_bFinish)
    {
        uint64_t nNowMs = XTime_GetMonoMs();
        if (pCli->nLinkDoneMs && nNowMs - pCli->nLinkDoneMs < DIRECTGATE_WORKER_DONE_MS) return XAPI_CONTINUE;

        if (!pCli->nLinkDoneMs)
        {
            const uint8_t *pState = (const uint8_t*)(DirectGate_Remote_IsSettled(pCli->pRemote) ? "1" : "0");
            pCli->nLinkDoneMs = nNowMs;

            if (DirectGate_Worker_AddFrame(&pCli->pWsSession->txBuffer, DIRECTGATE_WORKER_DONE, pState, 1) == XSTDOK &&
                XAPI_EnableEvent(pCli->pWsSession, XPOLLOUT) >= 0) return XAPI_CONTINUE;
        }
    }

    g_bFinish = XTRUE;
    return XAPI_DISCONNECT;
}

/* The connection is open and its route decided: it is the worker's to hand out, and what made it is not needed again */
static int DirectGate_Client_WorkerReady(directgate_ctx_t *pCli)
{
    directgate_cfg_t *pCfg = (directgate_cfg_t*)pCli->pCfg;
    OPENSSL_cleanse(pCfg->sAccessToken, sizeof(pCfg->sAccessToken));
    DirectGate_KeyAuth_KeyCleanse(&pCli->key);

    DirectGate_Worker_Open(pCli->pWorker, pCli->nSessionId);
    DirectGate_Worker_Report(DIRECTGATE_WORKER_READY, NULL);

    /* Nobody is at the other end of stderr from here on; the log file, when there is one, has the rest */
    xlog_screen(XFALSE);
    xlogn("The connection is kept open: device(%s), idle(%u s), lifetime(%u s)",
        pCfg->sDeviceId, pCfg->workers.nIdleSec, pCfg->workers.nMaxSec);

    return XAPI_CONTINUE;
}

/* The remote operation goes out, on the route already decided: the data channel, or the relay. */
static int DirectGate_Client_BeginRemote(directgate_ctx_t *pCli)
{
    pCli->bChannelWait = XFALSE;
    pCli->bChannelUsed = (!pCli->bRelayOnly && DirectGate_WebRTC_IsConnected(&pCli->webrtc)) ? XTRUE : XFALSE;
    if (pCli->pWorker != NULL) return DirectGate_Client_WorkerReady(pCli);
    if (pCli->bServe) return DirectGate_Client_ServeReady(pCli);

    /* A forward's sockets go on this event loop, and it says when its data takes the slower relay */
    pCli->pRemote->pApi = pCli->pApi;
    pCli->pRemote->bRelayRoute = pCli->bChannelUsed ? XFALSE : XTRUE;

    if (DirectGate_Remote_Start(pCli->pRemote) != XSTDOK)
        return DirectGate_Client_EndRemote(pCli);

    /* A forward runs until it is stopped: Ctrl-C or SIGTERM is that, and ends it as done */
    if (pCli->pRemote->pReq->eOp == DIRECTGATE_REMOTE_FORWARD) g_bRemoteSignals = 1;

    /* Input is read only once the command exists to take it: nothing typed or piped is dropped meanwhile */
    if (pCli->pRemote->pReq->eOp == DIRECTGATE_REMOTE_EXEC)
    {
        g_bRemoteSignals = 1;

        if (pCli->pRemote->pReq->bStdin && DirectGate_Client_OpenStdin(pCli, pCli->pApi) != XSTDOK)
            DirectGate_Remote_SendEof(pCli->pRemote);
    }

    return XAPI_CONTINUE;
}

/* The agent is told that no data channel carries the session: its bulk data takes the relay at once, not after a wait */
static int DirectGate_Client_SendUnavailable(directgate_ctx_t *pCli)
{
    xjson_obj_t *pHeader = DirectGate_Proto_BuildWebRTC("unavailable", pCli->nSessionId);
    int nStatus = pHeader != NULL ? DirectGate_Client_SendMsg(pCli, pHeader, NULL, 0) : XAPI_DISCONNECT;
    XJSON_FreeObject(pHeader);
    return nStatus;
}

/* WebRTC proved impossible: the agent is told so - its own wait ends there - and the operation takes the relay. The
   peer connection goes, so that a channel opening late cannot split the operation across two transports. */
static int DirectGate_Client_UseRelay(directgate_ctx_t *pCli, const char *pReason)
{
    /* Not a warning on stderr: an operation's stderr is the remote command's, and the relay is a working route */
    xlogn("RTC: No data channel (%s), the operation takes the relay", pReason);
    pCli->bRelayOnly = XTRUE;
    DirectGate_WebRTC_Destroy(&pCli->webrtc);

    if (DirectGate_Client_SendUnavailable(pCli) < 0)
    {
        g_bFinish = XTRUE;
        return XAPI_DISCONNECT;
    }

    return DirectGate_Client_BeginRemote(pCli);
}

/* What an authenticated session is for: a shell, or the one remote operation the command line asked for. */
static int DirectGate_Client_StartSession(directgate_ctx_t *pCli, const directgate_pkg_auth_t *pAuth)
{
    /* A pre-logon agent serves desktop sessions only, and dg has
       no desktop client - say so plainly instead of letting the shell
       request come back as a generic mode error. */
    if (pAuth->bPreLogon)
    {
        xloge("Nobody is logged on to this device yet, so only a remote desktop "
              "session is available; sign in there first");

        pCli->bSessionFailed = XTRUE;
        g_bFinish = XTRUE;
        return XAPI_DISCONNECT;
    }

    /* An older agent runs one operation per connection: there is nothing to keep, and the one who asked connects itself */
    if (pCli->pWorker != NULL && !pAuth->bRemote)
    {
        pCli->bNoSessions = XTRUE;
        g_bFinish = XTRUE;
        return XAPI_DISCONNECT;
    }

    /* A forward signed in afresh on a new link: the session is the new one's from here on, as a first one's is */
    if (pCli->eRelink != DIRECTGATE_RELINK_NONE)
    {
        xlogn("A new session with the device is up: sid(%u), awayMs(%llu)", pCli->nSessionId,
            (unsigned long long)(XTime_GetMonoMs() - pCli->nRelinkLostMs));

        pCli->eRelink = DIRECTGATE_RELINK_NONE;
        pCli->bRelinkFresh = XFALSE;
    }

    pCli->nLinkUpMs = XTime_GetMonoMs();

    if (pCli->pRemote != NULL)
    {
        /* The mode first: the agent sets WebRTC up for a session only once its mode is active.
           A command for an agent that runs none fails here, with no channel set up for it. */
        if (DirectGate_Remote_OpenMode(pCli->pRemote, pCli->nSessionId, pAuth->bExec, pAuth->bRemote, pAuth->bForward) != XSTDOK)
        {
            g_bFinish = XTRUE;
            return XAPI_DISCONNECT;
        }

        /* The operation's data takes the data channel: it starts once the channel is open, and on the relay only
           when WebRTC proved impossible (DirectGate_Client_ServiceRemote) */
        if (DirectGate_Client_StartWebRTC(pCli) != XSTDOK) return DirectGate_Client_UseRelay(pCli, "the offer failed");

        pCli->bChannelWait = XTRUE;
        pCli->nChannelWaitMs = XTime_GetMonoMs();
        return XAPI_CONTINUE;
    }

    if (DirectGate_Client_SendCmdStart(pCli, "terminal") < 0)
        return XAPI_DISCONNECT;

    DirectGate_Client_SendResize(pCli);
    DirectGate_Client_StartWebRTC(pCli);

    return XAPI_CONTINUE;
}

/* Completes a successful key handshake: derive the shared secret from the two
 * ephemeral halves and turn it into the directional E2E keys. */
static xbool_t DirectGate_Client_KeyAuthDone(directgate_ctx_t *pCli)
{
    if (!DirectGate_KeyAuth_ClientAccept(&pCli->keyauth) ||
        !DirectGate_KeyAuth_DeriveShared(&pCli->keyauth))
    {
        xloge("KeyAuth: Failed to derive the shared secret");
        return XFALSE;
    }

    xbool_t bDerived = DirectGate_E2E_DeriveFromKey(&pCli->e2e,
        pCli->keyauth.sharedSecret, sizeof(pCli->keyauth.sharedSecret),
        pCli->keyauth.peerNonce /* agentNonce */,
        pCli->keyauth.localNonce /* clientNonce */,
        DIRECTGATE_KEYAUTH_NONCE_SIZE, pCli->pCfg->sDeviceId, XFALSE);

    DirectGate_KeyAuth_Cleanse(&pCli->keyauth);

    if (!bDerived) xloge("KeyAuth: Failed to derive E2E keys");
    return bDerived;
}

static int DirectGate_Client_HandleKeyAuthMsg(directgate_ctx_t *pCli, directgate_pkg_auth_t *pAuth)
{
    if (xstrused(pAuth->pAction) && xstrcmp(pAuth->pAction, "challenge"))
    {
        char sClientSigB64[DIRECTGATE_KEYAUTH_SIG_B64_SIZE];

        if (!DirectGate_KeyAuth_ClientProcessChallenge(&pCli->keyauth, &pCli->key,
                pAuth->pAgentPub, pAuth->pAgentEph, pAuth->pNonce,
                pAuth->pChallenge, pAuth->pAgentSig,
                sClientSigB64, sizeof(sClientSigB64)))
        {
            /*
                A rejected challenge is not a reason to fall back to the
                password: either the host is not the one the backend
                published, or it signed badly. Both mean the peer is not
                provably the device we asked for, so the connection ends.
            */
            xloge("KeyAuth: Refusing the host challenge");
            return XAPI_DISCONNECT;
        }

        xjson_obj_t *pProof = DirectGate_Proto_BuildAuthKeyProof(sClientSigB64, pCli->nSessionId);
        XCHECK((pProof != NULL), XAPI_DISCONNECT);

        int nStatus = DirectGate_Client_SendMsg(pCli, pProof, NULL, 0);
        XJSON_FreeObject(pProof);

        if (nStatus >= 0) xlogi("KeyAuth: Auth proof sent");
        return nStatus;
    }

    if (xstrused(pAuth->pAction) && xstrcmp(pAuth->pAction, "result"))
    {
        if (xstrused(pAuth->pStatus) && xstrcmp(pAuth->pStatus, "ok"))
        {
            if (!DirectGate_Client_KeyAuthDone(pCli)) return XAPI_DISCONNECT;

            xlogn("KeyAuth: Authentication successful, E2E encryption enabled");
            pCli->bAuthDone = XTRUE;

            if (pCli->bAddKeyMode)
                return DirectGate_Client_SendAddKey(pCli);

            return DirectGate_Client_StartSession(pCli, pAuth);
        }

        /*
            The host is who it claims to be but has not authorized this key.
            That is exactly what the password is for, so the caller reconnects
            and runs SRP instead of failing outright.
        */
        char sReason[XSTR_MID];
        DirectGate_CopyDisplaySafe(sReason, sizeof(sReason), xstrused(pAuth->pReason) ? pAuth->pReason : "rejected");

        /* A forward signing in again has no password to fall back to: the key that opened it is not let in now */
        if (pCli->bRelinkFresh)
        {
            xloge("KeyAuth: The device no longer accepts the client key (%s)", sReason);
            pCli->bAuthRefused = XTRUE;
            return XAPI_DISCONNECT;
        }

        xlogn("KeyAuth: Key was not accepted (%s), falling back to the password", sReason);

        pCli->bKeyAuthFailed = XTRUE;
        g_bFinish = XTRUE;
        return XAPI_DISCONNECT;
    }

    return XAPI_CONTINUE;
}

static int DirectGate_Client_HandleAuthMsg(directgate_ctx_t *pCli, directgate_pkg_t *pMsg)
{
    directgate_pkg_auth_t *pAuth = (directgate_pkg_auth_t*)pMsg->pPackage;
    const directgate_cfg_t *pCfg = pCli != NULL ? pCli->pCfg : NULL;

    if (pCli == NULL || pCfg == NULL || pAuth == NULL)
    {
        xloge("Invalid auth message or client context");
        return XAPI_DISCONNECT;
    }

    /* The answer to a resume, and nothing a sign-in would take. Its session may be given up already - the channel went
       while the answer was on its way, and the link it comes on is closed at the next pass: then it answers nothing. */
    if (pCli->eRelink == DIRECTGATE_RELINK_RESUME)
    {
        if (!pCli->bRelinkFresh) return DirectGate_Client_HandleResumed(pCli, pMsg);
        xlogn("The answer to a resume given up is dropped: sid(%u)", pMsg->header.nSessionId);
        return XAPI_CONTINUE;
    }

    /* What the agent said of the session: whether it may be resumed on a new relay link once its own is lost */
    if (xstrused(pAuth->pAction) && xstrcmp(pAuth->pAction, "result"))
        pCli->bAgentResumes = XJSON_GetBool(XJSON_GetObject(pMsg->jsonHeader.pRootObj, "resume")) ? XTRUE : XFALSE;

    if (pCli->bUseKeyAuth) return DirectGate_Client_HandleKeyAuthMsg(pCli, pAuth);

    if (!xstrused(pCfg->sDeviceId) || (!xstrused(pCfg->sSecret) && !pCli->srpCred.bSet))
    {
        xloge("SRP: Auth is not configured");
        return XAPI_DISCONNECT;
    }

    if (xstrused(pAuth->pAction) && xstrcmp(pAuth->pAction, "challenge"))
    {
        if (!xstrused(pAuth->pSalt) || !xstrused(pAuth->pB) || !xstrused(pAuth->pNonce))
        {
            xloge("SRP: Auth challenge missing fields");
            return XAPI_DISCONNECT;
        }

        size_t nNonceLen = 0;
        if (!DirectGate_SRP_HexToBytes(pAuth->pNonce,
            pCli->srp.agentNonce, sizeof(pCli->srp.agentNonce),
            &nNonceLen) || nNonceLen != DIRECTGATE_SRP_NONCE_SIZE)
        {
            xloge("SRP: Invalid agent nonce");
            return XAPI_DISCONNECT;
        }

        /* A forward keeps what the password derives to: a new session signs in with it once the password is gone,
           and the process holding it is closed to core files and to tracing */
        xbool_t bKeep = (pCli->pRemote != NULL && pCli->pRemote->pForward != NULL) ? XTRUE : XFALSE;
        const char *pPassword = xstrused(pCfg->sSecret) ? pCfg->sSecret : NULL;
        xbool_t bSealed = pCli->srpCred.bSet;
        char sM1Hex[128];

        xbool_t bComputed = bKeep ?
            DirectGate_SRP_ClientComputeKeyCred(&pCli->srp, pCfg->sDeviceId, pPassword, &pCli->srpCred,
                pAuth->pSalt, pAuth->pB, pAuth->nSuite, sM1Hex, sizeof(sM1Hex)) :
            DirectGate_SRP_ClientComputeKey(&pCli->srp, pCfg->sDeviceId, pCfg->sSecret,
                pAuth->pSalt, pAuth->pB, pAuth->nSuite, sM1Hex, sizeof(sM1Hex));

        if (!bComputed)
        {
            xloge("SRP: Failed to compute proof");
            if (pCli->bRelinkFresh) pCli->bAuthRefused = XTRUE;
            return XAPI_DISCONNECT;
        }

        if (bKeep && !bSealed && pCli->srpCred.bSet) DirectGate_Worker_Seal();

        xjson_obj_t *pProof = DirectGate_Proto_BuildAuthProof(sM1Hex, pCli->nSessionId);
        XCHECK((pProof != NULL), XAPI_DISCONNECT);

        int nSendStatus = DirectGate_Client_SendMsg(pCli, pProof, NULL, 0);
        xlogi("SRP: Auth proof sent");

        XJSON_FreeObject(pProof);
        return nSendStatus;
    }

    if (xstrused(pAuth->pAction) && xstrcmp(pAuth->pAction, "result") &&
        xstrused(pAuth->pStatus) && xstrcmp(pAuth->pStatus, "ok"))
    {
        if (!xstrused(pAuth->pM2) || !DirectGate_SRP_ClientVerifyM2(&pCli->srp, NULL, pAuth->pM2))
        {
            xloge("SRP: server proof verification failed");
            DirectGate_Client_CleanseSecretCtx(pCli);
            pCli->bAuthRefused = XTRUE;
            return XAPI_DISCONNECT;
        }

        if (!DirectGate_E2E_DeriveFromSRP(&pCli->e2e, pCli->srp.K, sizeof(pCli->srp.K),
            pCli->srp.agentNonce, pCli->srp.nonce, DIRECTGATE_SRP_NONCE_SIZE, pCfg->sDeviceId, XFALSE))
        {
            xloge("SRP: Failed to derive E2E keys from session key");
            return XAPI_DISCONNECT;
        }

        xlogn("SRP: Authentication successful, E2E encryption enabled");
        DirectGate_Client_CleanseSecretCtx(pCli);
        pCli->bAuthDone = XTRUE;

        /* Authorizes a key and stops; it never opens a shell. */
        if (pCli->bAddKeyMode)
            return DirectGate_Client_SendAddKey(pCli);

        return DirectGate_Client_StartSession(pCli, pAuth);
    }

    /* Unauthenticated until here, so the reason may be the relay's words, not the host's */
    char sReason[XSTR_MID];
    DirectGate_CopyDisplaySafe(sReason, sizeof(sReason), xstrused(pAuth->pReason) ? pAuth->pReason : "unknown");

    if (xstrused(pAuth->pStatus) && xstrcmp(pAuth->pStatus, "failed"))
    {
        xloge("Authentication failed: %s", sReason);
        DirectGate_Client_CleanseSecretCtx(pCli);
        pCli->bAuthRefused = XTRUE;
        return XAPI_DISCONNECT;
    }

    if (xstrused(pAuth->pStatus) && xstrcmp(pAuth->pStatus, "error"))
    {
        xloge("Authentication error: %s", sReason);
        DirectGate_Client_CleanseSecretCtx(pCli);
        return XAPI_DISCONNECT;
    }

    return XAPI_CONTINUE;
}

static int DirectGate_Client_HandleCmdMsg(directgate_ctx_t *pCli, directgate_pkg_t *pMsg)
{
    directgate_pkg_cmd_t *pCmd = (directgate_pkg_cmd_t*)pMsg->pPackage;

    if (pCli == NULL || pCmd == NULL || !xstrused(pCmd->pAction))
    {
        xloge("Invalid command message or client context");
        return XAPI_DISCONNECT;
    }

    if (xstrcmp(pCmd->pAction, "start") && !pCli->bAuthDone)
    {
        if (pMsg->header.nSessionId) pCli->nSessionId = pMsg->header.nSessionId;
        return DirectGate_Client_SendAuthHello(pCli);
    }

    /* The new link's id: the session is asked back onto it */
    if (xstrcmp(pCmd->pAction, "start") && pCli->eRelink == DIRECTGATE_RELINK_LINK && !pCli->bRelinkFresh)
    {
        XCHECK((pMsg->header.nSessionId), xthrowr(XAPI_DISCONNECT, "The relay link was started with no session id"));
        return DirectGate_Client_SendResume(pCli, pMsg->header.nSessionId);
    }

    return XAPI_CONTINUE;
}

static int DirectGate_Client_HandleWebRTCMsg(directgate_ctx_t *pCli, directgate_pkg_t *pMsg)
{
    directgate_pkg_webrtc_t *pRtc = (directgate_pkg_webrtc_t*)pMsg->pPackage;

    if (pCli == NULL || pRtc == NULL || !xstrused(pRtc->pAction))
    {
        xloge("Invalid WebRTC message or client context");
        return XAPI_DISCONNECT;
    }

    if (xstrcmp(pRtc->pAction, "answer"))
    {
        xjson_obj_t *pHdrObj = pMsg->jsonHeader.pRootObj;
        const char *pSdp = NULL;

        if (pHdrObj != NULL)
        {
            xjson_obj_t *pSdpObj = XJSON_GetObject(pHdrObj, "sdp");
            if (pSdpObj != NULL) pSdp = XJSON_GetString(pSdpObj);
        }

        if (xstrused(pSdp))
        {
            xlogn("RTC: Received answer from agent");
            xlogt("RTC: Answer SDP: %s", pSdp);
            DirectGate_Channel_OnAnswer(&pCli->channel, pHdrObj, pSdp);
        }
        else xloge("RTC: Answer does not contain SDP");
    }
    else if (xstrcmp(pRtc->pAction, "unavailable"))
    {
        /* The agent cannot set WebRTC up for this session: an operation waiting for a channel takes the relay, and a
           worker on it drops the peer it offered, with what that peer holds of STUN and TURN */
        DirectGate_Channel_SetUnavailable(&pCli->channel);
        if (pCli->bChannelWait) return DirectGate_Client_UseRelay(pCli, "the agent cannot set it up");
        if (pCli->bRelayOnly) DirectGate_WebRTC_Destroy(&pCli->webrtc);
    }
    else if (xstrcmp(pRtc->pAction, "transport"))
    {
        DirectGate_Channel_OnTransport(&pCli->channel, pMsg->jsonHeader.pRootObj);
    }
    else if (xstrcmp(pRtc->pAction, "migration-ready"))
    {
        DirectGate_Channel_OnReady(&pCli->channel, pMsg->jsonHeader.pRootObj);
    }
    else if (xstrcmp(pRtc->pAction, "migration-done"))
    {
        DirectGate_Channel_OnDrained(&pCli->channel, pMsg->jsonHeader.pRootObj);
    }
    else if (xstrcmp(pRtc->pAction, "ice"))
    {
        xjson_obj_t *pHdrObj = pMsg->jsonHeader.pRootObj;
        const char *pCandidate = NULL;
        const char *pMid = NULL;

        if (pHdrObj != NULL)
        {
            xjson_obj_t *pCandObj = XJSON_GetObject(pHdrObj, "candidate");
            if (pCandObj != NULL) pCandidate = XJSON_GetString(pCandObj);

            xjson_obj_t *pMidObj = XJSON_GetObject(pHdrObj, "sdpMid");
            if (pMidObj != NULL) pMid = XJSON_GetString(pMidObj);
        }

        /* The generation sends a background peer's candidates to it, not to the peer in use */
        uint32_t nGeneration = pHdrObj != NULL ? XJSON_GetU32(XJSON_GetObject(pHdrObj, "generation")) : 0;
        if (xstrused(pCandidate)) DirectGate_WebRTC_HandleIceCandidate(&pCli->webrtc, pCandidate, pMid, nGeneration);
    }

    return XAPI_CONTINUE;
}

static int DirectGate_Client_HandleFileMsg(directgate_ctx_t *pCli, directgate_pkg_t *pMsg,
                                           const char *pTransport)
{
    directgate_pkg_file_t *pFile = (directgate_pkg_file_t*)pMsg->pPackage;

    if (pCli == NULL || pFile == NULL || !xstrused(pFile->pAction))
    {
        xloge("Invalid file message or client context");
        return XAPI_DISCONNECT;
    }

    directgate_transfer_t *pFT = &pCli->transfer;
    directgate_pkg_transfer_t *pTransfer = &pFile->transfer;

    if (xstrcmp(pFile->pAction, "start"))
        DirectGate_Transfer_HandleStart(pFT, pMsg, ".");
    else if (xstrcmp(pFile->pAction, "chunk"))
        DirectGate_Transfer_HandleChunk(pFT, pMsg);
    else if (xstrcmp(pFile->pAction, "cancel"))
        DirectGate_Transfer_HandleCancel(pFT);
    else if (xstrcmp(pFile->pAction, "end"))
        DirectGate_Transfer_HandleEnd(pFT, pMsg, DirectGate_Client_Transfer_SendCb, pCli);
    else if (xstrcmp(pFile->pAction, "ack"))
        xlogt("%s: file transfer ack, chunk(%u)",
            xstrused(pTransport) ? pTransport : "transport", pTransfer->nChunkIndex);

    return XAPI_CONTINUE;
}

static int DirectGate_Client_HandleStatusMsg(directgate_pkg_t *pMsg, const char *pTransport)
{
    directgate_pkg_status_t *pStatus = (directgate_pkg_status_t*)pMsg->pPackage;
    if (pStatus != NULL && xstrused(pStatus->pStatus) && xstrcmp(pStatus->pStatus, "closed"))
    {
        xlogn("%s: Session closed by agent", xstrused(pTransport) ? pTransport : "transport");
        g_bFinish = XTRUE;
        return XAPI_DISCONNECT;
    }

    return XAPI_CONTINUE;
}

static int DirectGate_Client_HandleDataMsg(directgate_ctx_t *pCli, directgate_pkg_t *pMsg)
{
    directgate_pkg_data_t *pData = (directgate_pkg_data_t*)pMsg->pPackage;

    if (pCli != NULL && !pCli->bLogMuted)
    {
        xlog_screen(XFALSE);
        pCli->bLogMuted = XTRUE;
    }

    if (pData != NULL && pData->pPayload && pData->nPayloadLength)
    {
        if (DirectGate_Client_WriteAll(STDOUT_FILENO, pData->pPayload, pData->nPayloadLength) < 0)
            return XAPI_DISCONNECT;
    }

    return XAPI_CONTINUE;
}

static int DirectGate_Client_HandleKeepaliveMsg(directgate_ctx_t *pCli, directgate_pkg_t *pMsg, const char *pTransport)
{
    directgate_pkg_keepalive_t *pKA = (directgate_pkg_keepalive_t*)pMsg->pPackage;

    /* The answer to a worker's marked ping: the agent took everything sent on the relay before it */
    if (pCli != NULL && pKA != NULL && pCli->nMarkSeq && xstrcmp(pKA->pAction, "pong") &&
        XJSON_GetU32(XJSON_GetObject(pMsg->jsonHeader.pRootObj, "seq")) == pCli->nMarkSeq) pCli->bMarkAnswered = XTRUE;

    /* The answer to a channel probe */
    if (pCli != NULL && pKA != NULL && xstrused(pKA->pAction) && xstrcmp(pKA->pAction, "pong") && xstrcmp(pTransport, "WebRTC"))
    {
        DirectGate_Channel_OnPong(&pCli->channel, XTime_GetMonoMs());
        return XAPI_CONTINUE;
    }

    if (pCli != NULL && pKA != NULL && xstrused(pKA->pAction) && xstrcmp(pKA->pAction, "ping"))
    {
        xlogt("Received keepalive ping, sending pong");
        xjson_obj_t *pHeader = DirectGate_Proto_BuildKeepalive("pong", pCli->nSessionId);
        if (pHeader != NULL)
        {
            int nStatus = DirectGate_Client_SendMsg(pCli, pHeader, NULL, 0);
            XJSON_FreeObject(pHeader);
            return nStatus;
        }
    }

    return XAPI_CONTINUE;
}

static int DirectGate_Client_HandleErrorMsg(directgate_ctx_t *pCli, directgate_pkg_t *pMsg)
{
    directgate_pkg_error_t *pError = (directgate_pkg_error_t*)pMsg->pPackage;
    char sReason[XSTR_MID];
    (void)pCli;

    /* Sent by the relay in the clear: it gets no more say over the terminal than any other untrusted text */
    DirectGate_CopyDisplaySafe(sReason, sizeof(sReason),
        (pError != NULL && xstrused(pError->pReason)) ?
        pError->pReason : "unknown");

    xloge("Received server side error message: %s", sReason);
    return XAPI_CONTINUE;
}

/* A remote operation takes its own answers, and the session ends with it. A shell's output (data)
   has no place in a remote operation's stdout, and a host that sends some anyway is not heard.
   The operation of the moment is done: its answer goes out, and the session is ready for the next request */
static XSTATUS DirectGate_Client_ServeComplete(directgate_ctx_t *pCli)
{
    directgate_remote_t *pRemote = pCli->pRemote;
    XSTATUS nStatus = DirectGate_Remote_WriteResponse(STDOUT_FILENO, DirectGate_Remote_ExitCode(pRemote),
        &pCli->serveOut, &pCli->serveErr, pRemote->bTruncated);

    DirectGate_Remote_Clear(pRemote);
    DirectGate_Remote_ReqClear(&pCli->serveReq);
    XByteBuffer_Reset(&pCli->serveOut);
    XByteBuffer_Reset(&pCli->serveErr);
    XByteBuffer_Reset(&pCli->serveStdin);

    pCli->bServeBusy = XFALSE;
    pCli->nServeIdleMs = XTime_GetMonoMs();

    /* Nobody reads the answers any more: the session has no one left to serve */
    if (nStatus != XSTDOK)
    {
        pCli->nServeExit = DIRECTGATE_REMOTE_EXIT_FAILED;
        g_bFinish = XTRUE;
    }

    return nStatus;
}

/* A command's stdin came with its request: it goes in pieces no larger than one message carries, then end of file */
static XSTATUS DirectGate_Client_ServeInput(directgate_ctx_t *pCli)
{
    const xbyte_buffer_t *pInput = &pCli->serveStdin;

    for (size_t nOffset = 0; nOffset < pInput->nUsed; nOffset += XFILE_CHUNK_SIZE)
    {
        size_t nChunk = pInput->nUsed - nOffset < XFILE_CHUNK_SIZE ? pInput->nUsed - nOffset : XFILE_CHUNK_SIZE;
        if (DirectGate_Remote_SendInput(pCli->pRemote, pInput->pData + nOffset, nChunk) != XSTDOK) return XSTDERR;
    }

    return DirectGate_Remote_SendEof(pCli->pRemote);
}

/* The next request, when one is complete and nothing runs: parsed, and started or answered with what is wrong */
static void DirectGate_Client_ServeNext(directgate_ctx_t *pCli)
{
    if (pCli->bServeBusy || !pCli->bServeReady || g_bFinish) return;

    xbyte_buffer_t *pIn = &pCli->serveIn;
    const uint8_t *pNewline = pIn->nUsed ? (const uint8_t*)memchr(pIn->pData, '\n', pIn->nUsed) : NULL;
    if (pNewline == NULL && !(pCli->bServeEof && pIn->nUsed)) return;

    size_t nLine = pNewline != NULL ? (size_t)(pNewline - pIn->pData) : pIn->nUsed;
    size_t nConsumed = pNewline != NULL ? nLine + 1 : nLine;

    /* A blank line asks for nothing */
    if (!nLine || (nLine == 1 && pIn->pData[0] == '\r'))
    {
        XByteBuffer_Advance(pIn, nConsumed);
        return;
    }

    char sError[XSTR_MID];
    size_t nMax = DIRECTGATE_REMOTE_CAPTURE_MAX;
    XByteBuffer_Reset(&pCli->serveStdin);

    XSTATUS nParsed = DirectGate_Remote_ParseRequest(&pCli->serveReq, (const char*)pIn->pData,
        nLine, pCli->sServeDevice, &pCli->serveStdin, &nMax, sError, sizeof(sError));
    XByteBuffer_Advance(pIn, nConsumed);

    if (nParsed != XSTDOK)
    {
        xbyte_buffer_t reason;
        XByteBuffer_Init(&reason, XSTDNON, XFALSE);
        XByteBuffer_Add(&reason, (const uint8_t*)sError, strlen(sError));

        if (DirectGate_Remote_WriteResponse(STDOUT_FILENO, DIRECTGATE_REMOTE_EXIT_FAILED, NULL, &reason, XFALSE) != XSTDOK)
        {
            pCli->nServeExit = DIRECTGATE_REMOTE_EXIT_FAILED;
            g_bFinish = XTRUE;
        }

        XByteBuffer_Clear(&reason);
        return;
    }

    directgate_remote_t *pRemote = pCli->pRemote;
    DirectGate_Remote_Init(pRemote, &pCli->serveReq, DirectGate_Client_Transfer_SendCb, pCli);

    pRemote->pOutCapture = &pCli->serveOut;
    pRemote->pErrCapture = &pCli->serveErr;
    pRemote->nCaptureMax = nMax;
    pRemote->pStdinData = pCli->serveStdin.pData;
    pRemote->nStdinData = pCli->serveStdin.nUsed;
    pRemote->nSessionId = pCli->nSessionId;
    pCli->bServeBusy = XTRUE;

    if (DirectGate_Remote_Prepare(pRemote) != XSTDOK || DirectGate_Remote_Start(pRemote) != XSTDOK ||
        (pCli->serveReq.eOp == DIRECTGATE_REMOTE_EXEC && pCli->serveReq.bStdin && DirectGate_Client_ServeInput(pCli) != XSTDOK))
    {
        if (!DirectGate_Remote_IsDone(pRemote)) DirectGate_Remote_Abort(pRemote, "the request could not be sent");
        DirectGate_Client_ServeComplete(pCli);
    }
}

/* What the agent sends a session: the operation of the moment's, or the session's end */
static int DirectGate_Client_ServeMessage(directgate_ctx_t *pCli, directgate_pkg_t *pMsg)
{
    const directgate_pkg_status_t *pStatus = pMsg->header.eType == DIRECTGATE_PKG_STATUS ?
        (const directgate_pkg_status_t*)pMsg->pPackage : NULL;
    xbool_t bClosed = (pStatus != NULL && xstrcmp(pStatus->pStatus, "closed")) ? XTRUE : XFALSE;

    if (pCli->bServeBusy)
    {
        DirectGate_Remote_HandleMessage(pCli->pRemote, pMsg);
        if (DirectGate_Remote_IsDone(pCli->pRemote)) DirectGate_Client_ServeComplete(pCli);
    }
    else if (pMsg->header.eType == DIRECTGATE_PKG_ERROR)
    {
        const directgate_pkg_error_t *pError = (const directgate_pkg_error_t*)pMsg->pPackage;
        xlogw("The agent reported an error between operations: %s", xstrused(pError->pReason) ? pError->pReason : "N/A");
    }

    if (!bClosed) return g_bFinish ? XAPI_DISCONNECT : XAPI_CONTINUE;

    xlogn("The agent closed the session");
    pCli->nServeExit = DIRECTGATE_REMOTE_EXIT_FAILED;
    g_bFinish = XTRUE;
    return XAPI_DISCONNECT;
}

/* What the agent sends a worker: the attached operation's, or the connection's end */
static int DirectGate_Client_WorkerMessage(directgate_ctx_t *pCli, const directgate_pkg_t *pMsg)
{
    directgate_worker_t *pWorker = pCli->pWorker;
    const directgate_pkg_status_t *pStatus = pMsg->header.eType == DIRECTGATE_PKG_STATUS ?
        (const directgate_pkg_status_t*)pMsg->pPackage : NULL;
    const directgate_pkg_error_t *pError = pMsg->header.eType == DIRECTGATE_PKG_ERROR ?
        (const directgate_pkg_error_t*)pMsg->pPackage : NULL;
    xbool_t bClosed = (pStatus != NULL && xstrcmp(pStatus->pStatus, "closed")) ? XTRUE : XFALSE;

    char sReason[XSTR_MIN] = "";
    if (pError != NULL)
    {
        DirectGate_CopyDisplaySafe(sReason, sizeof(sReason),
            xstrused(pError->pReason) ? pError->pReason : "the host refused");
    }

    /* Not open yet: nobody is attached, and whoever started this worker says what became of the connection */
    if (!pWorker->bOpen)
    {
        if (pError == NULL && !bClosed) return XAPI_CONTINUE;
        xstrncpy(pCli->sRefusal, sizeof(pCli->sRefusal), sReason);
        pCli->bRouteClosed = XTRUE;
        g_bFinish = XTRUE;
        return XAPI_DISCONNECT;
    }

    DirectGate_Worker_OnPackage(pWorker, pMsg->header.eType, pCli->pMessage, pCli->nMessage);

    if (pError != NULL && pWorker->pLink == NULL) xlogw("The agent reported an error with no operation running: %s", sReason);
    if (bClosed) DirectGate_Worker_End(pWorker, NULL);
    return XAPI_CONTINUE;
}

static int DirectGate_Client_DispatchRemote(directgate_ctx_t *pCli, directgate_pkg_t *pMsg, xbool_t *pHandled)
{
    *pHandled = XTRUE;

    switch (pMsg->header.eType)
    {
        case DIRECTGATE_PKG_EXEC:
        case DIRECTGATE_PKG_FORWARD:
        case DIRECTGATE_PKG_MANAGER:
        case DIRECTGATE_PKG_FILE:
        case DIRECTGATE_PKG_ERROR:
        case DIRECTGATE_PKG_STATUS:
        {
            if (pCli->pWorker != NULL) return DirectGate_Client_WorkerMessage(pCli, pMsg);
            if (pCli->bServeReady) return DirectGate_Client_ServeMessage(pCli, pMsg);

            /* The device closed the session under a forward that was taking connections: the forward goes on */
            const directgate_pkg_status_t *pStatus = pMsg->header.eType == DIRECTGATE_PKG_STATUS ?
                (const directgate_pkg_status_t*)pMsg->pPackage : NULL;

            if (pStatus != NULL && xstrcmp(pStatus->pStatus, "closed") && DirectGate_Forward_IsListening(pCli->pRemote))
                return DirectGate_Client_RestartForward(pCli, "the device closed the session");

            int nStatus = DirectGate_Remote_HandleMessage(pCli->pRemote, pMsg);
            return DirectGate_Remote_IsDone(pCli->pRemote) ? DirectGate_Client_EndRemote(pCli) : nStatus;
        }
        case DIRECTGATE_PKG_DATA:
            return XAPI_CONTINUE;
        default:
            break;
    }

    *pHandled = XFALSE;
    return XAPI_CONTINUE;
}

/* A link a session is resumed on speaks as one not signed in yet: the agent's start and the resume's
   answer come on it in the clear. The data channel, which carries the session meanwhile, never does. */
static xbool_t DirectGate_Client_IsResumingOn(const directgate_ctx_t *pCli, const char *pTransport)
{
    return (pCli->bAuthDone && !pCli->bRelinkFresh && xstrcmp(pTransport, "WebSocket") &&
            (pCli->eRelink == DIRECTGATE_RELINK_LINK || pCli->eRelink == DIRECTGATE_RELINK_RESUME)) ? XTRUE : XFALSE;
}

/* On a link being made again: the relay's refusal, or a session closed on it, is that attempt failed - the next one is
   made - and a link a session is resumed on takes the agent's start and the resume's answer, nothing else. XTRUE when
   the message was taken here. */
static xbool_t DirectGate_Client_RelinkMessage(directgate_ctx_t *pCli, directgate_pkg_t *pMsg, int *pStatus)
{
    *pStatus = XAPI_CONTINUE;
    const directgate_pkg_status_t *pClosed = pMsg->header.eType == DIRECTGATE_PKG_STATUS ?
        (const directgate_pkg_status_t*)pMsg->pPackage : NULL;

    if (pClosed != NULL && !xstrcmp(pClosed->pStatus, "closed")) pClosed = NULL;
    if (pMsg->header.eType == DIRECTGATE_PKG_ERROR || pClosed != NULL)
    {
        const directgate_pkg_error_t *pError = pClosed == NULL ? (const directgate_pkg_error_t*)pMsg->pPackage : NULL;
        char sReason[XSTR_MID];

        DirectGate_CopyDisplaySafe(sReason, sizeof(sReason), pError != NULL && xstrused(pError->pReason) ?
            pError->pReason : "the session closed");

        xlogn("The new relay link was refused: %s", sReason);
        *pStatus = XAPI_DISCONNECT;
        return XTRUE;
    }

    if (!DirectGate_Client_IsResumingOn(pCli, "WebSocket")) return XFALSE;
    if (pMsg->header.eType == DIRECTGATE_PKG_CMD) *pStatus = DirectGate_Client_HandleCmdMsg(pCli, pMsg);
    else if (pMsg->header.eType == DIRECTGATE_PKG_AUTH && pCli->eRelink == DIRECTGATE_RELINK_RESUME)
        *pStatus = DirectGate_Client_HandleAuthMsg(pCli, pMsg);

    return XTRUE;
}

static int DirectGate_Client_DispatchMessage(directgate_ctx_t *pCli, directgate_pkg_t *pMsg, const char *pTransport)
{
    XCHECK((pCli != NULL), XAPI_DISCONNECT);
    XCHECK((pMsg != NULL), XAPI_DISCONNECT);
    XCHECK((pMsg->pPackage != NULL), XAPI_DISCONNECT);

    int nRelinkStatus = XAPI_CONTINUE;
    if (pCli->eRelink != DIRECTGATE_RELINK_NONE && xstrcmp(pTransport, "WebSocket") &&
        DirectGate_Client_RelinkMessage(pCli, pMsg, &nRelinkStatus)) return nRelinkStatus;

    if (pCli->pRemote != NULL)
    {
        xbool_t bHandled = XFALSE;
        int nStatus = DirectGate_Client_DispatchRemote(pCli, pMsg, &bHandled);
        if (bHandled) return nStatus;
    }

    switch (pMsg->header.eType)
    {
        case DIRECTGATE_PKG_ERROR:
            return DirectGate_Client_HandleErrorMsg(pCli, pMsg);
        case DIRECTGATE_PKG_AUTH:
            return DirectGate_Client_HandleAuthMsg(pCli, pMsg);
        case DIRECTGATE_PKG_CMD:
            return DirectGate_Client_HandleCmdMsg(pCli, pMsg);
        case DIRECTGATE_PKG_WEBRTC:
            return DirectGate_Client_HandleWebRTCMsg(pCli, pMsg);
        case DIRECTGATE_PKG_FILE:
            return DirectGate_Client_HandleFileMsg(pCli, pMsg, pTransport);
        case DIRECTGATE_PKG_STATUS:
            return DirectGate_Client_HandleStatusMsg(pMsg, pTransport);
        case DIRECTGATE_PKG_DATA:
            return DirectGate_Client_HandleDataMsg(pCli, pMsg);
        case DIRECTGATE_PKG_ADMIN:
            return DirectGate_Client_HandleAdminMsg(pCli, pMsg);
        case DIRECTGATE_PKG_KEEPALIVE:
            return DirectGate_Client_HandleKeepaliveMsg(pCli, pMsg, pTransport);
        default:
            break;
    }

    xlogw("Unknown protocol message type: %s", xstrused(pMsg->header.pType) ? pMsg->header.pType : "N/A");
    return XAPI_CONTINUE;
}

static int DirectGate_Client_HandleEncryptedMsg(directgate_ctx_t *pCli, directgate_pkg_t *pMsg, const char *pTransport)
{
    /* A forward signing in afresh: what its last session still had on the way is nothing to it */
    if (!DirectGate_E2E_IsInitialized(&pCli->e2e) && pCli->bRelinkFresh)
    {
        xlogd("%s: Dropped a message of the session that ended", xstrused(pTransport) ? pTransport : "transport");
        return XAPI_CONTINUE;
    }

    if (!DirectGate_E2E_IsInitialized(&pCli->e2e))
    {
        xloge("%s: Encrypted message but E2E not initialized",
            xstrused(pTransport) ? pTransport : "transport");

        pCli->bSessionFailed = XTRUE;
        return XAPI_DISCONNECT;
    }

    xbyte_buffer_t inner;
    XByteBuffer_Init(&inner, XSTDNON, XFALSE);

    if (!DirectGate_Proto_DecryptPackage(&inner, pMsg, &pCli->e2e))
    {
        xlogw("%s: Dropped undecryptable message", xstrused(pTransport) ? pTransport : "transport");
        XByteBuffer_Clear(&inner);
        return XAPI_CONTINUE;
    }

    directgate_pkg_t innerMsg;
    if (!DirectGate_Package_Parse(&innerMsg, inner.pData, inner.nUsed))
    {
        xloge("%s: Failed to parse decrypted message", xstrused(pTransport) ? pTransport : "transport");
        XByteBuffer_Clear(&inner);
        pCli->bSessionFailed = XTRUE;
        return XAPI_DISCONNECT;
    }

    uint32_t nInnerSessionId = innerMsg.header.nSessionId;
    if (!DirectGate_Proto_BindInnerSessionId(pMsg->header.nSessionId, &innerMsg))
    {
        xloge("%s: Encrypted session id mismatch: sid(%u), innerSid(%u)",
            xstrused(pTransport) ? pTransport : "transport",
            pMsg->header.nSessionId, nInnerSessionId);

        DirectGate_Package_Clear(&innerMsg);
        XByteBuffer_Clear(&inner);
        pCli->bSessionFailed = XTRUE;
        return XAPI_DISCONNECT;
    }

    if (pCli->pWorker != NULL) DirectGate_Worker_OnHeard(pCli->pWorker);
    pCli->pMessage = inner.pData;
    pCli->nMessage = inner.nUsed;

    int nStatus = DirectGate_Client_DispatchMessage(pCli, &innerMsg, pTransport);
    DirectGate_Package_Clear(&innerMsg);
    XByteBuffer_Clear(&inner);
    return nStatus;
}

static int DirectGate_Client_HandleMessage(directgate_ctx_t *pCli, const uint8_t *pPayload, size_t nPayload, const char *pTransport)
{
    XCHECK((pCli != NULL), XAPI_DISCONNECT);
    XCHECK((pPayload != NULL), XAPI_CONTINUE);
    XCHECK((nPayload > 0), XAPI_CONTINUE);

    directgate_pkg_t msg;
    if (!DirectGate_Package_Parse(&msg, pPayload, nPayload))
    {
        xlogw("%s: Invalid protocol message", xstrused(pTransport) ? pTransport : "transport");
        pCli->bSessionFailed = XTRUE;
        return XAPI_DISCONNECT;
    }

    if (msg.header.eType == DIRECTGATE_PKG_NONE)
    {
        xlogw("%s: Message missing type", xstrused(pTransport) ? pTransport : "transport");
        DirectGate_Package_Clear(&msg);
        pCli->bSessionFailed = XTRUE;
        return XAPI_DISCONNECT;
    }

    int nStatus = XAPI_CONTINUE;
    if (msg.header.eType == DIRECTGATE_PKG_ENCRYPTED)
    {
        nStatus = DirectGate_Client_HandleEncryptedMsg(pCli, &msg, pTransport);
    }
    else if (!DirectGate_Proto_ClientAcceptsPlain(msg.header.eType,
        (pCli->bAuthDone && !DirectGate_Client_IsResumingOn(pCli, pTransport)) ? XTRUE : XFALSE))
    {
        xloge("%s: Protocol violation: unencrypted '%s' %s auth",
            xstrused(pTransport) ? pTransport : "transport",
            xstrused(msg.header.pType) ? msg.header.pType : "N/A",
            pCli->bAuthDone ? "after" : "before");

        pCli->bSessionFailed = XTRUE;
        nStatus = XAPI_DISCONNECT;
    }
    else
    {
        pCli->pMessage = pPayload;
        pCli->nMessage = nPayload;
        nStatus = DirectGate_Client_DispatchMessage(pCli, &msg, pTransport);
    }

    DirectGate_Package_Clear(&msg);
    return nStatus;
}

/* WebRTC data channel callback: dispatch protocol messages through the same path as WebSocket */
static void DirectGate_Client_WebRTC_DataCb(const uint8_t *pData, size_t nLen, void *pCtx)
{
    directgate_ctx_t *pCli = (directgate_ctx_t*)pCtx;
    XCHECK_VOID((pCli != NULL));
    XCHECK_VOID((pData != NULL));
    XCHECK_VOID((nLen > 0));

    DirectGate_Channel_OnHeard(&pCli->channel, XTime_GetMonoMs());
    if (DirectGate_Client_HandleMessage(pCli, pData, nLen, "WebRTC") < 0) g_bFinish = XTRUE;
}

static int DirectGate_Client_SendRole(directgate_ctx_t *pCli, const char *pRole, const char *pAgentId)
{
    xjson_obj_t *pHeader = DirectGate_Proto_BuildRole(pRole, pAgentId);
    XCHECK((pHeader != NULL), XAPI_DISCONNECT);

    if (pCli->pCfg != NULL && xstrused(pCli->pCfg->sAccessToken))
        XJSON_AddString(pHeader, "accessToken", pCli->pCfg->sAccessToken);

    /* The relay's own message: plain even on a link a signed-in session is resumed on */
    int nStatus = DirectGate_Client_SendPlain(pCli, pHeader);
    XJSON_FreeObject(pHeader);
    return nStatus;
}

/* Whether this run resumes its session on a new relay link when it loses its own: it says so in its hello, and the
   agent keeps the session for it meanwhile. Not on a worker's connection, and not to authorize a key and stop. */
static xbool_t DirectGate_Client_Resumes(const directgate_ctx_t *pCli)
{
    return (!pCli->bLink && pCli->pWorker == NULL && !pCli->bAddKeyMode) ? XTRUE : XFALSE;
}

static int DirectGate_Client_SendKeyHello(directgate_ctx_t *pCli)
{
    const directgate_cfg_t *pCfg = pCli->pCfg;

    if (!DirectGate_KeyAuth_ClientInit(&pCli->keyauth, pCfg->sDeviceId, &pCli->key, pCli->sAgentPub))
    {
        xloge("KeyAuth: Failed to initialize client state");
        return XAPI_DISCONNECT;
    }

    char sClientPubB64[DIRECTGATE_KEYAUTH_PUB_B64_SIZE];
    char sClientEphB64[DIRECTGATE_KEYAUTH_PUB_B64_SIZE];
    char sNonceHex[(DIRECTGATE_KEYAUTH_NONCE_SIZE * 2) + 1];

    if (!DirectGate_KeyAuth_ClientBuildHello(&pCli->keyauth,
            sClientPubB64, sizeof(sClientPubB64),
            sClientEphB64, sizeof(sClientEphB64),
            sNonceHex, sizeof(sNonceHex)))
    {
        xloge("KeyAuth: Failed to build hello");
        return XAPI_DISCONNECT;
    }

    xjson_obj_t *pHeader = DirectGate_Proto_BuildAuthKeyHello(pCfg->sDeviceId, sClientPubB64, sClientEphB64, sNonceHex, pCli->nSessionId);
    XCHECK((pHeader != NULL), XAPI_DISCONNECT);
    if (DirectGate_Client_Resumes(pCli)) XJSON_AddBool(pHeader, "resumable", XTRUE);

    int nStatus = DirectGate_Client_SendMsg(pCli, pHeader, NULL, 0);
    XJSON_FreeObject(pHeader);

    if (nStatus >= 0) xlogi("KeyAuth: Auth hello sent");
    return nStatus;
}

static int DirectGate_Client_SendAuthHello(directgate_ctx_t *pCli)
{
    XCHECK((pCli != NULL), XAPI_DISCONNECT);
    XCHECK((pCli->pWsSession != NULL), XAPI_DISCONNECT);

    const directgate_cfg_t *pCfg = pCli->pCfg;
    XCHECK((pCfg != NULL), XAPI_DISCONNECT);

    /* The key is tried first; the password is only reached when there is no
     * usable key, or after the host has turned one down. */
    if (pCli->bUseKeyAuth) return DirectGate_Client_SendKeyHello(pCli);

    if (!xstrused(pCfg->sDeviceId) || (!xstrused(pCfg->sSecret) && !pCli->srpCred.bSet))
    {
        xloge("SRP: Failed to send hello, auth is not configured");
        return XAPI_DISCONNECT;
    }

    char sAHex[1024];
    char sNonceHex[(DIRECTGATE_SRP_NONCE_SIZE * 2) + 1];

    if (!DirectGate_SRP_ClientGenerateA(&pCli->srp, sAHex, sizeof(sAHex), sNonceHex, sizeof(sNonceHex)))
    {
        xloge("SRP: Failed to generate client public value");
        return XAPI_DISCONNECT;
    }

    xjson_obj_t *pHeader = DirectGate_Proto_BuildAuthHello(pCfg->sDeviceId, sAHex, sNonceHex, pCli->nSessionId);
    XCHECK((pHeader != NULL), XAPI_DISCONNECT);
    if (DirectGate_Client_Resumes(pCli)) XJSON_AddBool(pHeader, "resumable", XTRUE);

    int nStatus = DirectGate_Client_SendMsg(pCli, pHeader, NULL, 0);
    XJSON_FreeObject(pHeader);

    if (nStatus >= 0) xlogi("SRP: Auth hello sent");
    return nStatus;
}

static int DirectGate_Client_SendData(directgate_ctx_t *pCli, const uint8_t *pPayload, size_t nLength)
{
    XCHECK((pCli != NULL), XAPI_DISCONNECT);
    XCHECK((pPayload != NULL || !nLength), XAPI_DISCONNECT);

    if (pCli->bAuthDone && !DirectGate_E2E_IsInitialized(&pCli->e2e))
    {
        xloge("E2E is active but keys are not initialized");
        return XAPI_DISCONNECT;
    }

    xjson_obj_t *pHeader = DirectGate_Proto_BuildData(pCli->nSessionId);
    XCHECK((pHeader != NULL), XAPI_DISCONNECT);

    int nStatus = DirectGate_Client_SendMsg(pCli, pHeader, pPayload, nLength);
    XJSON_FreeObject(pHeader);
    return nStatus;
}

static int DirectGate_Client_SendResize(directgate_ctx_t *pCli)
{
    XCHECK((pCli != NULL), XAPI_DISCONNECT);

    /* Sent once signed in, the size of the moment: one taken before would be marked sent and never reach the device */
    if (!DirectGate_Client_IsLive(pCli)) return XAPI_CONTINUE;

    struct winsize size;
#ifdef _WIN32
    CONSOLE_SCREEN_BUFFER_INFO bufInfo;
    XCHECK(GetConsoleScreenBufferInfo(GetStdHandle(STD_OUTPUT_HANDLE), &bufInfo),
        xthrowr(XAPI_CONTINUE, "Failed to get terminal size: error(%lu)", GetLastError()));

    memset(&size, 0, sizeof(size));
    size.ws_col = (unsigned short)(bufInfo.srWindow.Right - bufInfo.srWindow.Left + 1);
    size.ws_row = (unsigned short)(bufInfo.srWindow.Bottom - bufInfo.srWindow.Top + 1);
#else
    XCHECK((!ioctl(STDOUT_FILENO, TIOCGWINSZ, &size)),
        xthrowr(XAPI_CONTINUE, "Failed to get terminal size: errno(%d)", errno));
#endif

    XCHECK((size.ws_row > 0 || size.ws_col > 0),
        xthrowr(XAPI_CONTINUE, "Invalid terminal size: (%d), cols(%d)", size.ws_row, size.ws_col));

    if (pCli->bHaveSize &&
        pCli->lastSize.ws_row == size.ws_row &&
        pCli->lastSize.ws_col == size.ws_col &&
        pCli->lastSize.ws_xpixel == size.ws_xpixel &&
        pCli->lastSize.ws_ypixel == size.ws_ypixel)
    {
        return XAPI_CONTINUE;
    }

    xlogd("Terminal resized: rows(%d), cols(%d), xpixel(%d), ypixel(%d)",
        size.ws_row, size.ws_col, size.ws_xpixel, size.ws_ypixel);

    xjson_obj_t *pHeader = DirectGate_Proto_BuildResize(
        size.ws_row, size.ws_col, size.ws_xpixel,
        size.ws_ypixel, pCli->nSessionId);
    XCHECK((pHeader != NULL), XAPI_DISCONNECT);

    int nStatus = DirectGate_Client_SendMsg(pCli, pHeader, NULL, 0);
    XJSON_FreeObject(pHeader);

    if (nStatus >= 0)
    {
        pCli->lastSize = size;
        pCli->bHaveSize = XTRUE;
    }

    return nStatus;
}

static int DirectGate_Client_SendCmdStart(directgate_ctx_t *pCli, const char *pMode)
{
    XCHECK((pCli != NULL), XAPI_DISCONNECT);

    xjson_obj_t *pHeader = DirectGate_Proto_BuildCmd("start", NULL, NULL, pMode, pCli->nSessionId);
    XCHECK((pHeader != NULL), XAPI_DISCONNECT);

    int nStatus = DirectGate_Client_SendMsg(pCli, pHeader, NULL, 0);
    XJSON_FreeObject(pHeader);
    return nStatus;
}

static xbool_t DirectGate_Client_ExtractRoutingKey(const char *pToken, char *pRkBuf, size_t nRkSize)
{
    XCHECK((pToken != NULL), XFALSE);
    XCHECK((pRkBuf != NULL), XFALSE);
    pRkBuf[0] = XSTR_NUL;

    xjwt_t jwt;
    if (XJWT_Parse(&jwt, pToken, strlen(pToken), NULL, 0) != XSTDOK)
    {
        XJWT_Destroy(&jwt);
        return XFALSE;
    }

    xjson_obj_t *pPayload = XJWT_GetPayloadObj(&jwt);
    if (pPayload == NULL)
    {
        XJWT_Destroy(&jwt);
        return XFALSE;
    }

    const char *pRk = XJSON_GetString(XJSON_GetObject(pPayload, "rk"));
    if (!xstrused(pRk))
    {
        XJWT_Destroy(&jwt);
        return XFALSE;
    }

    xstrncpy(pRkBuf, nRkSize, pRk);
    XJWT_Destroy(&jwt);
    return XTRUE;
}

static int DirectGate_Client_HandshakeRequest(xapi_ctx_t *pCtx, xapi_session_t *pSession)
{
    XCHECK((pSession != NULL), XAPI_DISCONNECT);
    XCHECK((pCtx != NULL), XAPI_DISCONNECT);
    xhttp_t *pHandle = (xhttp_t*)pSession->pPacket;

    directgate_ctx_t *pCli = (directgate_ctx_t*)pSession->pSessionData;
    if (pCli != NULL && pCli->pCfg != NULL)
    {
        directgate_cfg_t *pCfg = (directgate_cfg_t*)pCli->pCfg;

        /* Extract routing key from JWT if not explicitly configured */
        if (!xstrused(pCfg->sRoutingKey) && xstrused(pCfg->sAccessToken))
        {
            if (DirectGate_Client_ExtractRoutingKey(pCfg->sAccessToken, pCfg->sRoutingKey, sizeof(pCfg->sRoutingKey)))
                xlogd("Extracted routing key from access token: rk(%s)", pCfg->sRoutingKey);
            else
                xlogw("Failed to extract routing key from access token");
        }

        if (xstrused(pCfg->sRoutingKey))
        {
            char sUri[XHTTP_URL_MAX];
            const char *pSep = strchr(pHandle->sUri, '?') != NULL ? "&" : "?";
            xstrncpyf(sUri, sizeof(sUri), "%s%srk=%s", pHandle->sUri, pSep, pCfg->sRoutingKey);
            xstrncpy(pHandle->sUri, sizeof(pHandle->sUri), sUri);

            /* Reassemble the HTTP request with the updated URI */
            const uint8_t *pContent = XHTTP_GetBody(pHandle);
            size_t nLength = XHTTP_GetBodySize(pHandle);
            uint8_t *pBuffer = NULL;

            if (nLength > 0)
            {
                pBuffer = (uint8_t*)malloc(nLength);
                XCHECK((pBuffer != NULL), XAPI_DISCONNECT);
                memcpy(pBuffer, pContent, nLength);
            }

            XByteBuffer_Clear(&pHandle->rawData);
            pHandle->nComplete = XFALSE;

            xbool_t bAssembled = XHTTP_Assemble(pHandle, pBuffer, nLength) != NULL;
            free(pBuffer);

            XCHECK((bAssembled), xthrowr(XAPI_DISCONNECT, "Failed to reassemble handshake request"));
        }
    }

    xlogi("Sending handshake request: fd(%d), uri(%s), buff(%zu)",
        (int)pSession->sock.nFD, pHandle->sUri, pHandle->rawData.nUsed);

    char *pHeader = XHTTP_GetHeaderRaw(pHandle);
    if (pHeader != NULL)
    {
        xlogt("Raw request header:\n\n%s", pHeader);
        free(pHeader);
    }

    return XAPI_CONTINUE;
}

static int DirectGate_Client_HandshakeResponse(xapi_ctx_t *pCtx, xapi_session_t *pSession)
{
    XCHECK((pSession != NULL), XAPI_DISCONNECT);
    XCHECK((pCtx != NULL), XAPI_DISCONNECT);

    directgate_ctx_t *pCli = (directgate_ctx_t*)pSession->pSessionData;
    xhttp_t *pHandle = (xhttp_t*)pSession->pPacket;

    xlogi("Received handshake response: fd(%d), buff(%zu)",
        (int)pSession->sock.nFD, pHandle->rawData.nUsed);

    char *pHeader = XHTTP_GetHeaderRaw(pHandle);
    if (pHeader != NULL)
    {
        xlogt("Raw answer response:\n\n%s", pHeader);
        free(pHeader);
    }

    if (pCli != NULL && !pCli->bRoleSent)
    {
        pCli->bRoleSent = XTRUE;
        const directgate_cfg_t *pCfg = pCli->pCfg;
        XCHECK((pCfg != NULL), XAPI_DISCONNECT);

        const char *pDeviceId = pCli->pCfg ? pCli->pCfg->sDeviceId : NULL;
        if (!xstrused(pDeviceId))
        {
            xloge("Missing device ID");
            return XAPI_DISCONNECT;
        }

        int nStatus = DirectGate_Client_SendRole(pCli, "client", pDeviceId);
        if (nStatus < 0) return nStatus;

        /* A session resumed on this link signs in no more: the agent's start comes, and the resume answers it */
        if (pCli->eRelink != DIRECTGATE_RELINK_NONE && !pCli->bRelinkFresh)
        {
            xlogi("Waiting for start command to resume the session: prevSid(%u)", pCli->nResumeSid);
            return nStatus;
        }

        /* Key auth carries no password, so only the SRP path needs a secret
         * here; both wait for the same start command before saying hello. */
        if (!pCli->bUseKeyAuth && !xstrused(pCfg->sSecret) && !pCli->srpCred.bSet)
        {
            xloge("SRP: Auth is not configured");
            return XAPI_DISCONNECT;
        }

        xlogi("Waiting for start command to begin %s authentication",
            pCli->bUseKeyAuth ? "key" : "SRP");

        return nStatus;
    }

    return XAPI_CONTINUE;
}

/* What was read from stdin goes where this run takes it: a session's requests, a remote command's input,
   or what is typed into the terminal. nRead 0 is its end, and XAPI_DISCONNECT ends the reading of it. */
static int DirectGate_Client_TakeStdin(directgate_ctx_t *pCli, const uint8_t *pData, size_t nRead)
{
    if (nRead == 0 && pCli->pRemote == NULL)
    {
        g_bFinish = XTRUE;
        return XAPI_CONTINUE;
    }

    /* A session's requests: kept until a line is complete, a bounded amount at a time */
    if (pCli->bServe)
    {
        if (nRead == 0)
        {
            pCli->bServeEof = XTRUE;
            return XAPI_DISCONNECT;
        }

        if (pCli->serveIn.nUsed + nRead > DIRECTGATE_REMOTE_REQUEST_MAX ||
            XByteBuffer_Add(&pCli->serveIn, pData, nRead) <= 0)
        {
            xloge("A session request is larger than %u bytes", DIRECTGATE_REMOTE_REQUEST_MAX);
            pCli->nServeExit = DIRECTGATE_REMOTE_EXIT_FAILED;
            g_bFinish = XTRUE;
            return XAPI_DISCONNECT;
        }

        return XAPI_CONTINUE;
    }

    /* A remote command's input: read only once it runs. End of file ends the reading of stdin,
       and the command reads its own end of file; the session goes on until the command exits. */
    if (pCli->pRemote != NULL)
    {
        if (nRead == 0)
        {
            DirectGate_Remote_SendEof(pCli->pRemote);
            return XAPI_DISCONNECT;
        }

        return DirectGate_Remote_SendInput(pCli->pRemote, pData, nRead) == XSTDOK ? XAPI_CONTINUE : XAPI_DISCONNECT;
    }

    /* Typed before the link was up is dropped; once signed in, the session takes it on whatever route it has */
    if (!pCli->bAuthDone && (pCli->pWsSession == NULL || !pCli->pWsSession->bHandshakeDone)) return XAPI_CONTINUE;

    /* Don't let client input break the session while auth is pending.
     * Keyed on the handshake itself, not on the password, or a key
     * authenticated session would pass keystrokes through early. */
    if (!pCli->bAuthDone)
    {
        if (!pCli->bInputBlocked)
        {
            xlogi("Waiting for authentication - input is temporarily blocked");
            pCli->bInputBlocked = XTRUE;
        }

        return XAPI_CONTINUE;
    }

    return DirectGate_Client_SendData(pCli, pData, nRead) < 0 ? XAPI_DISCONNECT : XAPI_CONTINUE;
}

/* stdin is over, read to its end or failed: a session takes no more requests, and a remote command reads end of file */
static void DirectGate_Client_EndStdin(directgate_ctx_t *pCli)
{
    if (pCli->bServe) pCli->bServeEof = XTRUE;
    else if (pCli->pRemote != NULL && !g_bFinish) DirectGate_Remote_SendEof(pCli->pRemote);
}

/* Reads a stdin the event loop cannot watch, never waiting for it: -1 with EAGAIN when it has nothing yet. A file or
   /dev/null always has something, if only its end; any other device is asked first, so the loop never blocks on it. */
static int DirectGate_Client_ReadDirect(uint8_t *pBuffer, size_t nSize)
{
#ifdef _WIN32
    /* The pump thread reads every kind of stdin there: none is read this way */
    (void)pBuffer;
    (void)nSize;
    errno = EBADF;
    return -1;
#else
    struct pollfd pfd = { STDIN_FILENO, POLLIN, 0 };
    int nReady = poll(&pfd, 1, 0);
    if (nReady == 0) errno = EAGAIN;
    if (nReady <= 0) return -1;

    return (int)read(STDIN_FILENO, pBuffer, nSize);
#endif
}

/* What the route of this run's messages holds unsent, decided as DirectGate_Client_SendMsg decides it: the data
   channel's buffer while the channel carries them, else the relay socket's - or the link's to a worker */
static size_t DirectGate_Client_GetQueued(const directgate_ctx_t *pCli)
{
    if (!pCli->bLink && !pCli->bRelayOnly && DirectGate_WebRTC_IsConnected(&pCli->webrtc))
    {
        int nBuffered = DirectGate_WebRTC_GetBufferedAmount(&pCli->webrtc);
        return (nBuffered > 0 ? (size_t)nBuffered : 0) + pCli->held.nUsed;
    }

    return pCli->pWsSession != NULL ? pCli->pWsSession->txBuffer.nUsed : 0;
}

/*
    A stdin the event loop cannot watch (bStdinDirect) is read on its passes
    instead. A session's requests are read one line ahead of the operation
    that runs; anything else while the route it takes holds less than the
    window, as an upload is read - nQueued is what that route holds. A pipe
    or a terminal is read on its own events, by DirectGate_Client_HandleStdin.
*/
static void DirectGate_Client_PumpStdin(directgate_ctx_t *pCli, size_t nQueued)
{
    for (int nRound = 0; nRound < 64 && pCli->bStdinDirect && !g_bFinish; nRound++)
    {
        if (pCli->bServe)
        {
            const xbyte_buffer_t *pIn = &pCli->serveIn;
            if (pCli->bServeBusy || (pIn->nUsed && memchr(pIn->pData, '\n', pIn->nUsed) != NULL)) return;
        }
        else if (nQueued >= DIRECTGATE_REMOTE_TX_WINDOW || DirectGate_Remote_IsDone(pCli->pRemote)) return;

        uint8_t sBuffer[XFILE_CHUNK_SIZE];
        int nRead = DirectGate_Client_ReadDirect(sBuffer, sizeof(sBuffer));
        if (nRead < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) return;

        /* An error is never taken for an end of file, which would hand the command input cut short as if whole:
           the command's operation fails, so does a session, and a terminal reads no more of it */
        if (nRead < 0)
        {
            const char *pError = strerror(errno);
            char sReason[XSTR_MID];
            xstrncpyf(sReason, sizeof(sReason), "cannot read stdin: %s", pError);

            if (pCli->bServe)
            {
                xloge("Cannot read the session's requests: %s", pError);
                pCli->nServeExit = DIRECTGATE_REMOTE_EXIT_FAILED;
                g_bFinish = XTRUE;
            }
            else if (pCli->pRemote != NULL) DirectGate_Remote_Abort(pCli->pRemote, sReason);
            else xloge("Cannot read the terminal's input: %s", pError);
        }

        /* A terminal's input that ends is closed as a pipe's is, and the terminal stays open: what was typed may end it */
        int nStatus = XAPI_DISCONNECT;
        if (nRead > 0 || (nRead == 0 && pCli->pRemote != NULL))
            nStatus = DirectGate_Client_TakeStdin(pCli, sBuffer, (size_t)nRead);

        if (nRead > 0 && nStatus != XAPI_DISCONNECT)
        {
            nQueued += (size_t)nRead;
            continue;
        }

        pCli->bStdinDirect = XFALSE;
        if (nStatus == XAPI_DISCONNECT) DirectGate_Client_EndStdin(pCli);
        return;
    }
}

static int DirectGate_Client_HandleStdin(xapi_session_t *pSession)
{
    XCHECK((pSession != NULL), XAPI_DISCONNECT);
    XCHECK((pSession->pSessionData != NULL), XAPI_DISCONNECT);

    directgate_ctx_t *pCli = (directgate_ctx_t*)pSession->pSessionData;
    XCHECK((pCli->pWsSession != NULL || pCli->eRelink != DIRECTGATE_RELINK_NONE), XAPI_DISCONNECT);

    /* One read per wakeup: the poll is level triggered, so whatever is left fires again, and a second read in a
       row would block the whole loop whenever stdin is not in non-blocking mode (it is not a tty, raw mode was
       never entered). */
    uint8_t sBuffer[XSTR_BIG];
#ifdef _WIN32
    int nRead = recv(g_nStdinBridge[0], (char*)sBuffer, (int)sizeof(sBuffer), 0);
#else
    ssize_t nRead = read(STDIN_FILENO, sBuffer, sizeof(sBuffer));
#endif

    if (nRead < 0)
    {
#ifdef _WIN32
        int nError = WSAGetLastError();
        if (nError == WSAEINTR || nError == WSAEWOULDBLOCK) return XAPI_CONTINUE;
#else
        if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) return XAPI_CONTINUE;
#endif
        return XAPI_DISCONNECT;
    }

    return DirectGate_Client_TakeStdin(pCli, sBuffer, (size_t)nRead);
}

/* From the worker that keeps the connection: the device's messages, already decrypted, and the connection's end */
static int DirectGate_Client_HandleLink(xapi_session_t *pSession)
{
    directgate_ctx_t *pCli = (directgate_ctx_t*)pSession->pSessionData;
    XCHECK((pCli != NULL && pCli->pRemote != NULL), XAPI_DISCONNECT);

    xbyte_buffer_t *pBuffer = &pSession->rxBuffer;
    directgate_worker_frame_t frame;
    size_t nOffset = 0;
    int nStatus = XAPI_CONTINUE;

    while (nStatus == XAPI_CONTINUE)
    {
        XSTATUS nNext = DirectGate_Worker_NextFrame(&frame, pBuffer->pData + nOffset, pBuffer->nUsed - nOffset,
            DIRECTGATE_WORKER_FRAME_MAX);
        if (nNext == XSTDNON) break;

        directgate_pkg_t msg;
        if (nNext == XSTDOK && frame.eKind == DIRECTGATE_WORKER_LOST)
        {
            char sReason[XSTR_MIN];
            size_t nLength = frame.nLength < sizeof(sReason) - 1 ? frame.nLength : sizeof(sReason) - 1;
            memcpy(sReason, frame.pData, nLength);
            sReason[nLength] = XSTR_NUL;

            if (!DirectGate_Remote_IsDone(pCli->pRemote)) DirectGate_Remote_Abort(pCli->pRemote, sReason);
            nStatus = XAPI_DISCONNECT;
        }
        else if (nNext != XSTDOK || frame.eKind != DIRECTGATE_WORKER_PACKAGE ||
                 !DirectGate_Package_Parse(&msg, frame.pData, frame.nLength))
        {
            xloge("The worker that keeps the connection sent something that is not a message");
            nStatus = XAPI_DISCONNECT;
        }
        else
        {
            nOffset += frame.nTotal;
            nStatus = DirectGate_Client_DispatchMessage(pCli, &msg, "Worker");
            DirectGate_Package_Clear(&msg);
        }
    }

    if (nStatus == XAPI_CONTINUE && nOffset) XByteBuffer_Advance(pBuffer, nOffset);
    return nStatus;
}

static int DirectGate_Client_HandleFrame(xapi_ctx_t *pCtx, xapi_session_t *pSession)
{
    XCHECK((pSession != NULL), XAPI_DISCONNECT);
    XCHECK((pCtx != NULL), XAPI_DISCONNECT);

    if (pSession->eRole == XAPI_CUSTOM)
    {
        directgate_ctx_t *pCli = (directgate_ctx_t*)pSession->pSessionData;
        if (pCli != NULL && (int)pSession->sock.nFD == DirectGate_WebRTC_GetPipeFd(&pCli->webrtc))
        {
            DirectGate_WebRTC_ProcessQueue(&pCli->webrtc);
            return XAPI_CONTINUE;
        }
        return DirectGate_Client_HandleStdin(pSession);
    }

    if (pSession->eRole == XAPI_PEER) return DirectGate_Client_HandleLink(pSession);

    xws_frame_t *pFrame = (xws_frame_t*)pSession->pPacket;
    XCHECK((pFrame != NULL), XAPI_DISCONNECT);

    /* Anything from the relay, its answer to a probe included, says the link lives */
    directgate_ctx_t *pLinkCli = (directgate_ctx_t*)pSession->pSessionData;
    if (pLinkCli != NULL && pSession == pLinkCli->pWsSession)
    {
        pLinkCli->nRelayHeardMs = XTime_GetMonoMs();
        pLinkCli->nRelayProbeDueMs = 0;
    }

    xlogt("Received WS frame: fd(%d), type(%s), fin(%s), hdr(%zu), pl(%zu), buff(%zu)",
        (int)pSession->sock.nFD, XWS_FrameTypeStr(pFrame->eType), pFrame->bFin?"true":"false",
        pFrame->nHeaderSize, pFrame->nPayloadLength, pFrame->buffer.nUsed);

    if (pFrame->eType == XWS_PING)
        return DirectGate_WebSock_SendPong(pSession, pFrame);

    if (pFrame->eType == XWS_CLOSE)
        return XAPI_DISCONNECT;

    const uint8_t *pPayload = XWebFrame_GetPayload(pFrame);
    size_t nLength = XWebFrame_GetPayloadLength(pFrame);

    if (pPayload == NULL || !nLength) return XAPI_CONTINUE;
    if (pFrame->eType != XWS_BINARY) return XAPI_CONTINUE;

    directgate_ctx_t *pCli = (directgate_ctx_t*)pSession->pSessionData;
    XCHECK((pCli != NULL), XAPI_DISCONNECT);
    return DirectGate_Client_HandleMessage(pCli, pPayload, nLength, "WebSocket");
}

/* The link never came back, or the session cannot be resumed on it: the session ends, and says why */
static void DirectGate_Client_GiveUp(directgate_ctx_t *pCli, const char *pReason)
{
    DirectGate_Relink_Release(pCli->pRelinkJob);
    pCli->pRelinkJob = NULL;
    pCli->eRelink = DIRECTGATE_RELINK_NONE;
    pCli->bRelinkGaveUp = XTRUE;
    pCli->bSessionFailed = XTRUE;
    g_bFinish = XTRUE;

    /* A remote operation says it on its own stderr, as it says every failure. A terminal's last line is this one, on
       a new line of the terminal given back: the session's output muted the log, and the session is over. */
    if (pCli->pRemote == NULL)
    {
        if (pCli->bLogMuted)
        {
            if (pCli->io.bRaw) DirectGate_Client_WriteAll(STDERR_FILENO, "\r\n", 2);
            DirectGate_Client_RestoreIO(&pCli->io);
            xlog_screen(XTRUE);
            pCli->bLogMuted = XFALSE;
        }

        xloge("The connection to the device was lost: %s", pReason);
        return;
    }

    xlogn("The connection to the device was lost: %s", pReason);
    if (!pCli->bServe || pCli->bServeBusy) DirectGate_Remote_Abort(pCli->pRemote, "the connection to the device was lost");
    if (pCli->bServe && pCli->bServeBusy) DirectGate_Client_ServeComplete(pCli);
    if (pCli->bServe) pCli->nServeExit = DIRECTGATE_REMOTE_EXIT_FAILED;
}

/* The session cannot be resumed: a forward signs in afresh on the next link, its listeners kept for the new session */
static void DirectGate_Client_DropSession(directgate_ctx_t *pCli)
{
    DirectGate_Forward_Reset(pCli->pRemote);
    DirectGate_WebRTC_Destroy(&pCli->webrtc);
    DirectGate_Channel_Init(&pCli->channel, &pCli->webrtc, DirectGate_Client_ChannelSignal, pCli);

    XByteBuffer_Clear(&pCli->held);
    XByteBuffer_Init(&pCli->held, XSTDNON, XFALSE);

    DirectGate_E2E_Clear(&pCli->e2e);
    DirectGate_E2E_Init(&pCli->e2e);
    DirectGate_KeyAuth_Cleanse(&pCli->keyauth);
    DirectGate_SRP_ClientCleanse(&pCli->srp);
    if (!DirectGate_SRP_ClientInit(&pCli->srp)) xloge("Failed to initialize SRP client context");

    pCli->bAuthDone = XFALSE;
    pCli->bAgentResumes = XFALSE;
    pCli->bChannelWait = XFALSE;
    pCli->bChannelUsed = XFALSE;
    pCli->bRelayOnly = XFALSE;
    pCli->bRelinkFresh = XTRUE;
}

/* The next attempt, on the workspace's schedule. XFALSE when there is to be none: the session ended. */
static xbool_t DirectGate_Client_ScheduleRelink(directgate_ctx_t *pCli, uint64_t nNowMs)
{
    DirectGate_Relink_Release(pCli->pRelinkJob);
    pCli->pRelinkJob = NULL;

    uint64_t nAwayMs = nNowMs - pCli->nRelinkLostMs;

    /* Past the time the agent keeps a session for its resume: a forward signs in afresh, anything else is over */
    if (!pCli->bRelinkFresh && nAwayMs >= DIRECTGATE_CLIENT_RESUME_MS)
    {
        if (!DirectGate_Forward_IsListening(pCli->pRemote))
        {
            DirectGate_Client_GiveUp(pCli, "the relay could not be reached again in time");
            return XFALSE;
        }

        xlogn("The session can no longer be resumed, the forward signs in again: awayMs(%llu)", (unsigned long long)nAwayMs);
        DirectGate_Client_DropSession(pCli);
    }

    if (nAwayMs >= DIRECTGATE_CLIENT_RELINK_GIVE_UP_MS)
    {
        DirectGate_Client_GiveUp(pCli, "the relay could not be reached again");
        return XFALSE;
    }

    size_t nIndex = XSTD_MIN((size_t)pCli->nRelinkAttempt, XARR_SIZE(g_nRelinkDelays) - 1);
    pCli->nRelinkDueMs = nNowMs + g_nRelinkDelays[nIndex];
    pCli->eRelink = DIRECTGATE_RELINK_WAIT;
    pCli->nRelinkAttempt++;

    xlogd("Relay link attempt scheduled: attempt(%u), inMs(%u), fresh(%d)",
        pCli->nRelinkAttempt, g_nRelinkDelays[nIndex], pCli->bRelinkFresh);

    return XTRUE;
}

/*
 * The session's relay link is gone. It goes on when it can: its data channel carries it while it is resumed on a new
 * link, or a forward signs in afresh for its listeners (bFresh, or no channel to carry it). XFALSE when it cannot.
 */
static xbool_t DirectGate_Client_LoseLink(directgate_ctx_t *pCli, xbool_t bFresh, const char *pReason)
{
    if (g_bFinish || pCli->bLink || pCli->pWorker != NULL || pCli->bAddKeyMode) return XFALSE;
    if (pCli->bKeyAuthFailed || pCli->bAuthRefused || DirectGate_Remote_IsDone(pCli->pRemote)) return XFALSE;

    xbool_t bForward = DirectGate_Forward_IsListening(pCli->pRemote);
    xbool_t bResume = (!bFresh && pCli->bAuthDone && pCli->bAgentResumes && pCli->nSessionId && !pCli->bRelayOnly &&
                       DirectGate_WebRTC_IsConnected(&pCli->webrtc)) ? XTRUE : XFALSE;

    if (!bResume && !bForward) return XFALSE;
    uint64_t nNowMs = XTime_GetMonoMs();

    /* A session that lived long was a healthy one: the schedule starts over. One that keeps dying young is a flap. */
    if (!pCli->nLinkUpMs || nNowMs - pCli->nLinkUpMs >= DIRECTGATE_CLIENT_RELINK_STABLE_MS)
    {
        pCli->nRelinkFlaps = 0;
        pCli->nRelinkAttempt = 0;
    }
    else if (++pCli->nRelinkFlaps >= DIRECTGATE_CLIENT_RELINK_FLAPS)
    {
        DirectGate_Client_GiveUp(pCli, "it kept dropping");
        return XFALSE;
    }

    pCli->nRelinkLostMs = nNowMs;
    pCli->nLinkUpMs = 0;
    pCli->nResumeSid = bResume ? pCli->nSessionId : 0;
    pCli->bRelinkFresh = XFALSE;

    if (bResume)
    {
        xlogn("The relay link was lost (%s), the session goes on over its data channel: sid(%u)", pReason, pCli->nSessionId);
    }
    else
    {
        xlogn("The session under the forward was lost (%s), it signs in again: sid(%u)", pReason, pCli->nSessionId);
        DirectGate_Client_DropSession(pCli);
    }

    return DirectGate_Client_ScheduleRelink(pCli, nNowMs);
}

/* The session under a forward ended, or its channel did: the forward goes on with a new session, on a new link.
   The link in use is closed at the next pass, outside of whatever event of its own this came from. */
static int DirectGate_Client_RestartForward(directgate_ctx_t *pCli, const char *pReason)
{
    if (DirectGate_Client_LoseLink(pCli, XTRUE, pReason))
    {
        pCli->bDropLink = pCli->pWsSession != NULL ? XTRUE : XFALSE;
        return XAPI_CONTINUE;
    }

    if (!DirectGate_Remote_IsDone(pCli->pRemote)) DirectGate_Remote_Abort(pCli->pRemote, pReason);
    g_bFinish = XTRUE;
    return XAPI_DISCONNECT;
}

/* The relay link closed. XTRUE when the session goes on without it: a new link is on its way. */
static xbool_t DirectGate_Client_OnLinkClosed(directgate_ctx_t *pCli)
{
    pCli->pWsSession = NULL;
    pCli->bRoleSent = XFALSE;
    pCli->bDropLink = XFALSE;
    pCli->nRelayProbeDueMs = 0;
    if (g_bFinish || pCli->pApi == NULL) return XFALSE;

    /* The session's own link; or one closed on purpose, by a forward that starts over */
    if (pCli->eRelink == DIRECTGATE_RELINK_NONE) return DirectGate_Client_LoseLink(pCli, XFALSE, "the relay link closed");
    if (pCli->eRelink == DIRECTGATE_RELINK_WAIT || pCli->eRelink == DIRECTGATE_RELINK_PREPARE) return XTRUE;

    if (pCli->bAuthRefused)
    {
        DirectGate_Client_GiveUp(pCli, "the device refused the new sign-in");
        return XFALSE;
    }

    /* A resume asked for and not answered may have moved the session or not:
       it is not asked for again, and only a forward goes on, signing in afresh */
    if (pCli->eRelink == DIRECTGATE_RELINK_RESUME && !pCli->bRelinkFresh)
    {
        if (!DirectGate_Forward_IsListening(pCli->pRemote))
        {
            DirectGate_Client_GiveUp(pCli, "the relay link closed while the session was resumed");
            return XFALSE;
        }

        DirectGate_Client_DropSession(pCli);
    }

    xlogn("The new relay link closed before the session was on it: attempt(%u)", pCli->nRelinkAttempt);
    return DirectGate_Client_ScheduleRelink(pCli, XTime_GetMonoMs());
}

/* The new link's id is known: the agent is asked to move the session onto it, with a proof only this side's keys
   could seal - an auth "resume" under the id the session had, naming the new one, at the session's next counter */
static int DirectGate_Client_SendResume(directgate_ctx_t *pCli, uint32_t nNewSid)
{
    uint32_t nPrevSid = pCli->nResumeSid;
    char sProof[XSTR_MID];

    xbyte_buffer_t msg;
    XByteBuffer_Init(&msg, XSTDNON, XFALSE);

    xjson_obj_t *pInner = DirectGate_Proto_NewHeader("auth", nPrevSid);
    xbool_t bSealed = (pInner != NULL &&
        XJSON_AddString(pInner, "action", "resume") == XJSON_ERR_NONE &&
        XJSON_AddU32(pInner, "newSessionId", nNewSid) == XJSON_ERR_NONE &&
        XJSON_AddString(pInner, "deviceId", pCli->pCfg->sDeviceId) == XJSON_ERR_NONE &&
        DirectGate_Proto_AddCC(pInner, &pCli->e2e, pCli->webrtc.nSignalGeneration) &&
        DirectGate_Proto_Build(&msg, pInner, NULL, 0, XFALSE) &&
        DirectGate_Proto_EncryptPackage(&msg, &pCli->e2e, nPrevSid) &&
        DirectGate_KeyAuth_Base64Encode(msg.pData, msg.nUsed, sProof, sizeof(sProof))) ? XTRUE : XFALSE;

    XJSON_FreeObject(pInner);
    XByteBuffer_Clear(&msg);
    XCHECK((bSealed), xthrowr(XAPI_DISCONNECT, "Failed to seal the session resume"));

    xjson_obj_t *pHeader = DirectGate_Proto_NewHeader("auth", nNewSid);
    xbool_t bBuilt = (pHeader != NULL &&
        XJSON_AddString(pHeader, "action", "resume") == XJSON_ERR_NONE &&
        XJSON_AddU32(pHeader, "resumeSid", nPrevSid) == XJSON_ERR_NONE &&
        XJSON_AddString(pHeader, "proof", sProof) == XJSON_ERR_NONE) ? XTRUE : XFALSE;

    int nStatus = bBuilt ? DirectGate_Client_SendPlain(pCli, pHeader) : XAPI_DISCONNECT;
    XJSON_FreeObject(pHeader);
    if (nStatus < 0) return nStatus;

    pCli->nResumeNewSid = nNewSid;
    pCli->eRelink = DIRECTGATE_RELINK_RESUME;
    xlogi("Asked the agent to resume the session on the new relay link: sid(%u), prevSid(%u)", nNewSid, nPrevSid);
    return XAPI_CONTINUE;
}

/* The agent's answer is taken on its own word alone: its proof, sealed under the session's keys for the new id */
static xbool_t DirectGate_Client_CheckResumed(directgate_ctx_t *pCli, const char *pProof, uint32_t nNewSid)
{
    XCHECK_NL((xstrused(pProof) && strlen(pProof) < XSTR_MID), XFALSE);

    uint8_t sDecoded[XSTR_MID];
    size_t nDecoded = 0;
    XCHECK_NL((DirectGate_KeyAuth_Base64Decode(pProof, sDecoded, sizeof(sDecoded), &nDecoded)), XFALSE);

    directgate_pkg_t sealed;
    XCHECK_NL((DirectGate_Package_Parse(&sealed, sDecoded, nDecoded)), XFALSE);

    xbyte_buffer_t inner;
    XByteBuffer_Init(&inner, XSTDNON, XFALSE);
    xbool_t bValid = XFALSE;

    if (sealed.header.eType == DIRECTGATE_PKG_ENCRYPTED && sealed.header.nSessionId == nNewSid &&
        DirectGate_Proto_DecryptPackage(&inner, &sealed, &pCli->e2e))
    {
        directgate_pkg_t proof;
        if (DirectGate_Package_Parse(&proof, inner.pData, inner.nUsed))
        {
            const directgate_pkg_auth_t *pAuth = (const directgate_pkg_auth_t*)proof.pPackage;
            uint32_t nPrevSid = XJSON_GetU32(XJSON_GetObject(proof.jsonHeader.pRootObj, "prevSessionId"));

            bValid = (proof.header.eType == DIRECTGATE_PKG_AUTH && pAuth != NULL &&
                      xstrused(pAuth->pAction) && xstrcmp(pAuth->pAction, "resumed") &&
                      xstrused(pAuth->pDeviceId) && xstrcmp(pAuth->pDeviceId, pCli->pCfg->sDeviceId) &&
                      proof.header.nSessionId == nNewSid && nPrevSid == pCli->nResumeSid) ? XTRUE : XFALSE;

            DirectGate_Package_Clear(&proof);
        }
    }

    XByteBuffer_Clear(&inner);
    DirectGate_Package_Clear(&sealed);
    return bValid;
}

/* The resume's answer: the session is on the new link under its new id, or - refused, or not proven - a forward
   signs in afresh on this very link, and anything else ends */
static int DirectGate_Client_HandleResumed(directgate_ctx_t *pCli, directgate_pkg_t *pMsg)
{
    const directgate_pkg_auth_t *pAuth = (const directgate_pkg_auth_t*)pMsg->pPackage;
    xjson_obj_t *pRoot = pMsg->jsonHeader.pRootObj;
    uint32_t nNewSid = pMsg->header.nSessionId;

    xbool_t bResumed = (xstrused(pAuth->pAction) && xstrcmp(pAuth->pAction, "result") &&
                        xstrused(pAuth->pStatus) && xstrcmp(pAuth->pStatus, "ok") &&
                        XJSON_GetBool(XJSON_GetObject(pRoot, "resumed")) && nNewSid == pCli->nResumeNewSid &&
                        DirectGate_Client_CheckResumed(pCli, XJSON_GetString(XJSON_GetObject(pRoot, "proof")), nNewSid)) ?
                        XTRUE : XFALSE;

    if (!bResumed)
    {
        char sReason[XSTR_MID];
        DirectGate_CopyDisplaySafe(sReason, sizeof(sReason), xstrused(pAuth->pReason) ? pAuth->pReason : "no proven answer");

        if (!DirectGate_Forward_IsListening(pCli->pRemote))
        {
            char sWhy[XSTR_MID + XSTR_TINY];
            xstrncpyf(sWhy, sizeof(sWhy), "the device did not resume the session (%s)", sReason);
            DirectGate_Client_GiveUp(pCli, sWhy);
            return XAPI_DISCONNECT;
        }

        /* The relay keeps the link for the new id: the forward signs in on it, as on a link of its own */
        xlogn("The device did not resume the session (%s), the forward signs in again", sReason);
        DirectGate_Client_DropSession(pCli);
        pCli->eRelink = DIRECTGATE_RELINK_LINK;
        pCli->nSessionId = pCli->nResumeNewSid;
        return DirectGate_Client_SendAuthHello(pCli);
    }

    uint64_t nNowMs = XTime_GetMonoMs();
    xlogn("Resumed the session on a new relay link: sid(%u), prevSid(%u), awayMs(%llu)",
        nNewSid, pCli->nResumeSid, (unsigned long long)(nNowMs - pCli->nRelinkLostMs));

    pCli->nSessionId = nNewSid;
    if (pCli->pRemote != NULL) pCli->pRemote->nSessionId = nNewSid;

    pCli->eRelink = DIRECTGATE_RELINK_NONE;
    pCli->nLinkUpMs = nNowMs;
    pCli->nRelayHeardMs = nNowMs;
    return XAPI_CONTINUE;
}

/* The new link: to the relay the envelope names, at the address the job found for it */
static void DirectGate_Client_ConnectRelay(directgate_ctx_t *pCli, uint64_t nNowMs)
{
    const directgate_cfg_t *pCfg = pCli->pCfg;
    xlink_t link;

    if (XLink_Parse(&link, pCfg->sSignalingUrl) < 0 || !DirectGate_IsRelayEndpointAllowed(pCfg->sSignalingUrl))
    {
        xlogw("The relay link cannot be made: relay(%s)", pCfg->sSignalingUrl);
        DirectGate_Client_ScheduleRelink(pCli, nNowMs);
        return;
    }

    xapi_endpoint_t endpt;
    XAPI_InitEndpoint(&endpt);

    endpt.eType = XAPI_WS;
    endpt.eRole = XAPI_CLIENT;
    endpt.pAddr = link.sAddr;
    endpt.nPort = link.nPort;
    endpt.pUri = link.sUri;
    endpt.bTLS = xstrcmp(link.sProtocol, "wss");
    endpt.pIPAddr = xstrused(pCli->sRelinkAddr) ? pCli->sRelinkAddr : NULL;
    endpt.bAsync = DIRECTGATE_CLIENT_ASYNC_CONNECT;
    endpt.pSessionData = pCli;

    xlogi("Making the relay link again: attempt(%u), target(%s:%u), fresh(%d)",
        pCli->nRelinkAttempt, link.sAddr, (unsigned)link.nPort, pCli->bRelinkFresh);

    pCli->eRelink = DIRECTGATE_RELINK_LINK;
    pCli->nRelinkAttemptMs = nNowMs;

    /* A connect that failed after its link was registered closed it already, and that scheduled the next attempt */
    if (XAPI_Connect(pCli->pApi, &endpt) < 0 && pCli->eRelink == DIRECTGATE_RELINK_LINK && pCli->pWsSession == NULL)
        DirectGate_Client_ScheduleRelink(pCli, nNowMs);
}

/* Every pass while the link is away: the next attempt when it is due, the job's answer, an attempt that hangs */
static void DirectGate_Client_ServiceRelink(directgate_ctx_t *pCli, uint64_t nNowMs)
{
    /* A session resumed over its data channel needs the channel: without it nothing is left to resume */
    if (!pCli->bRelinkFresh && !DirectGate_WebRTC_IsConnected(&pCli->webrtc))
    {
        if (!DirectGate_Forward_IsListening(pCli->pRemote))
        {
            DirectGate_Client_GiveUp(pCli, "the peer-to-peer connection went while the relay was away");
            return;
        }

        xlogn("The data channel went while the relay was away, the forward signs in again");
        DirectGate_Client_DropSession(pCli);
        if (pCli->pWsSession != NULL) pCli->bDropLink = XTRUE;
        return;
    }

    if (pCli->eRelink == DIRECTGATE_RELINK_WAIT)
    {
        if (nNowMs < pCli->nRelinkDueMs) return;

        /* The relay's access token is used again while it is good for a while yet: a new one costs a new envelope */
        xbool_t bFetch = DirectGate_Relink_TokenUsable(pCli->pCfg->sAccessToken, (uint64_t)time(NULL)) ? XFALSE : XTRUE;
        pCli->pRelinkJob = DirectGate_Relink_Start(pCli->pCfg, bFetch);

        if (pCli->pRelinkJob == NULL)
        {
            DirectGate_Client_ScheduleRelink(pCli, nNowMs);
            return;
        }

        pCli->eRelink = DIRECTGATE_RELINK_PREPARE;
        pCli->nRelinkAttemptMs = nNowMs;
        return;
    }

    if (pCli->eRelink == DIRECTGATE_RELINK_PREPARE)
    {
        if (!DirectGate_Relink_Done(pCli->pRelinkJob))
        {
            if (nNowMs - pCli->nRelinkAttemptMs < DIRECTGATE_CLIENT_RELINK_ATTEMPT_MS) return;
            xlogn("The relay envelope or the relay's address did not come in time: attempt(%u)", pCli->nRelinkAttempt);
            DirectGate_Client_ScheduleRelink(pCli, nNowMs);
            return;
        }

        xbool_t bTaken = DirectGate_Relink_Take(pCli->pRelinkJob, (directgate_cfg_t*)pCli->pCfg,
            pCli->sRelinkAddr, sizeof(pCli->sRelinkAddr));

        DirectGate_Relink_Release(pCli->pRelinkJob);
        pCli->pRelinkJob = NULL;

        if (bTaken) DirectGate_Client_ConnectRelay(pCli, nNowMs);
        else DirectGate_Client_ScheduleRelink(pCli, nNowMs);
        return;
    }

    /* Connecting, or waiting on the relay and the agent: an attempt that hangs is given up for the next one */
    if (pCli->pWsSession != NULL && nNowMs - pCli->nRelinkAttemptMs >= DIRECTGATE_CLIENT_RELINK_ATTEMPT_MS)
    {
        xlogn("The new relay link did not come up in time: attempt(%u)", pCli->nRelinkAttempt);
        pCli->bDropLink = XTRUE;
    }
}

/* One probe per silent stretch of the relay link - at once when the data channel went - and a link that leaves it
   unanswered, with nothing queued ahead of it, is given up. One queued behind data waits for the kernel's verdict. */
static void DirectGate_Client_ProbeRelay(directgate_ctx_t *pCli, uint64_t nNowMs, xbool_t bNow)
{
    xapi_session_t *pRelay = pCli->pWsSession;
    XCHECK_VOID_NL((pRelay != NULL && pRelay->bHandshakeDone && !pCli->bLink && pCli->eRelink == DIRECTGATE_RELINK_NONE));

    if (pCli->nRelayProbeDueMs)
    {
        if (nNowMs < pCli->nRelayProbeDueMs) return;

        xlogn("The relay link stopped answering: silentMs(%llu)", (unsigned long long)(nNowMs - pCli->nRelayHeardMs));
        pCli->nRelayProbeDueMs = 0;
        pCli->bDropLink = XTRUE;
        return;
    }

    if (pCli->nRelayProbeMs >= pCli->nRelayHeardMs) return;
    if (!bNow && nNowMs - pCli->nRelayHeardMs < DIRECTGATE_CLIENT_RELAY_PROBE_MS) return;

    xbool_t bQueueEmpty = (pRelay->txBuffer.nUsed == 0 && XSock_PendingBytes(&pRelay->sock) <= 0) ? XTRUE : XFALSE;
    pCli->nRelayProbeMs = nNowMs;
    pCli->nRelayProbeDueMs = bQueueEmpty ? nNowMs + DIRECTGATE_CLIENT_RELAY_ANSWER_MS : 0;

    xlogd("Probing the relay link: reason(%s), silentMs(%llu), answerDue(%s)", bNow ? "channel-lost" : "idle",
        (unsigned long long)(nNowMs - pCli->nRelayHeardMs), bQueueEmpty ? "yes" : "no");

    DirectGate_Client_SendFrame(pRelay, NULL, 0, XWS_PING);
}

/* Nothing byte-exact in flight: an agent that drops a retired channel's tail may be moved now without a loss */
static xbool_t DirectGate_Client_IsIdle(const directgate_ctx_t *pCli)
{
    if (pCli->pWorker != NULL) return pCli->pWorker->pLink == NULL ? XTRUE : XFALSE;
    if (pCli->pRemote == NULL) return XTRUE;
    if (pCli->bServe) return pCli->bServeBusy ? XFALSE : XTRUE;
    return DirectGate_Forward_IsIdle(pCli->pRemote);
}

/* A worker that took the relay: it serves operations there, and offers a data channel again while it is idle */
static xbool_t DirectGate_Client_IsRelayWorker(const directgate_ctx_t *pCli)
{
    const directgate_worker_t *pWorker = pCli->pWorker;
    return (pWorker != NULL && pWorker->bOpen && !pWorker->bOver && pCli->bRelayOnly && !pCli->channel.bUnavailable) ?
        XTRUE : XFALSE;
}

static void DirectGate_Client_ClearMark(directgate_ctx_t *pCli)
{
    pCli->nMarkSeq = 0;
    pCli->nMarkLetIn = 0;
    pCli->nMarkMs = 0;
    pCli->bMarkAnswered = XFALSE;
}

/* A ping on the relay behind all the worker sent there: an agent that has taken it all answers it with its seq */
static int DirectGate_Client_SendMark(directgate_ctx_t *pCli, uint64_t nNowMs)
{
    xjson_obj_t *pHeader = DirectGate_Proto_BuildKeepalive("ping", pCli->nSessionId);
    XCHECK((pHeader != NULL), XAPI_DISCONNECT);

    if (++pCli->nPingSeq == 0) pCli->nPingSeq = 1;
    XJSON_AddU32(pHeader, "seq", pCli->nPingSeq);

    int nStatus = DirectGate_Client_SendMsg(pCli, pHeader, NULL, 0);
    XJSON_FreeObject(pHeader);
    if (nStatus < 0) return XAPI_DISCONNECT;

    xlogd("RTC: Asking the agent whether it has taken all sent on the relay: seq(%u)", pCli->nPingSeq);
    pCli->nMarkSeq = pCli->nPingSeq;
    pCli->nMarkLetIn = pCli->pWorker->nLetIn;
    pCli->nMarkMs = nNowMs;
    pCli->bMarkAnswered = XFALSE;
    return XAPI_CONTINUE;
}

/*
    A worker that took the relay offers a channel again while nothing is attached, and moves to one that came up once
    the agent has taken all it sent on the relay: a message on the channel could overtake that tail. The offer marks
    it when no operation was let in after it; else a ping does, whose seq the agent's pong carries back. Until then the
    worker sends on the relay, and the agent may answer on the channel - an operation attached when it goes, goes too.
*/
static int DirectGate_Client_ServiceRelayWorker(directgate_ctx_t *pCli, const directgate_channel_policy_t *pPolicy,
                                                directgate_channel_event_t eEvent, uint32_t nGeneration, uint64_t nNowMs)
{
    directgate_worker_t *pWorker = pCli->pWorker;
    directgate_channel_t *pChannel = &pCli->channel;

    /* An offer went out behind all sent so far. Until its channel is up, the agent's bulk data takes the relay at once. */
    if (pChannel->nGeneration != nGeneration)
    {
        pCli->nOfferLetIn = pWorker->nLetIn;
        pCli->bOfferLetIn = XTRUE;
        DirectGate_Client_ClearMark(pCli);
        return DirectGate_Client_SendUnavailable(pCli) < 0 ? XAPI_DISCONNECT : XAPI_CONTINUE;
    }

    if (eEvent == DIRECTGATE_CHANNEL_LOST)
    {
        if (pWorker->pLink != NULL) DirectGate_Worker_End(pWorker, "the peer-to-peer connection was lost");
        DirectGate_Client_ClearMark(pCli);
        DirectGate_Client_ProbeRelay(pCli, nNowMs, XTRUE);
        return DirectGate_Client_SendUnavailable(pCli) < 0 ? XAPI_DISCONNECT : XAPI_CONTINUE;
    }

    if (!pChannel->bUp || pWorker->pLink != NULL || pWorker->pWaiting != NULL) return XAPI_CONTINUE;
    xbool_t bClean = (pCli->bOfferLetIn && pCli->nOfferLetIn == pWorker->nLetIn) ? XTRUE : XFALSE;

    if (!bClean)
    {
        if (!pCli->nMarkSeq || pCli->nMarkLetIn != pWorker->nLetIn) return DirectGate_Client_SendMark(pCli, nNowMs);
        if (!pCli->bMarkAnswered && nNowMs - pCli->nMarkMs < DIRECTGATE_CLIENT_MARK_MS) return XAPI_CONTINUE;

        /* An agent that does not echo the seq: the channel is taken as lost in this pass, while nothing is attached,
           and offered afresh - the new offer is the mark then */
        if (!pCli->bMarkAnswered)
        {
            xlogn("RTC: The agent left the mark unanswered, the channel is offered afresh: seq(%u)", pCli->nMarkSeq);
            DirectGate_Client_ClearMark(pCli);
            DirectGate_WebRTC_Destroy(&pCli->webrtc);
            DirectGate_Channel_Service(pChannel, pPolicy, nNowMs);
            return DirectGate_Client_SendUnavailable(pCli) < 0 ? XAPI_DISCONNECT : XAPI_CONTINUE;
        }
    }

    /* From here what the worker sends takes the channel, and losing it ends the worker as it would one started there */
    xlogn("RTC: The kept connection moves to the data channel: generation(%u), turn(%d), marked(%d)",
        pChannel->nGeneration, (DirectGate_WebRTC_IsRelay(&pCli->webrtc) || pChannel->bAgentTurn) ? 1 : 0, !bClean);

    pCli->bRelayOnly = XFALSE;
    pCli->bChannelUsed = XTRUE;
    pCli->bOfferLetIn = XFALSE;
    DirectGate_Client_ClearMark(pCli);
    return XAPI_CONTINUE;
}

/* Every pass of a signed-in session: the data channel kept, offered again, and moved to a direct route */
static int DirectGate_Client_ServiceChannel(directgate_ctx_t *pCli, uint64_t nNowMs)
{
    xbool_t bRelayWorker = DirectGate_Client_IsRelayWorker(pCli);
    XCHECK_NL((pCli->bAuthDone && pCli->channel.bOffered && (!pCli->bRelayOnly || bRelayWorker)), XAPI_CONTINUE);
    directgate_remote_t *pRemote = pCli->pRemote;

    /* A terminal keeps its channel; an operation started on the relay stays on it, and so does a link being made again.
       A worker on the relay keeps offering one, but only while nothing is attached to it or waiting to be. */
    directgate_channel_policy_t policy;
    memset(&policy, 0, sizeof(policy));
    policy.bProbe = (pRemote == NULL && !pCli->bAddKeyMode) ? XTRUE : XFALSE;
    policy.bKeep = (policy.bProbe || bRelayWorker) ? XTRUE : XFALSE;
    policy.bDefer = (bRelayWorker && (pCli->pWorker->pLink != NULL || pCli->pWorker->pWaiting != NULL)) ? XTRUE : XFALSE;
    policy.bIdle = DirectGate_Client_IsIdle(pCli);
    policy.bUpgrade = (pCli->eRelink == DIRECTGATE_RELINK_NONE && DirectGate_Client_RelayUsable(pCli) &&
                       !pCli->bChannelWait && (pRemote == NULL || pCli->bChannelUsed)) ? XTRUE : XFALSE;

    uint32_t nGeneration = pCli->channel.nGeneration;
    directgate_channel_event_t eEvent = DirectGate_Channel_Service(&pCli->channel, &policy, nNowMs);
    if (bRelayWorker) return DirectGate_Client_ServiceRelayWorker(pCli, &policy, eEvent, nGeneration, nNowMs);

    switch (eEvent)
    {
        case DIRECTGATE_CHANNEL_SWAP_LOSSY:
        {
            /* What was in the old channel may be lost: an operation that moves bytes exactly cannot go on with a gap */
            if (policy.bIdle) return DirectGate_Client_FlushHeld(pCli);
            if (DirectGate_Forward_IsListening(pRemote))
                return DirectGate_Client_RestartForward(pCli, "the move to a direct route lost data");

            if (pCli->pWorker != NULL) DirectGate_Worker_End(pCli->pWorker, "the move to a direct route lost data");
            else DirectGate_Client_GiveUp(pCli, "the move to a direct route lost data");
            return pCli->pWorker != NULL ? DirectGate_Client_FlushHeld(pCli) : XAPI_DISCONNECT;
        }
        case DIRECTGATE_CHANNEL_SWAPPED:
            return DirectGate_Client_FlushHeld(pCli);
        case DIRECTGATE_CHANNEL_LOST:
            /* The network under this side may have changed, and the relay link with it */
            DirectGate_Client_ProbeRelay(pCli, nNowMs, XTRUE);
            return DirectGate_Client_FlushHeld(pCli);
        default:
            break;
    }

    return XAPI_CONTINUE;
}

/* Every pass: the relay link watched and made again when it went, the data channel kept and moved */
static int DirectGate_Client_ServiceLinks(directgate_ctx_t *pCli)
{
    XCHECK_NL((!pCli->bLink), XAPI_CONTINUE);
    uint64_t nNowMs = XTime_GetMonoMs();

    /* Closed here, not in the event that decided it: the link's own read or write may be the one under way */
    if (pCli->bDropLink)
    {
        pCli->bDropLink = XFALSE;
        if (pCli->pWsSession != NULL) XAPI_Disconnect(pCli->pWsSession);
        if (g_bFinish) return XAPI_DISCONNECT;
    }

    if (pCli->eRelink != DIRECTGATE_RELINK_NONE) DirectGate_Client_ServiceRelink(pCli, nNowMs);
    else DirectGate_Client_ProbeRelay(pCli, nNowMs, XFALSE);

    if (g_bFinish) return XAPI_DISCONNECT;
    return DirectGate_Client_ServiceChannel(pCli, nNowMs);
}

static int DirectGate_Client_InitSession(xapi_ctx_t *pCtx, xapi_session_t *pSession)
{
    XCHECK((pSession != NULL), XAPI_DISCONNECT);
    XCHECK((pCtx != NULL), XAPI_DISCONNECT);

    directgate_ctx_t *pCli = (directgate_ctx_t*)pSession->pSessionData;
    xlogn("Connected to the relay: fd(%d), addr(%s:%u)",
        (int)pSession->sock.nFD, pSession->sAddr, pSession->nPort);

    if (pCli != NULL)
    {
        pCli->pWsSession = pSession;
        pCli->bRoleSent = XFALSE;
        pCli->bDropLink = XFALSE;
        pCli->nRelayHeardMs = XTime_GetMonoMs();
        pCli->nRelayProbeMs = 0;
        pCli->nRelayProbeDueMs = 0;

        /* What is typed goes at once: by default a small write waits for the relay to acknowledge the one before it */
        if (XSock_NoDelay(&pSession->sock, XTRUE) == XSOCK_INVALID)
            xlogd("Relay link keeps small writes back: fd(%d)", (int)pSession->sock.nFD);

        /* A link that dies under data in flight is given up by the kernel, not after minutes of retransmissions */
        if (XSock_UserTimeout(&pSession->sock, DIRECTGATE_CLIENT_RELAY_USER_TIMEOUT_MS) == XSTDERR)
            xlogd("Relay link keeps the system retransmission timeout: fd(%d)", (int)pSession->sock.nFD);

        /* A session resumed on this link keeps all it has: only the link is new */
        if (pCli->eRelink != DIRECTGATE_RELINK_NONE && !pCli->bRelinkFresh) return XAPI_SetEvents(pSession, XPOLLIO);

        pCli->bAuthDone = XFALSE;
        pCli->bInputBlocked = XFALSE;
        pCli->nSessionId = 0;

        DirectGate_E2E_Init(&pCli->e2e);
        DirectGate_SRP_ClientCleanse(&pCli->srp);

        if (!DirectGate_SRP_ClientInit(&pCli->srp))
        {
            xloge("Failed to initialize SRP client context");
            return XAPI_DISCONNECT;
        }

        /* A remote operation reads no keystrokes: the terminal stays as it is */
        if (pCli->pRemote == NULL) DirectGate_Client_EnableRawIO(&pCli->io);
    }

    return XAPI_SetEvents(pSession, XPOLLIO);
}

static int DirectGate_Client_DestroySession(xapi_ctx_t *pCtx, xapi_session_t *pSession)
{
    XCHECK((pSession != NULL), XAPI_DISCONNECT);
    XCHECK((pCtx != NULL), XAPI_DISCONNECT);

    if (pSession->eRole == XAPI_CUSTOM)
    {
        directgate_ctx_t *pCli = (directgate_ctx_t*)pSession->pSessionData;
        if (pCli != NULL)
        {
            int nPipeFd = DirectGate_WebRTC_GetPipeFd(&pCli->webrtc);
            if ((int)pSession->sock.nFD == nPipeFd)
            {
                pCli->webrtc.nPipeFds[0] = -1;
                pCli->pPipeSession = NULL;
            }

            /* An emptied pipe whose writer has gone reports a hangup, not a zero read, and the event loop closes
               it itself: this is where a remote command learns its input is over */
            if (pSession->sock.nFD == pCli->nStdinFd)
            {
                pCli->nStdinFd = XSOCK_INVALID;
                DirectGate_Client_EndStdin(pCli);
            }
        }

        return XAPI_NO_ACTION;
    }

    directgate_ctx_t *pCli = (directgate_ctx_t*)pSession->pSessionData;
    xlogn("Connection closed: fd(%d)", (int)pSession->sock.nFD);

    /* The session goes on without its relay link, and a new link is made in the background */
    if (pCli != NULL && pSession == pCli->pWsSession && DirectGate_Client_OnLinkClosed(pCli)) return XAPI_DISCONNECT;

    if (pCli != NULL)
    {
        DirectGate_Client_RestoreIO(&pCli->io);
        DirectGate_Client_CleanseSecretCtx(pCli);
        DirectGate_SRP_ClientCleanse(&pCli->srp);

        if (pCli->pPipeSession != NULL)
        {
            xapi_session_t *pPipe = pCli->pPipeSession;
            pCli->pPipeSession = NULL;
            XAPI_Disconnect(pPipe);
        }

        DirectGate_WebRTC_Clear(&pCli->webrtc);
        DirectGate_Transfer_Destroy(&pCli->transfer);
        pCli->pWsSession = NULL;

        /* What the device said last is still on its way to the operation attached: the worker goes once it is there */
        if (pCli->pWorker != NULL)
        {
            pCli->bRouteClosed = XTRUE;
            DirectGate_Worker_End(pCli->pWorker, NULL);
            if (!pCli->pWorker->bOpen) g_bFinish = XTRUE;
            return XAPI_DISCONNECT;
        }

        /* A key the host does not know ends this connection, not the operation: it runs on the next, with the password */
        if (pCli->pRemote != NULL && !pCli->bKeyAuthFailed && (!pCli->bServe || pCli->bServeBusy))
            DirectGate_Remote_HandleClosed(pCli->pRemote);

        if (pCli->bServe && pCli->bServeBusy) DirectGate_Client_ServeComplete(pCli);
        if (pCli->bServe && pCli->bServeReady && !pCli->bServeDone) pCli->nServeExit = DIRECTGATE_REMOTE_EXIT_FAILED;

        if (pCli->bLogMuted)
        {
            xlog_screen(XTRUE);
            pCli->bLogMuted = XFALSE;
        }
    }

    g_bFinish = XTRUE;
    return XAPI_DISCONNECT;
}

/* A session between its requests: the next one, or the end - stdin closed, idle too long, or alive long enough that
   the account's access is better checked again by a connection of its own */
static int DirectGate_Client_ServiceSession(directgate_ctx_t *pCli)
{
    if (!pCli->bServeReady) return XAPI_CONTINUE;
    DirectGate_Client_PumpStdin(pCli, 0);
    DirectGate_Client_ServeNext(pCli);

    if (g_bFinish) return XAPI_DISCONNECT;
    if (pCli->bServeBusy) return XAPI_CONTINUE;

    uint64_t nNowMs = XTime_GetMonoMs();
    const char *pEnd = NULL;

    if (pCli->bServeEof && !pCli->serveIn.nUsed) pEnd = "its requests ended";
    else if (nNowMs - pCli->nServeIdleMs >= pCli->nServeIdleLimitMs) pEnd = "it was idle";
    else if (nNowMs - pCli->nServeStartMs >= DIRECTGATE_REMOTE_LIFETIME_MS) pEnd = "it reached its lifetime";
    if (pEnd == NULL) return XAPI_CONTINUE;

    xlogn("Session ends: %s", pEnd);
    pCli->bServeDone = XTRUE;
    g_bFinish = XTRUE;
    return XAPI_DISCONNECT;
}

/* How long the loop may sleep. A data channel draining says nothing, so an upload on it is paced by the loop as the
   agent paces its own downloads - and so are forwarded connections the transport holds back, on either route: they
   resume below a low water, which no event marks. Other wake-ups are ans event, or the 100 ms the loop has always kept. */
static int DirectGate_Client_GetWaitMs(const directgate_ctx_t *pCli)
{
    if (pCli != NULL && pCli->pWorker != NULL) return DirectGate_Worker_GetWaitMs(pCli->pWorker);

    const directgate_remote_t *pRemote = pCli != NULL ? pCli->pRemote : NULL;
    xbool_t bPaced = (pRemote != NULL && (pCli->bChannelUsed || pRemote->pForward != NULL) &&
        DirectGate_Remote_IsSending(pRemote)) ? XTRUE : XFALSE;

    /* A command's stdin read on the passes, not on events, is paced the same way while the channel carries it */
    if (pRemote != NULL && pCli->bChannelUsed && pCli->bStdinDirect && !pCli->bServe) bPaced = XTRUE;

    return bPaced ? DIRECTGATE_CLIENT_TRANSFER_WAIT_MS : DIRECTGATE_CLIENT_LOOP_WAIT_MS;
}

/* Every pass of a worker: whoever started it may have gone before the connection was made, the connection may have
   gone since, and the worker has limits of its own */
static int DirectGate_Client_ServiceWorker(directgate_ctx_t *pCli)
{
    directgate_worker_t *pWorker = pCli->pWorker;
    xbool_t bGoOn = XTRUE;

    if (!pWorker->bOpen) bGoOn = DirectGate_Worker_IsOrphan() ? XFALSE : XTRUE;
    else
    {
        if (pCli->bChannelUsed && !pWorker->bOver && !DirectGate_WebRTC_IsConnected(&pCli->webrtc))
            DirectGate_Worker_End(pWorker, "the peer-to-peer connection was lost");

        bGoOn = DirectGate_Worker_Service(pWorker);
    }

    if (bGoOn) return XAPI_CONTINUE;
    g_bFinish = XTRUE;
    return XAPI_DISCONNECT;
}

/* Every pass of a remote operation: the wait for its data channel, a signal to forward to the command, upload
   chunks for a link with room. */
static int DirectGate_Client_ServiceRemote(directgate_ctx_t *pCli)
{
    directgate_remote_t *pRemote = pCli->pRemote;
    if (pCli->pWorker != NULL && DirectGate_Client_ServiceWorker(pCli) != XAPI_CONTINUE) return XAPI_DISCONNECT;

    if (pCli->bChannelWait)
    {
        if (DirectGate_WebRTC_IsConnected(&pCli->webrtc)) return DirectGate_Client_BeginRemote(pCli);
        if (XTime_GetMonoMs() - pCli->nChannelWaitMs < DIRECTGATE_REMOTE_CHANNEL_WAIT_MS) return XAPI_CONTINUE;
        return DirectGate_Client_UseRelay(pCli, "it did not open in time");
    }

    if (pCli->pWorker != NULL) return XAPI_CONTINUE;

    /* Started on the channel, and the channel is gone: what was in it cannot be known to have arrived. A session
       answers the operation it was running, and ends: the next connection starts afresh. A forward keeps its
       listeners and goes on with a new session; the connections it carried are reset. */
    if (pCli->bChannelUsed && !DirectGate_WebRTC_IsConnected(&pCli->webrtc) &&
        (pCli->bServe ? pCli->bServeReady : !DirectGate_Remote_IsDone(pRemote)))
    {
        if (DirectGate_Forward_IsListening(pRemote))
            return DirectGate_Client_RestartForward(pCli, "the peer-to-peer connection was lost");

        if (!pCli->bServe || pCli->bServeBusy) DirectGate_Remote_Abort(pRemote, "the peer-to-peer connection was lost");
        if (pCli->bServe && pCli->bServeBusy) DirectGate_Client_ServeComplete(pCli);
        if (pCli->bServe) pCli->nServeExit = DIRECTGATE_REMOTE_EXIT_FAILED;

        g_bFinish = XTRUE;
        return XAPI_DISCONNECT;
    }

    if (g_nRemoteSignal)
    {
        int nSignal = g_nRemoteSignal;
        g_nRemoteSignal = 0;

        if (DirectGate_Remote_Interrupt(pRemote, nSignal == SIGTERM ? XTRUE : XFALSE) < 0)
        {
            g_bFinish = XTRUE;
            return XAPI_DISCONNECT;
        }
    }

    /* The window is the queue of the transport the upload takes, and what waits for a channel being moved */
    if (DirectGate_Client_IsLive(pCli) && !pCli->bChannelWait && (pCli->bChannelUsed || pCli->pWsSession != NULL))
    {
        int nBuffered = pCli->bChannelUsed ? DirectGate_WebRTC_GetBufferedAmount(&pCli->webrtc) : 0;
        size_t nQueued = pCli->bChannelUsed ? (nBuffered > 0 ? (size_t)nBuffered : 0) + pCli->held.nUsed :
                                              pCli->pWsSession->txBuffer.nUsed;

        DirectGate_Remote_Pump(pRemote, nQueued);
        if (!pCli->bServe) DirectGate_Client_PumpStdin(pCli, nQueued);
    }

    if (pCli->bServe) return DirectGate_Client_ServiceSession(pCli);
    return DirectGate_Remote_IsDone(pRemote) ? DirectGate_Client_EndRemote(pCli) : XAPI_CONTINUE;
}

static int DirectGate_Client_Interrupt(xapi_ctx_t *pCtx)
{
    if (g_bFinish) return XAPI_DISCONNECT;
    directgate_ctx_t *pCli = (directgate_ctx_t*)pCtx->pApi->pUserCtx;
    if (pCli != NULL && pCli->pRemote != NULL) return DirectGate_Client_ServiceRemote(pCli);

#ifndef _WIN32
    if (g_bWinch && pCli != NULL)
    {
        g_bWinch = 0;
        int nResize = DirectGate_Client_SendResize(pCli);
        if (nResize < 0) return nResize;
    }
#else
    (void)pCli;
#endif

    return XAPI_CONTINUE;
}

static int DirectGate_Client_Tick(xapi_ctx_t *pCtx)
{
    if (g_bFinish) return XAPI_DISCONNECT;
    directgate_ctx_t *pCli = (directgate_ctx_t*)pCtx->pApi->pUserCtx;

    if (pCli != NULL && DirectGate_Client_ServiceLinks(pCli) < 0) return XAPI_DISCONNECT;
    if (pCli != NULL && pCli->pRemote != NULL) return DirectGate_Client_ServiceRemote(pCli);

    if (pCli != NULL && pCli->transfer.eState == XTRANSFER_STATE_SENDING)
    {
        xlogt("Tick event: advancing active file transfer");
        DirectGate_Transfer_SendNext(&pCli->transfer, DirectGate_Client_Transfer_SendCb, pCli);
    }

    /* A terminal's stdin that the event loop cannot watch is read once it is signed in: before, input is dropped */
    if (pCli != NULL && pCli->bStdinDirect && DirectGate_Client_IsLive(pCli))
        DirectGate_Client_PumpStdin(pCli, DirectGate_Client_GetQueued(pCli));

#ifdef _WIN32
    /*
        No SIGWINCH on Windows: poll the console geometry on the loop tick.
        SendResize only transmits when the size actually changed.

        Raw mode is entered as soon as the socket connects, well before
        authentication, but the relay disconnects a client that sends
        anything other than auth traffic while unauthenticated. Sending
        the very first resize from here therefore killed every Windows
        session one tick after connecting, which is why the gate is on
        bAuthDone and not on bRaw. The post-auth path sends the initial
        resize itself, so nothing is lost by waiting.
    */
    if (pCli != NULL && DirectGate_Client_IsLive(pCli) && !pCli->bAddKeyMode)
    {
        int nResize = DirectGate_Client_SendResize(pCli);
        if (nResize < 0) return nResize;
    }
#endif

    return XAPI_CONTINUE;
}

static int DirectGate_Client_HandleRegistered(xapi_session_t *pSession)
{
    XCHECK((pSession != NULL), XAPI_DISCONNECT);
    if (pSession->eRole != XAPI_CUSTOM && pSession->eRole != XAPI_PEER) return XAPI_CONTINUE;

    directgate_ctx_t *pCli = (directgate_ctx_t*)pSession->pSessionData;
    XCHECK_NL((pCli != NULL), XAPI_DISCONNECT);

    /* The link to the worker that keeps the connection: what is left of a read is the start of the next message */
    if (pSession->eRole == XAPI_PEER)
    {
        pSession->bKeepRxBuffer = XTRUE;
        pCli->pWsSession = pSession;
        return XAPI_CONTINUE;
    }

    int nPipeFd = DirectGate_WebRTC_GetPipeFd(&pCli->webrtc);
    if ((int)pSession->sock.nFD == nPipeFd) pCli->pPipeSession = pSession;

    return XAPI_CONTINUE;
}

static int DirectGate_Client_ServiceCallback(xapi_ctx_t *pCtx, xapi_session_t *pSession)
{
    /* The worker's own sockets: the one it listens on, and whoever came to it */
    const directgate_ctx_t *pOwner = (const directgate_ctx_t*)pCtx->pApi->pUserCtx;
    if (pOwner != NULL && DirectGate_Worker_Owns(pOwner->pWorker, pSession))
        return DirectGate_Worker_OnEvent(pOwner->pWorker, pCtx, pSession);

    /* A forward's listeners and the connections they took */
    if (pOwner != NULL && DirectGate_Forward_Owns(pOwner->pRemote, pSession))
        return DirectGate_Forward_OnEvent(pOwner->pRemote, pCtx, pSession);

    switch (pCtx->eCbType)
    {
        case XAPI_CB_HANDSHAKE_REQUEST:
            return DirectGate_Client_HandshakeRequest(pCtx, pSession);
        case XAPI_CB_HANDSHAKE_RESPONSE:
            return DirectGate_Client_HandshakeResponse(pCtx, pSession);
        case XAPI_CB_REGISTERED:
            return DirectGate_Client_HandleRegistered(pSession);
        case XAPI_CB_CONNECTED:
            return DirectGate_Client_InitSession(pCtx, pSession);
        case XAPI_CB_CLOSED:
            return DirectGate_Client_DestroySession(pCtx, pSession);
        case XAPI_CB_READ:
            return DirectGate_Client_HandleFrame(pCtx, pSession);
        case XAPI_CB_ERROR:
            return DirectGate_Client_LogError(pCtx, pSession);
        case XAPI_CB_STATUS:
            return DirectGate_Client_LogStatus(pCtx, pSession);
        case XAPI_CB_INTERRUPT:
            return DirectGate_Client_Interrupt(pCtx);
        case XAPI_CB_TICK:
            return DirectGate_Client_Tick(pCtx);
        case XAPI_CB_COMPLETE:
        {
            XCHECK((pSession != NULL), XAPI_DISCONNECT);
            xlogt("TX complete: fd(%d)", (int)pSession->sock.nFD);

            /* The link drained: the next upload chunks can go without waiting for a tick */
            directgate_ctx_t *pCli = (directgate_ctx_t*)pCtx->pApi->pUserCtx;
            if (pCli != NULL && pCli->pRemote != NULL && !g_bFinish) return DirectGate_Client_ServiceRemote(pCli);
            break;
        }
        default:
            break;
    }

    return XAPI_CONTINUE;
}

static void DirectGate_Client_LoginContext(directgate_login_ctx_t *pCtx, const directgate_cfg_t *pCfg)
{
    memset(pCtx, 0, sizeof(*pCtx));
    pCtx->pApiUrl = pCfg->sApiUrl;
    pCtx->pWebUrl = pCfg->sWebUrl;
    pCtx->bNoBrowser = pCfg->bNoBrowser;
}

/*
 * Generates the client identity used for key authentication. The key file is
 * only half the story: the public half still has to be authorized on each
 * device, so it is printed rather than left for the user to dig out of JSON.
 */
static XSTATUS DirectGate_Client_GenerateKey(const directgate_cfg_t *pCfg)
{
    if (XPath_Exists(pCfg->sKeyPath))
    {
        xbool_t bOverwrite = XFALSE;

        printf("  A client key already exists at %s\n", pCfg->sKeyPath);
        printf("  Overwriting it means re-authorizing the new key on every device.\n");

        if (!DirectGate_PromptBool("  Overwrite it", &bOverwrite) || !bOverwrite)
        {
            printf("  Keeping the existing key.\n");
            return XSTDNON;
        }
    }

    directgate_client_key_t key;
    if (!DirectGate_KeyAuth_KeyGenerate(&key))
    {
        xloge("Failed to generate a client keypair");
        return XSTDERR;
    }

    char sClientPubB64[DIRECTGATE_KEYAUTH_PUB_B64_SIZE];
    xbool_t bEncoded = DirectGate_KeyAuth_Base64Encode(key.clientPub,
        sizeof(key.clientPub), sClientPubB64, sizeof(sClientPubB64));

    xbool_t bSaved = bEncoded && DirectGate_KeyAuth_KeySave(&key, pCfg->sKeyPath);
    DirectGate_KeyAuth_KeyCleanse(&key);

    if (!bSaved)
    {
        xloge("Failed to write the client key: %s", pCfg->sKeyPath);
        return XSTDERR;
    }

    printf("\n  Client key written to %s\n\n", pCfg->sKeyPath);
    printf("  Public key:\n    %s\n\n", sClientPubB64);
    printf("  Authorize it on your devices:\n");
    printf("    dg -A  %s# interactive device select%s\n", XSTR_FMT_DIM, XSTR_FMT_RESET);
    printf("    dg -A -d <deviceId>\n\n");

    return XSTDNON;
}

/*
 * Loads the key that -a will authorize. The key comes from -k when given and
 * from the default path otherwise; having neither is the common first-run
 * case, so it says where the key would live and how to get one rather than
 * just failing.
 */
static xbool_t DirectGate_Client_LoadKeyToAdd(directgate_ctx_t *pCli, const directgate_cfg_t *pCfg)
{
    if (!xstrused(pCfg->sKeyPath) || !XPath_Exists(pCfg->sKeyPath))
    {
        printf("\n  No client key at %s\n\n", pCfg->sKeyPath);
        printf("  Generate one:            dg -g\n");
        printf("  Or point at an existing: dg -A -k <path to key file>\n\n");
        return XFALSE;
    }

    directgate_client_key_t key;
    if (!DirectGate_KeyAuth_KeyLoad(&key, pCfg->sKeyPath)) return XFALSE;

    if (!DirectGate_KeyAuth_Base64Encode(key.clientPub, sizeof(key.clientPub), pCli->sAddKeyPub, sizeof(pCli->sAddKeyPub)))
    {
        xloge("Failed to encode the client public key: %s", pCfg->sKeyPath);
        DirectGate_KeyAuth_KeyCleanse(&key);
        return XFALSE;
    }

    DirectGate_KeyAuth_KeyCleanse(&key);
    pCli->bAddKeyMode = XTRUE;

    printf("\n  Authorizing key %s\n  from %s\n", pCli->sAddKeyPub, pCfg->sKeyPath);
    return XTRUE;
}

/*
 * Decides whether this connection can try the key first. Both halves have to
 * be present: a usable key file on this side, and an agentPub published by
 * the device on the other, since that is what the host gets pinned to.
 */
static void DirectGate_Client_PrepareKeyAuth(directgate_ctx_t *pCli,
                                             const directgate_cfg_t *pCfg,
                                             const directgate_device_t *pDevice)
{
    pCli->bUseKeyAuth = XFALSE;

    if (!xstrused(pCfg->sKeyPath)) return;

    if (!XPath_Exists(pCfg->sKeyPath))
    {
        /* Only an explicit -k is worth complaining about; the default path
         * simply not existing is the normal password-only setup. */
        if (pCfg->bKeyRequired) xloge("Client key file not found: %s", pCfg->sKeyPath);
        return;
    }

    if (!DirectGate_KeyAuth_KeyLoad(&pCli->key, pCfg->sKeyPath)) return;

    if (!xstrused(pDevice->sAgentPub))
    {
        /* Nothing to pin the host to, so the key is not offered. With -k that ends the
           attempt rather than falling back, and the message must not promise otherwise. */
        if (pCfg->bKeyRequired)
            xloge("Device '%s' has not published a host key, so the key given with -k cannot be used", pDevice->sName);
        else
            xlogw("Device '%s' has not published a host key, using the password", pDevice->sName);

        DirectGate_KeyAuth_KeyCleanse(&pCli->key);
        return;
    }

    xstrncpy(pCli->sAgentPub, sizeof(pCli->sAgentPub), pDevice->sAgentPub);
    pCli->bUseKeyAuth = XTRUE;

    xlogi("Using client key for authentication: %s", pCfg->sKeyPath);
}

static xbool_t DirectGate_Client_IsInteractive(void)
{
#ifdef _WIN32
    return _isatty(_fileno(stdin)) ? XTRUE : XFALSE;
#else
    return isatty(STDIN_FILENO) ? XTRUE : XFALSE;
#endif
}

/*
 * The API turned the stored sign-in down for good: it was signed out from another device, so its access token is
 * refused before it has run out, and its refresh token is gone. The dead session is forgotten rather than tried
 * again on every run, and the user signs in again here when there is a terminal to do it in.
 */
static xbool_t DirectGate_Client_SignInAgain(directgate_account_t *pAccount,
                                             const directgate_cfg_t *pCfg,
                                             const directgate_login_ctx_t *pLogin)
{
    if (!DirectGate_Account_Forget(pCfg->sAuthPath))
        xlogw("Failed to remove the signed-out session: %s", pCfg->sAuthPath);

    if (!DirectGate_Client_IsInteractive())
    {
        xloge("This sign-in was signed out. Run 'dg login' from an interactive terminal.");
        return XFALSE;
    }

    printf("\n  This sign-in was signed out, signing in again.\n");
    return DirectGate_Login_Interactive(pAccount, pLogin);
}

/*
 * Fetches the account device list, refreshing the session once if the API
 * turns the token down. Ensure() already refreshes ahead of the expiry, so
 * this covers a token that went stale between the two calls, and one whose
 * sign-in was signed out before it expired.
 */
static xbool_t DirectGate_Client_LoadDevices(directgate_device_list_t *pList,
                                             directgate_cfg_t *pCfg,
                                             directgate_account_t *pAccount,
                                             const directgate_login_ctx_t *pLogin)
{
    char sError[XSTR_TINY];

    if (DirectGate_Devices_Fetch(pList, pCfg->sApiUrl, pCfg->sApiToken, sError, sizeof(sError)))
        return XTRUE;

    xbool_t bRejected = XFALSE;
    if (pAccount == NULL || !xstrused(pAccount->sRefreshToken) || !DirectGate_Login_Refresh(pAccount, pLogin, &bRejected))
    {
        if (!bRejected)
        {
            xloge("Failed to list devices: %s", sError);
            return XFALSE;
        }

        if (!DirectGate_Client_SignInAgain(pAccount, pCfg, pLogin)) return XFALSE;
    }

    DirectGate_Account_Save(pAccount, pCfg->sAuthPath);
    xstrncpy(pCfg->sApiToken, sizeof(pCfg->sApiToken), pAccount->sAccessToken);

    if (DirectGate_Devices_Fetch(pList, pCfg->sApiUrl, pCfg->sApiToken, sError, sizeof(sError)))
        return XTRUE;

    xloge("Failed to list devices: %s", sError);
    return XFALSE;
}

/*
 * Turns "which device?" into a concrete device id: an explicit -d / trailing
 * argument is matched against the account list, and with nothing given the
 * arrow-key picker runs. Fills in the config's device id and name, or fails
 * when nothing matched, nothing was picked, or the match cannot be connected.
 */
static const directgate_device_t* DirectGate_Client_ResolveDevice(directgate_cfg_t *pCfg,
                                                                  const directgate_device_list_t *pList,
                                                                  const char *pPurpose)
{
    if (!pList->nCount)
    {
        xloge("No devices on this account yet. Add one from %s first.", pCfg->sWebUrl);
        return NULL;
    }

    int nIndex = DIRECTGATE_DEVICE_NO_PICK;

    if (xstrused(pCfg->sDeviceQuery))
    {
        nIndex = DirectGate_Devices_Find(pList, pCfg->sDeviceQuery);
        if (nIndex == DIRECTGATE_DEVICE_NO_PICK && pCfg->eCommand == DIRECTGATE_CMD_REMOTE)
        {
            xloge("No device matches '%s'; 'dg devices' lists them", pCfg->sDeviceQuery);
            return NULL;
        }

        if (nIndex == DIRECTGATE_DEVICE_NO_PICK)
        {
            xloge("No device matches '%s'. Known devices:", pCfg->sDeviceQuery);
            DirectGate_Devices_Print(pList);
            return NULL;
        }
    }
    else
    {
        nIndex = DirectGate_Devices_Select(pList, pPurpose);
        if (nIndex < 0)
        {
            xlogn("No device selected");
            return NULL;
        }
    }

    const directgate_device_t *pDevice = &pList->devices[nIndex];
    if (!pDevice->bConnectable)
    {
        xloge("Device '%s' cannot be connected: %s", pDevice->sName,
            xstrused(pDevice->sReason) ? pDevice->sReason : "unavailable");

        return NULL;
    }

    if (!pDevice->bOnline) xlogw("Device '%s' looks offline, connecting anyway", pDevice->sName);

    xstrncpy(pCfg->sDeviceId, sizeof(pCfg->sDeviceId), pDevice->sId);
    xstrncpy(pCfg->sDeviceName, sizeof(pCfg->sDeviceName), pDevice->sName);

    if (pCfg->eCommand != DIRECTGATE_CMD_REMOTE)
        printf("\n  %s %s...\n\n", pCfg->bAddKey ? "Authorizing the key on" : "Connecting to", pDevice->sName);

    return pDevice;
}

/* The first half of DirectGate_Client_Prepare: signs in and
   chooses the device, with nothing yet to sign in to it with */
static XSTATUS DirectGate_Client_PrepareDevice(directgate_ctx_t *pCli, directgate_cfg_t *pCfg,
                                               directgate_account_t *pAccount, directgate_device_t *pChosen)
{
    directgate_login_ctx_t login;
    DirectGate_Client_LoginContext(&login, pCfg);

    if (pCfg->bGenKey) return DirectGate_Client_GenerateKey(pCfg);

    /*
        Authorizes a key rather than opening a shell. Loading it first
        makes a missing key fail immediately: there is no point signing in
        and picking a device to add a key that is not there.
    */
    if (pCfg->bAddKey && !DirectGate_Client_LoadKeyToAdd(pCli, pCfg)) return XSTDERR;

    if (pCfg->eCommand == DIRECTGATE_CMD_DISCONNECT)
    {
        const char *pDevice = xstrused(pCfg->sDeviceQuery) ? pCfg->sDeviceQuery : NULL;
        if (DirectGate_Worker_Disconnect(pDevice, XFALSE)) return XSTDNON;

        if (pDevice == NULL) printf("  No connection is kept open.\n");
        else printf("  No connection is kept open to %s.\n", pDevice);

        if (pDevice != NULL) DirectGate_Worker_PrintOpen();
        return XSTDNON;
    }

    if (pCfg->eCommand == DIRECTGATE_CMD_LOGOUT)
    {
        /* Signed out, this machine reaches nothing any more: the connections it kept go too */
        DirectGate_Worker_Disconnect(NULL, XTRUE);

        if (!DirectGate_Account_Forget(pCfg->sAuthPath))
        {
            xloge("Failed to remove the stored session: %s", pCfg->sAuthPath);
            return XSTDERR;
        }

        printf("  Signed out.\n");
        return XSTDNON;
    }

    if (pCfg->eCommand == DIRECTGATE_CMD_LOGIN)
    {
        /* An explicit login always re-runs the browser flow, so a stale or
         * wrong-account session can be replaced without logging out first. */
        if (!DirectGate_Login_Interactive(pAccount, &login)) return XSTDERR;

        if (!DirectGate_Account_Save(pAccount, pCfg->sAuthPath))
        {
            xloge("Failed to store the session: %s", pCfg->sAuthPath);
            return XSTDERR;
        }

        return XSTDNON;
    }

    /*
        A configured apiToken is an explicit override for automation: it
        replaces the account session entirely and never opens a browser.
    */
    xbool_t bManualToken = xstrused(pCfg->sApiToken) ? XTRUE : XFALSE;
    if (!bManualToken)
    {
        xbool_t bInteractive = DirectGate_Client_IsInteractive();
        if (!DirectGate_Login_Ensure(pAccount, &login, pCfg->sAuthPath, bInteractive)) return XSTDERR;

        xstrncpy(pCfg->sApiToken, sizeof(pCfg->sApiToken), pAccount->sAccessToken);
        pCfg->bAccountToken = XTRUE;
    }

    if (pCfg->eCommand == DIRECTGATE_CMD_WHOAMI)
    {
        printf("  %s\n", xstrused(pAccount->sEmail) ? pAccount->sEmail :
            (bManualToken ? "signed in with a configured API token" : "signed in"));

        return XSTDNON;
    }

    directgate_device_list_t devices;
    if (!DirectGate_Client_LoadDevices(&devices, pCfg, bManualToken ? NULL : pAccount, &login))
        return XSTDERR;

    if (pCfg->eCommand == DIRECTGATE_CMD_DEVICES)
    {
        if (pCfg->bJson) return DirectGate_Devices_PrintJson(&devices) ? XSTDNON : XSTDERR;
        if (!devices.nCount) printf("  No devices on this account yet.\n");
        else DirectGate_Devices_Print(&devices);

        return XSTDNON;
    }

    const directgate_device_t *pDevice = DirectGate_Client_ResolveDevice(pCfg, &devices, pCfg->bAddKey ? "authorize this key on" : "connect to");
    if (pDevice == NULL) return XSTDERR;

    *pChosen = *pDevice;
    return XSTDOK;
}

/* The second half: the client key, or the password */
static XSTATUS DirectGate_Client_PrepareSecret(directgate_ctx_t *pCli, directgate_cfg_t *pCfg, const directgate_device_t *pDevice)
{
    /*
        A key file holds a single identity, so in -a mode the key being added
        is the one that would authenticate - and it is not authorized yet.
        The password is what proves ownership here, the same way ssh-copy-id
        works.
    */
    if (!pCfg->bAddKey) DirectGate_Client_PrepareKeyAuth(pCli, pCfg, pDevice);

    /* An explicit -k means the user asked for that key specifically, so a
     * silent downgrade to the password would be the wrong answer. */
    if (!pCli->bUseKeyAuth && !pCfg->bAddKey && pCfg->bKeyRequired)
    {
        xloge("Client key is unusable and -k was given, refusing to fall back");
        return XSTDERR;
    }

    /* A remote operation prompts only at a terminal: on Windows the prompt would otherwise read the password off
       whatever is piped into the command, and a script has nobody to answer it */
    if (!pCli->bUseKeyAuth && pCfg->eCommand == DIRECTGATE_CMD_REMOTE && !xstrused(pCfg->sSecret) &&
        !DirectGate_Client_IsInteractive())
    {
        xloge("No client key is authorized for '%s' and there is no terminal to ask for its password. "
              "Generate a key with 'dg -g' and authorize it with 'dg -A -d %s'", pDevice->sName, pDevice->sName);

        return XSTDERR;
    }

    if (!pCli->bUseKeyAuth && !DirectGate_PromptDeviceSecret(pCfg, pCfg->sDeviceName))
    {
        xloge("A device password is required to authenticate");
        return XSTDERR;
    }

    return XSTDOK;
}

/*
 * Everything that has to happen before the relay socket is opened: sign in,
 * choose a device and collect its password. Returns XSTDNON when the command
 * was a standalone one (login / logout / devices / whoami) that is already
 * finished, XSTDERR on failure and XSTDOK when the client should connect.
 */
static XSTATUS DirectGate_Client_Prepare(directgate_ctx_t *pCli, directgate_cfg_t *pCfg, directgate_account_t *pAccount)
{
    directgate_device_t device;
    XSTATUS nStatus = DirectGate_Client_PrepareDevice(pCli, pCfg, pAccount, &device);
    return nStatus == XSTDOK ? DirectGate_Client_PrepareSecret(pCli, pCfg, &device) : nStatus;
}

#ifndef _WIN32
/* A pipe, a socket and a terminal sit in the event loop. epoll takes no file, no directory and no device that is not a
   terminal - /dev/null is the common one (EPERM) - and those are read on the loop's passes: DirectGate_Client_PumpStdin */
static xbool_t DirectGate_Client_IsStdinPollable(void)
{
    struct stat st;
    if (fstat(STDIN_FILENO, &st) != 0) return XTRUE;
    if (S_ISFIFO(st.st_mode) || S_ISSOCK(st.st_mode)) return XTRUE;
    return (S_ISCHR(st.st_mode) && isatty(STDIN_FILENO)) ? XTRUE : XFALSE;
}
#endif

static XSTATUS DirectGate_Client_OpenStdin(directgate_ctx_t *pCli, xapi_t *pApi)
{
    xapi_endpoint_t stdinEndpt;
    XAPI_InitEndpoint(&stdinEndpt);

    stdinEndpt.eType = XAPI_EVENT;
    stdinEndpt.eRole = XAPI_CUSTOM;
    stdinEndpt.nEvents = XPOLLIN;
    stdinEndpt.bUnix = XTRUE;
    stdinEndpt.pSessionData = pCli;

    /*
        XAPI owns and closes every endpoint socket it is handed, and an
        attempt that ends tears the whole API down. Handing it the real
        stdin would therefore close fd 0 - which used to be harmless at
        exit, but now leaves the key-auth fallback with no terminal to read
        the password from. Both platforms give it a disposable handle.
    */
#ifdef _WIN32
    if (XSock_CreatePair(g_nStdinBridge) != XSTDOK)
    {
        xloge("Failed to create stdin bridge socket pair: error(%d)", WSAGetLastError());
        return XSTDERR;
    }

    u_long nNonBlock = 1;
    ioctlsocket(g_nStdinBridge[0], FIONBIO, &nNonBlock);

    pCli->hStdinPump = CreateThread(NULL, 0, DirectGate_Client_StdinPump, NULL, 0, NULL);
    if (pCli->hStdinPump == NULL)
    {
        xloge("Failed to start stdin pump thread: error(%lu)", GetLastError());
        return XSTDERR;
    }

    stdinEndpt.nFD = g_nStdinBridge[0];
#else
    if (!DirectGate_Client_IsStdinPollable())
    {
        pCli->bStdinDirect = XTRUE;
        return XSTDOK;
    }

    int nStdinFd = dup(STDIN_FILENO);
    if (nStdinFd < 0)
    {
        xloge("Failed to duplicate stdin: errno(%d)", errno);
        return XSTDERR;
    }

    stdinEndpt.nFD = nStdinFd;
#endif

    pCli->nStdinFd = stdinEndpt.nFD;
    if (XAPI_AddEndpoint(pApi, &stdinEndpt) >= 0) return XSTDOK;

    pCli->nStdinFd = XSOCK_INVALID;
    return XSTDERR;
}

/* Relay URL, browser JWT, routing key and ICE servers in one call */
static XSTATUS DirectGate_Client_FetchEnvelope(directgate_cfg_t *pCfg)
{
    if (!xstrused(pCfg->sApiUrl) || !xstrused(pCfg->sApiToken)) return XSTDOK;

    xlogi("Fetching relay connection envelope from API: %s", pCfg->sApiUrl);
    if (DirectGate_Relay_FetchEnvelope(pCfg)) return XSTDOK;

    xloge("Failed to fetch relay connection envelope");
    return XSTDERR;
}

/*
 * One connection attempt: mint a relay envelope, wire up the endpoints and
 * service them until the session ends. Run twice at most - a host that
 * refuses the client key sends us back here to authenticate with the
 * password instead.
 */
static XSTATUS DirectGate_Client_Run(directgate_ctx_t *pClient, directgate_cfg_t *pArgs)
{
    if (!pClient->bEnvelopeReady && DirectGate_Client_FetchEnvelope(pArgs) != XSTDOK) return XSTDERR;
    pClient->bEnvelopeReady = XFALSE;

    xapi_t api;
    xlink_t link;
    XAPI_Init(&api, DirectGate_Client_ServiceCallback, pClient);

    if (!xstrused(pArgs->sSignalingUrl))
    {
        xloge("Signaling URL is required");
        return XSTDERR;
    }

    if (XLink_Parse(&link, pArgs->sSignalingUrl) < 0)
    {
        xloge("Failed to parse URL: %s", pArgs->sSignalingUrl);
        return XSTDERR;
    }

    /* The role message carries the relay access token, so a plaintext relay would hand it to the network */
    if (!DirectGate_IsRelayEndpointAllowed(pArgs->sSignalingUrl))
    {
        xloge("Unencrypted relay connection not allowed in production mode: relay(%s)", pArgs->sSignalingUrl);
        return XSTDERR;
    }

    xapi_endpoint_t endpt;
    XAPI_InitEndpoint(&endpt);

    endpt.eType = XAPI_WS;
    endpt.eRole = XAPI_CLIENT;
    endpt.pAddr = link.sAddr;
    endpt.nPort = link.nPort;
    endpt.pUri = link.sUri;
    endpt.bTLS = xstrcmp(link.sProtocol, "wss");
    endpt.pSessionData = pClient;
    pClient->pApi = &api;

    if (XAPI_AddEndpoint(&api, &endpt) < 0)
    {
        pClient->pApi = NULL;
        XAPI_Destroy(&api);
        return XSTDERR;
    }

    if (pClient->pWorker != NULL && DirectGate_Worker_Register(pClient->pWorker, &api) != XSTDOK)
    {
        pClient->pApi = NULL;
        XAPI_Destroy(&api);
        return XSTDERR;
    }

    /* A terminal reads keystrokes from the start; a remote command's input is opened once it runs */
    if (pClient->pRemote == NULL && DirectGate_Client_OpenStdin(pClient, &api) != XSTDOK)
    {
        pClient->pApi = NULL;
        XAPI_Destroy(&api);
        return XSTDERR;
    }

    int nPipeFd = DirectGate_WebRTC_GetPipeFd(&pClient->webrtc);
    if (nPipeFd >= 0)
    {
        xapi_endpoint_t pipeEndpt;
        XAPI_InitEndpoint(&pipeEndpt);

        pipeEndpt.eType = XAPI_EVENT;
        pipeEndpt.eRole = XAPI_CUSTOM;
        pipeEndpt.nFD = nPipeFd;
        pipeEndpt.nEvents = XPOLLIN;
        pipeEndpt.bUnix = XTRUE;
        pipeEndpt.pSessionData = pClient;

        if (XAPI_AddEndpoint(&api, &pipeEndpt) < 0)
            xlogw("Failed to register WebRTC notification pipe");
    }

    xevent_status_t status;
    do status = XAPI_Service(&api, DirectGate_Client_GetWaitMs(pClient));
    while (status == XEVENTS_SUCCESS && !g_bFinish);

    /* A link closed by the teardown below is not one to make again */
    pClient->pApi = NULL;
    DirectGate_Relink_Release(pClient->pRelinkJob);
    pClient->pRelinkJob = NULL;
    pClient->eRelink = DIRECTGATE_RELINK_NONE;
    DirectGate_Client_RestoreIO(&pClient->io);

    /*
        Never exit without saying why. Everything the teardown logs is at
        note level, which the default verbosity hides, so a session dropped
        before authentication left the terminal with no output at all -
        indistinguishable from a crash. This one prints unconditionally.
    */
    if (!pClient->bAuthDone && !pClient->bKeyAuthFailed && !pClient->bRelinkGaveUp)
    {
        /* With -v it is the last line of the log above it */
        if (DirectGate_Remote_LogsOnScreen())
        {
            xlog("The session ended before authentication completed%s",
                XLog_IsEnabled(XLOG_TRACE) ? "" : "; -v 5 shows the exchange");
        }
        else
        {
            /* A remote operation's stdout is its data: this goes where its errors go */
            FILE *pNotice = pClient->pRemote != NULL ? stderr : stdout;
            fprintf(pNotice, "\nThe session ended before authentication completed.\n");
            fprintf(pNotice, "Re-run with -v 5 to see the exchange.\n\n");
        }

        char sStatus[XSTR_MIN];
        DirectGate_DescribeEvents(&api.events, status, sStatus, sizeof(sStatus));

        xlogn("Session ended unauthenticated: status(%s), code(%d), relay(%s)",
            sStatus, (int)status, pArgs->sSignalingUrl);
    }

    /* The name goes while the socket still listens: nobody takes it for a dead one's and loses a new one by it */
    if (pClient->pWorker != NULL) DirectGate_Worker_Retire(pClient->pWorker);

    pClient->pPipeSession = NULL;
    DirectGate_WebRTC_Clear(&pClient->webrtc);

#ifdef _WIN32
    /*
        The pump thread blocks in ReadFile on the console, so it has to be
        unblocked before the next prompt or it would swallow the password
        the user types for the fallback.
    */
    if (pClient->hStdinPump != NULL)
    {
        CancelIoEx(GetStdHandle(STD_INPUT_HANDLE), NULL);
        WaitForSingleObject(pClient->hStdinPump, 1000);
        CloseHandle(pClient->hStdinPump);
        pClient->hStdinPump = NULL;
    }
#endif

    XAPI_Destroy(&api);
    return XSTDOK;
}

/* The host does not know the key: from here on it is the password, asked for when there is someone to ask */
static XSTATUS DirectGate_Client_UsePassword(directgate_ctx_t *pCli, directgate_cfg_t *pCfg)
{
    pCli->bKeyAuthFailed = XFALSE;
    pCli->bUseKeyAuth = XFALSE;
    DirectGate_KeyAuth_KeyCleanse(&pCli->key);

    if (pCli->pRemote != NULL && !xstrused(pCfg->sSecret) && !DirectGate_Client_IsInteractive())
    {
        xloge("The client key is not authorized on '%s' and there is no terminal to ask for its password. "
              "Authorize it with 'dg -A -d %s'", pCfg->sDeviceName, pCfg->sDeviceName);

        return XSTDERR;
    }

    if (DirectGate_PromptDeviceSecret(pCfg, pCfg->sDeviceName)) return XSTDOK;
    xloge("A device password is required to authenticate");
    return XSTDERR;
}

static size_t DirectGate_Client_WorkerQueued(void *pCtx)
{
    const directgate_ctx_t *pCli = (const directgate_ctx_t*)pCtx;
    if (!pCli->bChannelUsed) return pCli->pWsSession != NULL ? pCli->pWsSession->txBuffer.nUsed : 0;

    int nBuffered = DirectGate_WebRTC_GetBufferedAmount(&pCli->webrtc);
    return (nBuffered > 0 ? (size_t)nBuffered : 0) + pCli->held.nUsed;
}

static xbool_t DirectGate_Client_WorkerAlive(void *pCtx)
{
    const directgate_ctx_t *pCli = (const directgate_ctx_t*)pCtx;
    return (pCli->pWsSession != NULL && (!pCli->bChannelUsed ||
            DirectGate_WebRTC_IsConnected(&pCli->webrtc))) ? XTRUE : XFALSE;
}

static void DirectGate_Client_WorkerPause(void *pCtx, xbool_t bPause)
{
    directgate_ctx_t *pCli = (directgate_ctx_t*)pCtx;
    xapi_session_t *sessions[] = { pCli->pWsSession, pCli->pPipeSession };

    for (size_t i = 0; i < XARR_SIZE(sessions); i++)
    {
        if (sessions[i] == NULL) continue;
        if (bPause) XAPI_DisableEvent(sessions[i], XPOLLIN);
        else XAPI_EnableEvent(sessions[i], XPOLLIN);
    }
}

/*
 * This process is the worker (worker.h): started by another dg, in the background, with everything it needs on stdin.
 * It makes the connection the way an operation's own dg does, says on stdout how that went, and then holds it.
 */
static int DirectGate_Client_RunWorker(directgate_ctx_t *pCli)
{
    DirectGate_Worker_Seal();
    directgate_worker_setup_t setup;
    if (DirectGate_Client_IsInteractive() || DirectGate_Worker_ReadSetup(STDIN_FILENO, &setup) != XSTDOK)
    {
        fprintf(stderr, "dg: %s is how dg starts a worker of its own; it is not a command\n", DIRECTGATE_WORKER_OPTION);
        return DIRECTGATE_REMOTE_EXIT_FAILED;
    }

    directgate_cfg_t cfg;
    DirectGate_InitConfig(&cfg);

    cfg.eCommand = DIRECTGATE_CMD_REMOTE;
    cfg.remote.eOp = DIRECTGATE_REMOTE_SESSION;
    cfg.workers = setup.workers;
    cfg.log = setup.log;
    cfg.nIceSrvCount = setup.nIceSrvCount;

    memcpy(cfg.sIceServers, setup.sIceServers, sizeof(cfg.sIceServers));
    xstrncpy(cfg.sSignalingUrl, sizeof(cfg.sSignalingUrl), setup.sRelayUrl);
    xstrncpy(cfg.sAccessToken, sizeof(cfg.sAccessToken), setup.sAccessToken);
    xstrncpy(cfg.sRoutingKey, sizeof(cfg.sRoutingKey), setup.sRoutingKey);
    xstrncpy(cfg.sDeviceName, sizeof(cfg.sDeviceName), setup.sDeviceName);
    xstrncpy(cfg.sDeviceId, sizeof(cfg.sDeviceId), setup.sDeviceId);
    xstrncpy(cfg.sSecret, sizeof(cfg.sSecret), setup.sSecret);

    const directgate_worker_route_t route = {
        DirectGate_Client_Transfer_SendCb,
        DirectGate_Client_WorkerQueued,
        DirectGate_Client_WorkerAlive,
        DirectGate_Client_WorkerPause,
        pCli
    };

    directgate_worker_t worker;
    DirectGate_Worker_Init(&worker, &setup, &route);

    directgate_remote_t remote;
    DirectGate_Remote_Init(&remote, &cfg.remote, DirectGate_Client_Transfer_SendCb, pCli);

    pCli->pCfg = &cfg;
    pCli->pRemote = &remote;
    pCli->pWorker = &worker;
    pCli->key = setup.key;
    pCli->bUseKeyAuth = setup.bUseKey;
    xstrncpy(pCli->sAgentPub, sizeof(pCli->sAgentPub), setup.sAgentPub);

    DirectGate_Worker_CleanseSetup(&setup);
    DirectGate_LogApply(&cfg.log);

    /* A place among the workers first: without one nothing is connected here, and whoever asked connects itself */
    directgate_worker_verdict_t eVerdict = DIRECTGATE_WORKER_FAILED;
    if (DirectGate_Worker_Listen(&worker) == XSTDOK) DirectGate_Client_Run(pCli, &cfg);
    else eVerdict = DIRECTGATE_WORKER_NO_PLACE;

    if (pCli->bKeyAuthFailed) eVerdict = DIRECTGATE_WORKER_KEY_REFUSED;
    else if (pCli->bNoSessions) eVerdict = DIRECTGATE_WORKER_UNSUPPORTED;
    else if (pCli->bRouteClosed) eVerdict = DIRECTGATE_WORKER_CLOSED;
    if (!worker.bOpen) DirectGate_Worker_Report(eVerdict, pCli->sRefusal);

    int nCode = worker.bOpen ? XSTDNON : DIRECTGATE_REMOTE_EXIT_FAILED;
    DirectGate_Worker_Destroy(&worker);
    DirectGate_Remote_Clear(&remote);
    DirectGate_Client_CleanseSecret(&cfg);
    OPENSSL_cleanse(cfg.sAccessToken, sizeof(cfg.sAccessToken));

    pCli->pWorker = NULL;
    pCli->pRemote = NULL;
    pCli->pCfg = NULL;
    return nCode;
}

static xbool_t DirectGate_Client_IsStopped(void)
{
    return g_bFinish;
}

/* The operation, on a worker's connection: attached to it on nFd, until the operation is over */
static XSTATUS DirectGate_Client_RunLink(directgate_ctx_t *pCli, XSOCKET nFd, uint32_t nSessionId)
{
    xapi_t api;
    XAPI_Init(&api, DirectGate_Client_ServiceCallback, pCli);

    pCli->pApi = &api;
    pCli->bLink = XTRUE;
    pCli->bAuthDone = XTRUE;
    pCli->bRelayOnly = XTRUE;
    pCli->nSessionId = nSessionId;
    pCli->pRemote->nSessionId = nSessionId;

    xapi_endpoint_t endpt;
    XAPI_InitEndpoint(&endpt);
    endpt.eType = XAPI_SOCK;
    endpt.nEvents = XPOLLIN;
    endpt.bUnix = XTRUE;
    endpt.pSessionData = pCli;
    endpt.nFD = nFd;

    if (XAPI_AddPeer(&api, &endpt) < 0)
    {
        pCli->pApi = NULL;
        XAPI_Destroy(&api);
        return XSTDERR;
    }

    xlogn("Using the connection of a worker: sid(%u)", nSessionId);
    xevent_status_t status = XEVENTS_SUCCESS;
    DirectGate_Client_BeginRemote(pCli);

    while (status == XEVENTS_SUCCESS && !g_bFinish)
        status = XAPI_Service(&api, DirectGate_Client_GetWaitMs(pCli));

    pCli->pApi = NULL;
    XAPI_Destroy(&api);
    return XSTDOK;
}

/* What tells a worker's connection apart, as it was before the sign-in and the relay's answer wrote over it */
typedef struct directgate_client_id_ {
    directgate_cfg_t *pCfg;
    const directgate_account_t *pAccount;
    char sRelayUrl[XPATH_MAX];
    char sKey[DIRECTGATE_KEYAUTH_PUB_B64_SIZE]; /* The client key's public half, empty when there is none */
    xbool_t bToken;                             /* The config's own API token is the account */
} directgate_client_id_t;

/* What the sockets of the workers signed in to this device with the key are called,
   or with the password in its place. The device is given by its id, or as it was typed. */
static XSTATUS DirectGate_Client_GetWorkerBase(const directgate_client_id_t *pId, const char *pDevice,
                                               xbool_t bPassword, char *pBase, size_t nSize)
{
    const directgate_cfg_t *pCfg = pId->pCfg;
    char sAccount[XSTR_MID + XSTR_MICRO] = "";

    if (pId->bToken) xstrncpyf(sAccount, sizeof(sAccount), "token:%s", pCfg->sApiToken);
    else if (xstrused(pId->pAccount->sUserId)) xstrncpyf(sAccount, sizeof(sAccount), "user:%s", pId->pAccount->sUserId);
    else if (xstrused(pId->pAccount->sEmail)) xstrncpyf(sAccount, sizeof(sAccount), "email:%s", pId->pAccount->sEmail);

    const directgate_worker_id_t worker = { pCfg->sApiUrl, pId->sRelayUrl, sAccount, pDevice, pId->sKey, bPassword };
    XSTATUS nStatus = DirectGate_Worker_GetBase(pBase, nSize, &worker);
    OPENSSL_cleanse(sAccount, sizeof(sAccount));
    return nStatus;
}

/* What the device was typed as, and the name its worker's sockets have for that */
static XSTATUS DirectGate_Client_GetWorkerName(const directgate_client_id_t *pId, xbool_t bPassword,
                                               directgate_worker_name_t *pName)
{
    xstrncpy(pName->sName, sizeof(pName->sName), pId->pCfg->sDeviceQuery);
    return DirectGate_Client_GetWorkerBase(pId, pId->pCfg->sDeviceQuery, bPassword, pName->sBase, sizeof(pName->sBase));
}

/* The client key's public half, when there is a key: it goes into the name of a worker's socket */
static void DirectGate_Client_LoadWorkerKey(directgate_client_id_t *pId)
{
    const directgate_cfg_t *pCfg = pId->pCfg;
    directgate_client_key_t key;

    if (!xstrused(pCfg->sKeyPath) || !XPath_Exists(pCfg->sKeyPath) || !DirectGate_KeyAuth_KeyLoad(&key, pCfg->sKeyPath)) return;
    if (!DirectGate_KeyAuth_Base64Encode(key.clientPub, sizeof(key.clientPub), pId->sKey, sizeof(pId->sKey))) pId->sKey[0] = XSTR_NUL;

    DirectGate_KeyAuth_KeyCleanse(&key);
}

/* Before the API is asked, the device is what was typed. With bChosen it is the one
   PrepareDevice chose, and its worker learns that it goes by what was typed too. */
static directgate_worker_attach_t DirectGate_Client_AttachWorkerAs(const directgate_client_id_t *pId,
                                                                   xbool_t bChosen, xbool_t bPassword,
                                                                   directgate_worker_silent_t *pSilent,
                                                                   XSOCKET *pFd, uint32_t *pSessionId)
{
    const char *pDevice = bChosen ? pId->pCfg->sDeviceId : pId->pCfg->sDeviceQuery;
    char sBase[DIRECTGATE_WORKER_PATH_MAX];
    directgate_worker_name_t name;

    if (DirectGate_Client_GetWorkerBase(pId, pDevice, bPassword, sBase, sizeof(sBase)) != XSTDOK) return DIRECTGATE_WORKER_NONE;
    if (!bChosen) return DirectGate_Worker_Attach(sBase, NULL, pSilent, pFd, pSessionId);

    if (DirectGate_Client_GetWorkerName(pId, bPassword, &name) != XSTDOK) return DIRECTGATE_WORKER_NONE;
    return DirectGate_Worker_Attach(sBase, &name, pSilent, pFd, pSessionId);
}

/* Looks for a worker whose connection this operation may use, the way it would sign in itself:
   with the key, when there is one, and then with the password - unless -k ruled that out */
static directgate_worker_attach_t DirectGate_Client_AttachWorker(const directgate_client_id_t *pId, xbool_t bChosen,
                                                                 directgate_worker_silent_t *pSilent, XSOCKET *pFd,
                                                                 uint32_t *pSessionId)
{
    directgate_worker_attach_t eAttach = DIRECTGATE_WORKER_NONE;
    if (xstrused(pId->sKey)) eAttach = DirectGate_Client_AttachWorkerAs(pId, bChosen, XFALSE, pSilent, pFd, pSessionId);
    if (eAttach != DIRECTGATE_WORKER_NONE || pId->pCfg->bKeyRequired) return eAttach;
    return DirectGate_Client_AttachWorkerAs(pId, bChosen, XTRUE, pSilent, pFd, pSessionId);
}

/* Starts a worker for the device Prepare chose, with what it collected to sign in there */
static directgate_worker_verdict_t DirectGate_Client_StartWorker(const directgate_ctx_t *pCli, const directgate_cfg_t *pCfg,
                                                                 const char *pBase, const directgate_worker_name_t *pName,
                                                                 char *pReason, size_t nReason)
{
    char sSelf[XPATH_MAX];
    if (!DirectGate_GetSelfPath(sSelf, sizeof(sSelf), NULL))
    {
        xlogw("Connections are not kept open: cannot find the dg binary to start a worker with");
        return DIRECTGATE_WORKER_NO_PLACE;
    }

    directgate_worker_setup_t setup;
    DirectGate_Worker_InitSetup(&setup);
    xstrncpy(setup.sBase, sizeof(setup.sBase), pBase);
    setup.name = *pName;
    xstrncpy(setup.sDeviceId, sizeof(setup.sDeviceId), pCfg->sDeviceId);
    xstrncpy(setup.sDeviceName, sizeof(setup.sDeviceName), pCfg->sDeviceName);
    xstrncpy(setup.sRelayUrl, sizeof(setup.sRelayUrl), pCfg->sSignalingUrl);
    xstrncpy(setup.sAccessToken, sizeof(setup.sAccessToken), pCfg->sAccessToken);
    xstrncpy(setup.sRoutingKey, sizeof(setup.sRoutingKey), pCfg->sRoutingKey);
    memcpy(setup.sIceServers, pCfg->sIceServers, sizeof(setup.sIceServers));
    setup.nIceSrvCount = pCfg->nIceSrvCount;
    setup.workers = pCfg->workers;
    setup.log = pCfg->log;

    setup.bUseKey = pCli->bUseKeyAuth;
    if (setup.bUseKey) setup.key = pCli->key;
    if (setup.bUseKey) xstrncpy(setup.sAgentPub, sizeof(setup.sAgentPub), pCli->sAgentPub);
    else xstrncpy(setup.sSecret, sizeof(setup.sSecret), pCfg->sSecret);

    directgate_worker_verdict_t eVerdict = DirectGate_Worker_Start(sSelf, &setup, DirectGate_Client_IsStopped, pReason, nReason);
    DirectGate_Worker_CleanseSetup(&setup);
    return eVerdict;
}

/*
 * A remote operation with workers on: through one that has a connection to its device, or - with none, or every one of
 * them taken - through one it starts now and leaves for the next. XSTDOK when the operation ran there, XSTDERR when there
 * is no connection to run it on - both with the exit code in pRemote - and XSTDNON when it has to make a connection of its
 * own, as it would without workers; *pPrepared then says whether the device is chosen and its key or password at hand already.
 */
static XSTATUS DirectGate_Client_RunOnWorker(directgate_ctx_t *pCli, directgate_cfg_t *pCfg,
                                             directgate_account_t *pAccount, xbool_t *pPrepared)
{
    directgate_client_id_t id = { .pCfg = pCfg, .pAccount = pAccount, .bToken = xstrused(pCfg->sApiToken) ? XTRUE : XFALSE };
    xstrncpy(id.sRelayUrl, sizeof(id.sRelayUrl), pCfg->sSignalingUrl);
    if (!id.bToken) DirectGate_Account_Load(pAccount, pCfg->sAuthPath);
    DirectGate_Client_LoadWorkerKey(&id);

    XSOCKET nFd = XSOCK_INVALID;
    uint32_t nSessionId = 0;
    uint64_t nStartMs = XTime_GetMonoMs();
    directgate_worker_silent_t silent = { .nCount = 0 };
    directgate_worker_attach_t eAttach = DirectGate_Client_AttachWorker(&id, XFALSE, &silent, &nFd, &nSessionId);

    if (eAttach == DIRECTGATE_WORKER_ATTACHED) return DirectGate_Client_RunLink(pCli, nFd, nSessionId);
    if (g_bFinish) return XSTDERR;

    /* One that kept us waiting is not waited for again */
    xbool_t bWaited = XTime_GetMonoMs() - nStartMs >= DIRECTGATE_WORKER_PONG_MS ? XTRUE : XFALSE;
    directgate_device_t device;
    if (DirectGate_Client_PrepareDevice(pCli, pCfg, pAccount, &device) != XSTDOK) return XSTDERR;

    /* Now that it is known which device that is: it may have a worker under another name,
       and then there is nothing to connect, and no password to ask for */
    if (!bWaited) eAttach = DirectGate_Client_AttachWorker(&id, XTRUE, &silent, &nFd, &nSessionId);
    if (eAttach == DIRECTGATE_WORKER_ATTACHED) return DirectGate_Client_RunLink(pCli, nFd, nSessionId);
    if (g_bFinish) return XSTDERR;

    if (eAttach == DIRECTGATE_WORKER_BUSY) xlogn("Every worker for this device is busy, starting another");
    if (DirectGate_Client_PrepareSecret(pCli, pCfg, &device) != XSTDOK) return XSTDERR;
    *pPrepared = XTRUE;

    for (;;)
    {
        char sBase[DIRECTGATE_WORKER_PATH_MAX], sReason[XSTR_MIN];
        directgate_worker_name_t name;
        const directgate_client_key_t *pKey = pCli->bUseKeyAuth ? &pCli->key : NULL;

        /* Named by the key it signs in with, or by the one the device did not take */
        if (pKey != NULL && !DirectGate_KeyAuth_Base64Encode(pKey->clientPub, sizeof(pKey->clientPub), id.sKey, sizeof(id.sKey)))
            return XSTDNON;

        xbool_t bPassword = pKey == NULL ? XTRUE : XFALSE;
        if (DirectGate_Client_GetWorkerBase(&id, pCfg->sDeviceId, bPassword, sBase, sizeof(sBase)) != XSTDOK) return XSTDNON;
        if (DirectGate_Client_GetWorkerName(&id, bPassword, &name) != XSTDOK) return XSTDNON;

        /* Before the account is asked for another session: the one that makes room is a session too */
        XSTATUS nRoom = DirectGate_Worker_MakeRoom(pCfg->workers.nCount, &silent);
        if (g_bFinish) return XSTDERR;

        if (nRoom != XSTDOK)
        {
            xlogn("Every worker there may be is busy: this connection is not kept open");
            return XSTDNON;
        }

        if (DirectGate_Client_FetchEnvelope(pCfg) != XSTDOK) return XSTDERR;
        directgate_worker_verdict_t eVerdict = DirectGate_Client_StartWorker(pCli, pCfg, sBase, &name, sReason, sizeof(sReason));
        if (g_bFinish) return XSTDERR;

        switch (eVerdict)
        {
            case DIRECTGATE_WORKER_READY:
                eAttach = DirectGate_Worker_Attach(sBase, NULL, &silent, &nFd, &nSessionId);
                return eAttach == DIRECTGATE_WORKER_ATTACHED ? DirectGate_Client_RunLink(pCli, nFd, nSessionId) : XSTDNON;
            case DIRECTGATE_WORKER_NO_PLACE:
                pCli->bEnvelopeReady = XTRUE;
                return XSTDNON;
            case DIRECTGATE_WORKER_UNSUPPORTED:
                xlogw("The connection to '%s' is not kept open: its agent takes one operation per connection", pCfg->sDeviceName);
                return XSTDNON;
            case DIRECTGATE_WORKER_KEY_REFUSED:
                /* With -k, the password is not a way to a worker: the next run would not look there */
                if (pCfg->bKeyRequired) return XSTDNON;
                if (DirectGate_Client_UsePassword(pCli, pCfg) != XSTDOK) return XSTDERR;
                break;
            case DIRECTGATE_WORKER_CLOSED:
                if (xstrused(sReason)) DirectGate_Remote_Abort(pCli->pRemote, sReason);
                else DirectGate_Remote_HandleClosed(pCli->pRemote);
                return XSTDERR;
            default:
                return XSTDERR;
        }
    }
}

int main(int argc, char* argv[])
{
    xlog_defaults();
    xlog_coloring(XFALSE);
    xlog_timing(XLOG_TIME);
    xlog_indent(XTRUE);
    xlog_setfl(XLOG_FATAL | XLOG_ERROR | XLOG_WARN);

    /* The help needs nothing - no config, no account, no connection - and is there whatever else is wrong */
    if (DirectGate_IsHelp(argc, argv))
    {
        DirectGate_DisplayUsage();
        XLog_Destroy();
        return XSTDNON;
    }

    /*
        SIGWINCH is deliberately left alone until the PTY session exists.
        The sign-in and device-picker loops below block in poll()/read()
        with no SA_RESTART, so a terminal resize registered this early
        would surface there as an interrupt and cancel the sign-in.
    */
#ifdef _WIN32
    /* No SIGPIPE/SIGWINCH on Windows: resize is polled on the loop tick */
    int nSignals[2] = { SIGTERM, SIGINT };
    XSig_Register(nSignals, 2, DirectGate_Client_SignalCallback);
#else
    int nSignals[3] = { SIGTERM, SIGINT, SIGPIPE };
    XSig_Register(nSignals, 3, DirectGate_Client_SignalCallback);
#endif

    /* Before the first relay or API connection; see common.c. */
    DirectGate_InitTrustStore();

    directgate_ctx_t client;
    memset(&client, 0, sizeof(client));
    DirectGate_Client_Init(&client);

    /* The MCP server owns stdin and stdout; every tool call runs this binary again, for one operation */
    if (argc > 1 && !strcmp(argv[1], "mcp"))
    {
        signal(SIGINT, SIG_DFL);
        signal(SIGTERM, SIG_DFL);

        int nCode = DirectGate_Mcp_Run(argc, argv);
        DirectGate_Client_Release(&client);
        XLog_Destroy();
        return nCode;
    }

    /* Started by another dg to keep a connection for it (worker.h) */
    if (argc == 2 && !strcmp(argv[1], DIRECTGATE_WORKER_OPTION))
    {
        xlog_stderr(XTRUE);
        int nCode = DirectGate_Client_RunWorker(&client);
        DirectGate_Client_Release(&client);
        DirectGate_WebRTC_Clear(&client.webrtc);
        DirectGate_WebRTC_Cleanup();
        XLog_Destroy();
        return nCode;
    }

    /* stdout carries what a command produces - a remote command's output, a file, a device list as JSON - so
       dg's own words, warnings included, go to stderr. On a terminal both land on the screen as before. */
    /* Until the arguments are parsed the verb is all there is to go on; "ls" may yet turn out to be the device list */
    xbool_t bRemote = (argc > 1 && (DirectGate_Remote_ParseOp(argv[1], NULL) || !strcmp(argv[1], "ls"))) ? XTRUE : XFALSE;
    xlog_stderr(XTRUE);

    directgate_cfg_t args;
    int nStatus = DirectGate_ParseArgs(&args, argc, argv);
    if (nStatus < 0)
    {
        /* A failure has already said what went wrong; bad arguments get pointed at the help, which is long */
        if (nStatus != XSTDEXC) fprintf(stderr, "dg: invalid arguments; 'dg -h' shows the usage\n");
        DirectGate_Remote_ReqClear(&args.remote);
        DirectGate_Client_Release(&client);
        XLog_Destroy();
        return bRemote ? DIRECTGATE_REMOTE_EXIT_FAILED : XSTDERR;
    }
    else if (!nStatus)
    {
        /* -i, -s and -h finish their work inside the parser */
        DirectGate_Client_Release(&client);
        XLog_Destroy();
        return XSTDNON;
    }

    bRemote = args.eCommand == DIRECTGATE_CMD_REMOTE ? XTRUE : XFALSE;
    xlogn("Starting directgate client v%s", DirectGate_GetVersionLong());
    xlogn("libxutils v%s", XUtils_Version());

    client.pCfg = &args;
    client.bAuthDone = XFALSE;

    /* Prepared before anything connects: a missing upload source or an unreadable stdin fails here */
    directgate_remote_t remote;
    if (args.eCommand == DIRECTGATE_CMD_REMOTE)
    {
        args.remote.bStdin = (args.remote.eOp == DIRECTGATE_REMOTE_EXEC && !DirectGate_Client_IsInteractive()) ? XTRUE : XFALSE;
        DirectGate_Remote_Init(&remote, &args.remote, DirectGate_Client_Transfer_SendCb, &client);

        if (DirectGate_Remote_Prepare(&remote) != XSTDOK)
        {
            DirectGate_Remote_Clear(&remote);
            DirectGate_Remote_ReqClear(&args.remote);
            DirectGate_Client_Release(&client);
            XLog_Destroy();
            return DirectGate_Remote_ExitCode(&remote);
        }

        client.pRemote = &remote;
        if (args.remote.eOp == DIRECTGATE_REMOTE_SESSION)
        {
            client.bServe = XTRUE;
            client.nServeIdleLimitMs = args.remote.nTimeoutMs ? args.remote.nTimeoutMs : DIRECTGATE_REMOTE_IDLE_MS;
            xstrncpy(client.sServeDevice, sizeof(client.sServeDevice), args.sDeviceQuery);
        }
    }

    /*
        Sign in, list the account's devices and pick one. Standalone
        commands (login / logout / devices / whoami) finish here.
    */
    directgate_account_t account;
    DirectGate_Account_Init(&account);

    /* With workers, a remote operation first looks for one whose connection is open already */
    xbool_t bPrepared = XFALSE;
    XSTATUS nOnWorker = XSTDNON;

    /* Not a session or a forward: both are long-lived connections of their own, nothing a worker would hand on */
    xbool_t bOneShot = (args.remote.eOp != DIRECTGATE_REMOTE_SESSION &&
                        args.remote.eOp != DIRECTGATE_REMOTE_FORWARD) ? XTRUE : XFALSE;

    if (DIRECTGATE_WORKERS_SUPPORTED && args.workers.bEnabled && bRemote && bOneShot)
        nOnWorker = DirectGate_Client_RunOnWorker(&client, &args, &account, &bPrepared);

    nStatus = (nOnWorker != XSTDNON || bPrepared) ? XSTDOK : DirectGate_Client_Prepare(&client, &args, &account);
    if (nStatus != XSTDOK)
    {
        DirectGate_Account_Cleanse(&account);
        DirectGate_Client_CleanseSecret(&args);
        DirectGate_Client_Release(&client);

        if (client.pRemote != NULL)
        {
            DirectGate_Remote_Clear(client.pRemote);
            DirectGate_Remote_ReqClear(&args.remote);
        }

        XLog_Destroy();
        if (bRemote) return DIRECTGATE_REMOTE_EXIT_FAILED;
        return nStatus == XSTDNON ? XSTDNON : XSTDERR;
    }

    /* The relay envelope carries its own short-lived JWT from here on */
    DirectGate_Account_Cleanse(&account);

#ifndef _WIN32
    /* Safe to watch for resizes now that the interactive prompts are done */
    int nWinch = SIGWINCH;
    XSig_Register(&nWinch, 1, DirectGate_Client_SignalCallback);
#endif

    int nResult = XSTDNON;

    /* The connection of its own, unless the operation ran - or failed to - on a worker's */
    while (nOnWorker == XSTDNON)
    {
        if (DirectGate_Client_Run(&client, &args) != XSTDOK)
        {
            nResult = XSTDERR;
            break;
        }

        /* The host accepted the handshake or ended the session: done either
         * way. Only an explicitly refused key sends us round again. */
        if (!client.bKeyAuthFailed)
        {
            if (!client.bAuthDone || client.bSessionFailed) nResult = XSTDERR;
            else if (args.bAddKey && !client.bAddKeyDone) nResult = XSTDERR;
            break;
        }

        if (DirectGate_Client_UsePassword(&client, &args) != XSTDOK)
        {
            nResult = XSTDERR;
            break;
        }

        /* Fresh transport state for the second attempt;
         * the previous one tore its own down when the socket closed. */
        g_bFinish = XFALSE;
        directgate_remote_t *pRemote = client.pRemote;
        xbool_t bServe = client.bServe;

        DirectGate_Client_Release(&client);
        DirectGate_Client_Init(&client);

        client.pCfg = &args;
        client.pRemote = pRemote;
        client.bServe = bServe;
        client.nServeIdleLimitMs = args.remote.nTimeoutMs ? args.remote.nTimeoutMs : DIRECTGATE_REMOTE_IDLE_MS;
        xstrncpy(client.sServeDevice, sizeof(client.sServeDevice), args.sDeviceQuery);
    }

    /* A key was let in, or its scope changed: what was kept open before
       with the password, in that key's stead - is not what it opens now */
    if (args.bAddKey && client.bAddKeyDone)
        DirectGate_Worker_Disconnect(args.sDeviceId, XTRUE);

    /* A remote operation exits with its own result: the command's exit code, or how the operation went */
    if (client.pRemote != NULL)
    {
        /* A session that got as far as serving exits by how it ended; one that did not, by why */
        nResult = client.bServeReady ? client.nServeExit : DirectGate_Remote_ExitCode(client.pRemote);
        DirectGate_Remote_Clear(client.pRemote);
        DirectGate_Remote_ReqClear(&args.remote);
    }

    DirectGate_Client_RestoreIO(&client.io);
    DirectGate_Client_CleanseSecret(&args);
    DirectGate_Client_Release(&client);

    DirectGate_WebRTC_Clear(&client.webrtc);
    DirectGate_WebRTC_Cleanup();

    XLog_Destroy();
    return nResult;
}
