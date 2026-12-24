/*!
 * @file directgate-agent/src/agent/directgate.c
 * @brief Agent-side WS client that exposes a PTY over the bridge server.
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

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "directgate.h"
#include "version.h"
#include "common.h"
#include "protocol.h"
#include "transfer.h"
#include "websock.h"
#include "webrtc.h"
#include "enroll.h"
#include "keymgr.h"
#include "files.h"
#include "term.h"
#include "desktop.h"
#include "auth.h"
#include "e2e.h"
#include "srp.h"

#ifdef _WIN32
#include "launcher.h"
#include "elevated.h"
#endif

#define DIRECTGATE_RECONNECT_BASE_MS        3000U
#define DIRECTGATE_RECONNECT_MAX_MS         120000U
#define DIRECTGATE_RECONNECT_WAIT_MAX_MS    5000U

/* The first attempt after a link that had held for this long is made at once, spread between these two: until
 * the agent is back on its relay nobody can reach the device. What fails, or drops right away, waits as above. */
#define DIRECTGATE_RECONNECT_STEADY_MS      30000U
#define DIRECTGATE_RECONNECT_QUICK_MIN_MS   100U
#define DIRECTGATE_RECONNECT_QUICK_MAX_MS   1000U

/* After this many consecutive failed reconnect attempts, ask the API for a
 * fresh relayUrl. The API returns a different relay if our pinned one is
 * no longer healthy (presence has expired or its :alive is gone). */
#define DIRECTGATE_RECONNECT_REPROBE_AFTER  5U

/* Don't re-probe the API more often than this - a relay that's unreachable
 * to us may briefly reappear in the registry and we don't want to flap. */
#define DIRECTGATE_RECONNECT_REPROBE_GAP_MS 30000U

#define DIRECTGATE_SLEEP_USEC_PER_MS        1000U
#define DIRECTGATE_EVENT_LOOP_WAIT_MS       100U
#define DIRECTGATE_TRANSFER_WAIT_MS         5U
/* How long the loop waits for input while a worker has an answer coming: a reconnect waits for that answer, and a
   pass that took up to the whole wait to notice it put the relay back that much later. */
#define DIRECTGATE_WORKER_WAIT_MS           5U
#define DIRECTGATE_TRANSFER_BUDGET          4U
#define DIRECTGATE_TRANSFER_WS_BUFFER_MAX   (1U * 1024U * 1024U)
#define DIRECTGATE_TRANSFER_RTC_BUFFER_MAX  (1U * 1024U * 1024U)
#define DIRECTGATE_RELAY_KA_TIMEOUT_MS      60000ULL
#define DIRECTGATE_RELAY_KA_PROBE_MS        20000ULL
/* A probe that left with nothing queued ahead of it comes back within a round trip, so a link that has not answered it
   in this long is dead. One queued behind data waits for that data first and is held to the timeout above instead. */
#define DIRECTGATE_RELAY_KA_ANSWER_MS       8000ULL
/* How long data sent to the relay may stay unacknowledged before the kernel gives the link up */
#define DIRECTGATE_RELAY_USER_TIMEOUT_MS    20000U
#define DIRECTGATE_LOOP_STALL_MS            1000ULL  /* A loop blocked this long stops counting as silence. */

/* In-session refresh retry: doubled from the base after every failed attempt. */
#define DIRECTGATE_TOKEN_REFRESH_RETRY_MS     5000U
#define DIRECTGATE_TOKEN_REFRESH_RETRY_MAX_MS 30000U
#define DIRECTGATE_TOKEN_REFRESH_STOP_WAIT_MS 15000U  /* The API gives up on a request after 15 s itself. */
#define DIRECTGATE_CONFIG_SAVE_RETRY_MS       10000U

#define DIRECTGATE_NO_ANSWER                "N/A"

/*
 * Whether the relay connect returns before its TCP connect and TLS handshake are done, which then finish on the loop.
 * In-line they held it: the sessions the relay left running on their data channels stood still for a round trip or
 * three every reconnect, for the whole SYN retry budget when the relay host did not answer, and for good when it
 * accepted TCP and never answered TLS. Only where both halves are known to hold: on Windows a refused connect reaches
 * WSAPoll() only on newer builds, and OpenSSL takes the WSAENOTCONN of a socket still connecting for a fatal error;
 * macOS is left as it was until it is verified there.
 */
#ifdef __linux__
#define DIRECTGATE_RELAY_ASYNC_CONNECT      XTRUE
#else
#define DIRECTGATE_RELAY_ASYNC_CONNECT      XFALSE
#endif

xbool_t g_bFinish = XFALSE;

static void DirectGate_ScheduleReconnect(directgate_conn_t *pConn, const char *pReason);
static xbool_t DirectGate_CollectTokenRefresh(directgate_conn_t *pConn);
static int DirectGate_HandleTransportMessage(xapi_session_t *pApiSession,
    const uint8_t *pPayload, size_t nPayload, const char *pTransport);

static int DirectGate_Conn_GetFD(const directgate_conn_t *pConn, xapi_session_t *pApiSession)
{
    if (pApiSession == NULL && pConn != NULL) pApiSession = pConn->pWsSession;
    return pApiSession != NULL ? (int)pApiSession->sock.nFD : (int)XSOCK_INVALID;
}

static uint32_t DirectGate_Conn_GetID(const directgate_conn_t *pConn, xapi_session_t *pApiSession)
{
    if (pApiSession == NULL && pConn != NULL) pApiSession = pConn->pWsSession;
    return pApiSession != NULL ? (uint32_t)pApiSession->nID : 0;
}

static const char* DirectGate_Conn_GetAddr(const directgate_conn_t *pConn, xapi_session_t *pApiSession)
{
    if (pApiSession == NULL && pConn != NULL) pApiSession = pConn->pWsSession;
    if (pApiSession != NULL && xstrused(pApiSession->sAddr)) return pApiSession->sAddr;
    if (pConn != NULL && xstrused(pConn->relayLink.sAddr)) return pConn->relayLink.sAddr;
    return DIRECTGATE_NO_ANSWER;
}

static uint16_t DirectGate_Conn_GetPort(const directgate_conn_t *pConn, xapi_session_t *pApiSession)
{
    if (pApiSession == NULL && pConn != NULL) pApiSession = pConn->pWsSession;
    if (pApiSession != NULL) return pApiSession->nPort;
    if (pConn != NULL) return pConn->relayLink.nPort;
    return 0;
}

static int DirectGate_Session_GetWsFd(const directgate_session_t *pSession)
{
    XCHECK_NL((pSession != NULL), (int)XSOCK_INVALID);
    XCHECK_NL((pSession->pWsSession != NULL), (int)XSOCK_INVALID);
    return (int)pSession->pWsSession->sock.nFD;
}

static xbool_t DirectGate_Session_HasOutboundTransfer(const directgate_session_t *pSession)
{
    XCHECK_NL((pSession != NULL), XFALSE);
    return pSession->transfer.eState == XTRANSFER_STATE_SENDING;
}

/* A download waiting for its data channel is woken by the channel opening, or by the end of the wait
   (see DirectGate_Conn_GetBulkWaitMs): only one that can move now keeps the loop at the transfer pace */
static xbool_t DirectGate_Conn_HasOutboundTransfers(const directgate_conn_t *pConn)
{
    XCHECK_NL((pConn != NULL), XFALSE);
    unsigned int i;

    for (i = 0; i < DIRECTGATE_MAX_SESSIONS; i++)
    {
        const directgate_session_t *pSession = pConn->mgr.pSessions[i];
        if (!DirectGate_Session_HasOutboundTransfer(pSession)) continue;
        if (DirectGate_Session_GetBulkWaitMs(pSession, XTime_GetMonoMs()) == DIRECTGATE_COMMAND_WAIT_NONE) return XTRUE;
    }

    return XFALSE;
}

/* The shortest time until a session's wait for its data channel runs out */
static uint32_t DirectGate_Conn_GetBulkWaitMs(const directgate_conn_t *pConn)
{
    XCHECK_NL((pConn != NULL), DIRECTGATE_COMMAND_WAIT_NONE);
    uint32_t nWaitMs = DIRECTGATE_COMMAND_WAIT_NONE;
    uint64_t nNowMs = 0;
    unsigned int i;

    for (i = 0; i < DIRECTGATE_MAX_SESSIONS; i++)
    {
        const directgate_session_t *pSession = pConn->mgr.pSessions[i];
        if (pSession == NULL || !DirectGate_Session_HasBulk(pSession)) continue;

        if (!nNowMs) nNowMs = XTime_GetMonoMs();
        uint32_t nBulkMs = DirectGate_Session_GetBulkWaitMs(pSession, nNowMs);
        if (nBulkMs < nWaitMs) nWaitMs = nBulkMs;
    }

    return nWaitMs;
}

static xbool_t DirectGate_Session_IsTransferWritable(directgate_session_t *pSession, uint64_t nNowMs)
{
    XCHECK_NL((pSession != NULL), XFALSE);
    XCHECK_NL(DirectGate_Session_HasOutboundTransfer(pSession), XFALSE);

    /* Bulk data: nothing goes while the data channel is coming, and the relay only once there is no other way */
    directgate_bulk_route_t eRoute = DirectGate_Session_GetBulkRoute(pSession, nNowMs);
    if (eRoute == DIRECTGATE_BULK_WAIT) return XFALSE;

    if (eRoute == DIRECTGATE_BULK_CHANNEL && DirectGate_WebRTC_IsConnected(&pSession->webrtc))
    {
        int nBuffered = DirectGate_WebRTC_GetBufferedAmount(&pSession->webrtc);
        if (nBuffered < 0) return XTRUE;
        return (uint32_t)nBuffered < DIRECTGATE_TRANSFER_RTC_BUFFER_MAX;
    }

    /* The relay: below its limit, and behind no more than its link has queued */
    if (DirectGate_Session_GetRelayWaitMs(pSession, nNowMs)) return XFALSE;

    XCHECK_NL((pSession->pWsSession != NULL), XFALSE);
    return pSession->pWsSession->txBuffer.nUsed < DIRECTGATE_TRANSFER_WS_BUFFER_MAX;
}

/* Shell output paused behind a backed-up transport (see DirectGate_Term_OnRead). */
static xbool_t DirectGate_Conn_HasPausedTerminals(const directgate_conn_t *pConn)
{
    XCHECK_NL((pConn != NULL), XFALSE);
    unsigned int i;

    for (i = 0; i < DIRECTGATE_MAX_SESSIONS; i++)
    {
        const directgate_session_t *pSession = pConn->mgr.pSessions[i];
        if (pSession != NULL && DirectGate_Term_IsReadPaused(&pSession->term)) return XTRUE;
    }

    return XFALSE;
}

/* The shortest any running command or forward session may wait for a pass
   no event would bring (DirectGate_CMD_GetWaitMs, DirectGate_Forward_GetWaitMs) */
static uint32_t DirectGate_Conn_GetCommandWaitMs(const directgate_conn_t *pConn)
{
    XCHECK_NL((pConn != NULL), DIRECTGATE_COMMAND_WAIT_NONE);
    uint32_t nWaitMs = DIRECTGATE_COMMAND_WAIT_NONE;
    uint64_t nNowMs = 0;
    unsigned int i;

    for (i = 0; i < DIRECTGATE_MAX_SESSIONS; i++)
    {
        const directgate_session_t *pSession = pConn->mgr.pSessions[i];
        if (pSession == NULL) continue;

        xbool_t bCommand = DirectGate_CMD_IsRunning(&pSession->command);
        xbool_t bForward = DirectGate_Forward_IsActive(&pSession->forward);
        if (!bCommand && !bForward) continue;

        if (!nNowMs) nNowMs = XTime_GetMonoMs();
        uint32_t nCmdMs = bCommand ? DirectGate_CMD_GetWaitMs(&pSession->command, nNowMs) : DIRECTGATE_COMMAND_WAIT_NONE;
        uint32_t nFwdMs = bForward ? DirectGate_Forward_GetWaitMs(pSession, nNowMs) : DIRECTGATE_COMMAND_WAIT_NONE;

        if (nCmdMs < nWaitMs) nWaitMs = nCmdMs;
        if (nFwdMs < nWaitMs) nWaitMs = nFwdMs;
    }

    return nWaitMs;
}

/* Every pass collects exits, enforces timeouts and closes finished sessions; an exit endpoint, where the system has
   one, only makes sure a pass comes when the program ends. A forward session's streams are looked after the same
   way (DirectGate_Forward_Check). A session closed here is gone from its slot, so each one is looked up afresh. */
static void DirectGate_CheckCommands(directgate_conn_t *pConn)
{
    XCHECK_VOID_NL((pConn != NULL));
    uint64_t nNowMs = XTime_GetMonoMs();
    unsigned int i;

    for (i = 0; i < DIRECTGATE_MAX_SESSIONS; i++)
    {
        directgate_session_t *pSession = pConn->mgr.pSessions[i];
        if (pSession == NULL || pSession->bClosing) continue;

        if (pSession->eActiveMode == DIRECTGATE_SESSION_MODE_FORWARD)
        {
            DirectGate_Forward_Check(pSession, nNowMs);
            continue;
        }

        if (pSession->eActiveMode != DIRECTGATE_SESSION_MODE_EXEC &&
            pSession->eActiveMode != DIRECTGATE_SESSION_MODE_REMOTE)
            continue;

        DirectGate_CMD_Check(pSession, nNowMs);
    }
}

static void DirectGate_PumpOutboundTransfers(directgate_conn_t *pConn)
{
    XCHECK_VOID_NL((pConn != NULL));
    uint64_t nNowMs = XTime_GetMonoMs();
    unsigned int i;

    for (i = 0; i < DIRECTGATE_MAX_SESSIONS; i++)
    {
        directgate_session_t *pSession = pConn->mgr.pSessions[i];
        if (pSession == NULL) continue;

        DirectGate_Term_ResumeRead(&pSession->term);
        if (pSession->bClosing) continue;
        if (pSession->bPendingOpen) DirectGate_Files_StartPendingOpen(pSession, nNowMs);

        unsigned int j;
        for (j = 0; j < DIRECTGATE_TRANSFER_BUDGET; j++)
        {
            if (!DirectGate_Session_HasOutboundTransfer(pSession)) break;
            if (!DirectGate_Session_IsTransferWritable(pSession, nNowMs)) break;
            DirectGate_Files_ProcessTransfer(pSession);
        }

        /* Done with what was in progress: the next bulk data chooses its route afresh */
        if (!DirectGate_Session_HasBulk(pSession)) DirectGate_Session_ReleaseBulk(pSession);
    }
}

static uint32_t DirectGate_GetServiceWaitMs(const directgate_conn_t *pConn)
{
    if (pConn->pRefreshJob != NULL ||
        pConn->pResolveJob != NULL)
        return DIRECTGATE_WORKER_WAIT_MS;

    xbool_t bPumping = DirectGate_Conn_HasOutboundTransfers(pConn) || DirectGate_Conn_HasPausedTerminals(pConn);
    uint32_t nWaitMs = bPumping ? DIRECTGATE_TRANSFER_WAIT_MS : DIRECTGATE_EVENT_LOOP_WAIT_MS;

    uint32_t nCommandMs = DirectGate_Conn_GetCommandWaitMs(pConn);
    if (nCommandMs < nWaitMs) nWaitMs = nCommandMs;

    uint32_t nBulkMs = DirectGate_Conn_GetBulkWaitMs(pConn);
    return nBulkMs < nWaitMs ? nBulkMs : nWaitMs;
}

/* A relay that restarts drops all of its agents at the same moment, so what spreads their attempts
   has to be random: taken from the clock, which they share, it brought them back together */
static uint32_t DirectGate_RandomBetween(uint32_t nMin, uint32_t nMax)
{
    uint32_t nRandom = 0;
    if (RAND_bytes((unsigned char*)&nRandom, sizeof(nRandom)) != 1) nRandom = (uint32_t)XTime_GetUsec();
    return nMin + nRandom % (nMax - nMin + 1U);
}

static uint32_t DirectGate_ReconnectDelayMs(uint32_t nAttempt)
{
    uint32_t nDelay = DIRECTGATE_RECONNECT_BASE_MS;

    if (nAttempt > 0)
    {
        uint32_t nShift = nAttempt;
        if (nShift > 10) nShift = 10;
        nDelay = DIRECTGATE_RECONNECT_BASE_MS << nShift;
    }

    if (nDelay > DIRECTGATE_RECONNECT_MAX_MS)
        nDelay = DIRECTGATE_RECONNECT_MAX_MS;

    return DirectGate_RandomBetween(nDelay - nDelay / 4, nDelay);
}

static uint32_t DirectGate_ReconnectWaitMs(uint64_t nNextReconnectMs)
{
    uint64_t nNowMs = XTime_GetMonoMs();
    if (nNextReconnectMs == 0 ||
        nNextReconnectMs <= nNowMs)
        return 0;

    uint64_t nWaitMs = nNextReconnectMs - nNowMs;
    if (nWaitMs > DIRECTGATE_RECONNECT_WAIT_MAX_MS)
        nWaitMs = DIRECTGATE_RECONNECT_WAIT_MAX_MS;

    return (uint32_t)nWaitMs;
}

static const char* DirectGate_GetRelayUrl(const directgate_cfg_t *pCfg)
{
    XCHECK_NL((pCfg != NULL), NULL);
    XCHECK_NL(xstrused(pCfg->sRelayUrl), NULL);
    return pCfg->sRelayUrl;
}

/* Reasons a relay cites when it believes this device is no longer enrolled. The relay is not the authority on that:
   the error frame carrying them is unauthenticated and unencrypted, so acting on one directly would let anything able
   to inject a single frame wipe the enrollment and keep the device offline until somebody re-pairs it by hand. The
   claim only schedules a check against the API, which is authenticated over TLS and does hold that authority. */
static xbool_t DirectGate_IsEnrollmentDoubtReason(const char *pReason)
{
    XCHECK_NL((xstrused(pReason)), XFALSE);
    return (xstrcmp(pReason, "device-revoked") ||
            xstrcmp(pReason, "device-enrollment-expired") ||
            xstrcmp(pReason, "device-reenroll") ||
            xstrcmp(pReason, "refresh-token-reuse") ||
            xstrcmp(pReason, "invalid-refresh-token"));
}

static void DirectGate_ClearEnrollmentState(directgate_cfg_t *pCfg)
{
    XCHECK_VOID_NL((pCfg != NULL));
    pCfg->sRelayUrl[0] = XSTR_NUL;
    pCfg->sRoutingKey[0] = XSTR_NUL;

    pCfg->enroll.sAccessToken[0] = XSTR_NUL;
    pCfg->enroll.sRefreshToken[0] = XSTR_NUL;
    pCfg->enroll.sEnrollExpiresAt[0] = XSTR_NUL;
    pCfg->enroll.sOrganizationId[0] = XSTR_NUL;

    pCfg->enroll.nAccessTokenExp = 0;
    pCfg->enroll.nRefreshTokenExp = 0;
    pCfg->enroll.bEnrolled = XFALSE;
}

/* Takes the end of a save: a failed one is due again, and only the first failure in a row is an error of its own */
static void DirectGate_EndSave(directgate_conn_t *pConn, xbool_t bSaved)
{
    directgate_cfg_t *pCfg = pConn->pCfg;
    xbool_t bRetried = pConn->nNextSaveRetryMs > 0 ? XTRUE : XFALSE;

    if (bSaved)
    {
        pConn->nNextSaveRetryMs = 0;
        if (bRetried) xlogn("Persisted refreshed tokens after an earlier failure: cfg(%s)", pCfg->sCfgPath);
        return;
    }

    if (!bRetried)
    {
        xloge("Failed to persist refreshed tokens, will keep retrying: dev(%s), cfg(%s), errno(%d)",
            xstrused(pCfg->sDeviceId) ? pCfg->sDeviceId : DIRECTGATE_NO_ANSWER, pCfg->sCfgPath, errno);
    }

    pCfg->bSavePending = XTRUE;
    pConn->nNextSaveRetryMs = XTime_GetMonoMs() + DIRECTGATE_CONFIG_SAVE_RETRY_MS;
}

/* Waits for the save in flight, if there is one */
static void DirectGate_SettleSave(directgate_conn_t *pConn)
{
    XCHECK_VOID_NL((pConn->pSaveJob != NULL));
    directgate_save_job_t *pJob = pConn->pSaveJob;
    pConn->pSaveJob = NULL;
    DirectGate_EndSave(pConn, DirectGate_FinishSaveConfig(pJob));
}

/* For what has to be on the disk before the loop goes on. It carries the refreshed tokens still waiting for theirs,
   and the save in flight goes first: it is older, and must not land on top of this one. */
static xbool_t DirectGate_SaveConfigNow(directgate_conn_t *pConn)
{
    DirectGate_SettleSave(pConn);
    XCHECK_NL(DirectGate_SaveConfig(pConn->pCfg), XFALSE);

    if (pConn->pCfg->bSavePending)
    {
        pConn->pCfg->bSavePending = XFALSE;
        DirectGate_EndSave(pConn, XTRUE);
    }

    return XTRUE;
}

static void DirectGate_SuppressReconnect(directgate_conn_t *pConn, const char *pReason)
{
    XCHECK_VOID_NL((pConn != NULL));
    XCHECK_VOID_NL((pConn->pCfg != NULL));

    const char *pReasonStr = xstrused(pReason) ? pReason : "session invalidated";
    xstrncpy(pConn->sDisconnectReason, sizeof(pConn->sDisconnectReason), pReasonStr);

    pConn->bReconnectSuppressed = XTRUE;
    pConn->bConnectRefreshed = XFALSE;
    pConn->nReconnectAttempt = 0;
    pConn->nNextReconnectMs = 0;
    pConn->nNextRefreshProbeMs = 0;

    DirectGate_ClearEnrollmentState(pConn->pCfg);
    if (!DirectGate_SaveConfigNow(pConn))
    {
        xloge("Failed to persist cleared enrollment state: id(%u), fd(%d), reason(%s)",
            DirectGate_Conn_GetID(pConn, NULL), DirectGate_Conn_GetFD(pConn, NULL), pReasonStr);
    }

    xlogw("Reconnect suppressed: id(%u), fd(%d), reason(%s)",
        DirectGate_Conn_GetID(pConn, NULL), DirectGate_Conn_GetFD(pConn, NULL), pReasonStr);
}

static xbool_t DirectGate_HandleRefreshStatus(directgate_conn_t *pConn,
                                              directgate_enroll_status_t eStatus,
                                              const char *pReason,
                                              const char *pStage,
                                              xbool_t bDisconnectSocket)
{
    XCHECK((pConn != NULL), XFALSE);
    XCHECK((pConn->pCfg != NULL), XFALSE);

    if (eStatus == DIRECTGATE_ENROLL_REFRESH_OK) return XTRUE;
    const char *pReasonStr = xstrused(pReason) ? pReason : "token refresh failed";

    if (eStatus == DIRECTGATE_ENROLL_REFRESH_TERMINAL)
    {
        xlogw("%s reached terminal enrollment state: id(%u), fd(%d), reason(%s)",
            xstrused(pStage) ? pStage : "token refresh",
            DirectGate_Conn_GetID(pConn, pConn->pWsSession),
            DirectGate_Conn_GetFD(pConn, pConn->pWsSession),
            pReasonStr);

        DirectGate_SuppressReconnect(pConn, pReasonStr);

        if (bDisconnectSocket && pConn->pWsSession != NULL)
            XAPI_Disconnect(pConn->pWsSession);

        return XFALSE;
    }

    if (DirectGate_Enroll_AccessTokenIsUsable(pConn->pCfg))
    {
        xlogw("%s failed transiently, keeping current access token: id(%u), fd(%d), relay(%s)",
            xstrused(pStage) ? pStage : "token refresh",
            DirectGate_Conn_GetID(pConn, pConn->pWsSession),
            DirectGate_Conn_GetFD(pConn, pConn->pWsSession),
            xstrused(pConn->pCfg->sRelayUrl) ? pConn->pCfg->sRelayUrl : DIRECTGATE_NO_ANSWER);

        return XTRUE;
    }

    xlogw("%s failed and no usable access token remains: id(%u), fd(%d), reason(%s)",
        xstrused(pStage) ? pStage : "token refresh",
        DirectGate_Conn_GetID(pConn, pConn->pWsSession),
        DirectGate_Conn_GetFD(pConn, pConn->pWsSession),
        pReasonStr);

    xstrncpy(pConn->sDisconnectReason, sizeof(pConn->sDisconnectReason), pReasonStr);
    if (bDisconnectSocket && pConn->pWsSession != NULL) XAPI_Disconnect(pConn->pWsSession);

    return XFALSE;
}

/* A refresh in-line on the loop, for the paths that run with no session live. Never next to one already in flight:
   two requests with one refresh token read as reuse the moment the API rotates it, and the device is revoked. */
static directgate_enroll_status_t DirectGate_RefreshInline(directgate_conn_t *pConn, char *pReason, size_t nReasonSize)
{
    if (pConn->pRefreshJob == NULL) return DirectGate_Enroll_Refresh(pConn->pCfg, pReason, nReasonSize);
    xstrncpy(pReason, nReasonSize, "refresh-in-flight");
    return DIRECTGATE_ENROLL_REFRESH_TRANSIENT;
}

/*
 * The relay host's name lookup on a thread of its own, shared with the loop under the lock the way a refresh job is:
 * the loop fills sHost before the thread starts and reads the answer only once bDone is set. Whoever sees the other
 * side finished frees it, so a stop can leave a lookup stuck on a silent resolver behind (bOrphaned).
 */
struct directgate_resolve_job_ {
    xsync_mutex_t lock;
    xthread_t thread;
    char sHost[XLINK_ADDR_MAX];
    char sAddr[XSOCK_ADDR_MAX];
    xbool_t bResolved;
    xbool_t bDone;
    xbool_t bOrphaned;
};

static void DirectGate_Resolve_Free(directgate_resolve_job_t *pJob)
{
    XSync_Destroy(&pJob->lock);
    free(pJob);
}

static void* DirectGate_Resolve_Worker(void *pArg)
{
    directgate_resolve_job_t *pJob = (directgate_resolve_job_t*)pArg;
    xsock_info_t addrInfo;

    /* The lookup XSock_SetupAddr() makes, so the address is the one the connect used to pick for itself */
    xbool_t bResolved = (XSock_GetAddrInfo(&addrInfo, pJob->sHost) >= 0 && xstrused(addrInfo.sAddr)) ? XTRUE : XFALSE;

    XSync_Lock(&pJob->lock);
    if (bResolved) xstrncpy(pJob->sAddr, sizeof(pJob->sAddr), addrInfo.sAddr);
    pJob->bResolved = bResolved;
    pJob->bDone = XTRUE;
    xbool_t bOrphaned = pJob->bOrphaned;
    XSync_Unlock(&pJob->lock);

    /* Nothing of the job is touched after bDone unless it was left to this thread to free */
    if (bOrphaned) DirectGate_Resolve_Free(pJob);
    return NULL;
}

/* NULL when no worker could start, and the connect then looks the host up itself, as it always did */
static directgate_resolve_job_t* DirectGate_Resolve_Start(const char *pHost)
{
    directgate_resolve_job_t *pJob = (directgate_resolve_job_t*)calloc(1, sizeof(directgate_resolve_job_t));
    if (pJob == NULL)
    {
        xloge("Failed to allocate the relay lookup job: host(%s), errno(%d)", pHost, errno);
        return NULL;
    }

    xstrncpy(pJob->sHost, sizeof(pJob->sHost), pHost);

    /* XSync_Init() exits the process when the mutex cannot be created, and this runs on the live event loop. */
    if (XSync_InitAdv(&pJob->lock, XFALSE) != XSTDOK)
    {
        xloge("Failed to create the relay lookup lock: host(%s), errno(%d)", pHost, errno);
        free(pJob);
        return NULL;
    }

    /* Detached: nobody joins it, the lock hands the job over in either direction */
    if (XThread_Create(&pJob->thread, DirectGate_Resolve_Worker, pJob, XTRUE) != XSTDOK)
    {
        xloge("Failed to start the relay lookup worker: host(%s), errno(%d)", pHost, errno);
        DirectGate_Resolve_Free(pJob);
        return NULL;
    }

    return pJob;
}

static xbool_t DirectGate_Resolve_Done(directgate_resolve_job_t *pJob)
{
    XSync_Lock(&pJob->lock);
    xbool_t bDone = pJob->bDone;
    XSync_Unlock(&pJob->lock);
    return bDone;
}

/* Takes the job of a lookup that is over, or leaves one still running to free itself */
static void DirectGate_Resolve_Release(directgate_resolve_job_t *pJob)
{
    XSync_Lock(&pJob->lock);
    xbool_t bDone = pJob->bDone;
    if (!bDone) pJob->bOrphaned = XTRUE;
    XSync_Unlock(&pJob->lock);
    if (bDone) DirectGate_Resolve_Free(pJob);
}

/* A lookup still out when the agent stops is not waited for: it carries nothing worth keeping */
static void DirectGate_DropRelayResolve(directgate_conn_t *pConn)
{
    XCHECK_VOID_NL((pConn != NULL && pConn->pResolveJob != NULL));
    DirectGate_Resolve_Release(pConn->pResolveJob);
    pConn->pResolveJob = NULL;
}

static xbool_t DirectGate_PrepareEndpoint(directgate_conn_t *pConn, xapi_endpoint_t *pEndpt)
{
    XCHECK((pConn != NULL), XFALSE);
    XCHECK((pEndpt != NULL), XFALSE);
    XCHECK((pConn->pCfg != NULL), XFALSE);

    const directgate_cfg_t *pCfg = pConn->pCfg;
    const char *pRelayUrl = DirectGate_GetRelayUrl(pCfg);

    XCHECK((xstrused(pRelayUrl)), XFALSE);
    XCHECK((xstrused(pCfg->sRoutingKey)), XFALSE);
    XCHECK((xstrused(pCfg->enroll.sAccessToken)), XFALSE);

    if (XLink_Parse(&pConn->relayLink, pRelayUrl) < 0)
    {
        xloge("Failed to parse relay URL: id(%u), fd(%d), relayUrl(%s)",
            DirectGate_Conn_GetID(pConn, NULL), DirectGate_Conn_GetFD(pConn, NULL), pRelayUrl);

        return XFALSE;
    }

    if (!xstrused(pConn->relayLink.sAddr) || !pConn->relayLink.nPort)
    {
        xloge("Invalid relay target: id(%u), fd(%d), relayUrl(%s)",
            DirectGate_Conn_GetID(pConn, NULL), DirectGate_Conn_GetFD(pConn, NULL), pRelayUrl);

        return XFALSE;
    }

    pEndpt->pIPAddr = NULL;
    pEndpt->pAddr = pConn->relayLink.sAddr;
    pEndpt->nPort = pConn->relayLink.nPort;
    pEndpt->pUri = pConn->relayLink.sUri;
    pEndpt->bTLS = xstrcmp(pConn->relayLink.sProtocol, "wss");
    pEndpt->bAsync = XFALSE;

    /*
    * In debug builds, both WS and WSS endpoints are allowed to simplify
    * local development and testing. Production builds require WSS only.
    *
    * For transparency, the agent always reports whether it is running in a
    * debug or production build, allowing users to verify that transport
    * security requirements have not been relaxed.
    */
    if (!DirectGate_IsRelayEndpointAllowed(pRelayUrl))
    {
        xloge("Unencrypted relay connection not allowed in production mode: id(%u), fd(%d), relayUrl(%s)",
            DirectGate_Conn_GetID(pConn, NULL), DirectGate_Conn_GetFD(pConn, NULL), pRelayUrl);

        return XFALSE;
    }

    return XTRUE;
}

/* Whether the connect about to be made asks the API first, as the stage its
   answer is logged under, or NULL. Taking it clears what asked for it. */
static const char* DirectGate_TakeConnectRefresh(directgate_conn_t *pConn)
{
    directgate_cfg_t *pCfg = pConn->pCfg;
    xbool_t bStartupRefresh = !pConn->bStartupRelayRefreshDone;
    xbool_t bDoubt = pConn->bEnrollmentDoubt;

    if (!bStartupRefresh && !bDoubt && !DirectGate_Enroll_NeedsRefresh(pCfg)) return NULL;
    if (bStartupRefresh) pConn->bStartupRelayRefreshDone = XTRUE;
    pConn->bEnrollmentDoubt = XFALSE;

    xlogi("%s access token before connect: id(%u), fd(%d), relay(%s)",
        bDoubt ? "Verifying the relay's enrollment claim and refreshing" :
        (bStartupRefresh ? "Resolving relay and refreshing" : "Refreshing"),
        DirectGate_Conn_GetID(pConn, NULL), DirectGate_Conn_GetFD(pConn, NULL),
        xstrused(pCfg->sRelayUrl) ? pCfg->sRelayUrl : DIRECTGATE_NO_ANSWER);

    return bDoubt ? "relay-reported enrollment check" :
        (bStartupRefresh ? "startup relay refresh" : "pre-connect token refresh");
}

/* The first connect's refresh, in-line: nothing runs on the loop before it. */
static xbool_t DirectGate_PreConnectRefresh(directgate_conn_t *pConn)
{
    XCHECK((pConn != NULL), XFALSE);
    XCHECK((pConn->pCfg != NULL), XFALSE);
    XCHECK_NL((pConn->pCfg->enroll.bEnrolled), XFALSE);

    const char *pStage = DirectGate_TakeConnectRefresh(pConn);
    if (pStage == NULL) return XTRUE;

    char sReason[XSTR_TINY];
    directgate_enroll_status_t eStatus = DirectGate_RefreshInline(pConn, sReason, sizeof(sReason));
    return DirectGate_HandleRefreshStatus(pConn, eStatus, sReason, pStage, XFALSE);
}

typedef enum {
    DIRECTGATE_CONNECT_READY = 0,
    DIRECTGATE_CONNECT_PENDING,
    DIRECTGATE_CONNECT_FAILED
} directgate_connect_step_t;

/* A reconnect's refresh, on the refresh worker. The relay may be away with sessions still running on their data
   channels, and the loop carries them: in-line, the request froze them for as long as the API took to answer,
   a second and more at every relay restart. The answer comes back through DirectGate_EndConnectRefresh(). */
static directgate_connect_step_t DirectGate_StartConnectRefresh(directgate_conn_t *pConn)
{
    XCHECK_NL((pConn->pCfg->enroll.bEnrolled), DIRECTGATE_CONNECT_FAILED);

    const char *pStage = DirectGate_TakeConnectRefresh(pConn);
    if (pStage == NULL) return DIRECTGATE_CONNECT_READY;

    char sReason[XSTR_TINY];
    directgate_enroll_status_t eStatus;

    pConn->pRefreshJob = DirectGate_Enroll_StartRefresh(pConn->pCfg, &eStatus, sReason, sizeof(sReason));
    if (pConn->pRefreshJob != NULL)
    {
        pConn->eRefreshKind = DIRECTGATE_REFRESH_CONNECT;
        pConn->pConnectRefreshStage = pStage;
        return DIRECTGATE_CONNECT_PENDING;
    }

    return DirectGate_HandleRefreshStatus(pConn, eStatus, sReason, pStage, XFALSE) ?
        DIRECTGATE_CONNECT_READY : DIRECTGATE_CONNECT_FAILED;
}

/* The answer to a reconnect's refresh: the connect goes on with what it brought, or waits for the next attempt. */
static xbool_t DirectGate_EndConnectRefresh(directgate_conn_t *pConn, directgate_enroll_status_t eStatus, const char *pReason)
{
    const char *pStage = pConn->pConnectRefreshStage;
    pConn->pConnectRefreshStage = NULL;

    if (DirectGate_HandleRefreshStatus(pConn, eStatus, pReason, pStage, XFALSE))
    {
        pConn->bConnectRefreshed = XTRUE;
        return XTRUE;
    }

    if (!pConn->bReconnectSuppressed) DirectGate_ScheduleReconnect(pConn, "pre-connect refresh failed");
    return XFALSE;
}

/* The answer to a relay re-probe. A relay other than the one asked about is taken at once: the backoff starts over,
   so it is tried at the base delay from now, as when the re-probe ran in-line. Returns XTRUE for a migration. */
static xbool_t DirectGate_EndRelayReprobe(directgate_conn_t *pConn, directgate_enroll_status_t eStatus, const char *pReason)
{
    if (eStatus != DIRECTGATE_ENROLL_REFRESH_OK)
    {
        xlogw("Relay reprobe via API refresh failed: id(%u), attempt(%u), status(%d), reason(%s)",
            DirectGate_Conn_GetID(pConn, NULL), pConn->nReconnectAttempt, (int)eStatus,
            xstrused(pReason) ? pReason : DIRECTGATE_NO_ANSWER);

        return XFALSE;
    }

    const char *pPrevUrl = pConn->sReprobePrevUrl;
    const char *pNewUrl = DirectGate_GetRelayUrl(pConn->pCfg);
    if (!xstrused(pNewUrl) || (xstrused(pPrevUrl) && xstrcmp(pNewUrl, pPrevUrl))) return XFALSE;

    xlogn("Relay migration: id(%u), prev(%s), next(%s)", DirectGate_Conn_GetID(pConn, NULL), pPrevUrl, pNewUrl);

    /* New URL: restart backoff at the base delay so we hit the new relay fast. */
    pConn->nReconnectAttempt = 0;
    if (pConn->pWsSession == NULL && pConn->nNextReconnectMs > 0) DirectGate_ScheduleReconnect(pConn, "relay migration");
    return XTRUE;
}

/* If reconnects keep failing, ask the API for a fresh relay URL. If presence
 * has expired (≤30 s after the relay died) the API's preferred-device path
 * fails and falls through to registry selection, returning a different
 * relay. The request goes out on the refresh worker and its answer comes back
 * through DirectGate_EndRelayReprobe(). Returns XTRUE if one went out. */
static xbool_t DirectGate_TryRelayReprobe(directgate_conn_t *pConn, uint64_t nNowMs)
{
    XCHECK_NL((pConn != NULL), XFALSE);
    XCHECK_NL((pConn->pCfg != NULL), XFALSE);
    XCHECK_NL((pConn->pCfg->enroll.bEnrolled), XFALSE);

    if (pConn->nReconnectAttempt < DIRECTGATE_RECONNECT_REPROBE_AFTER) return XFALSE;
    if (nNowMs < pConn->nNextRefreshProbeMs) return XFALSE;
    if (pConn->pRefreshJob != NULL) return XFALSE;

    const char *pPrevUrl = pConn->pCfg->sRelayUrl;
    pConn->nNextRefreshProbeMs = nNowMs + DIRECTGATE_RECONNECT_REPROBE_GAP_MS;
    xstrncpy(pConn->sReprobePrevUrl, sizeof(pConn->sReprobePrevUrl), xstrused(pPrevUrl) ? pPrevUrl : "");

    char sReason[XSTR_TINY];
    directgate_enroll_status_t eStatus;

    pConn->pRefreshJob = DirectGate_Enroll_StartRefresh(pConn->pCfg, &eStatus, sReason, sizeof(sReason));
    if (pConn->pRefreshJob != NULL)
    {
        pConn->eRefreshKind = DIRECTGATE_REFRESH_REPROBE;
        return XTRUE;
    }

    /* Refused before anything was sent, which leaves the relay as it is */
    DirectGate_EndRelayReprobe(pConn, eStatus, sReason);
    return XFALSE;
}

static void DirectGate_ScheduleReconnect(directgate_conn_t *pConn, const char *pReason)
{
    XCHECK_VOID((pConn != NULL));
    XCHECK_VOID_NL((!g_bFinish));
    XCHECK_VOID_NL((!pConn->bReconnectSuppressed));

    uint64_t nNowMs = XTime_GetMonoMs();
    DirectGate_TryRelayReprobe(pConn, nNowMs);

    /* Every attempt starts with its own pre-connect refresh check, and looks the relay host up again */
    pConn->bConnectRefreshed = XFALSE;
    pConn->sRelayIPAddr[0] = XSTR_NUL;

    /* A quick attempt comes on top of the backoff, which starts with the one after it */
    xbool_t bQuick = (pConn->nRelayUpMs > 0 && nNowMs - pConn->nRelayUpMs >= DIRECTGATE_RECONNECT_STEADY_MS) ? XTRUE : XFALSE;
    pConn->nRelayUpMs = 0;

    uint32_t nDelayMs = bQuick ? DirectGate_RandomBetween(DIRECTGATE_RECONNECT_QUICK_MIN_MS, DIRECTGATE_RECONNECT_QUICK_MAX_MS) :
                                 DirectGate_ReconnectDelayMs(pConn->nReconnectAttempt);
    uint32_t nAttempt = pConn->nReconnectAttempt + (bQuick ? 0U : 1U);

    pConn->nReconnectAttempt = nAttempt;
    pConn->nNextReconnectMs = nNowMs + (uint64_t)nDelayMs;

    const directgate_cfg_t *pCfg = pConn->pCfg;
    const char *pUrl = pCfg != NULL ? DirectGate_GetRelayUrl(pCfg) : NULL;

    xlogi("Reconnect scheduled: id(%u), fd(%d), attempt(%u), delayMs(%u), reason(%s), target(%s)",
        DirectGate_Conn_GetID(pConn, NULL), DirectGate_Conn_GetFD(pConn, NULL), nAttempt, nDelayMs,
        xstrused(pReason) ? pReason : "disconnected", xstrused(pUrl) ? pUrl : DIRECTGATE_NO_ANSWER);
}

static void DirectGate_Connection_Init(directgate_conn_t *pConn, directgate_cfg_t *pCfg)
{
    XCHECK_VOID((pConn != NULL));
    XCHECK_VOID((pCfg != NULL));

    memset(pConn, 0, sizeof(directgate_conn_t));
    DirectGate_SessionMgr_Init(&pConn->mgr, pCfg);
    DirectGate_KeyManager_Init(&pConn->keyMgr);
    pConn->pCfg = pCfg;
}

void DirectGate_SignalCallback(int sig)
{
#ifndef _WIN32
    if (sig == SIGPIPE) return;
#endif
    if (sig == SIGINT) printf("\n");
    g_bFinish = XTRUE;
}

/*
 * Only the relay endpoint carries a directgate_conn_t in pSessionData. The
 * PTY, WebRTC pipe and desktop timer endpoints are all registered as the
 * XAPI_CUSTOM and carry a directgate_term_t or directgate_session_t instead,
 * so casting those to a connection and following the pointer writes fields
 * (nReconnectAttempt, nNextReconnectMs) far past the end of an unrelated
 * object. The relay connection is the one and only XAPI_CLIENT session,
 * which is what makes the role a reliable discriminator.
 */
static directgate_conn_t* DirectGate_GetConn(xapi_session_t *pApiSession)
{
    XCHECK_NL((pApiSession != NULL), NULL);
    XCHECK_NL((pApiSession->eRole == XAPI_CLIENT), NULL);
    return (directgate_conn_t*)pApiSession->pSessionData;
}

static xbool_t DirectGate_IsDetachedApiSession(xapi_session_t *pApiSession)
{
    return (pApiSession == NULL ||
            pApiSession->eRole == XAPI_INACTIVE ||
            pApiSession->pSessionData == NULL);
}

int DirectGate_LogStatus(xapi_ctx_t *pCtx, xapi_session_t *pSession)
{
    xapi_type_t eType = pCtx ? pCtx->eStatType : XAPI_NONE;
    directgate_conn_t *pConn = DirectGate_GetConn(pSession);
    const char *pType = XAPI_GetTypeStr(eType);

    char sStatus[XSTR_MIN] = "Invalid API context";
    XAPI_DescribeStatus(pCtx, sStatus, sizeof(sStatus));

    if (XAPI_IsDestroyEvent(pCtx)) xlogd("%s status: %s", pType, sStatus);
    else xlogd("%s status: %s, id(%u), fd(%d), addr(%s), port(%u)", pType, sStatus,
        DirectGate_Conn_GetID(pConn, pSession), DirectGate_Conn_GetFD(pConn, pSession),
        DirectGate_Conn_GetAddr(pConn, pSession), DirectGate_Conn_GetPort(pConn, pSession));

    XCHECK_NL((!g_bFinish), XAPI_CONTINUE);
    XCHECK_NL((pCtx != NULL), XAPI_CONTINUE);
    XCHECK_NL((pSession != NULL), XAPI_CONTINUE);

    /* Every custom endpoint carries its directgate_session_t (see DirectGate_GetConn). A program's stream that
       hangs up while paused still holds what the program wrote last; the descriptor closes once this returns. */
    if (pSession->eRole == XAPI_CUSTOM && pSession->pSessionData != NULL &&
        pCtx->eStatType == XAPI_SELF && pCtx->nStatus == XAPI_HUNGED)
    {
        directgate_session_t *pOwner = (directgate_session_t*)pSession->pSessionData;

        if (!pOwner->bClosing && DirectGate_CMD_OwnsFd(&pOwner->command, pSession->sock.nFD))
            DirectGate_CMD_OnHangup(pOwner, pSession->sock.nFD);

        /* A forwarded connection's last bytes, read out before its descriptor goes */
        if (!pOwner->bClosing && DirectGate_Tunnel_OwnsFd(&pOwner->forward.tunnel, pSession->sock.nFD))
            DirectGate_Forward_OnHangup(pOwner, pSession);

        return XAPI_CONTINUE;
    }

    XCHECK_NL((pConn != NULL), XAPI_CONTINUE);

    if (pConn->nNextReconnectMs == 0)
    {
        if (pCtx->eStatType == XAPI_SOCK && pCtx->nStatus == XSOCK_EOF)
        {
            if (pConn->pWsSession == pSession) pConn->pWsSession = NULL;
            DirectGate_ScheduleReconnect(pConn, "remote FIN");
        }
        else if (pCtx->eStatType == XAPI_SELF &&
                (pCtx->nStatus == XAPI_CLOSED ||
                 pCtx->nStatus == XAPI_HUNGED))
        {
            if (pConn->pWsSession == pSession) pConn->pWsSession = NULL;
            DirectGate_ScheduleReconnect(pConn, "socket closed");
        }
    }

    return XAPI_CONTINUE;
}

int DirectGate_LogError(xapi_ctx_t *pCtx, xapi_session_t *pSession)
{
    xapi_type_t eType = pCtx ? pCtx->eStatType : XAPI_NONE;
    directgate_conn_t *pConn = DirectGate_GetConn(pSession);
    const char *pType = XAPI_GetTypeStr(eType);

    /* The system error comes saved with the status: errno has been through the close and the
       cleanup by now, and belongs to whatever ran last. */
    char sStatus[XSTR_MIN] = "Invalid API context";
    XAPI_DescribeStatus(pCtx, sStatus, sizeof(sStatus));

    xloge("%s error: id(%u), fd(%d), addr(%s), port(%u), status(%s)", pType,
        DirectGate_Conn_GetID(pConn, pSession), DirectGate_Conn_GetFD(pConn, pSession),
        DirectGate_Conn_GetAddr(pConn, pSession), DirectGate_Conn_GetPort(pConn, pSession),
        sStatus);

    if (pCtx != NULL &&
        pCtx->eStatType == XAPI_SELF &&
        pCtx->nStatus == XAPI_INVALID_ROLE &&
        DirectGate_IsDetachedApiSession(pSession))
    {
        return XAPI_CONTINUE;
    }

    return XAPI_CONTINUE;
}

static int DirectGate_HandleCustomRead(xapi_session_t *pApiSession)
{
    XCHECK((pApiSession != NULL), XAPI_DISCONNECT);
    XCHECK((pApiSession->pSessionData != NULL), XAPI_DISCONNECT);

    directgate_session_t *pSession = (directgate_session_t*)pApiSession->pSessionData;
    XCHECK_NL((!pSession->bClosing), XAPI_DISCONNECT);

    int nPipeFd = DirectGate_WebRTC_GetPipeFd(&pSession->webrtc);
    int nSearchFd = DirectGate_Search_GetPipeFd(&pSession->search);
    int nDesktopFd = DirectGate_Desktop_GetTimerFd(&pSession->desktop);

    if ((int)pApiSession->sock.nFD == nPipeFd)
    {
        DirectGate_WebRTC_ProcessQueue(&pSession->webrtc);
        return XAPI_CONTINUE;
    }

    if ((int)pApiSession->sock.nFD == nSearchFd)
        return DirectGate_Search_Process(pSession);

    if ((int)pApiSession->sock.nFD == nDesktopFd)
        return DirectGate_Desktop_Process(pSession);

    if ((int)pApiSession->sock.nFD == DirectGate_Files_GetOpFd(pSession))
        return DirectGate_Files_ProcessOp(pSession);

    if (DirectGate_CMD_OwnsFd(&pSession->command, pApiSession->sock.nFD))
        return DirectGate_CMD_OnRead(pSession, pApiSession->sock.nFD);

    /* A forward session has no terminal: every other endpoint of it is a stream, or one that was */
    if (pSession->eActiveMode == DIRECTGATE_SESSION_MODE_FORWARD)
        return DirectGate_Forward_OnRead(pSession, pApiSession);

    XCHECK(DirectGate_Term_IsRunning(&pSession->term), XAPI_DISCONNECT);
    return DirectGate_Term_OnRead(&pSession->term);
}

static int DirectGate_HandleCustomWrite(xapi_session_t *pApiSession)
{
    XCHECK((pApiSession != NULL), XAPI_DISCONNECT);
    XCHECK((pApiSession->pSessionData != NULL), XAPI_DISCONNECT);

    directgate_session_t *pSession = (directgate_session_t*)pApiSession->pSessionData;
    XCHECK_NL((!pSession->bClosing), XAPI_DISCONNECT);

    int nPipeFd = DirectGate_WebRTC_GetPipeFd(&pSession->webrtc);
    int nDesktopFd = DirectGate_Desktop_GetTimerFd(&pSession->desktop);

    if ((int)pApiSession->sock.nFD == nPipeFd) return XAPI_CONTINUE;
    if ((int)pApiSession->sock.nFD == nDesktopFd) return XAPI_CONTINUE;
    if ((int)pApiSession->sock.nFD == DirectGate_Files_GetOpFd(pSession)) return XAPI_CONTINUE;

    if (DirectGate_CMD_OwnsFd(&pSession->command, pApiSession->sock.nFD))
        return DirectGate_CMD_OnWrite(pSession, pApiSession->sock.nFD);

    if (pSession->eActiveMode == DIRECTGATE_SESSION_MODE_FORWARD)
        return DirectGate_Forward_OnWrite(pSession, pApiSession);

    XCHECK(DirectGate_Term_IsRunning(&pSession->term), XAPI_DISCONNECT);
    return DirectGate_Term_OnWrite(&pSession->term);
}

static int DirectGate_HandleRegistered(xapi_session_t *pApiSession)
{
    XCHECK((pApiSession != NULL), XAPI_DISCONNECT);
    XCHECK_NL((pApiSession->eRole == XAPI_CUSTOM), XAPI_CONTINUE);
    XCHECK((pApiSession->pSessionData != NULL), XAPI_DISCONNECT);

    directgate_session_t *pSession = (directgate_session_t*)pApiSession->pSessionData;
    XCHECK_NL((!pSession->bClosing), XAPI_DISCONNECT);

    int nPipeFd = DirectGate_WebRTC_GetPipeFd(&pSession->webrtc);
    int nSearchFd = DirectGate_Search_GetPipeFd(&pSession->search);
    int nDesktopFd = DirectGate_Desktop_GetTimerFd(&pSession->desktop);

    if ((int)pApiSession->sock.nFD == nPipeFd)
    {
        pSession->pPipeSession = pApiSession;
        return XAPI_CONTINUE;
    }

    if ((int)pApiSession->sock.nFD == nSearchFd)
    {
        pSession->pSearchSession = pApiSession;
        return XAPI_CONTINUE;
    }

    if ((int)pApiSession->sock.nFD == nDesktopFd)
    {
        pSession->pDesktopSession = pApiSession;
        return XAPI_CONTINUE;
    }

    if ((int)pApiSession->sock.nFD == DirectGate_Files_GetOpFd(pSession))
    {
        pSession->pFileOpSession = pApiSession;
        return XAPI_CONTINUE;
    }

    if (DirectGate_CMD_OwnsFd(&pSession->command, pApiSession->sock.nFD))
    {
        DirectGate_CMD_OnRegistered(&pSession->command, pApiSession);
        return XAPI_CONTINUE;
    }

    if (pSession->eActiveMode == DIRECTGATE_SESSION_MODE_FORWARD)
    {
        DirectGate_Forward_OnRegistered(pSession, pApiSession);
        return XAPI_CONTINUE;
    }

    DirectGate_Term_AttachEvent(&pSession->term, pApiSession);
    return XAPI_CONTINUE;
}

static int DirectGate_HandleClosed(xapi_session_t *pApiSession)
{
    XCHECK((pApiSession != NULL), XAPI_DISCONNECT);
    XCHECK_NL((pApiSession->eRole == XAPI_CUSTOM), XAPI_CONTINUE);

    directgate_session_t *pSession = (directgate_session_t*)pApiSession->pSessionData;
    XCHECK_NL((pSession != NULL), XAPI_NO_ACTION);

    int nPipeFd = DirectGate_WebRTC_GetPipeFd(&pSession->webrtc);
    int nSearchFd = DirectGate_Search_GetPipeFd(&pSession->search);
    int nDesktopFd = DirectGate_Desktop_GetTimerFd(&pSession->desktop);
    if ((int)pApiSession->sock.nFD == nPipeFd)
    {
        pSession->webrtc.nPipeFds[0] = -1;
        pSession->pPipeSession = NULL;
        return XAPI_NO_ACTION;
    }

    if ((int)pApiSession->sock.nFD == nSearchFd)
    {
        /* Only the read end belonged to the event loop. The write end stays open until
           DirectGate_Search_Clear() has joined the worker: closing it here, while a search
           may still be running, let the worker's next notification land on whatever
           descriptor had reused that number. A write to a pipe without a reader just fails. */
        pSession->search.nPipeFds[0] = XSOCK_INVALID;
        pSession->pSearchSession = NULL;
        return XAPI_NO_ACTION;
    }

    if ((int)pApiSession->sock.nFD == nDesktopFd)
    {
        pSession->pDesktopSession = NULL;
        DirectGate_Desktop_DetachEvent(&pSession->desktop);
        if (!pSession->bClosing)
            DirectGate_Session_Close(pSession, "desktop stopped");
        return XAPI_NO_ACTION;
    }

    if ((int)pApiSession->sock.nFD == DirectGate_Files_GetOpFd(pSession))
        return DirectGate_Files_OnOpClosed(pSession);

    /* A program's stream at end of file, or dropped: the session lives on until the exit is reported */
    if (DirectGate_CMD_OwnsFd(&pSession->command, pApiSession->sock.nFD))
    {
        DirectGate_CMD_OnClosed(&pSession->command, pApiSession->sock.nFD);
        return XAPI_NO_ACTION;
    }

    /* A stream that ended, or one the event loop closed on its own: the session lives on either way */
    if (pSession->eActiveMode == DIRECTGATE_SESSION_MODE_FORWARD)
    {
        DirectGate_Forward_OnClosed(pSession, pApiSession);
        return XAPI_NO_ACTION;
    }

    // Detach terminal events to avoid use-after-free
    DirectGate_Term_DetachEvent(&pSession->term);

    if (DirectGate_Term_IsRunning(&pSession->term))
        DirectGate_Term_Shutdown(&pSession->term, XFALSE);

    if (pSession->bClosing)
        return XAPI_NO_ACTION;

    DirectGate_Session_Close(pSession, "terminal exited");
    return XAPI_NO_ACTION;
}

int DirectGate_HandshakeRequest(xapi_ctx_t *pCtx, xapi_session_t *pApiSession)
{
    XCHECK((pCtx != NULL), XAPI_DISCONNECT);
    XCHECK((pApiSession != NULL), XAPI_DISCONNECT);

    xhttp_t *pHandle = (xhttp_t*)pApiSession->pPacket;
    directgate_conn_t *pConn = (directgate_conn_t*)pApiSession->pSessionData;
    XCHECK((pConn != NULL), XAPI_DISCONNECT);

    xlogi("Sending handshake request: id(%u), fd(%d), addr(%s), port(%u), uri(%s), bytes(%zu)",
        DirectGate_Conn_GetID(pConn, pApiSession), DirectGate_Conn_GetFD(pConn, pApiSession),
        DirectGate_Conn_GetAddr(pConn, pApiSession), DirectGate_Conn_GetPort(pConn, pApiSession),
        pHandle->sUri, pHandle->rawData.nUsed);

    const directgate_cfg_t *pCfg = pConn->pCfg;
    XCHECK((pCfg != NULL), XAPI_DISCONNECT);
    pConn->bStartupRelayRefreshDone = XFALSE;

    /* No refresh in-line here: sessions the relay left running on their data channels need the loop. A token that
       is only due goes as it is, and the in-session refresh replaces it on the worker once the role is sent. One
       that has run out ends this attempt, and the reconnect refreshes before the next. */
    if (pCfg->enroll.bEnrolled && DirectGate_Enroll_NeedsRefresh(pCfg) && !DirectGate_Enroll_AccessTokenIsUsable(pCfg))
    {
        xlogi("Access token expired before role send, refreshing before the next attempt: id(%u), fd(%d)",
            DirectGate_Conn_GetID(pConn, pApiSession), DirectGate_Conn_GetFD(pConn, pApiSession));

        xstrncpy(pConn->sDisconnectReason, sizeof(pConn->sDisconnectReason), "access token expired");
        return XAPI_DISCONNECT;
    }

    XCHECK(xstrused(pCfg->enroll.sAccessToken),
        xthrowr(XAPI_DISCONNECT, "Missing access token: id(%u), fd(%d), enrolled(%s)",
            DirectGate_Conn_GetID(pConn, pApiSession),
            DirectGate_Conn_GetFD(pConn, pApiSession),
            pCfg->enroll.bEnrolled ? "true" : "false"));

    XCHECK((xstrused(pCfg->sRoutingKey)),
        xthrowr(XAPI_DISCONNECT, "Missing routing key: id(%u), fd(%d)",
            DirectGate_Conn_GetID(pConn, pApiSession), DirectGate_Conn_GetFD(pConn, pApiSession)));

    char sUri[XHTTP_URL_MAX];
    const char *pSep = strchr(pHandle->sUri, '?') != NULL ? "&" : "?";
    xstrncpyf(sUri, sizeof(sUri), "%s%srk=%s", pHandle->sUri, pSep, pCfg->sRoutingKey);
    xstrncpy(pHandle->sUri, sizeof(pHandle->sUri), sUri);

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

    XCHECK((bAssembled),
        xthrowr(XAPI_DISCONNECT, "Failed to assemble handshake request: id(%u), fd(%d), uri(%s)",
        DirectGate_Conn_GetID(pConn, pApiSession), DirectGate_Conn_GetFD(pConn, pApiSession), pHandle->sUri));

    char *pHeader = XHTTP_GetHeaderRaw(pHandle);
    if (pHeader != NULL)
    {
        xlogt("Handshake request headers: id(%u), fd(%d), uri(%s)\n%s",
            DirectGate_Conn_GetID(pConn, pApiSession),
            DirectGate_Conn_GetFD(pConn, pApiSession),
            pHandle->sUri, pHeader);

        free(pHeader);
    }

    return XAPI_CONTINUE;
}

int DirectGate_HandshakeResponse(xapi_ctx_t *pCtx, xapi_session_t *pApiSession)
{
    XCHECK((pCtx != NULL), XAPI_DISCONNECT);
    XCHECK((pApiSession != NULL), XAPI_DISCONNECT);

    xhttp_t *pHandle = (xhttp_t*)pApiSession->pPacket;
    directgate_conn_t *pConn = (directgate_conn_t*)pApiSession->pSessionData;

    xlogi("Received handshake response: id(%u), fd(%d), addr(%s), port(%u), bytes(%zu)",
        DirectGate_Conn_GetID(pConn, pApiSession), DirectGate_Conn_GetFD(pConn, pApiSession),
        DirectGate_Conn_GetAddr(pConn, pApiSession), DirectGate_Conn_GetPort(pConn, pApiSession),
        pHandle->rawData.nUsed);

    char *pHeader = XHTTP_GetHeaderRaw(pHandle);
    if (pHeader != NULL)
    {
        xlogt("Handshake response headers: fd(%d)\n%s", (int)pApiSession->sock.nFD, pHeader);
        free(pHeader);
    }

    if (pConn != NULL && pConn->pCfg != NULL && !pConn->bRoleSent)
    {
        const directgate_cfg_t *pCfg = pConn->pCfg;
        if (!xstrused(pCfg->sDeviceId))
        {
            xloge("Cannot send agent role, device id is missing: id(%u), fd(%d)",
                DirectGate_Conn_GetID(pConn, pApiSession), DirectGate_Conn_GetFD(pConn, pApiSession));

            return XAPI_CONTINUE;
        }

        /* A new relay link: no limit until this relay tells of one */
        DirectGate_SessionMgr_SetRelayLimit(&pConn->mgr, 0, 0);

        xjson_obj_t *pHeader = DirectGate_Proto_BuildRole("agent", pCfg->sDeviceId);
        XCHECK((pHeader != NULL), XAPI_DISCONNECT);

        if (pCfg->enroll.bEnrolled && xstrused(pCfg->enroll.sAccessToken))
            XJSON_AddString(pHeader, "accessToken", pCfg->enroll.sAccessToken);

        xbyte_buffer_t msg;
        XByteBuffer_Init(&msg, XSTDNON, XFALSE);

        /* Role is pre-auth, send directly without cc/encrypt */
        int nStatus = DirectGate_Proto_Build(&msg, pHeader, NULL, 0, XFALSE) ?
                      DirectGate_WebSock_SendBuff(pApiSession, &msg) : XAPI_DISCONNECT;

        if (nStatus >= 0)
        {
            pConn->bRoleSent = XTRUE;
            pConn->nRelayUpMs = XTime_GetMonoMs();
            pConn->nReconnectAttempt = 0;
            pConn->nNextRefreshProbeMs = 0;
        }

        XJSON_FreeObject(pHeader);
        XByteBuffer_Clear(&msg);
        return nStatus;
    }

    return XAPI_CONTINUE;
}

static int DirectGate_SendControlFrame(xapi_session_t *pApiSession, xws_frame_type_t eType)
{
    XCHECK((pApiSession != NULL), XAPI_DISCONNECT);
    directgate_conn_t *pConn = (directgate_conn_t*)pApiSession->pSessionData;
    size_t nQueued = pApiSession->txBuffer.nUsed;

    xws_status_t status = XWS_WriteFrame(&pApiSession->txBuffer, NULL, 0, eType, XTRUE, XTRUE);
    if (status != XWS_ERR_NONE)
    {
        xloge("Failed to create %s frame: id(%u), fd(%d), status(%s)",
            XWS_FrameTypeStr(eType),
            DirectGate_Conn_GetID(pConn, pApiSession),
            DirectGate_Conn_GetFD(pConn, pApiSession),
            XWebSock_GetStatusStr(status));

        return XAPI_DISCONNECT;
    }

    xlogt("Sending WS %s: id(%u), fd(%d), bytes(%zu)",
        XWS_FrameTypeStr(eType),
        DirectGate_Conn_GetID(pConn, pApiSession),
        DirectGate_Conn_GetFD(pConn, pApiSession),
        pApiSession->txBuffer.nUsed - nQueued);

    return XAPI_EnableEvent(pApiSession, XPOLLOUT);
}

static int DirectGate_SendPing(xapi_session_t *pApiSession)
{
    return DirectGate_SendControlFrame(pApiSession, XWS_PING);
}

static int DirectGate_HandleError(xapi_session_t *pApiSession, directgate_pkg_t *pPkg)
{
    const directgate_pkg_error_t *pErrPkg = pPkg != NULL ? (const directgate_pkg_error_t*)pPkg->pPackage : NULL;
    const char *pReason = (pErrPkg && xstrused(pErrPkg->pReason)) ? pErrPkg->pReason : DIRECTGATE_NO_ANSWER;

    directgate_conn_t *pConn = (pApiSession != NULL) ? (directgate_conn_t*)pApiSession->pSessionData : NULL;
    if (pConn != NULL) xstrncpy(pConn->sDisconnectReason, sizeof(pConn->sDisconnectReason), pReason);

    xloge("Received relay error: id(%u), fd(%d), reason(%s)",
        DirectGate_Conn_GetID(pConn, pApiSession),
        DirectGate_Conn_GetFD(pConn, pApiSession),
        pReason);

    /* Recorded, not acted on. The next connect asks the API, and only its answer clears the enrollment. */
    if (pConn != NULL && DirectGate_IsEnrollmentDoubtReason(pReason))
    {
        xlogw("Relay reports this device is no longer enrolled, asking the API before acting: id(%u), fd(%d), reason(%s)",
            DirectGate_Conn_GetID(pConn, pApiSession), DirectGate_Conn_GetFD(pConn, pApiSession), pReason);

        pConn->bEnrollmentDoubt = XTRUE;
    }

    return XAPI_CONTINUE;
}

/* The relay's word that a client's socket went away without the relay ending the session */
static xbool_t DirectGate_IsLostNotice(const directgate_pkg_t *pPkg)
{
    XCHECK_NL((pPkg != NULL && xstrcmp(pPkg->header.pType, "status")), XFALSE);
    const directgate_pkg_status_t *pStatusPkg = (const directgate_pkg_status_t*)pPkg->pPackage;
    XCHECK_NL((pStatusPkg != NULL && xstrused(pStatusPkg->pStatus) && xstrcmp(pStatusPkg->pStatus, "closed")), XFALSE);

    xjson_obj_t *pRoot = pPkg->jsonHeader.pRootObj;
    const char *pReason = pRoot != NULL ? XJSON_GetString(XJSON_GetObject(pRoot, "reason")) : NULL;
    return (xstrused(pReason) && xstrcmp(pReason, "lost")) ? XTRUE : XFALSE;
}

/* A client asking, on the id its new socket was given, for the session it lost under that very id. A relay that
   restarted hands its ids out from 1 again, so its first sockets come back with the ids the lost ones had. */
static xbool_t DirectGate_IsOwnResume(const directgate_pkg_t *pPkg)
{
    XCHECK_NL((pPkg != NULL && pPkg->header.nSessionId && xstrcmp(pPkg->header.pType, "auth")), XFALSE);
    const directgate_pkg_auth_t *pAuth = (const directgate_pkg_auth_t*)pPkg->pPackage;
    XCHECK_NL((pAuth != NULL && xstrcmp(pAuth->pAction, "resume")), XFALSE);

    xjson_obj_t *pRoot = pPkg->jsonHeader.pRootObj;
    return (XJSON_GetU32(XJSON_GetObject(pRoot, "resumeSid")) == pPkg->header.nSessionId) ? XTRUE : XFALSE;
}

/* From here on the session sends nothing to the relay and takes nothing from it: its id is the relay's,
   and may be handed to another client once its own is gone. It ends when its data channel does, when the
   relay speaks of its id again, or after DIRECTGATE_SESSION_DETACHED_MAX_MS - whichever comes first. */
static void DirectGate_DetachSession(directgate_conn_t *pConn, directgate_session_t *pSession, const char *pReason)
{
    /* The link stand-in, shaped like the relay link as far as dispatch looks: a client endpoint
       carrying this connection. It is never registered with the event loop and never written to. */
    if (pConn->detachLink.pSessionData != pConn)
    {
        memset(&pConn->detachLink, 0, sizeof(pConn->detachLink));
        pConn->detachLink.pSessionData = pConn;
        pConn->detachLink.eRole = XAPI_CLIENT;
        pConn->detachLink.eType = XAPI_WS;
        pConn->detachLink.sock.nFD = XSOCK_INVALID;
    }

    pSession->bDetached = XTRUE;
    pSession->nDetachedMs = XTime_GetMonoMs();

    if (pConn->pWsSession != NULL) pConn->detachLink.pApi = pConn->pWsSession->pApi;
    DirectGate_Session_SetLink(pSession, &pConn->detachLink, pSession->nSessionId);

    xlogn("Session continues on its data channel without the relay: sid(%u), reason(%s), maxMs(%llu)",
        pSession->nSessionId, pReason, (unsigned long long)DIRECTGATE_SESSION_DETACHED_MAX_MS);
}

/* A relay message for a detached session's id is not for that session: its client's relay socket is gone, and the
   relay may have handed the id to another client since. The session ends, so the new one starts clean. A "lost"
   notice is the exception, it only repeats what detaching was about. A plain "closed" is the relay ending that
   client - a sign-out above all - and ends the detached session as it would an attached one. */
static void DirectGate_ReleaseDetached(directgate_conn_t *pConn, const directgate_pkg_t *pPkg)
{
    directgate_session_t *pSession = DirectGate_SessionMgr_Find(&pConn->mgr, pPkg->header.nSessionId);
    if (pSession == NULL || !pSession->bDetached || DirectGate_IsLostNotice(pPkg)) return;

    xlogn("Relay message for a detached session's id, ending the session: sid(%u), type(%s)",
        pSession->nSessionId, pPkg->header.pType);

    DirectGate_SessionMgr_Remove(&pConn->mgr, pSession);
}

static int DirectGate_InitConnection(xapi_ctx_t *pCtx, xapi_session_t *pApiSession)
{
    XCHECK((pCtx != NULL), XAPI_DISCONNECT);
    XCHECK((pApiSession != NULL), XAPI_DISCONNECT);

    directgate_conn_t *pConn = (directgate_conn_t*)pApiSession->pSessionData;
    XCHECK((pConn != NULL), xthrowr(XAPI_DISCONNECT, "Invalid connection"));

    /* Detached sessions carry on over their data channels; anything else left over belonged to the old link */
    for (int i = 0; i < DIRECTGATE_MAX_SESSIONS; i++)
    {
        directgate_session_t *pSession = pConn->mgr.pSessions[i];
        if (pSession == NULL || pSession->bDetached) continue;

        xlogi("Cleaning stale logical session before relay connection: id(%u), fd(%d), sid(%u)",
            DirectGate_Conn_GetID(pConn, pApiSession), DirectGate_Conn_GetFD(pConn, pApiSession), pSession->nSessionId);

        DirectGate_SessionMgr_Remove(&pConn->mgr, pSession);
    }

    /* An async link is handed over as soon as its connect has started: TCP and TLS finish on the loop */
    xbool_t bAsync = XFLAGS_CHECK(pApiSession->sock.nFlags, XSOCK_ASYNC) ? XTRUE : XFALSE;

    xlogn("%s relay: id(%u), fd(%d), addr(%s), port(%u)", bAsync ? "Connecting to" : "Connected to",
        DirectGate_Conn_GetID(pConn, pApiSession), DirectGate_Conn_GetFD(pConn, pApiSession),
        DirectGate_Conn_GetAddr(pConn, pApiSession), DirectGate_Conn_GetPort(pConn, pApiSession));

    pConn->pWsSession = pApiSession;
    pConn->nLastRelayRecvMs = XTime_GetMonoMs();
    pConn->nLastRelayProbeMs = 0;
    pConn->nRelayProbeDeadlineMs = 0;
    pConn->nNextReconnectMs = 0;

    /* A keystroke's echo, or the last piece of a video frame, goes at once: by default a small write waits for the relay
       to acknowledge the one before it, which on a long way to the relay is a whole round trip */
    if (XSock_NoDelay(&pApiSession->sock, XTRUE) == XSOCK_INVALID)
    {
        xlogd("Relay link keeps small writes back: id(%u), fd(%d)",
            DirectGate_Conn_GetID(pConn, pApiSession), DirectGate_Conn_GetFD(pConn, pApiSession));
    }

    /* A link that dies under data in flight is given up by the kernel, not after a minute without an answer */
    if (XSock_UserTimeout(&pApiSession->sock, DIRECTGATE_RELAY_USER_TIMEOUT_MS) == XSTDERR)
    {
        xlogd("Relay link keeps the system retransmission timeout: id(%u), fd(%d)",
            DirectGate_Conn_GetID(pConn, pApiSession), DirectGate_Conn_GetFD(pConn, pApiSession));
    }

    pConn->sDisconnectReason[0] = XSTR_NUL;
    pConn->bRoleSent = XFALSE;

    /* A link that got through to the relay has the next connect ask the API first. An async one has
       not got anywhere yet; its handshake request, once the socket is connected, does this instead. */
    if (!bAsync) pConn->bStartupRelayRefreshDone = XFALSE;

    const directgate_cfg_t *pCfg = pConn->pCfg;
    if (pCfg == NULL || !DirectGate_AuthIsConfigured(&pCfg->auth))
    {
        xloge("SRP auth is not configured: id(%u), fd(%d)",
            DirectGate_Conn_GetID(pConn, pApiSession),
            DirectGate_Conn_GetFD(pConn, pApiSession));

        return XAPI_DISCONNECT;
    }

    if (pApiSession->bHandshakeDone)
        return XAPI_SetEvents(pApiSession, XPOLLIN);

    return XAPI_CONTINUE;
}

/* The relay link is gone. A desktop with a working data channel is detached, unless the relay said why it let go or
   the enrollment is in doubt: a link ended on purpose is not a network failure, and whatever its reason was may apply
   to the sessions too. Sessions detached before stay as they are, everything else ends as every session used to. */
static void DirectGate_SettleSessionsOnRelayLoss(directgate_conn_t *pConn)
{
    xbool_t bMayDetach = (!xstrused(pConn->sDisconnectReason) && !pConn->bEnrollmentDoubt &&
                          !pConn->bReconnectSuppressed) ? XTRUE : XFALSE;

    for (int i = 0; i < DIRECTGATE_MAX_SESSIONS; i++)
    {
        directgate_session_t *pSession = pConn->mgr.pSessions[i];
        if (pSession == NULL || pSession->bDetached) continue;

        if (bMayDetach && DirectGate_Session_CanDetach(pSession))
            DirectGate_DetachSession(pConn, pSession, "relay link lost");
        else DirectGate_SessionMgr_Remove(&pConn->mgr, pSession);
    }
}

static int DirectGate_DestroyConnection(xapi_ctx_t *pCtx, xapi_session_t *pApiSession)
{
    XCHECK((pCtx != NULL), XAPI_DISCONNECT);
    XCHECK((pApiSession != NULL), XAPI_DISCONNECT);

    if (pApiSession->eRole == XAPI_CUSTOM)
        return DirectGate_HandleClosed(pApiSession);

    directgate_conn_t *pConn = (directgate_conn_t*)pApiSession->pSessionData;
    if (pConn == NULL)
    {
        xlogw("Ignoring closed API session without connection: role(%d), type(%s), id(%u), fd(%d)",
            (int)pApiSession->eRole, XAPI_GetTypeStr(pApiSession->eType),
            pApiSession->nID, (int)pApiSession->sock.nFD);

        return XAPI_CONTINUE;
    }

    xlogn("Relay connection closed: id(%u), fd(%d), addr(%s), port(%u), reason(%s)",
        DirectGate_Conn_GetID(pConn, pApiSession), DirectGate_Conn_GetFD(pConn, pApiSession),
        DirectGate_Conn_GetAddr(pConn, pApiSession), DirectGate_Conn_GetPort(pConn, pApiSession),
        xstrused(pConn->sDisconnectReason) ? pConn->sDisconnectReason : DIRECTGATE_NO_ANSWER);

    DirectGate_SettleSessionsOnRelayLoss(pConn);
    pConn->pWsSession = NULL;

    if (pConn->nNextReconnectMs == 0)
        DirectGate_ScheduleReconnect(pConn, "connection closed");

    return XAPI_CONTINUE;
}

static int DirectGate_HandleResize(xapi_session_t *pApiSession, directgate_pkg_t *pPkg)
{
    const directgate_pkg_size_t *pSizePkg = (const directgate_pkg_size_t*)pPkg->pPackage;
    directgate_conn_t *pConn = (directgate_conn_t*)pApiSession->pSessionData;
    XCHECK((pConn != NULL), xthrowr(XAPI_DISCONNECT, "Invalid connection"));

    directgate_session_t *pSession = DirectGate_SessionMgr_Find(&pConn->mgr, pPkg->header.nSessionId);
    XCHECK_NL((pSession != NULL), XAPI_CONTINUE);

    if (DirectGate_Session_EnsureMode(pSession, DIRECTGATE_SESSION_MODE_TERMINAL,
        "terminal session not started") != XSTDOK) return XAPI_CONTINUE;

    struct winsize winSize;
    memset(&winSize, 0, sizeof(winSize));

    winSize.ws_row = (uint16_t)pSizePkg->nRows;
    winSize.ws_col = (uint16_t)pSizePkg->nCols;
    winSize.ws_xpixel = (uint16_t)pSizePkg->nWidth;
    winSize.ws_ypixel = (uint16_t)pSizePkg->nHeight;

    DirectGate_Term_UpdateWinSize(&pSession->term, &winSize);
    return XAPI_CONTINUE;
}

static int DirectGate_HandleCmd(xapi_session_t *pApiSession, directgate_pkg_t *pPkg)
{
    const directgate_pkg_cmd_t *pCmdPkg = (const directgate_pkg_cmd_t*)pPkg->pPackage;
    directgate_conn_t *pConn = (directgate_conn_t*)pApiSession->pSessionData;
    XCHECK((pConn != NULL), xthrowr(XAPI_DISCONNECT, "Invalid connection"));

    if (!xstrused(pCmdPkg->pAction))
    {
        xlogw("Command message is missing action: id(%u), fd(%d), sid(%u)",
            DirectGate_Conn_GetID(pConn, pApiSession),
            DirectGate_Conn_GetFD(pConn, pApiSession),
            pPkg->header.nSessionId);

        return XAPI_CONTINUE;
    }

    if (xstrcmp(pCmdPkg->pAction, "start") && pPkg->header.nSessionId)
    {
        directgate_session_t *pSession = DirectGate_SessionMgr_Find(&pConn->mgr, pPkg->header.nSessionId);
        if (pSession == NULL || !pSession->bAuthenticated)
        {
            xlogw("Start command rejected, session is not authenticated: id(%u), fd(%d), sid(%u)",
                DirectGate_Conn_GetID(pConn, pApiSession),
                DirectGate_Conn_GetFD(pConn, pApiSession),
                pPkg->header.nSessionId);

            return XAPI_CONTINUE;
        }

        pSession->pWsSession = pApiSession;
        directgate_session_mode_t eMode = DirectGate_SessionMode_FromString(pCmdPkg->pMode);

        if (eMode == DIRECTGATE_SESSION_MODE_NONE)
        {
            xlogd("Start command received without mode: sid(%u), wsfd(%d)",
                pSession->nSessionId, DirectGate_Session_GetWsFd(pSession));

            return XAPI_CONTINUE;
        }

        pSession->eRequestedMode = eMode;
        return DirectGate_Session_StartMode(pSession, eMode);
    }

    if (xstrcmp(pCmdPkg->pAction, "stop") && pPkg->header.nSessionId)
    {
        directgate_session_t *pSession = DirectGate_SessionMgr_Find(&pConn->mgr, pPkg->header.nSessionId);
        if (pSession != NULL)
        {
            xlogi("Stopping session: sid(%u), wsfd(%d), mode(%s)",
                pSession->nSessionId, DirectGate_Session_GetWsFd(pSession),
                DirectGate_SessionMode_ToString(pSession->eActiveMode));

            if (pSession->eActiveMode == DIRECTGATE_SESSION_MODE_DESKTOP)
                return DirectGate_Session_Close(pSession, "desktop stopped");

            /* Last access: stopping a running shell closes its PTY endpoint, and the close
               callback ends - and frees - the whole session before RequestStop returns. */
            pSession->eActiveMode = DIRECTGATE_SESSION_MODE_NONE;
            pSession->eRequestedMode = DIRECTGATE_SESSION_MODE_NONE;
            DirectGate_Term_RequestStop(&pSession->term);
        }

        return XAPI_CONTINUE;
    }

    if (xstrcmp(pCmdPkg->pAction, "getcwd") && pPkg->header.nSessionId)
    {
        directgate_session_t *pSession = DirectGate_SessionMgr_Find(&pConn->mgr, pPkg->header.nSessionId);
        xlogd("Terminal CWD query: sid(%u), wsfd(%d)", pPkg->header.nSessionId, DirectGate_Session_GetWsFd(pSession));

        if (pSession != NULL && DirectGate_Term_IsRunning(&pSession->term))
        {
            char sCwd[XPATH_MAX];
            if (DirectGate_Term_GetCwd(&pSession->term, sCwd, sizeof(sCwd)) >= 0)
            {
#ifdef _WIN32
                /* File-manager paths travel with forward slashes */
                char *pSep = sCwd;
                for (; *pSep != '\0'; pSep++)
                    if (*pSep == '\\') *pSep = '/';
#endif

                xlogd("Terminal CWD query: sid(%u), wsfd(%d), cwd(%s)",
                    pSession->nSessionId, DirectGate_Session_GetWsFd(pSession), sCwd);

                xjson_obj_t *pHeader = DirectGate_Proto_BuildCmd("cwd", NULL, NULL, NULL, pSession->nSessionId);
                if (pHeader != NULL)
                {
                    XJSON_AddString(pHeader, "path", sCwd);
                    DirectGate_Session_Send(pSession, pHeader, NULL, 0);
                    XJSON_FreeObject(pHeader);
                }
            }
            else
            {
                xlogw("Failed to read terminal CWD: sid(%u), wsfd(%d), pid(%d), errno(%d)",
                    pSession->nSessionId, DirectGate_Session_GetWsFd(pSession),
                    (int)pSession->term.nPid, errno);
            }
        }
        else
        {
            xlogd("Terminal CWD query for inactive session: sid(%u)",
                pPkg->header.nSessionId);
        }

        return XAPI_CONTINUE;
    }

    return XAPI_CONTINUE;
}

static void DirectGate_TemporaryDesktopShare_Clear(directgate_temporary_desktop_share_t *pShare)
{
    XCHECK_VOID_NL((pShare != NULL));
    OPENSSL_cleanse(pShare, sizeof(*pShare));
}

static void DirectGate_TemporaryDesktopShares_Cleanup(directgate_conn_t *pConn, uint64_t nNowMs)
{
    XCHECK_VOID_NL((pConn != NULL));

    for (int i = 0; i < DIRECTGATE_MAX_TEMPORARY_DESKTOP_SHARES; i++)
    {
        directgate_temporary_desktop_share_t *pShare = &pConn->temporaryDesktopShares[i];
        if (xstrused(pShare->sShareId) && (pShare->bUsed || nNowMs >= pShare->nExpiresMs))
            DirectGate_TemporaryDesktopShare_Clear(pShare);
    }
}

static directgate_temporary_desktop_share_t* DirectGate_TemporaryDesktopShare_Find(directgate_conn_t *pConn, const char *pShareId, uint64_t nNowMs)
{
    XCHECK_NL((pConn != NULL), NULL);
    XCHECK_NL((xstrused(pShareId)), NULL);
    DirectGate_TemporaryDesktopShares_Cleanup(pConn, nNowMs);

    for (int i = 0; i < DIRECTGATE_MAX_TEMPORARY_DESKTOP_SHARES; i++)
    {
        directgate_temporary_desktop_share_t *pShare = &pConn->temporaryDesktopShares[i];
        if (!pShare->bUsed && pShare->nExpiresMs > nNowMs && xstrcmp(pShare->sShareId, pShareId)) return pShare;
    }

    return NULL;
}

static xbool_t DirectGate_TemporaryDesktopShare_Provision(directgate_conn_t *pConn, const directgate_pkg_admin_t *pAdminPkg)
{
    XCHECK_NL((pConn != NULL), XFALSE);
    XCHECK_NL((pAdminPkg != NULL), XFALSE);

    if (!xstrused(pAdminPkg->pShareId) || strlen(pAdminPkg->pShareId) >= XSTR_MID ||
        !xstrused(pAdminPkg->pSalt) || !xstrused(pAdminPkg->pVerifier) ||
        strlen(pAdminPkg->pSalt) >= DIRECTGATE_AUTH_SALT_HEX_SIZE ||
        strlen(pAdminPkg->pVerifier) >= DIRECTGATE_AUTH_VERIFIER_HEX_SIZE ||
        pAdminPkg->nTtlSeconds < 300 || pAdminPkg->nTtlSeconds > 28800)
        return XFALSE;

    directgate_auth_t auth;
    DirectGate_AuthInit(&auth);
    xstrncpy(auth.sSaltHex, sizeof(auth.sSaltHex), pAdminPkg->pSalt);
    xstrncpy(auth.sVerifierHex, sizeof(auth.sVerifierHex), pAdminPkg->pVerifier);
    auth.nSuite = DIRECTGATE_SRP_SUITE;

    uint8_t salt[DIRECTGATE_SRP_SALT_SIZE];
    directgate_srp_t validation;
    memset(&validation, 0, sizeof(validation));

    xbool_t bValid = DirectGate_AuthSaltHexToBytes(auth.sSaltHex, salt, sizeof(salt)) &&
        DirectGate_SRP_Init(&validation) &&
        DirectGate_SRP_LoadVerifier(&validation, salt, sizeof(salt), auth.sVerifierHex);

    OPENSSL_cleanse(salt, sizeof(salt));
    DirectGate_SRP_Destroy(&validation);

    if (!bValid)
    {
        OPENSSL_cleanse(&auth, sizeof(auth));
        return XFALSE;
    }

    uint64_t nNowMs = XTime_GetMonoMs();
    DirectGate_TemporaryDesktopShares_Cleanup(pConn, nNowMs);
    directgate_temporary_desktop_share_t *pSlot = NULL;

    for (int i = 0; i < DIRECTGATE_MAX_TEMPORARY_DESKTOP_SHARES; i++)
    {
        directgate_temporary_desktop_share_t *pCandidate = &pConn->temporaryDesktopShares[i];
        if (xstrcmp(pCandidate->sShareId, pAdminPkg->pShareId))
        {
            pSlot = pCandidate;
            break;
        }

        if (pSlot == NULL && !xstrused(pCandidate->sShareId)) pSlot = pCandidate;
    }

    if (pSlot == NULL)
    {
        OPENSSL_cleanse(&auth, sizeof(auth));
        return XFALSE;
    }

    DirectGate_TemporaryDesktopShare_Clear(pSlot);
    pSlot->auth = auth;

    xstrncpy(pSlot->sShareId, sizeof(pSlot->sShareId), pAdminPkg->pShareId);
    pSlot->nExpiresMs = nNowMs + ((uint64_t)pAdminPkg->nTtlSeconds * 1000ULL);

    return XTRUE;
}

static xbool_t DirectGate_TemporaryDesktopShare_Revoke(directgate_conn_t *pConn, const char *pShareId)
{
    XCHECK_NL((pConn != NULL), XFALSE);
    XCHECK_NL((xstrused(pShareId) && strlen(pShareId) < XSTR_MID), XFALSE);

    for (int i = 0; i < DIRECTGATE_MAX_TEMPORARY_DESKTOP_SHARES; i++)
    {
        directgate_temporary_desktop_share_t *pShare = &pConn->temporaryDesktopShares[i];
        if (xstrcmp(pShare->sShareId, pShareId)) DirectGate_TemporaryDesktopShare_Clear(pShare);
    }

    for (int i = 0; i < DIRECTGATE_MAX_SESSIONS; i++)
    {
        directgate_session_t *pSession = pConn->mgr.pSessions[i];

        if (pSession != NULL && pSession->bDesktopShare &&
            xstrcmp(pSession->sDesktopShareId, pShareId))
            DirectGate_Session_Close(pSession, "temporary desktop share revoked");
    }
    return XTRUE;
}

static int DirectGate_Admin_SendActionResp(directgate_session_t *pSession,
                                           const char *pAction,
                                           const char *pStatus,
                                           const char *pReason)
{
    XCHECK_NL((pSession != NULL), XAPI_CONTINUE);

    xjson_obj_t *pHeader = DirectGate_Proto_BuildAdmin(pAction, NULL, pStatus, pReason, pSession->nSessionId);
    XCHECK_NL((pHeader != NULL), xthrowr(XAPI_DISCONNECT, "Proto: Failed to build admin response header"));

    int nStatus = DirectGate_Session_Send(pSession, pHeader, NULL, XSTDNON);
    XJSON_FreeObject(pHeader);
    return nStatus;
}

/* Ends every session the key opened but pKeep, the one asking: a key removed, or given another scope,
   keeps nothing it was given before - a connection direct over WebRTC included, which the relay could
   not end. XTRUE when pKeep is one of them, for the caller to end as well. */
static xbool_t DirectGate_Admin_EndKeySessions(directgate_conn_t *pConn, const char *pClientPubB64,
                                               const directgate_session_t *pKeep, const char *pReason)
{
    uint8_t raw[DIRECTGATE_KEYAUTH_ED25519_PUB_SIZE];
    size_t nRawLen = 0;

    if (!DirectGate_KeyAuth_Base64Decode(pClientPubB64, raw, sizeof(raw), &nRawLen) ||
        nRawLen != DIRECTGATE_KEYAUTH_ED25519_PUB_SIZE) return XFALSE;

    xbool_t bKeep = XFALSE;
    for (int i = 0; i < DIRECTGATE_MAX_SESSIONS; i++)
    {
        directgate_session_t *pSession = pConn->mgr.pSessions[i];
        if (pSession == NULL || !pSession->bLocalKeySession) continue;
        if (CRYPTO_memcmp(pSession->localClientPub, raw, sizeof(raw)) != 0) continue;

        if (pSession == pKeep) bKeep = XTRUE;
        else DirectGate_Session_Close(pSession, pReason);
    }

    return bKeep;
}

static int DirectGate_Admin_AddKey(directgate_conn_t *pConn, directgate_session_t *pSession, const directgate_pkg_admin_t *pAdmin)
{
    if (!xstrused(pAdmin->pClientPub))
    {
        xlogw("admin/add-key missing clientPub: sid(%u), wsfd(%d)",
            pSession->nSessionId, DirectGate_Session_GetWsFd(pSession));

        return DirectGate_Admin_SendActionResp(pSession, "add-key-result", "error", "missing-client-pub");
    }

    /* A scope that is not one is refused, never read as none - which would be everything */
    uint8_t nScope = DIRECTGATE_KEY_SCOPE_FULL;
    if (pAdmin->pScope != NULL && !DirectGate_KeyScope_FromJson(pAdmin->pScope, &nScope))
        return DirectGate_Admin_SendActionResp(pSession, "add-key-result", "error", "invalid-scope");

    /* A label left out keeps the one there, an empty one clears it, and one that is not a string is refused */
    const char *pLabel = pAdmin->pLabel != NULL ? XJSON_GetString(pAdmin->pLabel) : NULL;
    if (pAdmin->pLabel != NULL && (pAdmin->pLabel->nType != XJSON_TYPE_STRING || !DirectGate_KeyLabel_IsValid(pLabel)))
        return DirectGate_Admin_SendActionResp(pSession, "add-key-result", "error", "invalid-label");

    /* What the key held before, so a new label alone ends nothing it opened */
    int nWas = DirectGate_FindAuthorizedKey(pConn->pCfg, pAdmin->pClientPub);
    uint8_t nWasScope = nWas >= 0 ? pConn->pCfg->keyauth.nAuthorizedKeyScopes[nWas] : DIRECTGATE_KEY_SCOPE_FULL;

    directgate_add_key_result_t eResult = DirectGate_PutAuthorizedKey(pConn->pCfg, pAdmin->pClientPub,
        pAdmin->pScope != NULL ? XTRUE : XFALSE, nScope, pLabel, (uint64_t)time(NULL));

    if (eResult == DIRECTGATE_ADD_KEY_INVALID)
    {
        xlogw("admin/add-key rejected invalid pubkey: sid(%u), wsfd(%d)",
            pSession->nSessionId, DirectGate_Session_GetWsFd(pSession));

        return DirectGate_Admin_SendActionResp(pSession, "add-key-result", "error", "invalid-key");
    }

    if (eResult == DIRECTGATE_ADD_KEY_FULL)
    {
        xlogw("admin/add-key rejected, authorizedKeys full: sid(%u), wsfd(%d), max(%d)",
            pSession->nSessionId, DirectGate_Session_GetWsFd(pSession), DIRECTGATE_MAX_AUTHORIZED_KEYS);

        return DirectGate_Admin_SendActionResp(pSession, "add-key-result", "error", "capacity-full");
    }

    if (eResult == DIRECTGATE_ADD_KEY_ALREADY)
    {
        xlogi("admin/add-key already present: sid(%u), wsfd(%d)",
            pSession->nSessionId, DirectGate_Session_GetWsFd(pSession));

        return DirectGate_Admin_SendActionResp(pSession, "add-key-result", "already", NULL);
    }

    char sScope[XSTR_TINY];
    int nAt = DirectGate_FindAuthorizedKey(pConn->pCfg, pAdmin->pClientPub);
    uint8_t nNowScope = nAt >= 0 ? pConn->pCfg->keyauth.nAuthorizedKeyScopes[nAt] : nScope;
    DirectGate_KeyScope_Format(nNowScope, sScope, sizeof(sScope));

    xbool_t bUpdated = eResult == DIRECTGATE_ADD_KEY_UPDATED ? XTRUE : XFALSE;
    xbool_t bSaved = DirectGate_SaveConfigNow(pConn);

    if (!bSaved)
    {
        xloge("admin/add-key failed to persist config: sid(%u), wsfd(%d), cfg(%s)",
            pSession->nSessionId, DirectGate_Session_GetWsFd(pSession), pConn->pCfg->sCfgPath);
    }
    else
    {
        xlogi("admin/add-key %s authorized key: sid(%u), wsfd(%d), scope(%s), count(%u)",
            bUpdated ? "changed" : "appended",
            pSession->nSessionId, DirectGate_Session_GetWsFd(pSession), sScope,
            (unsigned)pConn->pCfg->keyauth.nAuthorizedKeyCount);
    }

    int nStatus = DirectGate_Admin_SendActionResp(pSession, "add-key-result",
        !bSaved ? "error" : bUpdated ? "updated" : "ok", bSaved ? NULL : "persist-failed");

    /* What the key opened under the old scope ends with it, in this same pass, this session too now it has its
       answer - and whatever the disk said, as the scope in memory is the one new sessions get */
    xbool_t bRescoped = bUpdated && nNowScope != nWasScope ? XTRUE : XFALSE;
    xbool_t bOwn = bRescoped ? DirectGate_Admin_EndKeySessions(pConn, pAdmin->pClientPub, pSession, "key scope changed") : XFALSE;
    return bOwn ? DirectGate_Session_Close(pSession, "key scope changed") : nStatus;
}

/* The device's own keys as the list-keys answer carries them: clientPub, scope, and label and added when known */
static xjson_obj_t* DirectGate_Admin_NewKeyEntry(const directgate_keyauth_cfg_t *pKeyAuth, uint8_t nAt, xpool_t *pPool)
{
    xjson_obj_t *pEntry = XJSON_NewObject(pPool, NULL, XFALSE);
    XCHECK_NL((pEntry != NULL), NULL);

    xbool_t bOk = XJSON_AddString(pEntry, "clientPub", pKeyAuth->sAuthorizedKeys[nAt]) == XJSON_ERR_NONE &&
        DirectGate_KeyScope_AddJson(pEntry, "scope", pKeyAuth->nAuthorizedKeyScopes[nAt]);

    if (bOk && xstrused(pKeyAuth->sAuthorizedKeyLabels[nAt]))
        bOk = XJSON_AddString(pEntry, "label", pKeyAuth->sAuthorizedKeyLabels[nAt]) == XJSON_ERR_NONE;

    if (bOk && pKeyAuth->nAuthorizedKeyAdded[nAt])
        bOk = XJSON_AddU64(pEntry, "added", pKeyAuth->nAuthorizedKeyAdded[nAt]) == XJSON_ERR_NONE;

    if (bOk) return pEntry;
    XJSON_FreeObject(pEntry);
    return NULL;
}

static int DirectGate_Admin_ListKeys(directgate_conn_t *pConn, directgate_session_t *pSession)
{
    const directgate_keyauth_cfg_t *pKeyAuth = &pConn->pCfg->keyauth;
    xjson_obj_t *pHeader = DirectGate_Proto_BuildAdmin("list-keys-result", NULL, "ok", NULL, pSession->nSessionId);
    XCHECK_NL((pHeader != NULL), xthrowr(XAPI_DISCONNECT, "Proto: Failed to build admin response header"));

    xjson_obj_t *pKeys = XJSON_NewArray(pHeader->pPool, "keys", XFALSE);
    xbool_t bOk = pKeys != NULL && XJSON_AddObject(pHeader, pKeys) == XJSON_ERR_NONE;
    if (!bOk) XJSON_FreeObject(pKeys);

    for (uint8_t i = 0; i < pKeyAuth->nAuthorizedKeyCount && bOk; i++)
    {
        xjson_obj_t *pEntry = DirectGate_Admin_NewKeyEntry(pKeyAuth, i, pHeader->pPool);
        bOk = pEntry != NULL && XJSON_AddObject(pKeys, pEntry) == XJSON_ERR_NONE;
        if (!bOk) XJSON_FreeObject(pEntry);
    }

    if (bOk) bOk = XJSON_AddU32(pHeader, "max", DIRECTGATE_MAX_AUTHORIZED_KEYS) == XJSON_ERR_NONE;
    if (!bOk)
    {
        XJSON_FreeObject(pHeader);
        return DirectGate_Admin_SendActionResp(pSession, "list-keys-result", "error", "list-failed");
    }

    int nStatus = DirectGate_Session_Send(pSession, pHeader, NULL, XSTDNON);
    XJSON_FreeObject(pHeader);
    return nStatus;
}

static int DirectGate_Admin_RemoveKey(directgate_conn_t *pConn, directgate_session_t *pSession,
                                      const directgate_pkg_admin_t *pAdmin)
{
    if (!xstrused(pAdmin->pClientPub))
        return DirectGate_Admin_SendActionResp(pSession, "remove-key-result", "error", "missing-client-pub");

    /* The key as the list held it, so the sessions it opened are found by it - not by the request's spelling */
    char sKey[DIRECTGATE_KEYAUTH_PUB_B64_SIZE];
    int nAt = DirectGate_FindAuthorizedKey(pConn->pCfg, pAdmin->pClientPub);
    if (nAt < 0) return DirectGate_Admin_SendActionResp(pSession, "remove-key-result", "not-found", NULL);
    xstrncpy(sKey, sizeof(sKey), pConn->pCfg->keyauth.sAuthorizedKeys[nAt]);

    /* Off the list in memory whatever the disk says: a failed save leaves the key unusable until a restart, not usable */
    DirectGate_RemoveAuthorizedKey(pConn->pCfg, sKey);
    xbool_t bSaved = DirectGate_SaveConfigNow(pConn);

    if (!bSaved)
    {
        xloge("admin/remove-key failed to persist config: sid(%u), wsfd(%d), cfg(%s)",
            pSession->nSessionId, DirectGate_Session_GetWsFd(pSession), pConn->pCfg->sCfgPath);
    }
    else
    {
        xlogi("admin/remove-key removed authorized key: sid(%u), wsfd(%d), count(%u)",
            pSession->nSessionId, DirectGate_Session_GetWsFd(pSession), 
            (unsigned)pConn->pCfg->keyauth.nAuthorizedKeyCount);
    }

    int nStatus = DirectGate_Admin_SendActionResp(pSession, "remove-key-result", bSaved ? "ok" : "error",
        bSaved ? NULL : "persist-failed");

    /* Its sessions end in this same pass, this one too now it has its answer */
    xbool_t bOwn = DirectGate_Admin_EndKeySessions(pConn, sKey, pSession, "authorized key removed");
    return bOwn ? DirectGate_Session_Close(pSession, "authorized key removed") : nStatus;
}

static int DirectGate_HandleAdmin(xapi_session_t *pApiSession, directgate_pkg_t *pPkg)
{
    const directgate_pkg_admin_t *pAdminPkg = (const directgate_pkg_admin_t*)pPkg->pPackage;
    directgate_conn_t *pConn = (directgate_conn_t*)pApiSession->pSessionData;
    XCHECK((pConn != NULL), xthrowr(XAPI_DISCONNECT, "Invalid connection"));

    directgate_session_t *pSession = DirectGate_SessionMgr_Find(&pConn->mgr, pPkg->header.nSessionId);
    if (pSession == NULL || !pSession->bAuthenticated)
    {
        xlogw("Admin message rejected, session is not authenticated: id(%u), fd(%d), sid(%u), action(%s)",
            DirectGate_Conn_GetID(pConn, pApiSession), DirectGate_Conn_GetFD(pConn, pApiSession),
            pPkg->header.nSessionId, pAdminPkg->pAction ? pAdminPkg->pAction : "N/A");

        return XAPI_CONTINUE;
    }

    if (pSession->bDesktopShare)
    {
        xlogw("Admin message rejected for temporary desktop share: sid(%u), action(%s)",
            pSession->nSessionId, pAdminPkg->pAction ? pAdminPkg->pAction : "N/A");

        return DirectGate_Admin_SendActionResp(pSession, "admin-result", "error",
            "temporary share cannot perform admin actions");
    }

    if (pSession->bManagedKeySession)
    {
        xlogw("Admin message rejected for managed-key session: sid(%u), action(%s)",
            pSession->nSessionId, pAdminPkg->pAction ? pAdminPkg->pAction : "N/A");

        return DirectGate_Admin_SendActionResp(pSession, "admin-result", "error",
            "managed key cannot perform admin actions");
    }

    /* A key given only some modes gives none of its own rights away, nor anyone else's: only a full one administers */
    if (pSession->nKeyScope != DIRECTGATE_KEY_SCOPE_FULL)
    {
        xlogw("Admin message rejected for a scoped-key session: sid(%u), action(%s)",
            pSession->nSessionId, pAdminPkg->pAction ? pAdminPkg->pAction : "N/A");

        return DirectGate_Admin_SendActionResp(pSession, "admin-result", "error", "scoped key cannot perform admin actions");
    }

    if (!xstrused(pAdminPkg->pAction))
    {
        xlogw("Admin message is missing action: sid(%u), wsfd(%d)",
            pSession->nSessionId, DirectGate_Session_GetWsFd(pSession));

        return DirectGate_Admin_SendActionResp(pSession, "admin-result", "error", "missing-action");
    }

    if (xstrcmp(pAdminPkg->pAction, "desktop-share-provision"))
    {
        if (pSession->eActiveMode != DIRECTGATE_SESSION_MODE_DESKTOP)
            return DirectGate_Admin_SendActionResp(pSession, "desktop-share-result", "error", "desktop session required");

        if (!DirectGate_TemporaryDesktopShare_Provision(pConn, pAdminPkg))
            return DirectGate_Admin_SendActionResp(pSession, "desktop-share-result", "error", "invalid-or-capacity");

        xlogi("Temporary desktop share provisioned: sid(%u), share(%s), ttl(%u)",
            pSession->nSessionId, pAdminPkg->pShareId, pAdminPkg->nTtlSeconds);

        return DirectGate_Admin_SendActionResp(pSession, "desktop-share-result", "ok", NULL);
    }

    if (xstrcmp(pAdminPkg->pAction, "desktop-share-revoke"))
    {
        if (!DirectGate_TemporaryDesktopShare_Revoke(pConn, pAdminPkg->pShareId))
            return DirectGate_Admin_SendActionResp(pSession, "desktop-share-result", "error", "invalid-share-id");

        xlogi("Temporary desktop share revoked: sid(%u), share(%s)", pSession->nSessionId, pAdminPkg->pShareId);
        return DirectGate_Admin_SendActionResp(pSession, "desktop-share-result", "ok", NULL);
    }

    if (xstrcmp(pAdminPkg->pAction, "add-key")) return DirectGate_Admin_AddKey(pConn, pSession, pAdminPkg);
    if (xstrcmp(pAdminPkg->pAction, "list-keys")) return DirectGate_Admin_ListKeys(pConn, pSession);
    if (xstrcmp(pAdminPkg->pAction, "remove-key")) return DirectGate_Admin_RemoveKey(pConn, pSession, pAdminPkg);

    xlogw("Unknown admin action: sid(%u), wsfd(%d), action(%s)",
        pSession->nSessionId, DirectGate_Session_GetWsFd(pSession), pAdminPkg->pAction);

    return DirectGate_Admin_SendActionResp(pSession, "admin-result", "error", "unknown-action");
}

static int DirectGate_HandleExec(xapi_session_t *pApiSession, directgate_pkg_t *pPkg)
{
    directgate_conn_t *pConn = (directgate_conn_t*)pApiSession->pSessionData;
    XCHECK((pConn != NULL), xthrowr(XAPI_DISCONNECT, "Invalid connection"));

    directgate_session_t *pSession = DirectGate_SessionMgr_Find(&pConn->mgr, pPkg->header.nSessionId);
    if (pSession == NULL)
    {
        xlogw("Exec message for an unknown session: id(%u), fd(%d), sid(%u)",
            DirectGate_Conn_GetID(pConn, pApiSession), DirectGate_Conn_GetFD(pConn, pApiSession),
            pPkg->header.nSessionId);

        return XAPI_CONTINUE;
    }

    return DirectGate_CMD_HandleMessage(pSession, (const directgate_pkg_exec_t*)pPkg->pPackage);
}

static int DirectGate_HandleForward(xapi_session_t *pApiSession, directgate_pkg_t *pPkg)
{
    directgate_conn_t *pConn = (directgate_conn_t*)pApiSession->pSessionData;
    XCHECK((pConn != NULL), xthrowr(XAPI_DISCONNECT, "Invalid connection"));

    directgate_session_t *pSession = DirectGate_SessionMgr_Find(&pConn->mgr, pPkg->header.nSessionId);
    XCHECK_NL((pSession != NULL), XAPI_CONTINUE);

    return DirectGate_Forward_HandleMessage(pSession, (const directgate_pkg_forward_t*)pPkg->pPackage);
}

static int DirectGate_HandleData(xapi_session_t *pApiSession, directgate_pkg_t *pPkg)
{
    const directgate_pkg_data_t *pDataPkg = (const directgate_pkg_data_t*)pPkg->pPackage;
    directgate_conn_t *pConn = (directgate_conn_t*)pApiSession->pSessionData;
    XCHECK((pConn != NULL), xthrowr(XAPI_DISCONNECT, "Invalid connection"));

    directgate_session_t *pSession = DirectGate_SessionMgr_Find(&pConn->mgr, pPkg->header.nSessionId);
    XCHECK_NL((pSession != NULL), XAPI_CONTINUE);

    if (pSession->eActiveMode == DIRECTGATE_SESSION_MODE_DESKTOP)
    {
        if (!pDataPkg->pPayloadType) return XAPI_CONTINUE;

        if (xstrcmp(pDataPkg->pPayloadType, "desktop-control/json"))
            return DirectGate_Desktop_HandleControl(pSession, pDataPkg->pPayload, pDataPkg->nPayloadLength);

        if (!xstrcmp(pDataPkg->pPayloadType, "desktop-input/json"))
            return XAPI_CONTINUE;

        return DirectGate_Desktop_HandleInput(pSession,
            pDataPkg->pPayload, pDataPkg->nPayloadLength);
    }

    if (pDataPkg->pPayloadType != NULL &&
        !strncmp(pDataPkg->pPayloadType, "desktop-", 8))
    {
        const char *pReason = DirectGate_Desktop_GetReason(&pSession->desktop);
        xlogw("Desktop data on a session without desktop mode: sid(%u), type(%s), reason(%s)",
            pSession->nSessionId, pDataPkg->pPayloadType, pReason);

        DirectGate_Session_SendErrorMsg(pSession, pReason);
        return XAPI_CONTINUE;
    }

    if (DirectGate_Session_EnsureMode(pSession, DIRECTGATE_SESSION_MODE_TERMINAL,
        "terminal session not started") != XSTDOK) return XAPI_CONTINUE;

    if (pDataPkg->pPayload && pDataPkg->nPayloadLength && !DirectGate_Term_IsRunning(&pSession->term))
    {
        xlogw("Terminal data received while PTY is not running: sid(%u), wsfd(%d), bytes(%zu)",
            pSession->nSessionId, DirectGate_Session_GetWsFd(pSession), pDataPkg->nPayloadLength);

        return XAPI_CONTINUE;
    }

    if (pDataPkg->pPayload && pDataPkg->nPayloadLength)
    {
        if (DirectGate_Term_Write(&pSession->term, pDataPkg->pPayload, pDataPkg->nPayloadLength) < 0)
            return DirectGate_Session_Close(pSession, "PTY: Terminal write failed");
    }

    return XAPI_CONTINUE;
}

/* The relay's limit (see DIRECTGATE_RELAY_PACE_UNIT): a status for no session */
static xbool_t DirectGate_IsRelayLimit(const directgate_pkg_t *pPkg)
{
    XCHECK_NL((pPkg->header.nSessionId == 0 && xstrcmp(pPkg->header.pType, "status")), XFALSE);
    const directgate_pkg_status_t *pStatus = (const directgate_pkg_status_t*)pPkg->pPackage;
    return (pStatus != NULL && xstrused(pStatus->pStatus) && xstrcmp(pStatus->pStatus, "limit")) ? XTRUE : XFALSE;
}

static int DirectGate_HandleStatus(xapi_session_t *pApiSession, directgate_pkg_t *pPkg)
{
    const directgate_pkg_status_t *pStatusPkg = (const directgate_pkg_status_t*)pPkg->pPackage;
    directgate_conn_t *pConn = (directgate_conn_t*)pApiSession->pSessionData;
    XCHECK((pConn != NULL), xthrowr(XAPI_DISCONNECT, "Invalid connection"));

    if (xstrused(pStatusPkg->pStatus) && xstrcmp(pStatusPkg->pStatus, "closed"))
    {
        directgate_session_t *pSession = DirectGate_SessionMgr_Find(&pConn->mgr, pPkg->header.nSessionId);

        /*
            The relay reports a departed client as a closed status, so an
            agent-initiated close always races it: the shell exits, we drop
            the session and announce it, the client leaves, and the relay
            tells us about a session we have already removed. That tail is
            the normal end of every session, not a fault.
        */
        if (pSession == NULL)
        {
            xlogd("Closed status for an already removed session: id(%u), fd(%d), sid(%u)",
                DirectGate_Conn_GetID(pConn, pApiSession),
                DirectGate_Conn_GetFD(pConn, pApiSession),
                pPkg->header.nSessionId);

            return XAPI_CONTINUE;
        }

        /* A live but unauthenticated session is a different matter:
         * nothing legitimate closes a session it never authenticated. */
        if (!pSession->bAuthenticated)
        {
            xlogw("Closed status rejected, session is not authenticated: id(%u), fd(%d), sid(%u)",
                DirectGate_Conn_GetID(pConn, pApiSession),
                DirectGate_Conn_GetFD(pConn, pApiSession),
                pPkg->header.nSessionId);

            return XAPI_CONTINUE;
        }

        if (DirectGate_IsLostNotice(pPkg) && DirectGate_Session_CanDetach(pSession))
        {
            DirectGate_DetachSession(pConn, pSession, "client relay socket lost");
            return XAPI_CONTINUE;
        }

        xlogn("Remote client closed session: sid(%u), wsfd(%d)",
            pSession->nSessionId, DirectGate_Session_GetWsFd(pSession));

        DirectGate_SessionMgr_Remove(&pConn->mgr, pSession);
    }

    return XAPI_CONTINUE;
}

/* WebRTC signaling callback: parse enqueued JSON string and relay via unified send */
static void DirectGate_WebRTC_SignalCb(const char *pData, size_t nLen, void *pCtx)
{
    directgate_session_t *pSession = (directgate_session_t*)pCtx;
    XCHECK_VOID((pSession != NULL));
    XCHECK_VOID((pData != NULL));
    XCHECK_VOID((nLen > 0));

    xjson_t json;
    if (!XJSON_Parse(&json, NULL, pData, nLen))
    {
        xloge("Failed to parse WebRTC signaling JSON: sid(%u), wsfd(%d), bytes(%zu)",
            pSession->nSessionId, DirectGate_Session_GetWsFd(pSession), nLen);

        return;
    }

    DirectGate_Session_Send(pSession, json.pRootObj, NULL, 0);
    XJSON_Destroy(&json);
}

static void DirectGate_WebRTC_DataCb(const uint8_t *pData, size_t nLen, void *pCtx)
{
    directgate_session_t *pSession = (directgate_session_t*)pCtx;
    XCHECK_VOID((pSession != NULL));
    XCHECK_VOID((pData != NULL));
    XCHECK_VOID((nLen > 0));

    if (pSession->pWsSession == NULL)
    {
        xlogw("Dropping WebRTC message because WS session is not bound: sid(%u), wsfd(%d), bytes(%zu)",
            pSession->nSessionId, DirectGate_Session_GetWsFd(pSession), nLen);

        return;
    }

    DirectGate_HandleTransportMessage(pSession->pWsSession, pData, nLen, "WebRTC");
}

static int DirectGate_HandleWebRTC(xapi_session_t *pApiSession, directgate_pkg_t *pPkg)
{
    const directgate_pkg_webrtc_t *pWebRTC = (const directgate_pkg_webrtc_t*)pPkg->pPackage;
    directgate_conn_t *pConn = (directgate_conn_t*)pApiSession->pSessionData;
    XCHECK((pConn != NULL), xthrowr(XAPI_DISCONNECT, "Invalid connection"));

    directgate_session_t *pSession = DirectGate_SessionMgr_Find(&pConn->mgr, pPkg->header.nSessionId);
    if (pSession == NULL || !pSession->bAuthenticated)
    {
        xlogw("WebRTC signaling rejected, session is not authenticated: id(%u), fd(%d), sid(%u)",
            DirectGate_Conn_GetID(pConn, pApiSession),
            DirectGate_Conn_GetFD(pConn, pApiSession),
            pPkg->header.nSessionId);

        return XAPI_CONTINUE;
    }

    if (!xstrused(pWebRTC->pAction))
    {
        xlogw("WebRTC signaling message is missing action: sid(%u), wsfd(%d)",
            pSession->nSessionId, DirectGate_Session_GetWsFd(pSession));

        return XAPI_CONTINUE;
    }

    /* The client's own ICE failed: no channel is coming, and the relay is the only way left for bulk data */
    if (xstrcmp(pWebRTC->pAction, "unavailable"))
    {
        DirectGate_Session_SetBulkRelay(pSession);
        return XAPI_CONTINUE;
    }

    directgate_webrtc_t *pRTC = &pSession->webrtc;
    const directgate_cfg_t *pCfg = pConn->pCfg;
    xjson_obj_t *pHdrObj = pPkg->jsonHeader.pRootObj;
    uint32_t nGeneration = pHdrObj != NULL ?
        XJSON_GetU32(XJSON_GetObject(pHdrObj, "generation")) : 0;
    xbool_t bBackgroundP2P = XFALSE;
    if (pHdrObj != NULL)
    {
        xjson_obj_t *pMigrationObj = XJSON_GetObject(pHdrObj, "migration");
        const char *pMigration = pMigrationObj != NULL ? XJSON_GetString(pMigrationObj) : NULL;
        bBackgroundP2P = (xstrused(pMigration) && xstrcmp(pMigration, "p2p")) ? XTRUE : XFALSE;
    }

    if (pRTC->signalCb == NULL)
    {
        pRTC->signalCb = DirectGate_WebRTC_SignalCb;
        pRTC->pSignalCtx = pSession;
        pRTC->dataCb = DirectGate_WebRTC_DataCb;
        pRTC->pDataCtx = pSession;

        if (pCfg != NULL && pCfg->nIceSrvCount > 0)
            DirectGate_WebRTC_SetIceServers(pRTC, pCfg->sIceServers, pCfg->nIceSrvCount);
    }

    if (xstrcmp(pWebRTC->pAction, "offer"))
    {
        const char *pSdp = NULL;

        if (pHdrObj != NULL)
        {
            xjson_obj_t *pSdpObj = XJSON_GetObject(pHdrObj, "sdp");
            if (pSdpObj != NULL) pSdp = XJSON_GetString(pSdpObj);
        }

        if (!xstrused(pSdp))
        {
            xlogw("WebRTC offer is missing SDP: sid(%u), wsfd(%d)",
                pSession->nSessionId, DirectGate_Session_GetWsFd(pSession));

            return XAPI_CONTINUE;
        }

        xlogi("Received WebRTC offer: sid(%u), wsfd(%d), generation(%u)",
            pSession->nSessionId, DirectGate_Session_GetWsFd(pSession), nGeneration);

        xlogt("WebRTC offer SDP: sid(%u), wsfd(%d), sdp(%s)",
            pSession->nSessionId, DirectGate_Session_GetWsFd(pSession), pSdp);

        xbool_t bDesktopMode = pSession->eActiveMode == DIRECTGATE_SESSION_MODE_DESKTOP ? XTRUE : XFALSE;
        DirectGate_WebRTC_SetVideoEnabled(pRTC, bDesktopMode);
        DirectGate_WebRTC_SetAudioEnabled(pRTC, bDesktopMode);

        if (DirectGate_WebRTC_HandleOffer(pRTC, pSdp, nGeneration, bBackgroundP2P) < 0)
        {
            xloge("Failed to handle WebRTC offer: sid(%u), wsfd(%d)",
                pSession->nSessionId, DirectGate_Session_GetWsFd(pSession));

            /* A session's first offer: no channel is coming, and its client is told so instead of waiting it out.
               One replacing a working peer - in the background - leaves that peer and its route as they are. */
            if (!bBackgroundP2P && !DirectGate_WebRTC_IsConnected(pRTC))
            {
                DirectGate_Session_SetBulkRelay(pSession);
                xjson_obj_t *pHeader = DirectGate_Proto_BuildWebRTC("unavailable", pSession->nSessionId);
                if (pHeader != NULL) DirectGate_Session_Send(pSession, pHeader, NULL, XSTDNON);
                XJSON_FreeObject(pHeader);
            }

            return XAPI_CONTINUE;
        }
    }
    else if (xstrcmp(pWebRTC->pAction, "migration-commit"))
    {
        /* A client that holds the new channel's messages until the old one's end asks for that end to be marked:
           the old channel stays open until what was queued in it, and then the mark, have gone out */
        xbool_t bDrain = pHdrObj != NULL ? XJSON_GetBool(XJSON_GetObject(pHdrObj, "drain")) : XFALSE;
        XSTATUS nCommit = bDrain ? DirectGate_WebRTC_CommitDrained(pRTC, nGeneration) :
                                   DirectGate_WebRTC_CommitPending(pRTC, nGeneration);

        if (nCommit < 0)
        {
            xlogi("P2P migration commit was not ready: sid(%u), generation(%u)",
                pSession->nSessionId, nGeneration);
        }
        else if (bDrain && DirectGate_WebRTC_IsRetiring(pRTC))
        {
            return DirectGate_Session_SendDrained(pSession, nGeneration);
        }
    }
    else if (xstrcmp(pWebRTC->pAction, "ice"))
    {
        const char *pCandidate = NULL;
        const char *pMid = NULL;

        if (pHdrObj != NULL)
        {
            xjson_obj_t *pCandObj = XJSON_GetObject(pHdrObj, "candidate");
            if (pCandObj != NULL) pCandidate = XJSON_GetString(pCandObj);

            xjson_obj_t *pMidObj = XJSON_GetObject(pHdrObj, "sdpMid");
            if (pMidObj != NULL) pMid = XJSON_GetString(pMidObj);
        }

        if (xstrused(pCandidate))
            DirectGate_WebRTC_HandleIceCandidate(pRTC, pCandidate, pMid,
                nGeneration);
    }

    return XAPI_CONTINUE;
}

static int DirectGate_HandleAuth(xapi_session_t *pApiSession, directgate_pkg_t *pPkg)
{
    directgate_conn_t *pConn = (directgate_conn_t*)pApiSession->pSessionData;
    XCHECK((pConn != NULL), xthrowr(XAPI_DISCONNECT, "Invalid connection"));

    const directgate_cfg_t *pCfg = pConn->pCfg;
    XCHECK((pCfg != NULL), XAPI_DISCONNECT);

    const directgate_pkg_auth_t *pAuth = (const directgate_pkg_auth_t*)pPkg->pPackage;
    uint32_t nSessId = pPkg->header.nSessionId;

    if (!xstrused(pAuth->pAction))
    {
        xlogw("Auth message is missing action: id(%u), fd(%d), sid(%u)",
            DirectGate_Conn_GetID(pConn, pApiSession), DirectGate_Conn_GetFD(pConn, pApiSession), nSessId);

        return XAPI_CONTINUE;
    }

    /* A resume names a session of its own and creates none. It moves that session onto a relay socket, so only one
       that came in on the live relay link is heard: not one off a data channel, and not one on a detached stand-in. */
    if (xstrcmp(pAuth->pAction, "resume"))
    {
        if (pApiSession != pConn->pWsSession)
        {
            xlogw("Session resume refused off the relay link: id(%u), fd(%d), sid(%u)",
                DirectGate_Conn_GetID(pConn, pApiSession), DirectGate_Conn_GetFD(pConn, pApiSession), nSessId);

            return XAPI_CONTINUE;
        }

        return DirectGate_Session_HandleResume(&pConn->mgr, pApiSession, pPkg);
    }

    directgate_session_t *pSession = DirectGate_SessionMgr_GetOrCreate(&pConn->mgr, pApiSession, nSessId);
    if (pSession == NULL)
    {
        xlogw("Auth message rejected because session limit is reached: id(%u), fd(%d), sid(%u)",
            DirectGate_Conn_GetID(pConn, pApiSession), DirectGate_Conn_GetFD(pConn, pApiSession), nSessId);

        return XAPI_CONTINUE;
    }

    if (pSession->bAuthenticated)
    {
        xlogw("Received duplicate SRP auth message after authentication: sid(%u), wsfd(%d)",
            pSession->nSessionId, DirectGate_Session_GetWsFd(pSession));

        DirectGate_Session_SendAuthResp(pSession, "failed", NULL, "already authenticated");
        return XAPI_CONTINUE;
    }

    if (!DirectGate_Session_ConsumeAuthMessage(pSession))
    {
        xlogw("Pre-auth message limit reached: sid(%u), wsfd(%d), max(%u)",
            pSession->nSessionId, DirectGate_Session_GetWsFd(pSession), DIRECTGATE_AUTH_MAX_MESSAGES);

        DirectGate_Session_SendAuthResp(pSession, "failed", NULL, "authentication attempt limit reached");
        return DirectGate_Session_Close(pSession, "authentication attempt limit reached");
    }

    xbool_t bKeyMethod = (xstrused(pAuth->pMethod) && xstrcmp(pAuth->pMethod, "key"));

    /* Said in the hello and only there, before anything is proven: it widens nothing until the session is
       authenticated, and only decides whether that session may outlive its relay route (CanDetach) */
    if (xstrcmp(pAuth->pAction, "hello"))
        pSession->bClientResumes = XJSON_GetBool(XJSON_GetObject(pPkg->jsonHeader.pRootObj, "resumable"));

    if (bKeyMethod && xstrused(pAuth->pDesktopShareId))
    {
        DirectGate_Session_SendAuthResp(pSession, "failed", NULL, "temporary desktop shares require SRP");
        return DirectGate_Session_Close(pSession, "invalid temporary share auth method");
    }

    if (bKeyMethod && xstrcmp(pAuth->pAction, "hello") && pSession->bKeyAuthActive)
    {
        xlogi("Ignoring duplicate key-auth hello while challenge is pending: sid(%u), wsfd(%d), state(%s)",
            pSession->nSessionId, DirectGate_Session_GetWsFd(pSession),
            DirectGate_KeyAuth_StateName(pSession->keyauth.eState));

        return XAPI_CONTINUE;
    }

    if (bKeyMethod && xstrcmp(pAuth->pAction, "hello"))
    {
        if (!xstrused(pAuth->pDeviceId) ||
            !xstrused(pAuth->pClientPub) ||
            !xstrused(pAuth->pClientEph) ||
            !xstrused(pAuth->pNonce))
        {
            xlogw("Key-auth hello is missing required fields: sid(%u), wsfd(%d)",
                pSession->nSessionId, DirectGate_Session_GetWsFd(pSession));

            DirectGate_Session_SendAuthResp(pSession, "failed", NULL, "missing key hello fields");
            return XAPI_CONTINUE;
        }

        if (!xstrcmp(pAuth->pDeviceId, pCfg->sDeviceId))
        {
            xlogw("Key-auth hello device id mismatch: sid(%u), wsfd(%d), got(%s)",
                pSession->nSessionId, DirectGate_Session_GetWsFd(pSession), pAuth->pDeviceId);

            DirectGate_Session_SendAuthResp(pSession, "failed", NULL, "invalid device ID");
            return XAPI_CONTINUE;
        }

        /* An organization enrollment the operator allowed managed keys for can authorize keys through its lease
           with no local key configured. */
        if ((pCfg->keyauth.nAuthorizedKeyCount == 0 && !xstrused(DirectGate_KeyManager_Organization(pCfg))) ||
            !xstrused(pCfg->keyauth.sIdentitySeedB64) ||
            !xstrused(pCfg->keyauth.sIdentityPubB64))
        {
            xlogi("Key-auth not configured on agent; rejecting so client may fallback: sid(%u), wsfd(%d)",
                pSession->nSessionId, DirectGate_Session_GetWsFd(pSession));

            DirectGate_KeyAuth_Cleanse(&pSession->keyauth);
            pSession->bKeyAuthActive = XFALSE;
            DirectGate_Session_SendAuthResp(pSession, "failed", NULL, "key auth not configured");
            return XAPI_CONTINUE;
        }

        if (!DirectGate_KeyAuth_AgentProcessHello(&pSession->keyauth, pAuth->pDeviceId,
                pAuth->pClientPub, pAuth->pClientEph, pAuth->pNonce))
        {
            xlogw("Key-auth hello decode failed: sid(%u), wsfd(%d)",
                pSession->nSessionId, DirectGate_Session_GetWsFd(pSession));

            DirectGate_KeyAuth_Cleanse(&pSession->keyauth);
            pSession->bKeyAuthActive = XFALSE;
            DirectGate_Session_SendAuthResp(pSession, "failed", NULL, "invalid key hello");
            return XAPI_CONTINUE;
        }

        const char *pAuthorizedKeyPtrs[DIRECTGATE_MAX_AUTHORIZED_KEYS];
        for (uint8_t i = 0; i < pCfg->keyauth.nAuthorizedKeyCount; i++)
            pAuthorizedKeyPtrs[i] = pCfg->keyauth.sAuthorizedKeys[i];

        /* A local key wins: the device owner put it there, so it keeps admin rights whatever the lease says. */
        xbool_t bLocalKey = DirectGate_KeyAuth_IsClientAuthorized(pSession->keyauth.clientPubKey,
            pAuthorizedKeyPtrs, pCfg->keyauth.nAuthorizedKeyCount);

        xbool_t bManagedKey = !bLocalKey && DirectGate_KeyManager_IsAuthorized(&pConn->keyMgr,
            DirectGate_KeyManager_Organization(pCfg), pSession->keyauth.clientPubKey, XTime_GetMonoMs());

        if (!bLocalKey && !bManagedKey)
        {
            xlogw("Key-auth client not authorized: sid(%u), wsfd(%d), dev(%s)",
                pSession->nSessionId, DirectGate_Session_GetWsFd(pSession), pAuth->pDeviceId);

            DirectGate_KeyAuth_Cleanse(&pSession->keyauth);
            pSession->bKeyAuthActive = XFALSE;
            DirectGate_Session_SendAuthResp(pSession, "failed", NULL, "client not authorized");
            return XAPI_CONTINUE;
        }

        pSession->bManagedKeyPending = bManagedKey;
        if (bManagedKey) memcpy(pSession->managedClientPub, pSession->keyauth.clientPubKey, sizeof(pSession->managedClientPub));

        uint8_t agentIdentitySeed[DIRECTGATE_KEYAUTH_ED25519_SEED_SIZE];
        uint8_t agentIdentityPub[DIRECTGATE_KEYAUTH_ED25519_PUB_SIZE];
        size_t nSeedLen = 0, nPubLen = 0;

        if (!DirectGate_KeyAuth_Base64Decode(pCfg->keyauth.sIdentitySeedB64, agentIdentitySeed, sizeof(agentIdentitySeed), &nSeedLen) ||
            nSeedLen != DIRECTGATE_KEYAUTH_ED25519_SEED_SIZE ||
            !DirectGate_KeyAuth_Base64Decode(pCfg->keyauth.sIdentityPubB64, agentIdentityPub, sizeof(agentIdentityPub), &nPubLen) ||
            nPubLen != DIRECTGATE_KEYAUTH_ED25519_PUB_SIZE)
        {
            xloge("Agent identity keypair is malformed: sid(%u), wsfd(%d)",
                pSession->nSessionId, DirectGate_Session_GetWsFd(pSession));

            OPENSSL_cleanse(agentIdentitySeed, sizeof(agentIdentitySeed));
            DirectGate_KeyAuth_Cleanse(&pSession->keyauth);
            pSession->bKeyAuthActive = XFALSE;

            DirectGate_Session_SendAuthResp(pSession, "failed", NULL, "agent identity malformed");
            return XAPI_CONTINUE;
        }

        char sagentPubB64[DIRECTGATE_KEYAUTH_PUB_B64_SIZE];
        char sagentEphB64[DIRECTGATE_KEYAUTH_PUB_B64_SIZE];
        char sagentNonceHex[(DIRECTGATE_KEYAUTH_NONCE_SIZE * 2) + 1];
        char sChallengeHex[(DIRECTGATE_KEYAUTH_CHALLENGE_SIZE * 2) + 1];
        char sagentSigB64[DIRECTGATE_KEYAUTH_SIG_B64_SIZE];

        xbool_t bBuilt = DirectGate_KeyAuth_AgentBuildChallenge(&pSession->keyauth,
                agentIdentitySeed, agentIdentityPub,
                sagentPubB64, sizeof(sagentPubB64),
                sagentEphB64, sizeof(sagentEphB64),
                sagentNonceHex, sizeof(sagentNonceHex),
                sChallengeHex, sizeof(sChallengeHex),
                sagentSigB64, sizeof(sagentSigB64));

        OPENSSL_cleanse(agentIdentitySeed, sizeof(agentIdentitySeed));

        if (!bBuilt)
        {
            xloge("Failed to build key-auth challenge: sid(%u), wsfd(%d)",
                pSession->nSessionId, DirectGate_Session_GetWsFd(pSession));

            DirectGate_KeyAuth_Cleanse(&pSession->keyauth);
            pSession->bKeyAuthActive = XFALSE;

            DirectGate_Session_SendAuthResp(pSession, "failed", NULL, "agent error");
            return XAPI_CONTINUE;
        }

        xjson_obj_t *pChal = DirectGate_Proto_BuildAuthKeyChallenge(
            sagentPubB64, sagentEphB64, sagentNonceHex, sChallengeHex, sagentSigB64, nSessId);
        XCHECK((pChal != NULL), xthrowr(XAPI_DISCONNECT, "Key-auth: challenge build failed"));

        XCHECK_CALL((DirectGate_Session_Send(pSession, pChal, NULL, 0) >= 0),
            XJSON_FreeObject, pChal, xthrowr(XAPI_DISCONNECT, "Key-auth: challenge send failed"));

        XJSON_FreeObject(pChal);
        pSession->bKeyAuthActive = XTRUE;
        return XAPI_CONTINUE;
    }

    if (pSession->bKeyAuthActive && xstrcmp(pAuth->pAction, "proof"))
    {
        if (!xstrused(pAuth->pClientSig))
        {
            xlogw("Key-auth proof is missing clientSig: sid(%u), wsfd(%d)",
                pSession->nSessionId, DirectGate_Session_GetWsFd(pSession));

            DirectGate_Session_SendAuthResp(pSession, "failed", NULL, "missing clientSig");
            return DirectGate_Session_Close(pSession, "key-auth proof missing signature");
        }

        if (!DirectGate_KeyAuth_AgentVerifyProof(&pSession->keyauth, pAuth->pClientSig))
        {
            xlogw("Key-auth proof verification failed: sid(%u), wsfd(%d)",
                pSession->nSessionId, DirectGate_Session_GetWsFd(pSession));

            DirectGate_SessionMgr_NoteAuthFailure(&pConn->mgr);
            DirectGate_KeyAuth_Cleanse(&pSession->keyauth);
            pSession->bKeyAuthActive = XFALSE;

            DirectGate_Session_SendAuthResp(pSession, "failed", NULL, "invalid proof");
            return DirectGate_Session_Close(pSession, "key-auth proof failed");
        }

        /* The lease can drop the key between hello and proof. Checked again here, a revoked key never gets
           as far as starting the mode it asked for, rather than being closed by the next housekeeping pass. */
        if (pSession->bManagedKeyPending && !DirectGate_KeyManager_IsAuthorized(&pConn->keyMgr,
                DirectGate_KeyManager_Organization(pCfg), pSession->managedClientPub, XTime_GetMonoMs()))
        {
            xlogw("Key-auth managed key left the lease before the proof: sid(%u), wsfd(%d)",
                pSession->nSessionId, DirectGate_Session_GetWsFd(pSession));

            DirectGate_KeyAuth_Cleanse(&pSession->keyauth);
            pSession->bKeyAuthActive = XFALSE;
            pSession->bManagedKeyPending = XFALSE;

            DirectGate_Session_SendAuthResp(pSession, "failed", NULL, "client not authorized");
            return DirectGate_Session_Close(pSession, "managed key lease ended");
        }

        /* A local key opens what its entry allows now: removed or narrowed since the hello, that is what holds */
        if (!pSession->bManagedKeyPending)
        {
            const char *pKeys[DIRECTGATE_MAX_AUTHORIZED_KEYS];
            for (uint8_t i = 0; i < pCfg->keyauth.nAuthorizedKeyCount; i++) pKeys[i] = pCfg->keyauth.sAuthorizedKeys[i];
            int nAt = DirectGate_KeyAuth_FindClient(pSession->keyauth.clientPubKey, pKeys, pCfg->keyauth.nAuthorizedKeyCount);

            if (nAt < 0)
            {
                xlogw("Key-auth local key left the list before the proof: sid(%u), wsfd(%d)",
                    pSession->nSessionId, DirectGate_Session_GetWsFd(pSession));

                DirectGate_KeyAuth_Cleanse(&pSession->keyauth);
                pSession->bKeyAuthActive = XFALSE;

                DirectGate_Session_SendAuthResp(pSession, "failed", NULL, "client not authorized");
                return DirectGate_Session_Close(pSession, "authorized key removed");
            }

            pSession->bLocalKeySession = XTRUE;
            pSession->nKeyScope = pCfg->keyauth.nAuthorizedKeyScopes[nAt];
            memcpy(pSession->localClientPub, pSession->keyauth.clientPubKey, sizeof(pSession->localClientPub));
        }

        if (!DirectGate_KeyAuth_DeriveShared(&pSession->keyauth))
        {
            xloge("Key-auth shared secret derivation failed: sid(%u), wsfd(%d)",
                pSession->nSessionId, DirectGate_Session_GetWsFd(pSession));

            DirectGate_KeyAuth_Cleanse(&pSession->keyauth);
            pSession->bKeyAuthActive = XFALSE;

            return DirectGate_Session_Close(pSession, "key-auth ECDH failed");
        }

        xlogn("Key-auth handshake completed: sid(%u), wsfd(%d), key(%s)", pSession->nSessionId,
            DirectGate_Session_GetWsFd(pSession), pSession->bManagedKeyPending ? "managed" : "local");

        /* M2 equivalent: plain "ok" result is sent BEFORE enabling encryption
           so client can mirror the SRP fallback's ordering and fully verify
           before the first encrypted payload. */
        if (DirectGate_Session_SendAuthResp(pSession, "ok", NULL, NULL) < 0)
        {
            xloge("Failed to send key-auth response: sid(%u), wsfd(%d)",
                pSession->nSessionId, DirectGate_Session_GetWsFd(pSession));

            return DirectGate_Session_Close(pSession, "key-auth response send failed");
        }

        if (!DirectGate_Session_DeriveE2EFromKey(pSession, pCfg->sDeviceId))
        {
            xloge("Failed to derive E2E keys from key-auth: sid(%u), wsfd(%d)",
                pSession->nSessionId, DirectGate_Session_GetWsFd(pSession));

            return DirectGate_Session_Close(pSession, "E2E key derivation failed");
        }

        DirectGate_KeyAuth_Cleanse(&pSession->keyauth);
        DirectGate_SessionMgr_NoteAuthSuccess(&pConn->mgr,
            !pSession->bManagedKeyPending && pSession->nKeyScope == DIRECTGATE_KEY_SCOPE_FULL);

        pSession->bKeyAuthActive = XFALSE;
        pSession->bAuthenticated = XTRUE;
        pSession->bManagedKeySession = pSession->bManagedKeyPending;
        pSession->nManagedKeyGen = pConn->keyMgr.nGeneration;
        pSession->bManagedKeyPending = XFALSE;
        pSession->term.bEncrypt = XTRUE;

        if (pSession->eRequestedMode != DIRECTGATE_SESSION_MODE_NONE)
            return DirectGate_Session_StartMode(pSession, pSession->eRequestedMode);

        return XAPI_CONTINUE;
    }

    if (xstrcmp(pAuth->pAction, "hello"))
    {
        const directgate_auth_t *pSrpAuth = &pCfg->auth;

        if (xstrused(pAuth->pDesktopShareId))
        {
            directgate_temporary_desktop_share_t *pShare;
            pShare = DirectGate_TemporaryDesktopShare_Find(pConn, pAuth->pDesktopShareId, XTime_GetMonoMs());
            if (pShare == NULL)
            {
                DirectGate_Session_SendAuthResp(pSession, "failed", NULL, "temporary desktop share is invalid or expired");
                return DirectGate_Session_Close(pSession, "invalid temporary desktop share");
            }

            uint8_t shareSalt[DIRECTGATE_SRP_SALT_SIZE];
            DirectGate_SRP_Destroy(&pSession->srp);

            if (!DirectGate_SRP_Init(&pSession->srp) ||
                !DirectGate_AuthSaltHexToBytes(pShare->auth.sSaltHex, shareSalt, sizeof(shareSalt)) ||
                !DirectGate_SRP_LoadVerifier(&pSession->srp, shareSalt, sizeof(shareSalt), pShare->auth.sVerifierHex))
            {
                OPENSSL_cleanse(shareSalt, sizeof(shareSalt));
                DirectGate_Session_SendAuthResp(pSession, "failed", NULL, "agent error");
                return DirectGate_Session_Close(pSession, "temporary share verifier load failed");
            }

            OPENSSL_cleanse(shareSalt, sizeof(shareSalt));
            pSrpAuth = &pShare->auth;
            pSession->bDesktopSharePending = XTRUE;
            xstrncpy(pSession->sDesktopShareId, sizeof(pSession->sDesktopShareId), pAuth->pDesktopShareId);
        }

        if (!DirectGate_AuthIsConfigured(pSrpAuth))
        {
            xlogw("SRP hello received but SRP is not configured: sid(%u), wsfd(%d)",
                pSession->nSessionId, DirectGate_Session_GetWsFd(pSession));

            DirectGate_Session_SendAuthResp(pSession, "failed", NULL, "srp not configured");
            return XAPI_CONTINUE;
        }

        if (!xstrused(pAuth->pDeviceId))
        {
            xlogw("SRP hello is missing device id: sid(%u), wsfd(%d)",
                pSession->nSessionId, DirectGate_Session_GetWsFd(pSession));

            DirectGate_Session_SendAuthResp(pSession, "failed", NULL, "missing device ID");
            return XAPI_CONTINUE;
        }

        if (!xstrused(pAuth->pA))
        {
            xlogw("SRP hello is missing client public value: sid(%u), wsfd(%d)",
                pSession->nSessionId, DirectGate_Session_GetWsFd(pSession));

            DirectGate_Session_SendAuthResp(pSession, "failed", NULL, "missing A");
            return XAPI_CONTINUE;
        }

        if (!xstrused(pAuth->pNonce))
        {
            xlogw("SRP hello is missing client nonce: sid(%u), wsfd(%d)",
                pSession->nSessionId, DirectGate_Session_GetWsFd(pSession));

            DirectGate_Session_SendAuthResp(pSession, "failed", NULL, "missing nonce");
            return XAPI_CONTINUE;
        }

        if (!xstrcmp(pAuth->pDeviceId, pCfg->sDeviceId))
        {
            xlogw("SRP hello device id mismatch: sid(%u), wsfd(%d), got(%s)",
                pSession->nSessionId, DirectGate_Session_GetWsFd(pSession), pAuth->pDeviceId);

            DirectGate_Session_SendAuthResp(pSession, "failed", NULL, "invalid device ID");
            return XAPI_CONTINUE;
        }

        size_t nNonceLen = 0;
        if (!DirectGate_SRP_HexToBytes(pAuth->pNonce, pSession->srp.clientNonce,
                                   sizeof(pSession->srp.clientNonce), &nNonceLen) ||
                                   nNonceLen != DIRECTGATE_SRP_NONCE_SIZE)
        {
            xlogw("Invalid SRP client nonce: sid(%u), wsfd(%d)",
                pSession->nSessionId, DirectGate_Session_GetWsFd(pSession));

            DirectGate_Session_SendAuthResp(pSession, "failed", NULL, "invalid nonce");
            return XAPI_CONTINUE;
        }

        char sBHex[1024];
        char sNonceHex[(DIRECTGATE_SRP_NONCE_SIZE * 2) + 1];
        xstrncpy(pSession->srp.sDeviceId, sizeof(pSession->srp.sDeviceId), pAuth->pDeviceId);

        if (!DirectGate_SRP_SetClientPublic(&pSession->srp, pAuth->pA))
        {
            xlogw("Invalid SRP client public value: sid(%u), wsfd(%d)",
                pSession->nSessionId, DirectGate_Session_GetWsFd(pSession));

            DirectGate_Session_SendAuthResp(pSession, "failed", NULL, "invalid A");
            return XAPI_CONTINUE;
        }

        if (!DirectGate_SRP_GenerateChallenge(&pSession->srp, sBHex, sizeof(sBHex), sNonceHex, sizeof(sNonceHex)))
        {
            xloge("Failed to generate SRP challenge: sid(%u), wsfd(%d)",
                pSession->nSessionId, DirectGate_Session_GetWsFd(pSession));

            DirectGate_Session_SendAuthResp(pSession, "failed", NULL, "agent error");
            return XAPI_CONTINUE;
        }

        xjson_obj_t *pChal = DirectGate_Proto_BuildAuthChallenge(pSrpAuth->sSaltHex, sBHex, sNonceHex, pSrpAuth->nSuite, nSessId);
        XCHECK((pChal != NULL), xthrowr(XAPI_DISCONNECT, "SRP: Failed to build auth challenge header"));

        XCHECK_CALL((DirectGate_Session_Send(pSession, pChal, NULL, 0) >= 0),
            XJSON_FreeObject, pChal, xthrowr(XAPI_DISCONNECT, "SRP: Failed to send auth challenge"));

        XJSON_FreeObject(pChal);
        return XAPI_CONTINUE;
    }

    if (xstrcmp(pAuth->pAction, "proof"))
    {
        directgate_temporary_desktop_share_t *pTemporaryShare = NULL;
        if (pSession->bDesktopSharePending)
        {
            pTemporaryShare = DirectGate_TemporaryDesktopShare_Find(pConn, pSession->sDesktopShareId, XTime_GetMonoMs());
            if (pTemporaryShare == NULL)
            {
                DirectGate_Session_SendAuthResp(pSession, "failed", NULL, "temporary desktop share is invalid or expired");
                return DirectGate_Session_Close(pSession, "temporary desktop share expired");
            }
        }

        if (!xstrused(pAuth->pM1))
        {
            xlogw("SRP proof is missing M1: sid(%u), wsfd(%d)",
                pSession->nSessionId, DirectGate_Session_GetWsFd(pSession));

            DirectGate_Session_SendAuthResp(pSession, "failed", NULL, "missing M1");
            return DirectGate_Session_Close(pSession, "SRP proof missing M1");
        }

        char sM2Hex[128];
        if (!DirectGate_SRP_VerifyClientProof(&pSession->srp, pAuth->pM1, sM2Hex, sizeof(sM2Hex)))
        {
            xlogw("SRP proof verification failed: sid(%u), wsfd(%d)",
                pSession->nSessionId, DirectGate_Session_GetWsFd(pSession));

            if (pTemporaryShare != NULL)
            {
                ++pTemporaryShare->nFailedAttempts;
                if (pTemporaryShare->nFailedAttempts >= DIRECTGATE_TEMPORARY_DESKTOP_SHARE_MAX_FAILURES)
                    pTemporaryShare->bUsed = XTRUE;
            }

            DirectGate_SessionMgr_NoteAuthFailure(&pConn->mgr);
            DirectGate_Session_SendAuthResp(pSession, "failed", NULL, "invalid proof");
            return DirectGate_Session_Close(pSession, "SRP proof failed");
        }

        if (pTemporaryShare != NULL)
        {
            /* Consume before acknowledging success. Even if the transport
             * dies immediately afterwards, this credential cannot replay. */
            pSession->bDesktopShare = XTRUE;
            pSession->nDesktopShareExpiresMs = pTemporaryShare->nExpiresMs;
            pTemporaryShare->bUsed = XTRUE;
        }

        xlogn("SRP authentication completed: sid(%u), wsfd(%d)",
            pSession->nSessionId, DirectGate_Session_GetWsFd(pSession));

        /* Send auth result with M2 BEFORE deriving E2E keys, because the
           client needs M2 to derive its own keys and cannot yet decrypt. */
        if (DirectGate_Session_SendAuthResp(pSession, "ok", sM2Hex, NULL) < 0)
        {
            xloge("Failed to send SRP auth response: sid(%u), wsfd(%d)",
                pSession->nSessionId, DirectGate_Session_GetWsFd(pSession));

            return DirectGate_Session_Close(pSession, "auth response send failed");
        }

        if (!DirectGate_Session_DeriveE2EFromSRP(pSession, pCfg->sDeviceId))
        {
            xloge("Failed to derive E2E keys from SRP: sid(%u), wsfd(%d)",
                pSession->nSessionId, DirectGate_Session_GetWsFd(pSession));

            return DirectGate_Session_Close(pSession, "E2E key derivation failed");
        }

        DirectGate_SessionMgr_NoteAuthSuccess(&pConn->mgr, !pSession->bDesktopShare);
        pSession->bAuthenticated = XTRUE;
        pSession->term.bEncrypt = XTRUE;

        if (pSession->eRequestedMode != DIRECTGATE_SESSION_MODE_NONE)
            return DirectGate_Session_StartMode(pSession, pSession->eRequestedMode);

        return XAPI_CONTINUE;
    }

    xlogw("Unexpected SRP auth action: sid(%u), wsfd(%d), action(%s)",
        pSession->nSessionId, DirectGate_Session_GetWsFd(pSession), pAuth->pAction);

    DirectGate_Session_SendAuthResp(pSession, "failed", NULL, "unexpected action");
    return DirectGate_Session_Close(pSession, "unexpected auth action");
}

static int DirectGate_HandleVerify(xapi_session_t *pApiSession, directgate_pkg_t *pPkg)
{
    (void)pApiSession;
    const directgate_pkg_verify_t *pVerify = (const directgate_pkg_verify_t*)pPkg->pPackage;
    directgate_conn_t *pConn = (directgate_conn_t*)pApiSession->pSessionData;

    if (!xstrused(pVerify->pAction))
    {
        xlogw("Verify message is missing action: id(%u), fd(%d)",
            DirectGate_Conn_GetID(pConn, pApiSession), DirectGate_Conn_GetFD(pConn, pApiSession));

        return XAPI_CONTINUE;
    }

    if (xstrcmp(pVerify->pAction, "ack"))
    {
        const char *pReqId = xstrused(pVerify->pRequestId) ? pVerify->pRequestId : DIRECTGATE_NO_ANSWER;
        const char *pReason = xstrused(pVerify->pReason) ? pVerify->pReason : DIRECTGATE_NO_ANSWER;

        if (xstrused(pVerify->pStatus) && xstrcmp(pVerify->pStatus, "ok"))
        {
            xlogi("Token update acknowledged: id(%u), fd(%d), reqId(%s), exp(%lu)",
                DirectGate_Conn_GetID(pConn, pApiSession),
                DirectGate_Conn_GetFD(pConn, pApiSession),
                pReqId, (unsigned long)pVerify->nExp);
        }
        else
        {
            xloge("Token update rejected: id(%u), fd(%d), reqId(%s), reason(%s)",
                DirectGate_Conn_GetID(pConn, pApiSession),
                DirectGate_Conn_GetFD(pConn, pApiSession),
                pReqId, pReason);
        }
    }

    return XAPI_CONTINUE;
}

static int DirectGate_HandleKeepalive(xapi_session_t *pApiSession, directgate_pkg_t *pPkg)
{
    const directgate_pkg_keepalive_t *pKAPkg = (const directgate_pkg_keepalive_t*)pPkg->pPackage;
    directgate_conn_t *pConn = (directgate_conn_t*)pApiSession->pSessionData;
    XCHECK((pConn != NULL), xthrowr(XAPI_DISCONNECT, "Invalid connection"));

    if (!xstrused(pKAPkg->pAction))
    {
        xlogw("Keepalive message is missing action: id(%u), fd(%d), sid(%u)",
            DirectGate_Conn_GetID(pConn, pApiSession),
            DirectGate_Conn_GetFD(pConn, pApiSession),
            pPkg->header.nSessionId);

        return XAPI_CONTINUE;
    }

    directgate_session_t *pSession = DirectGate_SessionMgr_Find(&pConn->mgr, pPkg->header.nSessionId);
    XCHECK_NL((pSession != NULL), XAPI_CONTINUE);

    if (xstrcmp(pKAPkg->pAction, "pong"))
    {
        xlogt("Received keepalive pong: sid(%u), wsfd(%d)",
            pSession->nSessionId, DirectGate_Session_GetWsFd(pSession));

        pSession->nLastKAPongMs = XTime_GetMonoMs();
    }
    else if (xstrcmp(pKAPkg->pAction, "ping"))
    {
        xlogt("Received keepalive ping, sending pong: sid(%u), wsfd(%d)",
            pSession->nSessionId, DirectGate_Session_GetWsFd(pSession));

        /* A ping's seq comes back with its pong: the sender learns that this ping - and all it sent before it on the
           same route - was taken, whichever route the pong takes (dg's kept connection moving to a data channel) */
        uint32_t nSeq = XJSON_GetU32(XJSON_GetObject(pPkg->jsonHeader.pRootObj, "seq"));
        return DirectGate_Session_SendKeepalive(pSession, "pong", nSeq);
    }

    return XAPI_CONTINUE;
}

static xbool_t DirectGate_TemporaryDesktopShare_AllowsPackage(const directgate_session_t *pSession, const directgate_pkg_t *pPkg)
{
    if (pSession == NULL || !pSession->bDesktopShare) return XTRUE;

    if (xstrcmp(pPkg->header.pType, "error") ||
        xstrcmp(pPkg->header.pType, "status") ||
        xstrcmp(pPkg->header.pType, "webrtc") ||
        xstrcmp(pPkg->header.pType, "keepalive"))
        return XTRUE;

    if (xstrcmp(pPkg->header.pType, "cmd"))
    {
        const directgate_pkg_cmd_t *pCmd = (const directgate_pkg_cmd_t*)pPkg->pPackage;

        if (pCmd == NULL || !xstrused(pCmd->pAction)) return XFALSE;
        if (xstrcmp(pCmd->pAction, "stop")) return XTRUE;

        return xstrcmp(pCmd->pAction, "start") &&
               xstrused(pCmd->pMode) &&
               xstrcmp(pCmd->pMode, "desktop");
    }

    if (xstrcmp(pPkg->header.pType, "data"))
    {
        const directgate_pkg_data_t *pData = (const directgate_pkg_data_t*)pPkg->pPackage;

        return pData != NULL && xstrused(pData->pPayloadType) &&
            (xstrcmp(pData->pPayloadType, "desktop-control/json") ||
             xstrcmp(pData->pPayloadType, "desktop-input/json"));
    }

    return XFALSE;
}

/* A detached session takes what a desktop viewer sends while it watches input, controls, keepalive answers and
   nothing that would start, renegotiate or administer anything: none of that has a relay to answer it over. A dg
   session takes what its own work is made of - typed input and resizes, a command's, a forward's or a file
   operation's messages - and nothing that starts, renegotiates or administers anything either. */
static xbool_t DirectGate_DetachedSession_AllowsPackage(const directgate_session_t *pSession, const directgate_pkg_t *pPkg)
{
    if (xstrcmp(pPkg->header.pType, "keepalive")) return XTRUE;

    if (pSession->eActiveMode != DIRECTGATE_SESSION_MODE_DESKTOP)
    {
        return (xstrcmp(pPkg->header.pType, "data") ||
                xstrcmp(pPkg->header.pType, "resize") ||
                xstrcmp(pPkg->header.pType, "exec") ||
                xstrcmp(pPkg->header.pType, "forward") ||
                xstrcmp(pPkg->header.pType, "file") ||
                xstrcmp(pPkg->header.pType, "manager")) ? XTRUE : XFALSE;
    }

    if (!xstrcmp(pPkg->header.pType, "data")) return XFALSE;

    const directgate_pkg_data_t *pData = (const directgate_pkg_data_t*)pPkg->pPackage;

    return pData != NULL && xstrused(pData->pPayloadType) &&
        (xstrcmp(pData->pPayloadType, "desktop-control/json") ||
         xstrcmp(pData->pPayloadType, "desktop-input/json"));
}

static int DirectGate_DispatchMessage(xapi_session_t *pApiSession, directgate_pkg_t *pPkg)
{
    XCHECK((pPkg != NULL), XAPI_DISCONNECT);
    XCHECK((pApiSession != NULL), XAPI_DISCONNECT);
    XCHECK((pPkg->pPackage != NULL), XAPI_DISCONNECT);

    directgate_conn_t *pConn = (directgate_conn_t*)pApiSession->pSessionData;
    directgate_session_t *pSession = pConn != NULL ? DirectGate_SessionMgr_Find(&pConn->mgr, pPkg->header.nSessionId) : NULL;

    if (!DirectGate_TemporaryDesktopShare_AllowsPackage(pSession, pPkg))
    {
        xlogw("Temporary desktop share rejected protocol capability: sid(%u), type(%s)",
            pPkg->header.nSessionId, pPkg->header.pType);

        DirectGate_Session_SendErrorMsg(pSession, "temporary share allows desktop only");
        return DirectGate_Session_Close(pSession, "temporary share capability violation");
    }

    if (pSession != NULL && pSession->bDetached && !DirectGate_DetachedSession_AllowsPackage(pSession, pPkg))
    {
        xlogd("Message not taken by a detached session: sid(%u), type(%s)", pPkg->header.nSessionId, pPkg->header.pType);
        return XAPI_CONTINUE;
    }

    if (xstrcmp(pPkg->header.pType, "error")) return DirectGate_HandleError(pApiSession, pPkg);
    if (xstrcmp(pPkg->header.pType, "auth")) return DirectGate_HandleAuth(pApiSession, pPkg);
    if (xstrcmp(pPkg->header.pType, "verify")) return DirectGate_HandleVerify(pApiSession, pPkg);
    if (xstrcmp(pPkg->header.pType, "status")) return DirectGate_HandleStatus(pApiSession, pPkg);
    if (xstrcmp(pPkg->header.pType, "resize")) return DirectGate_HandleResize(pApiSession, pPkg);
    if (xstrcmp(pPkg->header.pType, "webrtc")) return DirectGate_HandleWebRTC(pApiSession, pPkg);
    if (xstrcmp(pPkg->header.pType, "cmd")) return DirectGate_HandleCmd(pApiSession, pPkg);
    if (xstrcmp(pPkg->header.pType, "data")) return DirectGate_HandleData(pApiSession, pPkg);
    if (xstrcmp(pPkg->header.pType, "file")) return DirectGate_Files_HandleFile(pApiSession, pPkg);
    if (xstrcmp(pPkg->header.pType, "manager")) return DirectGate_Files_HandleManager(pApiSession, pPkg);
    if (xstrcmp(pPkg->header.pType, "admin")) return DirectGate_HandleAdmin(pApiSession, pPkg);
    if (xstrcmp(pPkg->header.pType, "keepalive")) return DirectGate_HandleKeepalive(pApiSession, pPkg);
    if (xstrcmp(pPkg->header.pType, "exec")) return DirectGate_HandleExec(pApiSession, pPkg);
    if (xstrcmp(pPkg->header.pType, "forward")) return DirectGate_HandleForward(pApiSession, pPkg);

    xlogw("Unknown protocol message type: id(%u), fd(%d), type(%s), sid(%u)",
        DirectGate_Conn_GetID(pConn, pApiSession),
        DirectGate_Conn_GetFD(pConn, pApiSession),
        pPkg->header.pType, pPkg->header.nSessionId);

    return XAPI_CONTINUE;
}

static int DirectGate_HandleEncryptedMsg(xapi_session_t *pApiSession, directgate_pkg_t *pPkg, const char *pTransport)
{
    directgate_conn_t *pConn = (directgate_conn_t*)pApiSession->pSessionData;
    XCHECK((pConn != NULL), xthrowr(XAPI_DISCONNECT, "Invalid connection"));

    directgate_session_t *pSession = DirectGate_SessionMgr_Find(&pConn->mgr, pPkg->header.nSessionId);

    /* Sealed under the id a session had before its client resumed it: still that session's, if the data channel it
       kept brought it. The relay hands out a new id to a new socket, and nothing it carries is taken this way. */
    if (pSession == NULL && xstrcmp(pTransport, "WebRTC"))
        pSession = DirectGate_SessionMgr_FindResumed(&pConn->mgr, pPkg->header.nSessionId, XTime_GetMonoMs());

    if (pSession == NULL || !DirectGate_E2E_IsInitialized(&pSession->e2e))
    {
        xlogw("Received encrypted %s message without session E2E context: id(%u), fd(%d), sid(%u)",
            xstrused(pTransport) ? pTransport : "transport",
            DirectGate_Conn_GetID(pConn, pApiSession),
            DirectGate_Conn_GetFD(pConn, pApiSession),
            pPkg->header.nSessionId);

        return XAPI_CONTINUE;
    }

    xbyte_buffer_t inner;
    XByteBuffer_Init(&inner, XSTDNON, XFALSE);

    if (!DirectGate_Proto_DecryptPackage(&inner, pPkg, &pSession->e2e))
    {
        /* Dropping a single packet is recoverable (replay window, stale
           transport), so this must not read like a session-fatal error. */
        xlogw("Dropped undecryptable %s message: sid(%u), wsfd(%d)",
            xstrused(pTransport) ? pTransport : "transport",
            pSession->nSessionId, DirectGate_Session_GetWsFd(pSession));

        XByteBuffer_Clear(&inner);
        return XAPI_CONTINUE;
    }

    directgate_pkg_t innerPkg;
    if (!DirectGate_Package_Parse(&innerPkg, inner.pData, inner.nUsed))
    {
        xlogw("Failed to parse decrypted %s message: sid(%u), wsfd(%d), bytes(%zu)",
            xstrused(pTransport) ? pTransport : "transport",
            pSession->nSessionId, DirectGate_Session_GetWsFd(pSession), inner.nUsed);

        XByteBuffer_Clear(&inner);
        return XAPI_CONTINUE;
    }

    uint32_t nInnerSessionId = innerPkg.header.nSessionId;
    if (!DirectGate_Proto_BindInnerSessionId(pPkg->header.nSessionId, &innerPkg))
    {
        xlogw("Encrypted %s session id mismatch: sid(%u), innerSid(%u), wsfd(%d)",
            xstrused(pTransport) ? pTransport : "transport",
            pPkg->header.nSessionId, nInnerSessionId, DirectGate_Session_GetWsFd(pSession));

        DirectGate_Package_Clear(&innerPkg);
        XByteBuffer_Clear(&inner);
        return DirectGate_Session_Close(pSession, "encrypted session id mismatch");
    }

    /* The id the session goes by: the one it was found under,
       unless that was the id it had before a resume */
    innerPkg.header.nSessionId = pSession->nSessionId;
    int nStatus = DirectGate_DispatchMessage(pApiSession, &innerPkg);

    DirectGate_Package_Clear(&innerPkg);
    XByteBuffer_Clear(&inner);

    return nStatus;
}

static xbool_t DirectGate_RequiresEncryption(directgate_conn_t *pConn, directgate_pkg_t *pPkg)
{
    XCHECK((pConn != NULL), xthrowr(XSTDERR, "Invalid session pointer"));
    XCHECK((pPkg != NULL), xthrowr(XSTDERR, "Invalid message pointer"));
    XCHECK_NL(pPkg->header.nSessionId, XFALSE);

    directgate_session_t *pSession = DirectGate_SessionMgr_Find(&pConn->mgr, pPkg->header.nSessionId);
    if (pSession == NULL || !pSession->bAuthenticated) return XFALSE;

    /*
    * Error, status and verify messages are generated by the relay and are intentionally
    * not encrypted. They contain no sensitive information and are used solely for
    * relay-side status reporting such as disconnect notices, errors in the network, etc.
    *
    * This does not weaken the security model: a compromised relay could already
    * drop the connection entirely, so sending a disconnect notification provides
    * no additional capability beyond denial of service. It holds for the relay link
    * alone: on a data channel nothing at all is taken unencrypted.
    */

    return (xstrcmp(pPkg->header.pType, "cmd") ||
            xstrcmp(pPkg->header.pType, "auth") ||
            xstrcmp(pPkg->header.pType, "data") ||
            xstrcmp(pPkg->header.pType, "file") ||
            xstrcmp(pPkg->header.pType, "manager") ||
            xstrcmp(pPkg->header.pType, "resize") ||
            xstrcmp(pPkg->header.pType, "webrtc") ||
            xstrcmp(pPkg->header.pType, "role") ||
            xstrcmp(pPkg->header.pType, "admin") ||
            xstrcmp(pPkg->header.pType, "exec") ||
            xstrcmp(pPkg->header.pType, "forward") ||
            xstrcmp(pPkg->header.pType, "keepalive"));
}

static int DirectGate_HandleTransportMessage(xapi_session_t *pApiSession,
                                             const uint8_t *pPayload,
                                             size_t nPayload,
                                             const char *pTransport)
{
    XCHECK((pApiSession != NULL), xthrowr(XAPI_DISCONNECT, "Invalid API session"));
    XCHECK((pPayload != NULL), XAPI_CONTINUE);
    XCHECK((nPayload > 0), XAPI_CONTINUE);

    directgate_conn_t *pConn = (directgate_conn_t*)pApiSession->pSessionData;
    XCHECK((pConn != NULL), xthrowr(XAPI_DISCONNECT, "Invalid connection"));

    int nStatus = XAPI_CONTINUE;
    directgate_pkg_t pkg;

    /* Dropped, not fatal. Every message is its own WebSocket frame or data channel message,
       so a bad one leaves the stream in sync - while disconnecting would end the session of
       every client on this device over one message the relay's parser and ours disagree on. */
    if (!DirectGate_Package_Parse(&pkg, pPayload, nPayload))
    {
        xlogw("Dropped invalid protocol message from %s: id(%u), fd(%d), bytes(%zu)",
            xstrused(pTransport) ? pTransport : "transport",
            DirectGate_Conn_GetID(pConn, pApiSession),
            DirectGate_Conn_GetFD(pConn, pApiSession),
            nPayload);

        return XAPI_CONTINUE;
    }

    if (!xstrused(pkg.header.pType))
    {
        xlogw("%s message is missing type: id(%u), fd(%d)",
            xstrused(pTransport) ? pTransport : "Transport",
            DirectGate_Conn_GetID(pConn, pApiSession),
            DirectGate_Conn_GetFD(pConn, pApiSession));

        DirectGate_Package_Clear(&pkg);
        return XAPI_CONTINUE;
    }

    /* What comes over the relay link never reaches a detached session: see DirectGate_ReleaseDetached. Except the
       resume of that very session under the same id, which its proof decides on, see DirectGate_Session_HandleResume. */
    xbool_t bOwnResume = !xstrcmp(pTransport, "WebRTC") && DirectGate_IsOwnResume(&pkg);
    if (!xstrcmp(pTransport, "WebRTC") && pkg.header.nSessionId && !bOwnResume) DirectGate_ReleaseDetached(pConn, &pkg);

    if (xstrcmp(pTransport, "relay") && DirectGate_IsRelayLimit(&pkg))
    {
        /* Plain, on the relay link and for no session: the relay itself. Clients cannot send a status there
           the relay refuses it - and one sealed inside a session, or on a data channel, never gets here. */
        const directgate_pkg_status_t *pStatus = (const directgate_pkg_status_t*)pkg.pPackage;
        DirectGate_SessionMgr_SetRelayLimit(&pConn->mgr, pStatus->nRateBytes, pStatus->nBurstBytes);
    }
    else if (xstrcmp(pkg.header.pType, "encrypted"))
    {
        xlogt("Dispatching encrypted %s message: id(%u), fd(%d), sid(%u)",
            xstrused(pTransport) ? pTransport : "transport",
            DirectGate_Conn_GetID(pConn, pApiSession),
            DirectGate_Conn_GetFD(pConn, pApiSession),
            pkg.header.nSessionId);

        nStatus = DirectGate_HandleEncryptedMsg(pApiSession, &pkg, pTransport);
    }
    else if (bOwnResume)
    {
        /* Straight to the resume itself: the session it names is detached, so neither the gates of an authenticated
           session nor those of a detached one apply to it, and the proof is the only thing that decides */
        nStatus = DirectGate_HandleAuth(pApiSession, &pkg);
    }
    else if (xstrcmp(pTransport, "WebRTC") || DirectGate_RequiresEncryption(pConn, &pkg))
    {
        /* Only the relay speaks in the clear, and only on its own link. A data channel is one client's, and all of its
           messages are sealed: taken in the clear, a status would have it end another client's session, and an auth
           would have it sign in past the relay's checks. The id a plaintext message names is whatever it says. */
        xlogw("Protocol violation, expected encrypted %s message: id(%u), fd(%d), type(%s), sid(%u)",
            xstrused(pTransport) ? pTransport : "transport",
            DirectGate_Conn_GetID(pConn, pApiSession),
            DirectGate_Conn_GetFD(pConn, pApiSession),
            pkg.header.pType, pkg.header.nSessionId);

        nStatus = XAPI_CONTINUE;
    }
    else
    {
        xlogt("Dispatching unencrypted %s message: id(%u), fd(%d), sid(%u)",
            xstrused(pTransport) ? pTransport : "transport",
            DirectGate_Conn_GetID(pConn, pApiSession),
            DirectGate_Conn_GetFD(pConn, pApiSession),
            pkg.header.nSessionId);

        nStatus = DirectGate_DispatchMessage(pApiSession, &pkg);
    }

    DirectGate_Package_Clear(&pkg);
    return nStatus;
}

#ifdef DIRECTGATE_TESTING
int DirectGate_TestHandleTransportMessage(xapi_session_t *pApiSession,
                                          const uint8_t *pPayload,
                                          size_t nPayload)
{
    return DirectGate_HandleTransportMessage(pApiSession, pPayload, nPayload, "test");
}

int DirectGate_TestHandleRelayMessage(xapi_session_t *pApiSession, const uint8_t *pPayload, size_t nPayload)
{
    return DirectGate_HandleTransportMessage(pApiSession, pPayload, nPayload, "relay");
}
#endif

int DirectGate_HandleFrame(xapi_ctx_t *pCtx, xapi_session_t *pApiSession)
{
    XCHECK((pApiSession != NULL), xthrowr(XAPI_DISCONNECT, "Invalid session pointer"));
    if (pApiSession->eRole == XAPI_CUSTOM) return DirectGate_HandleCustomRead(pApiSession);

    directgate_conn_t *pConn = (directgate_conn_t*)pApiSession->pSessionData;
    xws_frame_t *pFrame = (xws_frame_t*)pApiSession->pPacket;
    (void)pCtx;

    XCHECK((pConn != NULL), xthrowr(XAPI_DISCONNECT, "Invalid connection"));
    XCHECK((pFrame != NULL), xthrowr(XAPI_DISCONNECT, "Invalid frame"));

    pConn->nLastRelayRecvMs = XTime_GetMonoMs();
    pConn->nRelayProbeDeadlineMs = 0;

    xlogt("Received WS frame: id(%u), fd(%d), type(%s), fin(%s), hdr(%zu), pl(%zu), bytes(%zu)",
        DirectGate_Conn_GetID(pConn, pApiSession), DirectGate_Conn_GetFD(pConn, pApiSession),
        XWS_FrameTypeStr(pFrame->eType), pFrame->bFin ? "true" : "false",
        pFrame->nHeaderSize, pFrame->nPayloadLength, pFrame->buffer.nUsed);

    if (pFrame->eType == XWS_PING) return DirectGate_WebSock_SendPong(pApiSession, pFrame);
    if (pFrame->eType == XWS_CLOSE) return XAPI_DISCONNECT;

    const uint8_t* pPayload = XWebFrame_GetPayload(pFrame);
    size_t nPayload = pFrame->nPayloadLength;

    if (pPayload == NULL || !nPayload) return XAPI_CONTINUE;
    if (pFrame->eType != XWS_BINARY) return XAPI_CONTINUE;

    return DirectGate_HandleTransportMessage(pApiSession, pPayload, nPayload, "relay");
}

int DirectGate_SendFrame(xapi_ctx_t *pCtx, xapi_session_t *pApiSession)
{
    XCHECK((pApiSession != NULL), XAPI_DISCONNECT);
    XCHECK((pCtx != NULL), XAPI_DISCONNECT);

    if (pApiSession->eRole == XAPI_CUSTOM)
        return DirectGate_HandleCustomWrite(pApiSession);

    return XAPI_NO_ACTION;
}

static int DirectGate_HandleInterrupt(xapi_ctx_t *pCtx, xapi_session_t *pApiSession)
{
    (void)pApiSession;
    if (g_bFinish) return XAPI_DISCONNECT;
    XCHECK((pCtx != NULL), XAPI_DISCONNECT);
    return XAPI_CONTINUE;
}

static int DirectGate_HandleTick(xapi_ctx_t *pCtx, xapi_session_t *pApiSession)
{
    (void)pApiSession;
    if (g_bFinish) return XAPI_DISCONNECT;
    XCHECK((pCtx != NULL), XAPI_DISCONNECT);

    directgate_conn_t *pConn = (directgate_conn_t*)pCtx->pApi->pUserCtx;
    if (pConn != NULL) DirectGate_PumpOutboundTransfers(pConn);
    if (pConn != NULL) DirectGate_CheckCommands(pConn);

    return XAPI_CONTINUE;
}

static int DirectGate_HandleComplete(xapi_ctx_t *pCtx, xapi_session_t *pApiSession)
{
    XCHECK((pCtx != NULL), XAPI_DISCONNECT);
    XCHECK((pApiSession != NULL), XAPI_DISCONNECT);

    directgate_conn_t *pConn = (directgate_conn_t*)pApiSession->pSessionData;
    XCHECK_NL((pConn != NULL), XAPI_CONTINUE);

    xlogt("WebSocket TX complete: id(%u), fd(%d)",
        DirectGate_Conn_GetID(pConn, pApiSession),
        DirectGate_Conn_GetFD(pConn, pApiSession));

    return XAPI_CONTINUE;
}

int DirectGate_ServiceCallback(xapi_ctx_t *pCtx, xapi_session_t *pApiSession)
{
    switch (pCtx->eCbType)
    {
        case XAPI_CB_HANDSHAKE_REQUEST:
            return DirectGate_HandshakeRequest(pCtx, pApiSession);
        case XAPI_CB_HANDSHAKE_RESPONSE:
            return DirectGate_HandshakeResponse(pCtx, pApiSession);
        case XAPI_CB_REGISTERED:
            return DirectGate_HandleRegistered(pApiSession);
        case XAPI_CB_CONNECTED:
            return DirectGate_InitConnection(pCtx, pApiSession);
        case XAPI_CB_CLOSED:
            return DirectGate_DestroyConnection(pCtx, pApiSession);
        case XAPI_CB_READ:
            return DirectGate_HandleFrame(pCtx, pApiSession);
        case XAPI_CB_WRITE:
            return DirectGate_SendFrame(pCtx, pApiSession);
        case XAPI_CB_ERROR:
            return DirectGate_LogError(pCtx, pApiSession);
        case XAPI_CB_STATUS:
            return DirectGate_LogStatus(pCtx, pApiSession);
        case XAPI_CB_INTERRUPT:
            return DirectGate_HandleInterrupt(pCtx, pApiSession);
        case XAPI_CB_TICK:
            return DirectGate_HandleTick(pCtx, pApiSession);
        case XAPI_CB_COMPLETE:
            return DirectGate_HandleComplete(pCtx, pApiSession);
        default:
            break;
    }

    return XAPI_CONTINUE;
}

static void DirectGate_InitialConnect(xapi_t *pApi, xapi_endpoint_t *pEndpt, directgate_conn_t *pSessData)
{
    while (!g_bFinish)
    {
        /* A relay re-probe goes out on the refresh worker. Nothing else runs yet, but its answer is what the next
           attempt connects to, so it is waited for and taken here, as the loop would take it. */
        if (pSessData->pRefreshJob != NULL)
        {
            if (DirectGate_Enroll_RefreshDone(pSessData->pRefreshJob)) DirectGate_CollectTokenRefresh(pSessData);
            else xusleep(DIRECTGATE_WORKER_WAIT_MS * DIRECTGATE_SLEEP_USEC_PER_MS);
            continue;
        }

        uint32_t nWaitMs = DirectGate_ReconnectWaitMs(pSessData->nNextReconnectMs);
        if (nWaitMs > 0)
        {
            xusleep(nWaitMs * DIRECTGATE_SLEEP_USEC_PER_MS);
            continue;
        }

        if (!DirectGate_PreConnectRefresh(pSessData))
        {
            if (pSessData->bReconnectSuppressed) return;
            DirectGate_ScheduleReconnect(pSessData, "pre-connect refresh failed");
            continue;
        }

        /* Retried like any failed connect rather than given up on: after a few attempts the
           re-probe asks the API again, which is what hands out a usable relay. Returning here
           left the agent running with nothing scheduled, offline until somebody restarted it. */
        if (!DirectGate_PrepareEndpoint(pSessData, pEndpt))
        {
            xloge("Relay endpoint is incomplete, missing target, key, or token: id(%u), fd(%d)",
                DirectGate_Conn_GetID(pSessData, NULL), DirectGate_Conn_GetFD(pSessData, NULL));

            DirectGate_ScheduleReconnect(pSessData, "relay endpoint unusable");
            continue;
        }

        if (XAPI_AddEndpoint(pApi, pEndpt) >= 0) break;
        DirectGate_ScheduleReconnect(pSessData, "initial connect failed");
    }
}

static int DirectGate_SendVerifyUpdate(directgate_conn_t *pConn)
{
    XCHECK((pConn != NULL), XSTDERR);
    XCHECK((pConn->pWsSession != NULL), XSTDERR);
    XCHECK((pConn->pCfg != NULL), XSTDERR);

    const directgate_enroll_t *pEnroll = &pConn->pCfg->enroll;
    XCHECK((xstrused(pEnroll->sAccessToken)), XSTDERR);

    /* Generate a random requestId for correlation */
    char sRequestId[17];
    uint64_t nRand = XTime_GetMs() ^ (uint64_t)getpid();
    snprintf(sRequestId, sizeof(sRequestId), "%016" PRIx64, nRand);

    xjson_obj_t *pHeader = DirectGate_Proto_BuildVerify("update",
        pEnroll->sAccessToken, sRequestId, 0, NULL, NULL);
    XCHECK((pHeader != NULL), XSTDERR);

    xbyte_buffer_t msg;
    XByteBuffer_Init(&msg, XSTDNON, XFALSE);

    int nStatus = DirectGate_Proto_Build(&msg, pHeader, NULL, 0, XFALSE) ?
                  DirectGate_WebSock_SendBuff(pConn->pWsSession, &msg) : XSTDERR;

    XJSON_FreeObject(pHeader);
    XByteBuffer_Clear(&msg);

    return nStatus;
}

/* Where an in-session refresh ends, whether its request ran on the worker or never left. */
static xbool_t DirectGate_EndTokenRefresh(directgate_conn_t *pConn, directgate_enroll_status_t eStatus, const char *pReason)
{
    if (eStatus != DIRECTGATE_ENROLL_REFRESH_OK)
    {
        uint32_t nShift = pConn->nTokenRefreshFailures < 3U ? pConn->nTokenRefreshFailures : 3U;
        uint32_t nDelayMs = DIRECTGATE_TOKEN_REFRESH_RETRY_MS << nShift;
        if (nDelayMs > DIRECTGATE_TOKEN_REFRESH_RETRY_MAX_MS) nDelayMs = DIRECTGATE_TOKEN_REFRESH_RETRY_MAX_MS;

        if (pConn->nTokenRefreshFailures < UINT32_MAX) pConn->nTokenRefreshFailures++;
        pConn->nNextTokenRefreshMs = XTime_GetMonoMs() + nDelayMs;

        xlogw("Token refresh failed: id(%u), fd(%d), status(%d), reason(%s), retryMs(%u)",
            DirectGate_Conn_GetID(pConn, pConn->pWsSession),
            DirectGate_Conn_GetFD(pConn, pConn->pWsSession),
            eStatus, pReason, nDelayMs);

        return DirectGate_HandleRefreshStatus(pConn, eStatus, pReason, "active-session token refresh", XTRUE);
    }

    pConn->nTokenRefreshFailures = 0;
    pConn->nNextTokenRefreshMs = 0;

    /* A relay that went away while the request was out has nothing to update: the reconnect presents the new token. */
    if (pConn->pWsSession == NULL || !pConn->bRoleSent) return XTRUE;

    if (DirectGate_SendVerifyUpdate(pConn) < 0)
    {
        xloge("Failed to send verify update after token refresh: id(%u), fd(%d)",
            DirectGate_Conn_GetID(pConn, pConn->pWsSession),
            DirectGate_Conn_GetFD(pConn, pConn->pWsSession));

        return XFALSE;
    }

    xlogi("Sent verify update to relay: id(%u), fd(%d)",
        DirectGate_Conn_GetID(pConn, pConn->pWsSession),
        DirectGate_Conn_GetFD(pConn, pConn->pWsSession));

    return XTRUE;
}

/* Takes the answer of the refresh in flight once it is in. It is applied whatever became of the relay meanwhile: it
   can carry a rotated refresh token, and losing that one makes the next refresh read as reuse. Then it ends the way
   the refresh it belongs to ends, which may start another, so the job is let go of first. */
static xbool_t DirectGate_CollectTokenRefresh(directgate_conn_t *pConn)
{
    if (!DirectGate_Enroll_RefreshDone(pConn->pRefreshJob)) return XTRUE;

    directgate_enroll_job_t *pJob = pConn->pRefreshJob;
    directgate_refresh_kind_t eKind = pConn->eRefreshKind;

    pConn->pRefreshJob = NULL;
    pConn->eRefreshKind = DIRECTGATE_REFRESH_SESSION;

    char sReason[XSTR_TINY];
    directgate_enroll_status_t eStatus;

    eStatus = DirectGate_Enroll_FinishRefresh(pConn->pCfg, pJob, sReason, sizeof(sReason));
    if (eKind == DIRECTGATE_REFRESH_CONNECT) return DirectGate_EndConnectRefresh(pConn, eStatus, sReason);
    if (eKind == DIRECTGATE_REFRESH_REPROBE) return DirectGate_EndRelayReprobe(pConn, eStatus, sReason);
    return DirectGate_EndTokenRefresh(pConn, eStatus, sReason);
}

static xbool_t DirectGate_CheckTokenRefresh(directgate_conn_t *pConn)
{
    XCHECK((pConn != NULL), XFALSE);
    XCHECK((pConn->pCfg != NULL), XFALSE);

    if (pConn->pRefreshJob != NULL)
        return DirectGate_CollectTokenRefresh(pConn);

    XCHECK_NL((pConn->pWsSession != NULL), XFALSE);
    XCHECK_NL((pConn->bRoleSent), XFALSE);

    directgate_cfg_t *pCfg = pConn->pCfg;
    XCHECK_NL((pCfg->enroll.bEnrolled), XFALSE);

    if (!DirectGate_Enroll_NeedsRefresh(pCfg))
    {
        pConn->nTokenRefreshFailures = 0;
        pConn->nNextTokenRefreshMs = 0;
        return XTRUE;
    }

    uint64_t nNowMs = XTime_GetMonoMs();
    if (nNowMs < pConn->nNextTokenRefreshMs) return XTRUE;

    xlogi("Refreshing access token for active relay session: id(%u), fd(%d), relay(%s)",
        DirectGate_Conn_GetID(pConn, pConn->pWsSession),
        DirectGate_Conn_GetFD(pConn, pConn->pWsSession),
        xstrused(pCfg->sRelayUrl) ? pCfg->sRelayUrl : DIRECTGATE_NO_ANSWER);

    char sReason[XSTR_TINY];
    directgate_enroll_status_t eStatus;

    /* The request goes out on a worker and a later pass takes the answer. */
    pConn->pRefreshJob = DirectGate_Enroll_StartRefresh(pCfg, &eStatus, sReason, sizeof(sReason));
    pConn->eRefreshKind = DIRECTGATE_REFRESH_SESSION;
    if (pConn->pRefreshJob != NULL) return XTRUE;

    return DirectGate_EndTokenRefresh(pConn, eStatus, sReason);
}

/* A refresh still out when the agent stops gets a bounded wait for its answer, which can carry a rotated refresh
   token the next start needs. */
static void DirectGate_SettleTokenRefresh(directgate_conn_t *pConn, uint32_t nWaitMs)
{
    XCHECK_VOID_NL((pConn != NULL && pConn->pRefreshJob != NULL));
    directgate_enroll_job_t *pJob = pConn->pRefreshJob;
    pConn->pRefreshJob = NULL;
    pConn->eRefreshKind = DIRECTGATE_REFRESH_SESSION;
    pConn->pConnectRefreshStage = NULL;

    char sReason[XSTR_TINY];
    directgate_enroll_status_t eStatus;

    eStatus = DirectGate_Enroll_AwaitRefresh(pConn->pCfg, pJob, nWaitMs, sReason, sizeof(sReason));
    DirectGate_HandleRefreshStatus(pConn, eStatus, sReason, "shutdown token refresh", XFALSE);
}

/* Writes refreshed tokens out, on a worker, one save at a time. The flag goes down as the save takes its
   copy of the configuration, so tokens refreshed while it runs raise it again and are written after it. */
static void DirectGate_CheckPendingSave(directgate_conn_t *pConn)
{
    XCHECK_VOID_NL((pConn != NULL && pConn->pCfg != NULL));
    if (pConn->pSaveJob != NULL && !DirectGate_SaveConfigDone(pConn->pSaveJob)) return;
    DirectGate_SettleSave(pConn);

    XCHECK_VOID_NL((pConn->pCfg->bSavePending));
    if (XTime_GetMonoMs() < pConn->nNextSaveRetryMs) return;

    pConn->pCfg->bSavePending = XFALSE;
    pConn->pSaveJob = DirectGate_StartSaveConfig(pConn->pCfg);
    if (pConn->pSaveJob == NULL) DirectGate_EndSave(pConn, DirectGate_SaveConfig(pConn->pCfg));
}

/* The last chance of what is not on the disk yet when the agent stops, a retry that is not due included */
static void DirectGate_FlushPendingSave(directgate_conn_t *pConn)
{
    XCHECK_VOID_NL((pConn != NULL && pConn->pCfg != NULL));
    DirectGate_SettleSave(pConn);

    XCHECK_VOID_NL((pConn->pCfg->bSavePending));
    if (DirectGate_SaveConfigNow(pConn)) return;

    xloge("Failed to persist refreshed tokens before stopping: cfg(%s), errno(%d)", pConn->pCfg->sCfgPath, errno);
}

/*
 * The liveness clocks measure silence: no frame from the relay, no pong from a peer. While the loop is blocked -
 * a slow disk, a call that hangs - it reads nothing, so whatever the relay and the peers sent meanwhile waits unread
 * in their sockets, and the checks that ran right after a block used to take that wait for silence and close links
 * that were alive. A pong cannot even be on its way then, since the pings it answers are not sent while the loop is
 * blocked. So the time the loop could not listen is taken off every clock: a link is declared dead only after it
 * stayed silent for as long while the loop was listening.
 *
 * Deadlines that bound something rather than measure silence - authentication, temporary shares, managed key
 * leases - are left as they are.
 */
static void DirectGate_CheckLoopStall(directgate_conn_t *pConn, uint32_t nWaitMs)
{
    XCHECK_VOID((pConn != NULL));
    uint64_t nNowMs = XTime_GetMonoMs();
    uint64_t nLastMs = pConn->nLoopPassMs;
    pConn->nLoopPassMs = nNowMs;

    XCHECK_VOID_NL((nLastMs > 0 && nNowMs > nLastMs));
    uint64_t nGapMs = nNowMs - nLastMs;
    XCHECK_VOID_NL((nGapMs >= (uint64_t)nWaitMs + DIRECTGATE_LOOP_STALL_MS));

    /* Up to nWaitMs of the gap went to waiting for input, which is listening */
    uint64_t nBlockedMs = nGapMs - nWaitMs;

    if (pConn->pWsSession != NULL && pConn->bRoleSent)
    {
        xlogw("Event loop was blocked, not counting it as relay or peer silence: id(%u), fd(%d), blockedMs(%" PRIu64 ")",
            DirectGate_Conn_GetID(pConn, pConn->pWsSession), DirectGate_Conn_GetFD(pConn, pConn->pWsSession), nBlockedMs);
    }

    if (pConn->nLastRelayRecvMs > 0) pConn->nLastRelayRecvMs = XSTD_MIN(nNowMs, pConn->nLastRelayRecvMs + nBlockedMs);
    if (pConn->nRelayProbeDeadlineMs > 0) pConn->nRelayProbeDeadlineMs += nBlockedMs; /* An answer during the block is still unread */

    for (int i = 0; i < DIRECTGATE_MAX_SESSIONS; i++)
    {
        directgate_session_t *pSession = pConn->mgr.pSessions[i];
        if (pSession == NULL || !pSession->nLastKAPongMs) continue;
        pSession->nLastKAPongMs = XSTD_MIN(nNowMs, pSession->nLastKAPongMs + nBlockedMs);
    }
}

/* One probe per silent stretch: none goes out while an earlier one is unanswered. A probe with nothing queued
   ahead of it, here or in the kernel, is owed an answer within DIRECTGATE_RELAY_KA_ANSWER_MS. One that has to
   wait behind data is held to the idle timeout alone, since a slow link that is still draining is not a dead one. */
static void DirectGate_ProbeRelay(directgate_conn_t *pConn, uint64_t nNowMs, const char *pReason)
{
    xapi_session_t *pRelay = pConn->pWsSession;
    XCHECK_VOID_NL((pRelay != NULL && pConn->nLastRelayRecvMs > 0));
    XCHECK_VOID_NL((pConn->nLastRelayProbeMs < pConn->nLastRelayRecvMs));

    xbool_t bQueueEmpty = (pRelay->txBuffer.nUsed == 0 && XSock_PendingBytes(&pRelay->sock) == 0) ? XTRUE : XFALSE;
    pConn->nLastRelayProbeMs = nNowMs;
    pConn->nRelayProbeDeadlineMs = bQueueEmpty ? nNowMs + DIRECTGATE_RELAY_KA_ANSWER_MS : 0;

    xlogd("Probing relay link: id(%u), fd(%d), reason(%s), idleMs(%" PRIu64 "), answerDue(%s)",
        DirectGate_Conn_GetID(pConn, pRelay), DirectGate_Conn_GetFD(pConn, pRelay), pReason,
        nNowMs - pConn->nLastRelayRecvMs, bQueueEmpty ? "yes" : "no");

    /* Before the upgrade a frame has nothing to answer it, and one queued ahead of the upgrade request of a link still
       connecting would go out first and break it. The deadline stands all the same: an upgrade that does not come
       in time is the link given up on, as when the ping went out behind it. */
    if (pRelay->bHandshakeDone) DirectGate_SendPing(pRelay);
}

/* A data channel that went down is the strongest sign that the network under this host changed, and the relay
   link may have gone with it, unnoticed for up to a minute while nothing was sent on it. Probe it at once. */
static void DirectGate_CheckWebRTCDrops(directgate_conn_t *pConn)
{
    XCHECK_VOID((pConn != NULL));
    xbool_t bDropped = XFALSE;

    for (int i = 0; i < DIRECTGATE_MAX_SESSIONS; i++)
    {
        directgate_session_t *pSession = pConn->mgr.pSessions[i];
        if (pSession == NULL) continue;

        xbool_t bUp = DirectGate_WebRTC_IsConnected(&pSession->webrtc);
        if (pSession->bWebRTCWasUp && !bUp) bDropped = XTRUE;
        pSession->bWebRTCWasUp = bUp;
    }

    if (bDropped) DirectGate_ProbeRelay(pConn, XTime_GetMonoMs(), "webrtc-dropped");
}

/* Ends what may no longer live detached: a session whose data channel went down, one past
   its time, and all of them once the enrollment has ended - a revoked device keeps nothing. */
static void DirectGate_CheckDetachedSessions(directgate_conn_t *pConn)
{
    XCHECK_VOID((pConn != NULL));
    uint64_t nNowMs = XTime_GetMonoMs();

    for (int i = 0; i < DIRECTGATE_MAX_SESSIONS; i++)
    {
        directgate_session_t *pSession = pConn->mgr.pSessions[i];
        if (pSession == NULL || !pSession->bDetached) continue;

        const char *pReason = NULL;
        if (pConn->bReconnectSuppressed) pReason = "enrollment ended";
        else if (!DirectGate_WebRTC_IsConnected(&pSession->webrtc)) pReason = "data channel closed while detached";
        else if (nNowMs - pSession->nDetachedMs >= DIRECTGATE_SESSION_DETACHED_MAX_MS) pReason = "detached too long";

        if (pReason != NULL) DirectGate_Session_Close(pSession, pReason);
    }
}

static void DirectGate_CheckRelayKeepalive(directgate_conn_t *pConn)
{
    XCHECK_VOID((pConn != NULL));
    DirectGate_CheckWebRTCDrops(pConn);

    XCHECK_VOID_NL((pConn->pWsSession != NULL));
    XCHECK_VOID_NL((pConn->nLastRelayRecvMs > 0));

    uint64_t nNowMs = XTime_GetMonoMs();
    uint64_t nSinceRecv = nNowMs - pConn->nLastRelayRecvMs;
    xbool_t bAnswerLate = (pConn->nRelayProbeDeadlineMs > 0 && nNowMs >= pConn->nRelayProbeDeadlineMs &&
                           pConn->nLastRelayProbeMs >= pConn->nLastRelayRecvMs) ? XTRUE : XFALSE;

    if (nSinceRecv < DIRECTGATE_RELAY_KA_TIMEOUT_MS && !bAnswerLate)
    {
        if (nSinceRecv >= DIRECTGATE_RELAY_KA_PROBE_MS)
            DirectGate_ProbeRelay(pConn, nNowMs, "idle");

        return;
    }

    if (bAnswerLate)
    {
        xlogw("Relay probe went unanswered for %" PRIu64 "ms: id(%u), fd(%d)", nNowMs - pConn->nLastRelayProbeMs,
            DirectGate_Conn_GetID(pConn, pConn->pWsSession), DirectGate_Conn_GetFD(pConn, pConn->pWsSession));
    }
    else
    {
        xlogw("Relay keepalive timeout, no data received for %" PRIu64 "ms: id(%u), fd(%d)", nSinceRecv,
            DirectGate_Conn_GetID(pConn, pConn->pWsSession), DirectGate_Conn_GetFD(pConn, pConn->pWsSession));
    }

    /* We have a stale connection here */
    XAPI_Disconnect(pConn->pWsSession);
}

static void DirectGate_CheckAuthTimeouts(directgate_conn_t *pConn)
{
    XCHECK_VOID((pConn != NULL));
    uint64_t nNowMs = XTime_GetMonoMs();

    DirectGate_KeyManager_Sync(&pConn->keyMgr, pConn->pCfg, nNowMs);
    DirectGate_SessionMgr_ExpireUnauthenticated(&pConn->mgr, nNowMs);
    DirectGate_TemporaryDesktopShares_Cleanup(pConn, nNowMs);
    DirectGate_CheckDetachedSessions(pConn);

    for (int i = 0; i < DIRECTGATE_MAX_SESSIONS; i++)
    {
        directgate_session_t *pSession = pConn->mgr.pSessions[i];
        if (pSession != NULL && pSession->bDesktopShare &&
            pSession->nDesktopShareExpiresMs > 0 &&
            nNowMs >= pSession->nDesktopShareExpiresMs)
        {
            DirectGate_Session_Close(pSession, "temporary desktop share expired");
            continue;
        }

        /* Also covers sessions that moved to direct WebRTC: the lease is enforced here, not by the relay. */
        if (pSession != NULL && pSession->bManagedKeySession &&
            !DirectGate_KeyManager_Recheck(&pConn->keyMgr, pSession->managedClientPub, &pSession->nManagedKeyGen, nNowMs))
            DirectGate_Session_Close(pSession, "managed key lease ended");
    }
}

static void DirectGate_ServiceWebRTC(directgate_conn_t *pConn)
{
    XCHECK_VOID((pConn != NULL));
    uint64_t nNowMs = XTime_GetMonoMs();
    int i;

    for (i = 0; i < DIRECTGATE_MAX_SESSIONS; i++)
    {
        directgate_session_t *pSession = pConn->mgr.pSessions[i];
        if (pSession != NULL && pSession->bAuthenticated)
            DirectGate_WebRTC_Service(&pSession->webrtc, nNowMs);
    }
}

static void DirectGate_CheckWebRTCKeepalive(directgate_conn_t *pConn)
{
    XCHECK_VOID((pConn != NULL));
    XCHECK_VOID((pConn->pCfg != NULL));
    XCHECK_VOID_NL((pConn->pCfg->nKAInterval > 0));

    uint64_t nNowMs = XTime_GetMonoMs();
    uint16_t nInterval = pConn->pCfg->nKAInterval;
    uint64_t nIntervalMs = (uint64_t)nInterval * 1000ULL;
    uint64_t nTimeoutMs = nIntervalMs * 3ULL;
    int i;

    for (i = 0; i < DIRECTGATE_MAX_SESSIONS; i++)
    {
        directgate_session_t *pSession = pConn->mgr.pSessions[i];
        if (pSession == NULL || !pSession->bAuthenticated) continue;

        if (!DirectGate_WebRTC_IsConnected(&pSession->webrtc))
        {
            /* Keepalive rides the data channel, so it cannot run while that
               channel is down, and the session stays perfectly healthy over
               the relay meanwhile. Clear the schedule instead of freezing it.
               A pong timestamp left behind from the previous channel makes
               the first check after a renegotiation see an age of however
               long the gap lasted and expire a session that just came back. */
            pSession->nLastKAPingMs = 0;
            pSession->nLastKAPongMs = 0;
            continue;
        }

        if (pSession->nLastKAPingMs == 0)
        {
            /* Stagger first ping per session with deterministic jitter to avoid burst */
            uint64_t nJitterMax = (nIntervalMs >= 2) ? (nIntervalMs / 2ULL) : 1ULL;
            uint32_t nJitter = (uint32_t)((pSession->nSessionId * 2654435761u) % (uint32_t)nJitterMax);

            pSession->nLastKAPingMs = nNowMs + (uint64_t)nJitter;
            pSession->nLastKAPongMs = nNowMs;
            continue;
        }

        /* Saturating: the first ping stamp is placed in the future by the jitter above, and an
           unsigned wrap there read as a stalled loop, resynced to now and threw the stagger away. */
        uint64_t nSincePing = nNowMs > pSession->nLastKAPingMs ? nNowMs - pSession->nLastKAPingMs : 0;
        uint64_t nSincePong = nNowMs > pSession->nLastKAPongMs ? nNowMs - pSession->nLastKAPongMs : 0;

        /* If event loop was stalled, resync ping schedule */
        if (nSincePing > nTimeoutMs * 2ULL)
        {
            pSession->nLastKAPingMs = nNowMs;
            nSincePing = 0;
        }

        /* Pong timeout: no pong within interval*3 */
        if (pSession->nLastKAPongMs > 0 && nSincePong >= nTimeoutMs)
        {
            xlogn("Keepalive pong timeout, closing session: sid(%u), wsfd(%d), timeoutMs(%" PRIu64 ")",
                pSession->nSessionId, DirectGate_Session_GetWsFd(pSession), nTimeoutMs);

            DirectGate_Session_Close(pSession, "keepalive timeout");
            continue;
        }

        if (nSincePing < nIntervalMs) continue;
        xlogd("Sending keepalive ping: sid(%u), wsfd(%d)",
            pSession->nSessionId, DirectGate_Session_GetWsFd(pSession));

        DirectGate_Session_SendKeepalive(pSession, "ping", XSTDNON);
        pSession->nLastKAPingMs = nNowMs;
    }
}

/* Takes the relay host's address once its lookup is in. A host that did not resolve fails this attempt the way a connect
   that looked it up itself used to, and the next one looks again. */
static void DirectGate_CheckRelayResolve(directgate_conn_t *pConn)
{
    XCHECK_VOID_NL((pConn != NULL && pConn->pResolveJob != NULL));
    XCHECK_VOID_NL((DirectGate_Resolve_Done(pConn->pResolveJob)));

    directgate_resolve_job_t *pJob = pConn->pResolveJob;
    pConn->pResolveJob = NULL;

    xbool_t bResolved = pJob->bResolved;
    xstrncpy(pConn->sRelayHost, sizeof(pConn->sRelayHost), pJob->sHost);
    xstrncpy(pConn->sRelayIPAddr, sizeof(pConn->sRelayIPAddr), bResolved ? pJob->sAddr : "");
    DirectGate_Resolve_Release(pJob);

    if (bResolved)
    {
        xlogd("Relay host resolved: id(%u), host(%s), addr(%s)", DirectGate_Conn_GetID(pConn, NULL),
            pConn->sRelayHost, pConn->sRelayIPAddr);

        return;
    }

    xlogw("Relay host did not resolve: id(%u), host(%s)", DirectGate_Conn_GetID(pConn, NULL), pConn->sRelayHost);
    DirectGate_ScheduleReconnect(pConn, "relay host did not resolve");
}

/* Starts the lookup of the relay host for this attempt, unless its address is in hand already: a numeric host needs
   none, and a lookup made for this attempt answered for this host. XTRUE while one is out. */
static xbool_t DirectGate_StartRelayResolve(directgate_conn_t *pConn)
{
    const char *pHost = pConn->relayLink.sAddr;
    if (XSock_NetAddr(pHost) > 0) return XFALSE;
    if (xstrused(pConn->sRelayIPAddr) && xstrcmp(pConn->sRelayHost, pHost)) return XFALSE;

    pConn->sRelayIPAddr[0] = XSTR_NUL;
    pConn->pResolveJob = DirectGate_Resolve_Start(pHost);
    return pConn->pResolveJob != NULL ? XTRUE : XFALSE;
}

/*
 * The reconnect that is due, in steps that each leave the loop to the sessions it carries: the refresh it may need and
 * the relay host's address come from workers, and the connect itself returns before TCP and TLS are done where the
 * platform allows it (DIRECTGATE_RELAY_ASYNC_CONNECT). A step that has to wait returns, and the pass that takes its
 * answer comes back here. Not while a refresh is out: the reconnect would refresh as well, with the same refresh token.
 * The pass takes the answer as soon as it is in, and the reconnect then goes with the token it brought.
 */
static void DirectGate_CheckReconnect(xapi_t *pApi, xapi_endpoint_t *pEndpt, directgate_conn_t *pConn)
{
    XCHECK_VOID_NL((pConn->pWsSession == NULL && pConn->pRefreshJob == NULL && pConn->pResolveJob == NULL));
    XCHECK_VOID_NL((!pConn->bReconnectSuppressed && pConn->nNextReconnectMs > 0));
    XCHECK_VOID_NL((XTime_GetMonoMs() >= pConn->nNextReconnectMs));

    if (!pConn->bConnectRefreshed)
    {
        directgate_connect_step_t eStep = DirectGate_StartConnectRefresh(pConn);
        if (eStep == DIRECTGATE_CONNECT_PENDING) return;

        if (eStep == DIRECTGATE_CONNECT_FAILED)
        {
            if (!pConn->bReconnectSuppressed) DirectGate_ScheduleReconnect(pConn, "pre-connect refresh failed");
            return;
        }

        pConn->bConnectRefreshed = XTRUE;
    }

    if (!DirectGate_PrepareEndpoint(pConn, pEndpt))
    {
        xloge("Reconnect target is no longer valid: id(%u), fd(%d)",
            DirectGate_Conn_GetID(pConn, NULL), DirectGate_Conn_GetFD(pConn, NULL));

        DirectGate_ScheduleReconnect(pConn, "relay endpoint unusable");
        return;
    }

    if (DirectGate_StartRelayResolve(pConn)) return;
    pConn->bConnectRefreshed = XFALSE;

    if (xstrused(pConn->sRelayIPAddr) && xstrcmp(pConn->sRelayHost, pEndpt->pAddr)) pEndpt->pIPAddr = pConn->sRelayIPAddr;
    pEndpt->bAsync = DIRECTGATE_RELAY_ASYNC_CONNECT;

    xlogi("Reconnect attempt: id(%u), fd(%d), attempt(%u), target(%s:%u), tls(%s)",
        DirectGate_Conn_GetID(pConn, NULL), DirectGate_Conn_GetFD(pConn, NULL), pConn->nReconnectAttempt,
        xstrused(pEndpt->pAddr) ? pEndpt->pAddr : "?", (unsigned)pEndpt->nPort, pEndpt->bTLS ? "yes" : "no");

    XSTATUS nStatus = XAPI_Connect(pApi, pEndpt);
    pConn->sRelayIPAddr[0] = XSTR_NUL;
    if (nStatus < 0) DirectGate_ScheduleReconnect(pConn, "reconnect failed");
}

#ifdef DIRECTGATE_TESTING
void DirectGate_TestCheckWebRTCKeepalive(directgate_conn_t *pConn)
{
    DirectGate_CheckWebRTCKeepalive(pConn);
}

void DirectGate_TestServiceWebRTC(directgate_conn_t *pConn)
{
    DirectGate_ServiceWebRTC(pConn);
}

void DirectGate_TestCheckAuthTimeouts(directgate_conn_t *pConn)
{
    DirectGate_CheckAuthTimeouts(pConn);
}

void DirectGate_TestCheckRelayKeepalive(directgate_conn_t *pConn)
{
    DirectGate_CheckRelayKeepalive(pConn);
}

void DirectGate_TestCheckWebRTCDrops(directgate_conn_t *pConn)
{
    DirectGate_CheckWebRTCDrops(pConn);
}

void DirectGate_TestCheckDetachedSessions(directgate_conn_t *pConn)
{
    DirectGate_CheckDetachedSessions(pConn);
}

void DirectGate_TestHandleDataChannelMessage(directgate_session_t *pSession, const uint8_t *pData, size_t nLen)
{
    DirectGate_WebRTC_DataCb(pData, nLen, pSession);
}

void DirectGate_TestCheckLoopStall(directgate_conn_t *pConn, uint32_t nWaitMs)
{
    DirectGate_CheckLoopStall(pConn, nWaitMs);
}

xbool_t DirectGate_TestCheckTokenRefresh(directgate_conn_t *pConn)
{
    return DirectGate_CheckTokenRefresh(pConn);
}

/* The loop pass that takes the answer of the refresh in flight, made once that answer is in or nWaitMs ran out. */
xbool_t DirectGate_TestFinishTokenRefresh(directgate_conn_t *pConn, uint32_t nWaitMs)
{
    uint64_t nDeadlineMs = XTime_GetMonoMs() + nWaitMs;
    while (pConn->pRefreshJob != NULL && !DirectGate_Enroll_RefreshDone(pConn->pRefreshJob) &&
        XTime_GetMonoMs() < nDeadlineMs) xusleep(5U * DIRECTGATE_SLEEP_USEC_PER_MS);

    return DirectGate_CheckTokenRefresh(pConn);
}

void DirectGate_TestSettleTokenRefresh(directgate_conn_t *pConn, uint32_t nWaitMs)
{
    DirectGate_SettleTokenRefresh(pConn, nWaitMs);
}

void DirectGate_TestCheckPendingSave(directgate_conn_t *pConn)
{
    DirectGate_CheckPendingSave(pConn);
}

void DirectGate_TestFlushPendingSave(directgate_conn_t *pConn)
{
    DirectGate_FlushPendingSave(pConn);
}

xbool_t DirectGate_TestSaveConfigNow(directgate_conn_t *pConn)
{
    return DirectGate_SaveConfigNow(pConn);
}

xbool_t DirectGate_TestPrepareEndpoint(directgate_conn_t *pConn)
{
    xapi_endpoint_t endpt;
    XAPI_InitEndpoint(&endpt);
    return DirectGate_PrepareEndpoint(pConn, &endpt);
}

void DirectGate_TestCheckReconnect(xapi_t *pApi, xapi_endpoint_t *pEndpt, directgate_conn_t *pConn)
{
    DirectGate_CheckReconnect(pApi, pEndpt, pConn);
}

/* The loop passes that take what the reconnect is waiting for: its refresh, or the relay host's address, once in or
   when nWaitMs ran out. XFALSE when nothing came in time. */
xbool_t DirectGate_TestCollectReconnect(directgate_conn_t *pConn, uint32_t nWaitMs)
{
    uint64_t nDeadlineMs = XTime_GetMonoMs() + nWaitMs;
    while (XTime_GetMonoMs() < nDeadlineMs)
    {
        xbool_t bRefreshIn = pConn->pRefreshJob != NULL && DirectGate_Enroll_RefreshDone(pConn->pRefreshJob);
        xbool_t bResolveIn = pConn->pResolveJob != NULL && DirectGate_Resolve_Done(pConn->pResolveJob);

        if (bRefreshIn || bResolveIn)
        {
            DirectGate_CheckTokenRefresh(pConn);
            DirectGate_CheckRelayResolve(pConn);
            return XTRUE;
        }

        if (pConn->pRefreshJob == NULL && pConn->pResolveJob == NULL) return XFALSE;
        xusleep(5U * DIRECTGATE_SLEEP_USEC_PER_MS);
    }

    return XFALSE;
}

void DirectGate_TestDropRelayResolve(directgate_conn_t *pConn)
{
    DirectGate_DropRelayResolve(pConn);
}

void DirectGate_TestInitialConnect(xapi_t *pApi, xapi_endpoint_t *pEndpt, directgate_conn_t *pConn)
{
    DirectGate_InitialConnect(pApi, pEndpt, pConn);
}

void DirectGate_TestPumpTransfers(directgate_conn_t *pConn)
{
    DirectGate_PumpOutboundTransfers(pConn);
}

uint32_t DirectGate_TestGetServiceWaitMs(const directgate_conn_t *pConn)
{
    return DirectGate_GetServiceWaitMs(pConn);
}
#endif

static void DirectGate_RunService(xapi_t *pApi, xapi_endpoint_t *pEndpt, directgate_conn_t *pSessData)
{
    while (!g_bFinish)
    {
        xevent_status_t status = XEVENTS_SUCCESS;
        uint32_t nWaitMs = DirectGate_GetServiceWaitMs(pSessData);

        if (pApi->bHaveEvents)
        {
            status = XAPI_Service(pApi, (int)nWaitMs);
            if (g_bFinish) break;

            if (status != XEVENTS_SUCCESS)
            {
                char sStatus[XSTR_MIN];
                DirectGate_DescribeEvents(&pApi->events, status, sStatus, sizeof(sStatus));

                xlogw("Event loop returned error: id(%u), fd(%d), status(%s), code(%d)",
                    DirectGate_Conn_GetID(pSessData, pSessData->pWsSession),
                    DirectGate_Conn_GetFD(pSessData, pSessData->pWsSession),
                    sStatus, (int)status);

                xusleep(DirectGate_GetServiceWaitMs(pSessData) * DIRECTGATE_SLEEP_USEC_PER_MS);
                status = XEVENTS_SUCCESS;
            }
        }
        else
        {
            xusleep(nWaitMs * DIRECTGATE_SLEEP_USEC_PER_MS);
        }

        /* First, before any check reads a liveness clock */
        DirectGate_CheckLoopStall(pSessData, nWaitMs);
        DirectGate_CheckTokenRefresh(pSessData);
        DirectGate_CheckRelayResolve(pSessData);
        DirectGate_CheckAuthTimeouts(pSessData);
        DirectGate_CheckRelayKeepalive(pSessData);
        DirectGate_CheckWebRTCKeepalive(pSessData);
        DirectGate_ServiceWebRTC(pSessData);
        DirectGate_CheckPendingSave(pSessData);
        DirectGate_Term_ReapPending();
        DirectGate_CheckReconnect(pApi, pEndpt, pSessData);
    }
}

#ifdef _WIN32
/* True only for a process whose token user is LocalSystem. */
static xbool_t DirectGate_IsLocalSystem(void)
{
    uint8_t sSystemSid[SECURITY_MAX_SID_SIZE];
    DWORD nSidLen = (DWORD)sizeof(sSystemSid);

    if (!CreateWellKnownSid(WinLocalSystemSid, NULL, sSystemSid, &nSidLen))
    {
        xloge("Failed to build the LocalSystem SID: error(%lu)", GetLastError());
        return XFALSE;
    }

    HANDLE hToken = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hToken))
    {
        xloge("Failed to open the process token: error(%lu)", GetLastError());
        return XFALSE;
    }

    uint8_t sUserBuf[XSTR_TINY];
    DWORD nLen = 0;
    xbool_t bIsSystem = XFALSE;

    if (GetTokenInformation(hToken, TokenUser, sUserBuf, (DWORD)sizeof(sUserBuf), &nLen))
        bIsSystem = EqualSid(((TOKEN_USER*)sUserBuf)->User.Sid, sSystemSid) ? XTRUE : XFALSE;
    else xloge("Failed to read the process token user: error(%lu)", GetLastError());

    CloseHandle(hToken);
    return bIsSystem;
}

static xbool_t DirectGate_DropPrivileges(const directgate_cfg_t *pCfg)
{
    XCHECK((pCfg != NULL), XFALSE);

    /*
        Pre-logon is the one sanctioned way for the agent not to be shell.user:
        the launcher started it as SYSTEM because nobody was logged on (see
        desktop.preLogon). The identity check below would refuse that, so it is
        replaced - not skipped - by the check that actually applies here.

        Being told "you are pre-logon" is not taken on trust. The flag arrives
        on a command line, and a command line is something any local user can
        write; without this, running the agent by hand with it would turn the
        identity check into an opt-out. Only a process that really is SYSTEM
        can have been started the way the launcher starts this one.
    */
    if (DirectGate_Session_IsPreLogon())
    {
        if (!DirectGate_IsLocalSystem())
        {
            xloge("Pre-logon mode was requested by a process that is not LocalSystem, "
                  "refusing to start: it is set by the launcher alone");

            return XFALSE;
        }

        /*
            Everything this agent persists - a refreshed enrollment token above
            all - would otherwise come back owned by SYSTEM, with shell.user
            shut out of their own agent.json. The device would then work
            perfectly right up until somebody logged on, which is the one
            moment it must not fail.
        */
        DirectGate_SetPrivateFileGrantee(pCfg->sShellUser);

        xlogn("Running as the pre-logon agent: nobody is logged on, so only desktop "
              "sessions will start until someone signs in: shell.user(%s)", pCfg->sShellUser);

        return XTRUE;
    }

    if (!xstrused(pCfg->sShellUser))
    {
        /* Same policy as POSIX: no silent identity fallback. The operator
           must state explicitly which account owns the sessions. */
        xloge("shell.user is not configured, refusing to start: set shell.user "
              "to the account that should own terminal and file-manager sessions");

        return XFALSE;
    }

    /*
        Windows has no setuid(): process identity is fixed by whoever
        started the agent (the service account). Mirroring the POSIX
        builds, identity is verified instead of silently adjusted - if
        the configured shell.user is not the account the agent already
        runs as, startup is refused so sessions can never run under an
        unexpected identity. Account names compare case-insensitively.
    */
    char sCurrentUser[XSTR_MID] = {0};
    DirectGate_GetUserName(sCurrentUser, sizeof(sCurrentUser));

    if (!xstrused(sCurrentUser))
    {
        xloge("Failed to resolve the agent account, refusing to start: error(%lu)", GetLastError());
        return XFALSE;
    }

    if (_stricmp(sCurrentUser, pCfg->sShellUser) != 0)
    {
        xloge("Configured shell.user does not match the agent account and user "
              "switching is not supported on Windows, refusing to start: "
              "shell.user(%s), agent(%s). Run the agent service as shell.user instead.",
            pCfg->sShellUser, sCurrentUser);

        return XFALSE;
    }

    xlogd("Agent already runs as the configured shell user: user(%s)", sCurrentUser);
    return XTRUE;
}
#else
static void DirectGate_ChownToUser(const char *pPath, uid_t nUid, gid_t nGid)
{
    if (!xstrused(pPath)) return;

    /* lchown(), never chown(). The config directory is handed to shell.user below,
       so that account can plant a symlink where one of these paths is expected.
       The chown() would follow it and retarget root's grant at whatever the link
       points to - /etc/shadow is the obvious choice, which turns a convenience
       into a privilege escalation. Chowning the link itself grants nothing. */
    if (lchown(pPath, nUid, nGid) != 0 && errno != ENOENT)
    {
        xlogw("Failed to hand path to shell user, runtime writes may fail: "
              "path(%s), uid(%u), errno(%d)", pPath, (unsigned)nUid, errno);
    }
}

static xbool_t DirectGate_DropPrivileges(const directgate_cfg_t *pCfg)
{
    XCHECK((pCfg != NULL), XFALSE);

    if (!xstrused(pCfg->sShellUser))
    {
        /* NOTE: We are not allowing silent fallback to root, however running
           sessions as root is allowed, but it must be an explicit choice to
           set shell.user="root". This mirrors how sshd does not forbid root
           login on its own (PermitRootLogin) and leaves that decision to the
           operator. */

        xloge("shell.user is not configured, refusing to start: set shell.user "
              "to the account that should own terminal and file-manager sessions");

        return XFALSE;
    }

    errno = 0;
    struct passwd *pUser = getpwnam(pCfg->sShellUser);
    if (pUser == NULL)
    {
        xloge("Configured shell user not found, refusing to start: user(%s), errno(%d)",
            pCfg->sShellUser, errno);

        return XFALSE;
    }

    if (pUser->pw_uid == getuid() && pUser->pw_gid == getgid())
    {
        xlogd("Already running as shell user, no privilege drop needed: user(%s)", pCfg->sShellUser);
        return XTRUE;
    }

    if (getuid() != 0)
    {
        /* Not privileged enough to change user. The PTY would hit the same
           wall, so continue as the current user rather than fail to start. */
        xlogw("Not running as root; cannot drop to shell user: user(%s), uid(%u)",
            pCfg->sShellUser, (unsigned)getuid());

        return XTRUE;
    }

    /* Hand the persisted config (and log dir) to the target user so runtime
       token refresh can still rewrite them after the drop. The config must
       live in a directory reachable by shell.user (e.g. /etc/directgate), not
       under another user's private home such as /root. */
    DirectGate_ChownToUser(pCfg->sCfgPath, pUser->pw_uid, pUser->pw_gid);

    char sCfgDir[XPATH_MAX];
    xstrncpy(sCfgDir, sizeof(sCfgDir), pCfg->sCfgPath);

    char *pSlash = strrchr(sCfgDir, '/');
    if (pSlash != NULL && pSlash != sCfgDir)
    {
        *pSlash = '\0';
        DirectGate_ChownToUser(sCfgDir, pUser->pw_uid, pUser->pw_gid);
    }

    /* The directory logging actually settled on, never the one the config
       asked for. When the config is one shell.user can rewrite, LogApply
       has already refused its path and redirected to the platform default,
       and it is that default, a compile-time constant, not something the
       unprivileged account chose - which gets handed over here. Chowning
       pCfg->log.sPath directly would put an attacker-chosen path back into
       a root chown(). */
    const char *pActiveLog = DirectGate_LogGetActivePath();

    if (pCfg->log.bToFile && xstrused(pActiveLog))
        DirectGate_ChownToUser(pActiveLog, pUser->pw_uid, pUser->pw_gid);

    /* Order matters: supplementary groups, then gid, then uid. */
    if (initgroups(pUser->pw_name, pUser->pw_gid) != 0)
    {
        xloge("Failed to initialize supplementary groups: user(%s), gid(%u), errno(%d)",
            pUser->pw_name, (unsigned)pUser->pw_gid, errno);

        return XFALSE;
    }

    if (setgid(pUser->pw_gid) != 0)
    {
        xloge("Failed to setgid to shell user: user(%s), gid(%u), errno(%d)",
            pUser->pw_name, (unsigned)pUser->pw_gid, errno);

        return XFALSE;
    }

    if (setuid(pUser->pw_uid) != 0)
    {
        xloge("Failed to setuid to shell user: user(%s), uid(%u), errno(%d)",
            pUser->pw_name, (unsigned)pUser->pw_uid, errno);

        return XFALSE;
    }

    /* Verify the drop took and that root cannot be regained. */
    if (getuid() != pUser->pw_uid || geteuid() != pUser->pw_uid ||
        getgid() != pUser->pw_gid || getegid() != pUser->pw_gid)
    {
        xloge("Privilege drop verification failed, refusing to start: user(%s)", pUser->pw_name);
        return XFALSE;
    }

    if (setuid(0) == 0)
    {
        xloge("Privilege drop incomplete; able to regain root, refusing to start: user(%s)", pUser->pw_name);
        return XFALSE;
    }

    xlogn("Dropped privileges to shell user: user(%s), uid(%u), gid(%u)",
        pUser->pw_name, (unsigned)pUser->pw_uid, (unsigned)pUser->pw_gid);

    return XTRUE;
}
#endif /* _WIN32 */

/*
 * Whether this process may take filesystem paths (today: the log directory
 * and log file name) out of agent.json.
 *
 * The agent has to be able to rewrite that file - it persists refreshed
 * enrolment tokens into it - so it is deliberately owned by shell.user. Any
 * process that outranks that account is therefore reading a file a
 * lower-privileged principal controls, and must not let it choose where
 * directories get created or files get opened.
 */
static xbool_t DirectGate_ConfigIsPrivilegedSafe(const directgate_cfg_t *pCfg)
{
    XCHECK_NL((pCfg != NULL), XFALSE);

#ifdef _WIN32
    /* agent.json lives under ProgramData with a DACL that grants its owner,
       and the agent that owns it runs as shell.user. A LocalSystem process -
       the launcher, the desktop helper, or the pre-logon agent - never treats
       it as its own. */
    return DirectGate_IsLocalSystem() ? XFALSE : XTRUE;
#else
    /* Not root: this process holds no more privilege than whoever can write
       the file, so there is nothing to escalate. */
    if (geteuid() != 0) return XTRUE;

    /* Root: the file and the directory holding it must both be root-owned and
       closed to group and other. Checking the immediate parent matters because
       DropPrivileges() hands that directory to shell.user, which is exactly
       what would let it swap the file for one of its own. */
    struct stat st;
    if (!xstrused(pCfg->sCfgPath)) return XFALSE;
    if (lstat(pCfg->sCfgPath, &st) != 0) return XFALSE;

    if (!S_ISREG(st.st_mode) || st.st_uid != 0 ||
        (st.st_mode & (S_IWGRP | S_IWOTH))) return XFALSE;

    char sDir[XPATH_MAX];
    xstrncpy(sDir, sizeof(sDir), pCfg->sCfgPath);

    char *pSlash = strrchr(sDir, '/');

    /* A bare name means the working directory, which is no more trustworthy
       than any other parent - check it rather than waving it through. */
    if (pSlash == NULL) xstrncpy(sDir, sizeof(sDir), ".");
    else if (pSlash == sDir) sDir[1] = '\0';
    else *pSlash = '\0';

    if (lstat(sDir, &st) != 0) return XFALSE;

    return (S_ISDIR(st.st_mode) && st.st_uid == 0 &&
            !(st.st_mode & (S_IWGRP | S_IWOTH))) ? XTRUE : XFALSE;
#endif
}

#ifndef DIRECTGATE_TESTING
static void DirectGate_ReapPending_Term()
{
    /* Shells hung up by the teardown above get their grace, and the SIGKILL after it, before the agent goes. */
    for (int nWait = 0; nWait < 20 && DirectGate_Term_ReapPending() > 0; nWait++) xusleep(50000);
}

int DirectGate_RunAgent(int argc, char* argv[])
{
    xlog_defaults();
    xlog_coloring(XFALSE);
    xlog_timing(XLOG_DATE);
    xlog_indent(XTRUE);

#ifdef _WIN32
    /* Escape Game Mode / EcoQoS background throttling so the desktop capture,
     * encode and input path keep full performance while a game is foreground. */
    DirectGate_WinLauncher_BoostPriority();

    /* No SIGPIPE on Windows; socket errors surface through WSA codes */
    int nSignals[2] = { SIGTERM, SIGINT };
    XSig_Register(nSignals, 2, DirectGate_SignalCallback);
#else
    int nSignals[3] = { SIGTERM, SIGINT, SIGPIPE };
    XSig_Register(nSignals, 3, DirectGate_SignalCallback);
#endif

    directgate_cfg_t args;
    if (!DirectGate_ParseArgs(&args, argc, argv))
    {
        XLog_Destroy();
        return args.bHelp ? XSTDNON : XSTDERR;
    }

    /* Before the first DirectGate_LogApply. A root or LocalSystem agent must
       not create directories or open files where a shell.user-owned config
       tells it to; the pre-logon agent never stops being LocalSystem, so for
       it this holds for the whole run. */
    xbool_t bLogPathsRestricted = !DirectGate_ConfigIsPrivilegedSafe(&args);
    if (bLogPathsRestricted) DirectGate_LogRestrictConfigPaths();

    int nStatus = DirectGate_ApplyConfig(&args);
    if (nStatus <= 0)
    {
        XLog_Destroy();
        return nStatus;
    }

#ifdef _WIN32
    /* Remote-desktop policy for privileged UI. The launcher enforces the same
       switches on its own side; this is what makes the agent stop asking. */
    DirectGate_Elevated_SetEnabled(args.desktop.bElevatedInput, args.desktop.bLockScreen);
#endif

    /* Before the first relay or API connection. */
    DirectGate_InitTrustStore();

    xlogn("Starting directgate agent: v%s", DirectGate_GetVersionLong());
    xlogi("libxutils version: %s", XUtils_Version());
    xlogi("WebRTC library: v%s", RTC_VERSION);

#ifdef DIRECTGATE_DEBUG
    xlogn("DirectGate agent is running in debug mode");
#else
    xlogn("DirectGate agent is running in production mode");
#endif

    /* Drop to the configured shell user before opening the relay or any PTY,
       so the file manager runs with the same privilege as the terminal. */
    if (!DirectGate_DropPrivileges(&args))
    {
        XLog_Destroy();
        return XSTDERR;
    }

    /* The drop is verified, so on POSIX this process now holds exactly the
       privilege of the account that owns the config and its log directory is
       safe to honour. The same call re-checks rather than assumes, which is
       what keeps a still-LocalSystem pre-logon agent restricted. */
    if (bLogPathsRestricted && DirectGate_ConfigIsPrivilegedSafe(&args))
    {
        DirectGate_LogAllowConfigPaths();
        DirectGate_LogApply(&args.log);
    }

    directgate_conn_t conn;
    DirectGate_Connection_Init(&conn, &args);
    DirectGate_KeyManager_AllowWorker(&conn.keyMgr);

    xapi_endpoint_t endpt;
    XAPI_InitEndpoint(&endpt);

    endpt.eType = XAPI_WS;
    endpt.eRole = XAPI_CLIENT;
    endpt.pSessionData = &conn;

    xapi_t api;
    XAPI_Init(&api, DirectGate_ServiceCallback, &conn);

    DirectGate_InitialConnect(&api, &endpt, &conn);
    DirectGate_RunService(&api, &endpt, &conn);

    DirectGate_SettleTokenRefresh(&conn, DIRECTGATE_TOKEN_REFRESH_STOP_WAIT_MS);
    DirectGate_FlushPendingSave(&conn);
    DirectGate_DropRelayResolve(&conn);
    DirectGate_KeyManager_Destroy(&conn.keyMgr);
    DirectGate_SessionMgr_Destroy(&conn.mgr);
    DirectGate_ReapPending_Term();
    DirectGate_WebRTC_Cleanup();
    XAPI_Destroy(&api);
    XLog_Destroy();

    return 0;
}

int main(int argc, char* argv[])
{
#ifdef _WIN32
    return DirectGate_WinLauncher_Main(argc, argv);
#else
    return DirectGate_RunAgent(argc, argv);
#endif
}
#endif
