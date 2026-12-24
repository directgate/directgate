/*!
 * @file directgate-agent/src/agent/directgate.h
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

#ifndef __DIRECTGATE_H__
#define __DIRECTGATE_H__

#ifdef __cplusplus
extern "C" {
#endif

#include "includes.h"
#include "session.h"
#include "config.h"
#include "enroll.h"
#include "keymgr.h"

#define DIRECTGATE_TEMPORARY_DESKTOP_SHARE_MAX_FAILURES 5
#define DIRECTGATE_MAX_TEMPORARY_DESKTOP_SHARES         8

typedef char xstr_tiny_t[XSTR_TINY];

/* What the refresh on the worker is for, which decides where its answer goes */
typedef enum {
    DIRECTGATE_REFRESH_SESSION = 0,     /* the in-session refresh: tells the relay the new token */
    DIRECTGATE_REFRESH_CONNECT,         /* the reconnect's own: the connect waits for it */
    DIRECTGATE_REFRESH_REPROBE          /* asking the API for a relay after reconnects kept failing */
} directgate_refresh_kind_t;

/* The relay host looked up on a worker thread, see DirectGate_CheckReconnect() */
typedef struct directgate_resolve_job_ directgate_resolve_job_t;

typedef struct directgate_temporary_desktop_share_ {
    directgate_auth_t auth;
    xstr_mid_t sShareId;
    uint64_t nExpiresMs;
    uint8_t nFailedAttempts;
    xbool_t bUsed;
} directgate_temporary_desktop_share_t;

typedef struct directgate_conn_ {
    xlink_t relayLink;
    directgate_cfg_t *pCfg;
    directgate_session_mgr_t mgr;
    directgate_keymgr_t keyMgr;
    xapi_session_t *pWsSession;
    uint32_t nReconnectAttempt;
    /* When the relay link came up, until its loss schedules a reconnect */
    uint64_t nRelayUpMs;
    uint64_t nNextReconnectMs;
    uint64_t nLastRelayRecvMs;
    /* Timestamp of the last liveness PING we sent to the relay. Compared
     * against nLastRelayRecvMs so exactly one probe goes out per silent
     * stretch instead of one per event loop tick. */
    uint64_t nLastRelayProbeMs;
    /* When the outstanding probe must have been answered by, or 0 when it is only held
     * to the idle timeout: it went out behind queued data, which it has to wait for. */
    uint64_t nRelayProbeDeadlineMs;
    /* When the event loop last reached its checks. A pass that comes much
     * later than the loop waits for input means the loop was blocked, and
     * could hear neither the relay nor a peer for that long. */
    uint64_t nLoopPassMs;
    /* Force one API refresh before the first connect of this process so relay
     * assignment is re-evaluated on agent startup instead of blindly reusing
     * the relayUrl persisted in the config. */
    xbool_t bStartupRelayRefreshDone;
    /* Throttle window for re-resolving the relay URL via the API after
     * sustained connect failures. Set to "now + cooldown" right after a
     * probe so we don't hammer the API on every backoff tick. */
    uint64_t nNextRefreshProbeMs;
    /* Back-off for the in-session token refresh. While the API cannot answer it
     * must not be retried on every loop tick: that hammered the API, and back
     * when the request ran on the event loop it stalled every live session too. */
    uint64_t nNextTokenRefreshMs;
    uint32_t nTokenRefreshFailures;
    /* The token refresh in flight on its worker, taken by a later loop pass.
     * While it is out no other refresh may start, the reconnect included: two
     * requests with one refresh token read as reuse to the API the moment it
     * rotates that token, and it revokes the device. */
    directgate_enroll_job_t *pRefreshJob;
    directgate_refresh_kind_t eRefreshKind;
    /* The reconnect's refresh is settled, so the connect goes on without asking again. Which pre-connect check it
     * was is kept for the log of its answer, and the relay a re-probe asked about to tell a new one from the same. */
    xbool_t bConnectRefreshed;
    const char *pConnectRefreshStage;
    char sReprobePrevUrl[XPATH_MAX];
    /* The relay host's address for the next connect, looked up on a worker: getaddrinfo() has no timeout of its own
     * and the loop carries the sessions the relay left running on their data channels. Valid for sRelayHost only. */
    directgate_resolve_job_t *pResolveJob;
    char sRelayHost[XLINK_ADDR_MAX];
    char sRelayIPAddr[XSOCK_ADDR_MAX];
    /* The config save after a token refresh, written on a worker, and when to try again after one that failed. */
    directgate_save_job_t *pSaveJob;
    uint64_t nNextSaveRetryMs;
    xstr_tiny_t sDisconnectReason;
    xbool_t bReconnectSuppressed;
    /* A relay error frame claimed this device is no longer enrolled.
       Unauthenticated, so it only forces the next connect to ask the API.
       DirectGate_HandleRefreshStatus is what may then clear the enrollment. */
    xbool_t bEnrollmentDoubt;
    xbool_t bRoleSent;
    /* What detached session holds in place of a relay link: no socket and never registered with the event loop,
       it only lets the data channel's messages through the usual dispatch, which finds this connection from it. */
    xapi_session_t detachLink;
    /* Temporary desktop share with one time access, limited fail attempts and expiration time window */
    directgate_temporary_desktop_share_t temporaryDesktopShares[DIRECTGATE_MAX_TEMPORARY_DESKTOP_SHARES];
} directgate_conn_t;

#ifdef DIRECTGATE_TESTING
int DirectGate_TestHandleTransportMessage(xapi_session_t *pApiSession,
                                          const uint8_t *pPayload,
                                          size_t nPayload);
int DirectGate_TestHandleRelayMessage(xapi_session_t *pApiSession, const uint8_t *pPayload, size_t nPayload);
void DirectGate_TestCheckWebRTCKeepalive(directgate_conn_t *pConn);
void DirectGate_TestServiceWebRTC(directgate_conn_t *pConn);
void DirectGate_TestCheckRelayKeepalive(directgate_conn_t *pConn);
void DirectGate_TestCheckWebRTCDrops(directgate_conn_t *pConn);
void DirectGate_TestCheckDetachedSessions(directgate_conn_t *pConn);
void DirectGate_TestHandleDataChannelMessage(directgate_session_t *pSession, const uint8_t *pData, size_t nLen);
void DirectGate_TestCheckLoopStall(directgate_conn_t *pConn, uint32_t nWaitMs);
void DirectGate_TestCheckAuthTimeouts(directgate_conn_t *pConn);
xbool_t DirectGate_TestCheckTokenRefresh(directgate_conn_t *pConn);
xbool_t DirectGate_TestFinishTokenRefresh(directgate_conn_t *pConn, uint32_t nWaitMs);
void DirectGate_TestSettleTokenRefresh(directgate_conn_t *pConn, uint32_t nWaitMs);
void DirectGate_TestCheckPendingSave(directgate_conn_t *pConn);
void DirectGate_TestFlushPendingSave(directgate_conn_t *pConn);
xbool_t DirectGate_TestSaveConfigNow(directgate_conn_t *pConn);
xbool_t DirectGate_TestPrepareEndpoint(directgate_conn_t *pConn);
void DirectGate_TestCheckReconnect(xapi_t *pApi, xapi_endpoint_t *pEndpt, directgate_conn_t *pConn);
xbool_t DirectGate_TestCollectReconnect(directgate_conn_t *pConn, uint32_t nWaitMs);
void DirectGate_TestDropRelayResolve(directgate_conn_t *pConn);
void DirectGate_TestInitialConnect(xapi_t *pApi, xapi_endpoint_t *pEndpt, directgate_conn_t *pConn);
uint32_t DirectGate_TestGetServiceWaitMs(const directgate_conn_t *pConn);
void DirectGate_TestPumpTransfers(directgate_conn_t *pConn);
#endif

#ifdef __cplusplus
}
#endif

#endif
