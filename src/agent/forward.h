/*!
 * @file directgate-agent/src/agent/forward.h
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

#ifndef __DIRECTGATE_FORWARD_H__
#define __DIRECTGATE_FORWARD_H__

#include "includes.h"
#include "protocol.h"
#include "tunnel.h"
#include "fwdpolicy.h"

#ifdef __cplusplus
extern "C" {
#endif

struct directgate_session_;

/*
    A "forward" session carries the TCP connections a client accepts on its own machine to targets on the agent's
    side: the client asks, the agent connects - to a target its operator's list allows (fwdpolicy.h) - and the
    streams flow as src/common/tunnel.h describes. The client listens and initiates, the agent only ever connects
    out and only on request, so a forward opens nothing on the agent's machine that anyone else could reach.

    Everything after "ready" travels as bulk data on the one route its first message took, for the session's whole
    life: stream data on two transports could overtake itself. A data channel lost with the route pinned to it ends
    the session, as for a command.
*/

/* How long a connect to a target may take before it is answered "timeout" */
#define DIRECTGATE_FORWARD_CONNECT_MS       10000U

/* What the transport may hold queued before the streams stop reading, and what it drains to before they resume */
#define DIRECTGATE_FORWARD_TX_HIGH_WATER    (1024U * 1024U)
#define DIRECTGATE_FORWARD_TX_LOW_WATER     (256U * 1024U)

/* Refused requests are logged up to a burst per window, then counted: a client asking for what it may not have
   cannot flood the log */
#define DIRECTGATE_FORWARD_LOG_WINDOW_MS    60000U
#define DIRECTGATE_FORWARD_LOG_BURST        10U

typedef struct directgate_forward_ {
    directgate_tunnel_t tunnel;
    xbool_t bStarted;                       /* "ready" sent: the mode is live */
    xbool_t bPaced;                         /* The streams wait for the relay's limit, not for a backlog */
    uint64_t nStreams;                      /* Streams opened, all told */
    uint64_t nLogWindowMs;
    uint32_t nLogged;
    uint32_t nSuppressed;
} directgate_forward_t;

void DirectGate_Forward_Init(directgate_forward_t *pFwd);

/* Resets every stream (see DirectGate_Tunnel_Clear): the session is going */
void DirectGate_Forward_Clear(directgate_forward_t *pFwd);

xbool_t DirectGate_Forward_IsActive(const directgate_forward_t *pFwd);

/* The mode's start (DirectGate_Session_StartMode): refused where the operator turned forwarding off; otherwise
   "ready" goes to the client with what the session allows */
int DirectGate_Forward_Start(struct directgate_session_ *pSession);

int DirectGate_Forward_HandleMessage(struct directgate_session_ *pSession, const directgate_pkg_forward_t *pFwd);

/* Event-loop routing for the session's stream endpoints, which are all its custom endpoints but the data
   channel's pipe */
void DirectGate_Forward_OnRegistered(struct directgate_session_ *pSession, xapi_session_t *pApiSession);
int DirectGate_Forward_OnRead(struct directgate_session_ *pSession, xapi_session_t *pApiSession);
int DirectGate_Forward_OnWrite(struct directgate_session_ *pSession, xapi_session_t *pApiSession);
void DirectGate_Forward_OnHangup(struct directgate_session_ *pSession, xapi_session_t *pApiSession);
void DirectGate_Forward_OnClosed(struct directgate_session_ *pSession, xapi_session_t *pApiSession);

/* Once per event-loop pass: connect deadlines, the transport's backlog, a lost channel. XAPI_DISCONNECT when the
   session was closed. */
int DirectGate_Forward_Check(struct directgate_session_ *pSession, uint64_t nNowMs);
uint32_t DirectGate_Forward_GetWaitMs(const struct directgate_session_ *pSession, uint64_t nNowMs);

#ifdef __cplusplus
}
#endif

#endif /* __DIRECTGATE_FORWARD_H__ */
