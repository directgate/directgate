/*!
 * @file directgate-agent/src/client/forward.h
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

#ifndef __DIRECTGATE_CLIENT_FORWARD_H__
#define __DIRECTGATE_CLIENT_FORWARD_H__

#include "remote.h"
#include "tunnel.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
    dg forward <device> <spec>...: dg listens here, and every connection that comes is a stream the device connects
    on to the target the spec names. The listeners are bound before anything goes on the network, so a port in use
    fails at once; they take connections only once the device said it may reach every target (check), and they
    run until dg is stopped. Ctrl-C or SIGTERM ends it with 0; a lost session, a refused target or a device that
    breaks the protocol with 255.

    A spec, as ssh's -L takes it, with brackets around an IPv6 address:
        <port>                              127.0.0.1:<port> reaches localhost:<port> on the device
        <local port>:<port>                 ... from another local port; 0 is one the system picks
        <local port>:<host>:<port>          ... to another address the device reaches
        <bind>:<local port>:<host>:<port>   ... listening on another local address: localhost, *, or an IP
        <path>:[<host>:]<port>              ... on a local socket at <path> (Linux and macOS), made private to
                                            the user
    The device connects to localhost or to an IP address, never to a name: what it may reach is the operator's
    list, and names would make that list mean whatever DNS answers.
*/

/* How long the device has, once the route is decided, to say it is ready and to answer every check */
#define DIRECTGATE_FORWARD_READY_MS         10000U

/* Connections one listener takes per event, the rest at the next; and how long a listener that could not take one
   (out of descriptors) rests before it tries again, rather than spinning on the connection it cannot take */
#define DIRECTGATE_FORWARD_ACCEPT_BUDGET    16
#define DIRECTGATE_FORWARD_ACCEPT_REST_MS   1000U

/* No stream reads while the transport holds this much, and reading resumes only below the low water */
#define DIRECTGATE_FORWARD_TX_HIGH_WATER    (1024U * 1024U)
#define DIRECTGATE_FORWARD_TX_LOW_WATER     (256U * 1024U)

/* A spec as above. XSTDOK, or XSTDERR with what is wrong in pError. */
XSTATUS DirectGate_Forward_ParseSpec(const char *pArg, directgate_forward_spec_t *pSpec, char *pError, size_t nSize);

/* What a spec reaches on the device, as dg says it: "localhost:5432", "[fd00::1]:22" */
void DirectGate_Forward_FormatTarget(const directgate_forward_spec_t *pSpec, char *pOut, size_t nSize);

/* Binds every listener, before a connection is worth opening. XSTDOK, or XSTDERR after saying which one could not
   listen, and why. pRemote->pForward is set either way; DirectGate_Forward_Clear frees it. */
XSTATUS DirectGate_Forward_Prepare(directgate_remote_t *pRemote);

/* The route is decided: the targets are checked with the device, once it said it is ready */
XSTATUS DirectGate_Forward_Start(directgate_remote_t *pRemote);

/* A "forward" message from the device. XAPI_CONTINUE, or XAPI_DISCONNECT once the operation is over. */
int DirectGate_Forward_HandleMessage(directgate_remote_t *pRemote, const directgate_pkg_forward_t *pFwd);

/* The session under the forward was lost and a new one is coming: the streams are reset, and the listeners take
   nothing until the new session allows every target again (DirectGate_Forward_Start, then its checks) */
void DirectGate_Forward_Reset(directgate_remote_t *pRemote);

/* The listeners took connections once: losing the session from here on is a reconnect, not the end */
xbool_t DirectGate_Forward_IsListening(const directgate_remote_t *pRemote);

/* Listening, and no connection open through the tunnel: nothing byte-exact is in flight */
xbool_t DirectGate_Forward_IsIdle(const directgate_remote_t *pRemote);

/* Ctrl-C or SIGTERM: forwarding stops, and that is how it was meant to end */
int DirectGate_Forward_Interrupt(directgate_remote_t *pRemote);

/* Every pass: the deadline for the device's answers, listeners that rested, and the tunnel's own pass. nQueued is
   what the transport holds unsent. */
void DirectGate_Forward_Pump(directgate_remote_t *pRemote, size_t nQueued);

/* The transport holds the streams back: the loop looks again soon, as a data channel that drains tells nobody */
xbool_t DirectGate_Forward_IsBlocked(const directgate_remote_t *pRemote);

/* The listeners and the streams are endpoints of the event loop: their events go to DirectGate_Forward_OnEvent */
xbool_t DirectGate_Forward_Owns(const directgate_remote_t *pRemote, const xapi_session_t *pSession);
int DirectGate_Forward_OnEvent(directgate_remote_t *pRemote, const xapi_ctx_t *pCtx, xapi_session_t *pSession);

/* Frees what forwarding holds: listeners not handed to the event loop yet, a local socket's file, the streams */
void DirectGate_Forward_Clear(directgate_remote_t *pRemote);

#ifdef __cplusplus
}
#endif

#endif /* __DIRECTGATE_CLIENT_FORWARD_H__ */
