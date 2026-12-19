/*!
 * @file directgate-agent/src/common/tunnel.h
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

#ifndef __DIRECTGATE_TUNNEL_H__
#define __DIRECTGATE_TUNNEL_H__

#include "includes.h"
#include "protocol.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
    A tunnel carries the TCP connections of one "forward" session, each one a stream, over the session's one ordered
    transport: the data channel, or the relay. Both ends run this code. The client accepts a connection locally and
    asks for a stream; the host connects to the target it names; from then on the two sides are alike - what one
    side's socket reads goes to the other side's socket, an end of file is passed on as one (a half-close), and a
    broken connection as a reset.

    Each direction of each stream has a window, as in SSH: a side sends only what the other has granted it, and
    grants more as its socket takes what came. So a slow application holds back its own stream and nothing else,
    and what a side holds for its sockets is bounded by what it granted. Every side grants all its streams together
    at most DIRECTGATE_TUNNEL_BUDGET, past a floor of DIRECTGATE_TUNNEL_WINDOW_MIN for a stream that has nothing
    left - the floor keeps a stream from waiting on others that sit idle with credit they never use - so at most
    BUDGET + STREAMS * WINDOW_MIN (8 MB) is ever in flight towards a side: far below what the agent's data channel
    queue holds before it gives up on the peer (32 MB).

    Bytes sent beyond the window, data on a stream that is not open, a stream id out of turn: all are the peer
    breaking the protocol, and end the session (DirectGate_Tunnel_HandleMessage says so, the side acts on it).
*/

#define DIRECTGATE_TUNNEL_CHUNK         (16U * 1024U)       /* A data message's bytes at most */
#define DIRECTGATE_TUNNEL_STREAMS       64U                 /* Streams one session may have at once */
#define DIRECTGATE_TUNNEL_WINDOW_MAX    (1024U * 1024U)     /* What one stream is granted at most */
#define DIRECTGATE_TUNNEL_WINDOW_MIN    (64U * 1024U)       /* ... and what it is granted at least, once it has none */
#define DIRECTGATE_TUNNEL_BUDGET        (4U * 1024U * 1024U)

/* A socket that hangs up while its stream may not send is read out at once - the event loop closes it next - and
   kept here until the window lets it go. Past this much, the stream is reset instead. */
#define DIRECTGATE_TUNNEL_TAIL_MAX      (1024U * 1024U)

/* Chunks one stream reads per event: the rest waits for the next pass, so one busy stream cannot starve the others
   or hold the event loop - the one the agent's desktop sessions run on - for longer than a few small reads. */
#define DIRECTGATE_TUNNEL_READ_BUDGET   4

/* How long the loop may sleep while the transport is backed up and the streams wait for it to drain: a data channel
   that drains tells nobody, so it is looked at again this soon */
#define DIRECTGATE_TUNNEL_POLL_MS       5U
#define DIRECTGATE_TUNNEL_WAIT_NONE     UINT32_MAX

typedef enum directgate_tunnel_state_ {
    DIRECTGATE_TUNNEL_CONNECTING = 0,       /* Host: the connect to the target is under way */
    DIRECTGATE_TUNNEL_OPENING,              /* Client: the stream was asked for and not answered yet */
    DIRECTGATE_TUNNEL_OPEN
} directgate_tunnel_state_t;

typedef struct directgate_tunnel_stream_ {
    uint32_t nId;
    directgate_tunnel_state_t eState;
    XSOCKET nFd;                            /* The local connection; XSOCK_INVALID once it is gone */
    xapi_session_t *pEvent;                 /* Its endpoint on the event loop, which owns the descriptor */
    xbyte_buffer_t queue;                   /* From the peer, not taken by the socket yet: from nQueueOff on */
    xbyte_buffer_t tail;                    /* Read from a socket that hung up, not sent yet: from nTailOff on */
    size_t nQueueOff;
    size_t nTailOff;
    uint64_t nCredit;                       /* What this side may still send */
    uint32_t nWindow;                       /* What the peer may still send */
    uint64_t nSent;                         /* Bytes of the stream sent, and received */
    uint64_t nReceived;
    uint64_t nStartMs;
    xbool_t bReadPaused;                    /* Not read: no credit, the transport is backed up, or not open yet */
    xbool_t bWriteWait;                     /* The socket is full, the queue waits for it */
    xbool_t bLocalEof;                      /* The socket read its end of file */
    xbool_t bEofSent;
    xbool_t bPeerEof;                       /* The peer sent its end of file */
    xbool_t bShutWr;                        /* ... and the socket's sending side was shut once the queue was out */
    xbool_t bHungUp;                        /* The socket is gone: only its tail is left to send */
    uint32_t nUser;                         /* The side's own: the forward that made it, or how its target is dialed */
    char sLabel[XSTR_TINY];                 /* What logs and messages call it: the target, or the listener */
} directgate_tunnel_stream_t;

/* Sends one "forward" message on the session's route. Below 0 when it could not be sent: the tunnel is broken. */
typedef int (*directgate_tunnel_send_fn)(void *pCtx, xjson_obj_t *pHeader, const uint8_t *pData, size_t nLength);

/* Whether the transport has too much queued to take more now. bResume: asked to resume reading, which waits for
   it to drain further than what paused it, so that reading does not flip on and off at one level. */
typedef xbool_t (*directgate_tunnel_blocked_fn)(void *pCtx, xbool_t bResume);

/* Host: the connect of a stream in DIRECTGATE_TUNNEL_CONNECTING is decided, nError 0 when it connected. The side
   answers the client (opened, with DirectGate_Tunnel_InitialWindow on success); a failed stream is removed after
   this returns, without a message of its own. XSTDERR when the answer could not be sent.

   A failed connect comes with pRetry, unless the stream may not try again: the side that has another address for
   the target puts a new connecting socket there and answers nothing - the stream waits on that one instead. */
typedef XSTATUS (*directgate_tunnel_connect_fn)(void *pCtx, directgate_tunnel_stream_t *pStream, int nError,
                                               XSOCKET *pRetry);

/* A stream is about to be freed: what it moved, and why it ended ("done" for an orderly end), for the side's log */
typedef void (*directgate_tunnel_ended_fn)(void *pCtx, const directgate_tunnel_stream_t *pStream, const char *pReason);

typedef struct directgate_tunnel_ {
    directgate_tunnel_stream_t *pStreams[DIRECTGATE_TUNNEL_STREAMS];
    uint32_t nCount;
    uint32_t nHighestId;                    /* The highest stream id opened; a lower one not here has ended */
    uint32_t nSessionId;
    xbool_t bBlocked;                       /* The transport is backed up: no stream reads */
    xbool_t bBroken;                        /* A send failed, or the peer broke the protocol: the session ends */
    char sError[XSTR_MIN];                  /* How it broke */
    xapi_t *pApi;                           /* The event loop the sockets go on, and what their endpoints carry */
    void *pEndpointData;
    directgate_tunnel_send_fn sendFn;
    directgate_tunnel_blocked_fn blockedFn;
    directgate_tunnel_connect_fn connectFn;
    directgate_tunnel_ended_fn endedFn;
    void *pCtx;
} directgate_tunnel_t;

void DirectGate_Tunnel_Init(directgate_tunnel_t *pTunnel);

/* Ends every stream with a reset - an application must not read a stream cut short as one that ended - and frees
   them. The tunnel may be used again afterwards. */
void DirectGate_Tunnel_Clear(directgate_tunnel_t *pTunnel);

/* Whether nId may open a new stream: odd, above every id before it, and there is room for one more */
xbool_t DirectGate_Tunnel_IsNewId(const directgate_tunnel_t *pTunnel, uint32_t nId);

directgate_tunnel_stream_t* DirectGate_Tunnel_Find(directgate_tunnel_t *pTunnel, uint32_t nId);
xbool_t DirectGate_Tunnel_OwnsFd(const directgate_tunnel_t *pTunnel, XSOCKET nFd);

/* Takes a local connection as stream nId and hands its descriptor to the event loop, which owns it from then on -
   also when the registration fails. A CONNECTING stream waits for its connect to finish, an OPENING one reads
   nothing until DirectGate_Tunnel_Opened. nCredit is what the peer granted for this side's first bytes; nWindow
   what this side granted the peer (DirectGate_Tunnel_InitialWindow). NULL on failure, the descriptor closed. */
directgate_tunnel_stream_t* DirectGate_Tunnel_Add(directgate_tunnel_t *pTunnel, uint32_t nId, XSOCKET nFd,
                                                 directgate_tunnel_state_t eState, uint32_t nCredit,
                                                 uint32_t nWindow, const char *pLabel);

/* What a new stream is granted for the peer's first bytes, as the budget stands: carried by "open" or "opened" */
uint32_t DirectGate_Tunnel_InitialWindow(const directgate_tunnel_t *pTunnel);

/* Client: the host connected the stream and granted nCredit; it is read from now on */
void DirectGate_Tunnel_Opened(directgate_tunnel_t *pTunnel, directgate_tunnel_stream_t *pStream, uint32_t nCredit);

/* Ends a stream at once: its socket is reset and, with bNotify, the peer is told (close, with pReason) */
void DirectGate_Tunnel_Abort(directgate_tunnel_t *pTunnel, directgate_tunnel_stream_t *pStream,
                             const char *pReason, xbool_t bNotify);

/* A data, window, eof or close message from the peer. XSTDOK when handled, XSTDNON when the action is not one of
   these (it is the side's), XSTDERR when the peer broke the protocol: sError says how, and the session must end. */
XSTATUS DirectGate_Tunnel_HandleMessage(directgate_tunnel_t *pTunnel, const directgate_pkg_forward_t *pFwd);

/* Event-loop routing for a stream's endpoint: the same xapi callbacks every custom endpoint gets */
void DirectGate_Tunnel_OnRegistered(directgate_tunnel_t *pTunnel, xapi_session_t *pApiSession);
int DirectGate_Tunnel_OnRead(directgate_tunnel_t *pTunnel, xapi_session_t *pApiSession);
int DirectGate_Tunnel_OnWrite(directgate_tunnel_t *pTunnel, xapi_session_t *pApiSession);

/* The event loop is about to close the socket, which hung up. What it still holds is read out now - it would go
   with the descriptor - and sent as the window allows; a connect that failed this way is reported. */
void DirectGate_Tunnel_OnHangup(directgate_tunnel_t *pTunnel, xapi_session_t *pApiSession);

/* The event loop closes an endpoint, and the stream on it was not done: it ends as reset, at both ends - the peer
   is told, and the descriptor, still open while this runs, is closed with a reset */
void DirectGate_Tunnel_OnClosed(directgate_tunnel_t *pTunnel, xapi_session_t *pApiSession);

/* Once per event-loop pass: resumes streams the transport held, sends what hung-up sockets left, grants the peer
   more where the sockets took what came, and ends streams that are done. XSTDERR once the tunnel is broken. */
XSTATUS DirectGate_Tunnel_Pump(directgate_tunnel_t *pTunnel);

/* Host: decides connects that took longer than nTimeoutMs (a timeout) - and, where the event loop may not report
   a refused connect, connects the system has already decided. Run once per pass. */
void DirectGate_Tunnel_CheckConnects(directgate_tunnel_t *pTunnel, uint64_t nNowMs, uint32_t nTimeoutMs);

/* How long the loop may sleep before a pass no event would bring: DIRECTGATE_TUNNEL_WAIT_NONE, or while the
   transport holds the streams back, DIRECTGATE_TUNNEL_POLL_MS */
uint32_t DirectGate_Tunnel_GetWaitMs(const directgate_tunnel_t *pTunnel);

/* Streams that are open or on their way: what keeps a session's bulk data pinned to its route */
uint32_t DirectGate_Tunnel_Count(const directgate_tunnel_t *pTunnel);

/* The system's word for a failed connect, as the protocol says it: refused, unreachable, timeout or failed */
const char* DirectGate_Tunnel_ConnectReason(int nError);

#ifdef __cplusplus
}
#endif

#endif /* __DIRECTGATE_TUNNEL_H__ */
