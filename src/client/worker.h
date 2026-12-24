/*!
 * @file directgate-agent/src/client/worker.h
 * @brief Workers: processes that keep device connections open between commands.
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

#ifndef __DIRECTGATE_CLIENT_WORKER_H__
#define __DIRECTGATE_CLIENT_WORKER_H__

#include "includes.h"
#include "config.h"
#include "keyauth.h"
#include "protocol.h"
#include "remote.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
    A connection kept open between commands, as ssh's ControlPersist keeps one.

    The first remote operation starts a worker: dg itself, run again in the background. The worker signs in to the
    device, then serves a private Unix socket. Every dg run for that device attaches to the socket and runs its own
    operation through it - the messages it would have sent on a connection of its own go to the worker, which adds the
    counter, encrypts them and sends them on. So the operation - output, files, Ctrl-C, exit code - is still the work of
    the dg that was asked for it, and the worker holds the connection and its keys, and nothing else.

    One operation at a time: while one is attached, a second dg is told the worker is busy, and starts another. For all
    devices together there are no more than the config allows (workers.count): past that the one that has waited longest
    for an operation makes room, and with every one of them at work an operation connects on its own and leaves nothing.
*/

/* What dg is started with to be a worker. Not a command: nobody types it. */
#define DIRECTGATE_WORKER_OPTION        "--worker"

/* A socket's path fits sockaddr_un on every system: 108 bytes on Linux, 104 on macOS */
#define DIRECTGATE_WORKER_PATH_MAX      104

/* The largest message a frame may carry, and the largest a side that has not been let in yet may send */
#define DIRECTGATE_WORKER_FRAME_MAX     (16U * 1024U * 1024U)
#define DIRECTGATE_WORKER_HELLO_MAX     4096U
#define DIRECTGATE_WORKER_FRAME_HEADER  5U

/* Not heard from for this long, the device is asked whether it still answers before an operation is let in, and has
   this long to say so: a laptop that slept, or changed networks, holds a connection that only looks alive */
#define DIRECTGATE_WORKER_FRESH_MS      5000U
#define DIRECTGATE_WORKER_PONG_MS       3000U

/* How long dg waits for a worker's answer, for the worker to take an operation's end, and for the last bytes of a
   connection that is over to reach whoever is attached */
#define DIRECTGATE_WORKER_REPLY_MS      10000U
#define DIRECTGATE_WORKER_DONE_MS       2000U
#define DIRECTGATE_WORKER_LINGER_MS     1000U

/* A peer that says nothing is put out after this long, and this many may be in at once */
#define DIRECTGATE_WORKER_HELLO_MS      5000U
#define DIRECTGATE_WORKER_PEERS_MAX     16U

/* Names a worker answers to beside its device's id and whole name. One more is
   not remembered: the API is asked for it each time, as it was the first. */
#define DIRECTGATE_WORKER_NAMES_MAX     8U

/* Out of descriptors, whoever is at the door is looked at again after this long: it stays there, and the socket
   readable, so looking at once would never end */
#define DIRECTGATE_WORKER_ACCEPT_MS     250U

/* A frame: its kind, four bytes of length - big endian - and as many bytes */
typedef enum directgate_worker_kind_ {
    DIRECTGATE_WORKER_HELLO = 'H',          /* dg -> worker: what it wants, as JSON */
    DIRECTGATE_WORKER_REPLY = 'R',          /* worker -> dg: the answer, as JSON */
    DIRECTGATE_WORKER_PACKAGE = 'P',        /* Either way: one protocol message, in the clear */
    DIRECTGATE_WORKER_DONE = 'D',           /* dg -> worker: the operation is over; '1' when nothing of it is left */
    DIRECTGATE_WORKER_LOST = 'L'            /* worker -> dg: the connection is over, and why */
} directgate_worker_kind_t;

typedef struct directgate_worker_frame_ {
    directgate_worker_kind_t eKind;
    const uint8_t *pData;
    size_t nLength;
    size_t nTotal;                          /* The frame with its header */
} directgate_worker_frame_t;

XSTATUS DirectGate_Worker_AddFrame(xbyte_buffer_t *pBuffer, directgate_worker_kind_t eKind, const uint8_t *pData, size_t nLength);

/* The frame pData starts with. XSTDOK, XSTDNON while it is incomplete, XSTDERR when it is no frame, or one larger
   than nMax. */
XSTATUS DirectGate_Worker_NextFrame(directgate_worker_frame_t *pFrame, const uint8_t *pData, size_t nLength, size_t nMax);

/* What a worker's connection is for. All of it goes into its socket's name, so an operation only ever finds the
   connection it would have made itself: the same account, the same device, the same key - a key let in for files
   never rides the connection of another that opens everything, nor one the password opened when the device did not
   know that other key. The socket is named by the device's id. Any other name an operation was given leads there by a
   link, made by the worker once the API has said whose name it is, and gone when the worker is. */
typedef struct directgate_worker_id_ {
    const char *pApiUrl;
    const char *pRelayUrl;
    const char *pAccount;
    const char *pDevice;                    /* Its id, or a name for it as typed */
    const char *pKey;                       /* The client key's public half; NULL when there is none */
    xbool_t bPassword;                      /* Signed in with the password: the device did not take the key, if any */
} directgate_worker_id_t;

/* What the sockets of its workers are called, up to the slot each of them has, with their directory made - private to the
   user - or checked. XSTDERR when there is no such path or the directory cannot be trusted: nothing is kept then, and
   every operation connects on its own. */
XSTATUS DirectGate_Worker_GetBase(char *pBase, size_t nSize, const directgate_worker_id_t *pId);

/* The socket in one of those slots: "<base>-<slot>.sock" */
XSTATUS DirectGate_Worker_GetPath(char *pPath, size_t nSize, const char *pBase, uint32_t nSlot);

/* What a device is called on the command line, and what DirectGate_Worker_GetBase makes of that */
typedef struct directgate_worker_name_ {
    char sName[XSTR_TINY];
    char sBase[DIRECTGATE_WORKER_PATH_MAX];
} directgate_worker_name_t;

typedef enum directgate_worker_attach_ {
    DIRECTGATE_WORKER_NONE = 0,             /* There is no worker for it */
    DIRECTGATE_WORKER_BUSY,                 /* There are some, and they are taken */
    DIRECTGATE_WORKER_ATTACHED              /* One is this operation's, on pFd */
} directgate_worker_attach_t;

/* Workers that are there and do not answer. An operation waits for each of them once, and takes it for busy from
   then on. They are told apart by their sockets, as the same one may be looked for under several names. */
typedef struct directgate_worker_silent_ {
    struct { uint64_t nDevice; uint64_t nInode; } sockets[DIRECTGATE_WORKERS_MAX];
    uint32_t nCount;
} directgate_worker_silent_t;

/* pName, unless it is NULL, is what the device was looked up by just now: the worker answers to it from then on,
   so that the next operation does not have to look it up. pSilent may be NULL too, for one that asks only once. */
directgate_worker_attach_t DirectGate_Worker_Attach(const char *pBase, const directgate_worker_name_t *pName,
                                                    directgate_worker_silent_t *pSilent, XSOCKET *pFd, uint32_t *pSessionId);

/* Sees to it that there is room for one more worker among nCount, for all devices together: when there is none, the one
   that has waited longest for an operation ends. XSTDNON when every one of them is at work. */
XSTATUS DirectGate_Worker_MakeRoom(uint32_t nCount, directgate_worker_silent_t *pSilent);

/* Ends what is kept for a device - by its id, its whole name, or any name an operation found it by - or everything with
   NULL. A connection with an operation on it ends when the operation does. Says what it did on stdout, unless bQuiet.
   How many it ended. */
int DirectGate_Worker_Disconnect(const char *pDevice, xbool_t bQuiet);

/* Names on stdout the devices that have a worker, when there are any, and how to end them all */
void DirectGate_Worker_PrintOpen(void);

/* Everything a worker needs to connect, handed to it through its stdin: never in its arguments or environment, where
   others could read it. The account's own tokens are not in it - only the relay's, which is short-lived. */
typedef struct directgate_worker_setup_ {
    uint32_t nMagic;
    uint32_t nSize;
    char sBase[DIRECTGATE_WORKER_PATH_MAX];
    directgate_worker_name_t name;          /* The device as it was typed */
    char sDeviceId[XSTR_MID];
    char sDeviceName[XSTR_MID];
    char sRelayUrl[XPATH_MAX];
    char sAccessToken[XSTR_MID];
    char sRoutingKey[XSTR_MID];
    char sAgentPub[DIRECTGATE_KEYAUTH_PUB_B64_SIZE];
    char sSecret[XSTR_MID];
    directgate_client_key_t key;
    xbool_t bUseKey;
    directgate_ice_server_t sIceServers[DIRECTGATE_MAX_ICE_SERVERS];
    uint8_t nIceSrvCount;
    directgate_workers_cfg_t workers;
    directgate_log_t log;
} directgate_worker_setup_t;

void DirectGate_Worker_InitSetup(directgate_worker_setup_t *pSetup);
void DirectGate_Worker_CleanseSetup(directgate_worker_setup_t *pSetup);
XSTATUS DirectGate_Worker_WriteSetup(int nFd, const directgate_worker_setup_t *pSetup);
XSTATUS DirectGate_Worker_ReadSetup(int nFd, directgate_worker_setup_t *pSetup);

/* How a worker's start went: the one line it writes on its stdout */
typedef enum directgate_worker_verdict_ {
    DIRECTGATE_WORKER_FAILED = 0,           /* No connection; the worker said why on its stderr */
    DIRECTGATE_WORKER_READY,                /* The connection is open, and its socket takes operations */
    DIRECTGATE_WORKER_NO_PLACE,             /* There are as many as may be, or there is no socket to be had */
    DIRECTGATE_WORKER_UNSUPPORTED,          /* The device's agent runs one operation per connection */
    DIRECTGATE_WORKER_KEY_REFUSED,          /* The device does not know the client key: the password is next */
    DIRECTGATE_WORKER_CLOSED                /* The connection was made, and ended before it was open */
} directgate_worker_verdict_t;

typedef xbool_t (*directgate_worker_stop_fn)(void);

/* Runs pSelf as a worker and waits for its verdict, passing on what it says on stderr meanwhile. pReason gets what the
   verdict gives as one - the relay's or the device's words - or nothing. stopFn - Ctrl-C - ends the wait and the worker
   with it. */
directgate_worker_verdict_t DirectGate_Worker_Start(const char *pSelf, const directgate_worker_setup_t *pSetup,
                                                    directgate_worker_stop_fn stopFn, char *pReason, size_t nReason);

/* ---- The worker's side ---- */

/* How the worker reaches the connection it keeps. sendFn takes a message as an operation's own sender does. */
typedef struct directgate_worker_route_ {
    directgate_remote_send_fn sendFn;
    size_t (*queuedFn)(void *pCtx);         /* Bytes on their way to the device, not sent yet */
    xbool_t (*aliveFn)(void *pCtx);         /* The transport is up, as far as anyone can tell without asking */
    void (*pauseFn)(void *pCtx, xbool_t bPause); /* Stop reading from the device: the operation cannot keep up */
    void *pCtx;
} directgate_worker_route_t;

typedef struct directgate_worker_ {
    directgate_worker_route_t route;
    uint64_t (*clockFn)(void);

    char sBase[DIRECTGATE_WORKER_PATH_MAX]; /* What its socket is called, but for the slot */
    char sPath[DIRECTGATE_WORKER_PATH_MAX]; /* Its socket, once it listens */
    uint32_t nSlot;
    char sDeviceId[XSTR_MID];
    char sDeviceName[XSTR_MID];
    directgate_worker_name_t names[DIRECTGATE_WORKER_NAMES_MAX]; /* What else it answers to, by links to its socket */
    uint32_t nNames;
    uint32_t nSessionId;
    uint32_t nCount;                        /* How many there may be, this one included */
    uint64_t nIdleLimitMs;
    uint64_t nLifetimeMs;

    XSOCKET nListenFd;                      /* Until the event loop takes it over */
    xapi_session_t *pListener;
    xapi_session_t *pLink;                  /* The operation attached */
    xapi_session_t *pWaiting;               /* One to be attached once the device has answered */
    uint32_t nPeers;
    uint32_t nLetIn;                        /* Operations let in so far: one that came and went unseen still counts */

    xbool_t bBound;                         /* The socket's name is this worker's to remove */
    xbool_t bOpen;                          /* The connection is up: operations are taken */
    xbool_t bRetiring;                      /* Ends once the attached operation has */
    xbool_t bOver;                          /* Ends now, but for the last bytes to whoever is attached */
    xbool_t bLinkSent;                      /* The attached operation has asked something of the device */
    xbool_t bLinkPaused;                    /* Not read from: the route to the device is full */
    xbool_t bRoutePaused;                   /* Not read from: the operation does not keep up */

    uint64_t nStartMs;
    uint64_t nIdleMs;
    uint64_t nHeardMs;                      /* When the device last said something */
    uint64_t nPingMs;
    uint64_t nOverMs;
    uint64_t nAcceptMs;                     /* When the socket is listened to again; 0 when it is */
} directgate_worker_t;

void DirectGate_Worker_Init(directgate_worker_t *pWorker, const directgate_worker_setup_t *pSetup,
                            const directgate_worker_route_t *pRoute);

/* Takes a slot and listens there. XSTDOK, XSTDNON when there are as many as may be, XSTDERR after saying what failed. */
XSTATUS DirectGate_Worker_Listen(directgate_worker_t *pWorker);

/* The event loop serves the socket from here on: until the connection is open, whoever comes is told it is busy */
XSTATUS DirectGate_Worker_Register(directgate_worker_t *pWorker, xapi_t *pApi);

xbool_t DirectGate_Worker_Owns(const directgate_worker_t *pWorker, const xapi_session_t *pSession);
int DirectGate_Worker_OnEvent(directgate_worker_t *pWorker, const xapi_ctx_t *pCtx, xapi_session_t *pSession);

/* The connection is open, on this session */
void DirectGate_Worker_Open(directgate_worker_t *pWorker, uint32_t nSessionId);

/* The device said something - anything it encrypted proves it is there */
void DirectGate_Worker_OnHeard(directgate_worker_t *pWorker);

/* A message from the device for the operation attached, as it arrived: pData is all of it */
void DirectGate_Worker_OnPackage(directgate_worker_t *pWorker, directgate_pkg_type_t eType, const uint8_t *pData, size_t nLength);

/* The connection is over. pReason, when there is one, is what the operation attached says of it. */
void DirectGate_Worker_End(directgate_worker_t *pWorker, const char *pReason);

/* Every pass of the event loop: limits, and what waits for room. XFALSE once the worker has nothing left to do. */
xbool_t DirectGate_Worker_Service(directgate_worker_t *pWorker);

/* How long the event loop may sleep */
int DirectGate_Worker_GetWaitMs(const directgate_worker_t *pWorker);

/* Gives the socket's name up, and the links to it; the event loop closes the socket itself.
   DirectGate_Worker_Destroy does the rest, for a worker that never got as far as an event loop. */
void DirectGate_Worker_Retire(directgate_worker_t *pWorker);
void DirectGate_Worker_Destroy(directgate_worker_t *pWorker);

/* First thing in a worker, before any secret is in it, and in a forward that keeps what its password derives to: no
   core file or crash dump, and no other process of this user - where the system can be told so - may read its memory
   or trace it. On Windows, which has no workers, it is the forward's alone. */
void DirectGate_Worker_Seal(void);

/* Says how the start went, on stdout. READY also lets go of the terminal, the pipes and the working directory of
   whoever started it: nothing waits for the worker from then on. */
void DirectGate_Worker_Report(directgate_worker_verdict_t eVerdict, const char *pReason);

/* Before the verdict: whoever started the worker is gone, and nobody will use what it connects */
xbool_t DirectGate_Worker_IsOrphan(void);

#ifdef __cplusplus
}
#endif

#endif /* __DIRECTGATE_CLIENT_WORKER_H__ */
