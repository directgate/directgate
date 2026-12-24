/*!
 * @file directgate-agent/src/common/webrtc.h
 * @brief WebRTC peer connection wrapper using libdatachannel.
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

#ifndef __DIRECTGATE_WEBRTC_H__
#define __DIRECTGATE_WEBRTC_H__

#include "includes.h"
#include <pthread.h>
#include <rtc/rtc.h>

#define DIRECTGATE_KA_INTERVAL_SEC      25
#define DIRECTGATE_MAX_ICE_SERVERS      8
#define DIRECTGATE_ICE_URL_SIZE         256
#define DIRECTGATE_RTC_VIDEO_MID_SIZE   32

#ifdef __cplusplus
extern "C" {
#endif

typedef void (*directgate_webrtc_signal_cb)(const char *pJson, size_t nLen, void *pUserCtx);
typedef void (*directgate_webrtc_data_cb)(const uint8_t *pData, size_t nLen, void *pUserCtx);
typedef char directgate_ice_server_t[DIRECTGATE_ICE_URL_SIZE];

typedef enum {
    DIRECTGATE_WEBRTC_OPEN = 0,
    DIRECTGATE_WEBRTC_CLOSED,
    DIRECTGATE_WEBRTC_DATA,
    DIRECTGATE_WEBRTC_SIGNAL,
    DIRECTGATE_WEBRTC_INPUT_OPEN,
    DIRECTGATE_WEBRTC_INPUT_CLOSED,
    DIRECTGATE_WEBRTC_VIDEO_OPEN,
    DIRECTGATE_WEBRTC_VIDEO_CLOSED,
    DIRECTGATE_WEBRTC_VIDEO_KEYFRAME,
    DIRECTGATE_WEBRTC_AUDIO_OPEN,
    DIRECTGATE_WEBRTC_AUDIO_CLOSED,
    DIRECTGATE_WEBRTC_PENDING_DIRECT,
    DIRECTGATE_WEBRTC_PENDING_FAILED,
    DIRECTGATE_WEBRTC_CALLBACK
} directgate_webrtc_event_type_t;

typedef struct directgate_webrtc_event_ {
    struct directgate_webrtc_event_ *pNext;
    directgate_webrtc_event_type_t eType;
    int nSourceID;
    uint8_t *pData;
    size_t nLength;
    int nValue;
    void (*dispatch)(const struct directgate_webrtc_event_ *, void *);
} directgate_webrtc_event_t;

typedef struct directgate_pending_ice_ {
    struct directgate_pending_ice_ *pNext;
    uint32_t nGeneration;
    char sCandidate[XSTR_SUB];
    char sMid[XSTR_PICO];
} directgate_pending_ice_t;

typedef struct directgate_webrtc_ {
    int nPeerConnectionID;      /* Peer connection ID (-1 if not created) */
    int nDataChannelID;         /* Data channel ID (-1 if not created) */
    int nInputDataChannelID;    /* Unordered replaceable-input channel */
    int nVideoTrackID;          /* Outbound desktop video track ID (-1 if unavailable) */
    xbool_t bConnected;         /* Data channel is open (main thread only) */
    xbool_t bVideoEnabled;      /* Offer answers may include a desktop video track */
    xbool_t bVideoTrackOpen;    /* Outbound media track is open */
    xbool_t bVideoKeyframeRequested; /* new track or RTCP PLI/FIR needs an IDR */
    xbool_t bActiveRelay;       /* selected active ICE pair uses TURN (main thread) */
    int nRouteLogPC;            /* The peer connection whose route was logged last, and the route: */
    char sRouteLog[XSTR_MICRO]; /* logged again only when it changes (queueLock) */
    uint64_t nRouteCheckDueMs;  /* When the route is read next, should ICE have changed it silently */
    uint32_t nSignalGeneration; /* Browser negotiation generation; rejects stale SDP/ICE */

    /* Background P2P candidate. The active TURN peer remains untouched until
     * this peer's reliable data channel and video track are both open. */
    int nPendingPeerConnectionID;
    int nPendingDataChannelID;
    int nPendingInputDataChannelID;
    int nPendingVideoTrackID;
    uint32_t nPendingSignalGeneration;
    xbool_t bPendingDataOpen;
    xbool_t bPendingVideoOpen;
    xbool_t bPendingDirect;
    xbool_t bPendingReadySignaled;
    uint8_t nPendingVideoPayloadType;
    uint16_t nPendingVideoSeq;
    uint32_t nPendingVideoSsrc;
    uint32_t nPendingVideoTimestamp;
    uint64_t nPendingVideoLastPtsUs;
    xbool_t bPendingVideoHasTimestamp;
    char sPendingVideoMid[DIRECTGATE_RTC_VIDEO_MID_SIZE];
    rtcLogLevel logLevel;       /* Log level for libdatachannel */

    /* Callbacks to send signaling messages via relay WebSocket */
    directgate_webrtc_signal_cb signalCb;
    void *pSignalCtx;

    /* Callback when data is received on the data channel */
    directgate_webrtc_data_cb dataCb;
    void *pDataCtx;

    /* Cross-thread event queue (libdatachannel thread -> main loop) */
    directgate_webrtc_event_t *pQueueHead;
    directgate_webrtc_event_t *pQueueTail;
    xsync_mutex_t queueLock;
    size_t nQueuedBytes;
    size_t nQueuedEvents;
    xbool_t bQueueFailed;       /* guarded by queueLock; close on overflow/OOM */
    /* Main-thread dispatch guard. Destroy invalidates the stack flag before
       a user callback can release the containing session. */
    xbool_t *pDispatchAlive;

    /* [0]=read (main loop), [1]=write (callback).
       POSIX: a pipe (XSOCKET == int there). Windows: a private socket
       pair from XSock_CreatePair(), since WSAPoll only polls sockets. */
    XSOCKET nPipeFds[2];

    /* Configurable ICE/TURN servers (from config file) */
    directgate_ice_server_t sIceServers[DIRECTGATE_MAX_ICE_SERVERS];
    uint8_t nIceSrvCount;

    /* Allow TCP ICE candidates */
    xbool_t bAllowTCP;

    /* Buffered remote ICE candidates received before peer connection exists */
    directgate_pending_ice_t *pPendingIce;

    /* This side's reflexive candidates, kept back until the offering side's first one is in (main thread) */
    directgate_pending_ice_t *pHeldIce;
    int nAwaitReflexivePC;      /* The answering peer connection that waits for it, -1 when none does */
    uint64_t nHeldIceDueMs;     /* When they go out without it */

    /* Outbound H.264 RTP track state */
    uint8_t nVideoPayloadType;
    uint16_t nVideoSeq;
    uint32_t nVideoSsrc;
    uint32_t nVideoTimestamp;
    uint64_t nVideoLastPtsUs;
    xbool_t bVideoHasTimestamp;
    char sVideoMid[DIRECTGATE_RTC_VIDEO_MID_SIZE];

    /* Latest RTCP receiver-report loss signal (fraction lost, 0..255).
     * Received through the callback queue and consumed on the main thread. */
    int nVideoFractionLost;
    xbool_t bVideoLossUpdated;

    /* Outbound desktop audio (Opus) track. Strictly additive to the video
     * track: it rides the same DTLS-SRTP connection with an identical
     * send-only / manual-RTP model. Promotion readiness never depends on the
     * audio track (audio is opt-in), so a missing or unopened audio track
     * never blocks the TURN->P2P upgrade or the video pipeline. */
    xbool_t bAudioEnabled;      /* Offer answers may include a desktop audio track */
    int nAudioTrackID;          /* Outbound audio track ID (-1 if unavailable) */
    xbool_t bAudioTrackOpen;    /* Outbound audio track is open */
    uint8_t nAudioPayloadType;
    uint16_t nAudioSeq;
    uint32_t nAudioSsrc;
    uint32_t nAudioTimestamp;   /* 48 kHz Opus RTP clock */
    uint64_t nAudioLastPtsUs;
    xbool_t bAudioHasTimestamp;
    char sAudioMid[DIRECTGATE_RTC_VIDEO_MID_SIZE];

    int nPendingAudioTrackID;
    xbool_t bPendingAudioOpen;
    uint8_t nPendingAudioPayloadType;
    uint16_t nPendingAudioSeq;
    uint32_t nPendingAudioSsrc;
    uint32_t nPendingAudioTimestamp;
    uint64_t nPendingAudioLastPtsUs;
    xbool_t bPendingAudioHasTimestamp;
    char sPendingAudioMid[DIRECTGATE_RTC_VIDEO_MID_SIZE];

    /* The peer a drained swap retired (answering side): its data channel still carries what was queued in it, then
       the end mark. It goes once the other side closes it or its peer fails, once its queue has not gone down for
       DIRECTGATE_RTC_RETIRING_MS, and DIRECTGATE_RTC_RETIRING_MAX_MS after the swap whatever it still holds. */
    int nRetiringPeerConnectionID;
    int nRetiringDataChannelID;
    int nRetiringBuffered;          /* Its queue when it last went down */
    uint64_t nRetiringSinceMs;      /* The swap */
    uint64_t nRetiringMovedMs;      /* The last time its queue went down */

    /* The offering side (dg): it makes the offers and the background peer is its own. What that peer's channel
       brings before the swap is held, and handed on only once the old channel's last message has been: nothing
       sent after the swap overtakes what was sent before it. */
    xbool_t bOfferer;
    xbool_t bSwapCommitted;     /* The commit went out: the old channel's end mark is the swap */
    xbool_t bOldClosed;         /* The old channel closed before its end mark: the swap can only be a lossy one */
    xbool_t bSwapped;           /* The swap happened and its owner has not taken note yet (TakeSwapped) */
    size_t nHeldBytes;
    directgate_webrtc_event_t *pHeldHead;
    directgate_webrtc_event_t *pHeldTail;
    directgate_webrtc_event_t *pReleaseHead;    /* Held messages given back by the swap, dispatched first */
} directgate_webrtc_t;

void DirectGate_WebRTC_Init(directgate_webrtc_t *pRTC);
void DirectGate_WebRTC_Destroy(directgate_webrtc_t *pRTC);

void DirectGate_WebRTC_Clear(directgate_webrtc_t *pRTC);
void DirectGate_WebRTC_Cleanup(void);

/* Load ICE/TURN servers from JSON configuration */
xbool_t DirectGate_WebRTC_LoadIceServers(directgate_ice_server_t *pServers, uint8_t *pCount, xjson_obj_t *pRoot);

/* Set ICE/TURN servers for the WebRTC peer connection */
void DirectGate_WebRTC_SetIceServers(directgate_webrtc_t *pRTC, const directgate_ice_server_t *pServers, uint8_t nCount);

/* Create peer connection and data channel, generate SDP offer (client/offerer side) */
XSTATUS DirectGate_WebRTC_CreateOffer(directgate_webrtc_t *pRTC);

/* Handle incoming SDP answer from agent - completes the offer/answer exchange */
XSTATUS DirectGate_WebRTC_HandleAnswer(directgate_webrtc_t *pRTC, const char *pSdp);
XSTATUS DirectGate_WebRTC_ApplyAnswer(directgate_webrtc_t *pRTC, const char *pSdp, uint32_t nGeneration);

/* The offering side's background peer: STUN only, its channel's messages held until PromoteOffered,
   which hands them on (bRelease) or drops them - after a lossy move they would be bytes out of place */
XSTATUS DirectGate_WebRTC_CreatePendingOffer(directgate_webrtc_t *pRTC, uint32_t nGeneration);
XSTATUS DirectGate_WebRTC_PromoteOffered(directgate_webrtc_t *pRTC, xbool_t bRelease);
xbool_t DirectGate_WebRTC_HasPending(const directgate_webrtc_t *pRTC);
xbool_t DirectGate_WebRTC_IsPendingReady(const directgate_webrtc_t *pRTC);
xbool_t DirectGate_WebRTC_TakeSwapped(directgate_webrtc_t *pRTC);
void DirectGate_WebRTC_DropPending(directgate_webrtc_t *pRTC);

/* Handle incoming SDP offer from client - creates peer connection and answer */
XSTATUS DirectGate_WebRTC_HandleOffer(directgate_webrtc_t *pRTC, const char *pSdp,
                                      uint32_t nGeneration, xbool_t bBackgroundP2P);

/* Handle incoming ICE candidate from remote peer */
XSTATUS DirectGate_WebRTC_HandleIceCandidate(directgate_webrtc_t *pRTC,
                                             const char *pCandidate,
                                             const char *pMid,
                                             uint32_t nGeneration);

/* Atomically promote a fully ready background P2P peer. */
XSTATUS DirectGate_WebRTC_CommitPending(directgate_webrtc_t *pRTC, uint32_t nGeneration);

/* A commit that asked for the old channel to be drained: it stays open as the retiring one, for its end mark */
XSTATUS DirectGate_WebRTC_CommitDrained(directgate_webrtc_t *pRTC, uint32_t nGeneration);
XSTATUS DirectGate_WebRTC_SendRetiring(directgate_webrtc_t *pRTC, const uint8_t *pData, size_t nLen);
xbool_t DirectGate_WebRTC_IsRetiring(const directgate_webrtc_t *pRTC);

/* Send binary data over the data channel. Returns 0 on success, -1 on failure */
XSTATUS DirectGate_WebRTC_Send(directgate_webrtc_t *pRTC, const uint8_t *pData, size_t nLen);

/* Check if the data channel is connected */
xbool_t DirectGate_WebRTC_IsConnected(const directgate_webrtc_t *pRTC);

/* Records that a data channel send failed. The session only stops preferring the
 * channel when it is really gone: a message above the peer's max-message-size
 * fails the same way, and one oversized reply must not move every later message
 * of the session onto the relay until the channel happens to be renegotiated. */
void DirectGate_WebRTC_NoteSendFailure(directgate_webrtc_t *pRTC);
xbool_t DirectGate_WebRTC_IsRelay(const directgate_webrtc_t *pRTC);

/* What the transport does by the clock, for every pass of the event loop: it sends the candidates kept back for
 * the other side's for long enough, and reads the active peer's route again. ICE moves from TURN to a direct pair,
 * or back, after it has completed and calls nobody; such a change is reported as one ICE announces would be. */
void DirectGate_WebRTC_Service(directgate_webrtc_t *pRTC, uint64_t nNowMs);
int DirectGate_WebRTC_GetBufferedAmount(const directgate_webrtc_t *pRTC);

/* Enable a send-only H.264 video track when answering a browser offer. */
void DirectGate_WebRTC_SetVideoEnabled(directgate_webrtc_t *pRTC, xbool_t bEnabled);
xbool_t DirectGate_WebRTC_HasVideoTrack(const directgate_webrtc_t *pRTC);
xbool_t DirectGate_WebRTC_IsVideoOpen(const directgate_webrtc_t *pRTC);
xbool_t DirectGate_WebRTC_TakeVideoKeyframeRequest(directgate_webrtc_t *pRTC);

/* Enable a send-only Opus audio track when answering a browser offer. The
 * track is negotiated whenever the offer advertises Opus, but nothing is sent
 * until the capture backend feeds frames (opt-in via desktop-control). */
void DirectGate_WebRTC_SetAudioEnabled(directgate_webrtc_t *pRTC, xbool_t bEnabled);
xbool_t DirectGate_WebRTC_HasAudioTrack(const directgate_webrtc_t *pRTC);
xbool_t DirectGate_WebRTC_IsAudioOpen(const directgate_webrtc_t *pRTC);

/* Consumes the latest RTCP receiver-report loss signal for the video track.
 * Returns XTRUE when a new report arrived since the last call and stores
 * the fraction-lost octet (lost packets * 256 / expected) in pFractionLost. */
xbool_t DirectGate_WebRTC_TakeVideoLossReport(directgate_webrtc_t *pRTC, uint8_t *pFractionLost);

/* Walks a compound RTCP datagram: reports whether it contains a keyframe
 * request (PLI/FIR) and the highest fraction-lost across RR/SR report blocks
 * for nMediaSsrc (-1 when no matching block is present). A zero SSRC matches
 * every block and is useful for parser-only tests. */
void DirectGate_WebRTC_ParseRtcp(const uint8_t *pData, size_t nSize,
                                 uint32_t nMediaSsrc,
                                 xbool_t *pKeyframeRequest, int *pFractionLost);

/* Locates the browser offer's recv-only Opus audio m-line and reports its
 * payload type and mid. Returns XFALSE when the offer advertises no Opus audio.
 * Exposed for tests. */
xbool_t DirectGate_WebRTC_ParseRemoteOpus(const char *pSdp, uint8_t *pPayloadType,
                                          char *pMid, size_t nMidSize);

/* Send one Annex-B H.264 access unit over the negotiated WebRTC media track.
 * Returns XSTDERR if no open video track is available or a packet send fails. */
XSTATUS DirectGate_WebRTC_SendH264AnnexB(directgate_webrtc_t *pRTC,
                                         const uint8_t *pData,
                                         size_t nLen,
                                         uint64_t nPtsUs);

/* Send one encoded Opus frame over the negotiated WebRTC audio track as a
 * single RTP packet (Opus frames stay under the RTP payload limit, so no
 * fragmentation). nPtsUs anchors the 48 kHz timestamp so audio and video
 * presentation stay aligned. Returns XSTDERR if no open audio track is
 * available or the packet send fails. */
XSTATUS DirectGate_WebRTC_SendOpus(directgate_webrtc_t *pRTC,
                                   const uint8_t *pData,
                                   size_t nLen,
                                   uint64_t nPtsUs);

/* Drain queued events and dispatch callbacks on the calling (main) thread */
void DirectGate_WebRTC_ProcessQueue(directgate_webrtc_t *pRTC);

/* Get the pipe read fd for event loop registration (-1 if not available) */
int DirectGate_WebRTC_GetPipeFd(const directgate_webrtc_t *pRTC);

/*!
 * @brief Is this SDP ICE candidate line anything other than UDP?
 *
 * The transport is the third whitespace-separated field of the candidate
 * grammar, with an optional "a=" prefix. Reports TCP only when that field is
 * positively present and not UDP: anything this cannot read is reported as
 * UDP so it still reaches libjuice, which is the real authority on candidate
 * syntax and rejects a malformed line before it can occupy a slot.
 */
xbool_t DirectGate_WebRTC_IsTcpCandidate(const char *pCandidate);

#ifdef __cplusplus
}
#endif

#endif
