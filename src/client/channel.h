/*!
 * @file directgate-agent/src/client/channel.h
 * @brief The data channel's life on the side that makes the offers: tries, the move to a direct route, the probe.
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

#ifndef __DIRECTGATE_CLIENT_CHANNEL_H__
#define __DIRECTGATE_CLIENT_CHANNEL_H__

#include "includes.h"
#include "webrtc.h"

#ifdef __cplusplus
extern "C" {
#endif

/* The rules the workspace follows, the same numbers: an offer has this long to bring a channel up, a round has this
   many offers, and a session kept after a round failed tries again on a schedule that doubles up to its cap */
#define DIRECTGATE_CHANNEL_ATTEMPT_MS       15000U
#define DIRECTGATE_CHANNEL_ATTEMPTS         3U
#define DIRECTGATE_CHANNEL_RECOVERY_MS      5000U
#define DIRECTGATE_CHANNEL_RECOVERY_MAX_MS  60000U

/* A channel through TURN looks for a direct route in the background: three times this far apart, then twice as far
   each time up to the cap. Moving to the direct route back to TURN starts the count again. */
#define DIRECTGATE_CHANNEL_UPGRADE_MS       10000U
#define DIRECTGATE_CHANNEL_UPGRADE_FAST     3U
#define DIRECTGATE_CHANNEL_UPGRADE_MAX_MS   300000U

/* Once the move is committed the old channel's end mark is waited for while the channel still brings something:
   until it has been silent this long, and never past the cap. Then the move is made anyway, and what was still in
   the old channel may be lost. The agent keeps a retired channel past the cap (DIRECTGATE_RTC_RETIRING_MAX_MS). */
#define DIRECTGATE_CHANNEL_DRAIN_MS         5000U
#define DIRECTGATE_CHANNEL_DRAIN_MAX_MS     60000U

/* An agent that does not mark the old channel's end is moved only when nothing went either way for this long */
#define DIRECTGATE_CHANNEL_QUIET_MS         1000U

/* A terminal's channel that brought nothing for this long is asked whether it lives, and given as long to answer */
#define DIRECTGATE_CHANNEL_PROBE_MS         5000U
#define DIRECTGATE_CHANNEL_PROBE_ANSWER_MS  5000U

typedef enum directgate_channel_event_ {
    DIRECTGATE_CHANNEL_NONE = 0,
    DIRECTGATE_CHANNEL_UP,              /* A channel opened: the first, or one that replaced a lost one */
    DIRECTGATE_CHANNEL_LOST,            /* The channel is gone, or stopped answering and was given up */
    DIRECTGATE_CHANNEL_SWAPPED,         /* Moved to the direct peer, nothing lost on the way */
    DIRECTGATE_CHANNEL_SWAP_LOSSY       /* Moved, but the old channel's end never came: some of it may be lost */
} directgate_channel_event_t;

/* What the session asks of its channel at this pass */
typedef struct directgate_channel_policy_ {
    xbool_t bKeep;                      /* Long-lived: a channel lost or never made is offered again (a terminal) */
    xbool_t bUpgrade;                   /* A direct route may be looked for: authenticated, on a channel, relay up */
    xbool_t bIdle;                      /* Nothing byte-exact in flight: an agent that does not drain may be moved */
    xbool_t bProbe;                     /* A silent channel is asked whether it lives, and replaced if not */
    xbool_t bDefer;                     /* No new offer now: one that is due waits (a kept connection at work) */
} directgate_channel_policy_t;

/* Sends a signal the channel makes itself (a commit, a probe) on the session's route. Below 0 when it could not. */
typedef int (*directgate_channel_send_fn)(void *pCtx, xjson_obj_t *pHeader);

typedef struct directgate_channel_ {
    directgate_webrtc_t *pRTC;
    directgate_channel_send_fn sendFn;
    void *pCtx;

    uint32_t nGeneration;               /* The newest generation offered; the first offer has none */
    xbool_t bOffered;                   /* An offer went out: every one after it names a newer generation */
    xbool_t bUnavailable;               /* The agent cannot set WebRTC up for this session: nothing is offered again */
    xbool_t bUp;                        /* A channel was open at the last pass */

    /* What the agent said of itself in its answer and its route hints */
    xbool_t bAgentMigrates;             /* It takes a background offer next to a working peer */
    xbool_t bAgentDrains;               /* It marks the end of a channel a move retired */
    xbool_t bAgentTurn;                 /* Its side of the route goes through TURN */
    uint32_t nReadyGeneration;          /* The background peer it said is ready on its side */

    /* The offer out for the current peer, and the round it belongs to */
    uint64_t nAttemptMs;
    uint32_t nAttempts;
    uint64_t nRecoveryMs;               /* When the next round starts; 0 when none is planned */
    uint32_t nRecoveryRound;

    /* The background peer */
    uint64_t nUpgradeDueMs;             /* When the next one is offered; 0 when none is planned */
    uint32_t nUpgrades;                 /* Offered since the route last went to TURN */
    uint64_t nUpgradeMs;                /* When the one out was offered */
    uint32_t nCommitGeneration;         /* Its commit went out: the old channel drains until its end mark */
    uint64_t nCommitMs;

    /* What the channel carried last, either way, and the probe out */
    uint64_t nHeardMs;
    uint64_t nSentMs;
    uint64_t nProbeMs;
    xbool_t bProbeAnswered;             /* The agent answered one: a probe it leaves unanswered is a dead channel */
    xbool_t bProbeOff;                  /* It left the first unanswered: it does not answer them, none is sent again */
} directgate_channel_t;

void DirectGate_Channel_Init(directgate_channel_t *pChannel, directgate_webrtc_t *pRTC,
                             directgate_channel_send_fn sendFn, void *pCtx);

/* An offer for the session's channel: the first, or one replacing a peer that is gone */
XSTATUS DirectGate_Channel_Offer(directgate_channel_t *pChannel, uint64_t nNowMs);

/* What the agent sent: its answer, a route hint, its background peer ready, the old channel's end mark */
XSTATUS DirectGate_Channel_OnAnswer(directgate_channel_t *pChannel, xjson_obj_t *pHeader, const char *pSdp);
void DirectGate_Channel_OnTransport(directgate_channel_t *pChannel, xjson_obj_t *pHeader);
void DirectGate_Channel_OnReady(directgate_channel_t *pChannel, xjson_obj_t *pHeader);
void DirectGate_Channel_OnDrained(directgate_channel_t *pChannel, xjson_obj_t *pHeader);
void DirectGate_Channel_SetUnavailable(directgate_channel_t *pChannel);

/* The channel carried a message: in, or out */
void DirectGate_Channel_OnHeard(directgate_channel_t *pChannel, uint64_t nNowMs);
void DirectGate_Channel_OnSent(directgate_channel_t *pChannel, uint64_t nNowMs);

/* The agent answered a probe on the channel */
void DirectGate_Channel_OnPong(directgate_channel_t *pChannel, uint64_t nNowMs);

/* A move was committed and the old channel drains: what the session sends waits for the swap */
xbool_t DirectGate_Channel_IsHolding(const directgate_channel_t *pChannel);

/* Every pass, outside the channel's own dispatch: what happened to the channel since the last one */
directgate_channel_event_t DirectGate_Channel_Service(directgate_channel_t *pChannel,
                                                      const directgate_channel_policy_t *pPolicy,
                                                      uint64_t nNowMs);

#ifdef __cplusplus
}
#endif

#endif
