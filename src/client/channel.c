/*!
 * @file directgate-agent/src/client/channel.c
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

#include "channel.h"
#include "protocol.h"

/* How many times the upgrade's delay doubles before it stays at the cap */
#define DIRECTGATE_CHANNEL_UPGRADE_DOUBLINGS 5U

void DirectGate_Channel_Init(directgate_channel_t *pChannel, directgate_webrtc_t *pRTC,
                             directgate_channel_send_fn sendFn, void *pCtx)
{
    XCHECK_VOID((pChannel != NULL));
    memset(pChannel, 0, sizeof(*pChannel));
    pChannel->pRTC = pRTC;
    pChannel->sendFn = sendFn;
    pChannel->pCtx = pCtx;
}

/* The generation a message names, 0 when it names none */
static uint32_t DirectGate_Channel_Generation(xjson_obj_t *pHeader)
{
    return pHeader != NULL ? XJSON_GetU32(XJSON_GetObject(pHeader, "generation")) : 0;
}

XSTATUS DirectGate_Channel_Offer(directgate_channel_t *pChannel, uint64_t nNowMs)
{
    XCHECK((pChannel != NULL && pChannel->pRTC != NULL), XSTDERR);
    XCHECK_NL((!pChannel->bUnavailable), XSTDERR);
    directgate_webrtc_t *pRTC = pChannel->pRTC;

    /* The first offer names no generation, as dg's always did; every one after it a newer one,
       which the agent takes as the peer that replaces whatever it has. The counter scope moves with it. */
    pRTC->bOfferer = XTRUE;
    if (pChannel->bOffered) pChannel->nGeneration++;
    pChannel->bOffered = XTRUE;

    pRTC->nSignalGeneration = pChannel->nGeneration;
    pChannel->nAttemptMs = nNowMs;
    pChannel->nAttempts++;
    pChannel->nRecoveryMs = 0;
    pChannel->nUpgradeDueMs = 0;
    pChannel->nReadyGeneration = 0;
    pChannel->nCommitGeneration = 0;
    pChannel->bAgentTurn = XFALSE;
    pChannel->nProbeMs = 0;

    if (DirectGate_WebRTC_CreateOffer(pRTC) == XSTDOK) return XSTDOK;
    pChannel->nAttemptMs = 0;
    return XSTDERR;
}

XSTATUS DirectGate_Channel_OnAnswer(directgate_channel_t *pChannel, xjson_obj_t *pHeader, const char *pSdp)
{
    XCHECK((pChannel != NULL && pChannel->pRTC != NULL), XSTDERR);
    XCHECK((xstrused(pSdp)), XSTDERR);
    uint32_t nGeneration = DirectGate_Channel_Generation(pHeader);

    /* Said by an answer to the current peer, it holds for the session: what a background peer's says is the same */
    if (pHeader != NULL)
    {
        if (XJSON_GetBool(XJSON_GetObject(pHeader, "p2pMigration"))) pChannel->bAgentMigrates = XTRUE;
        if (XJSON_GetBool(XJSON_GetObject(pHeader, "migrationDrain"))) pChannel->bAgentDrains = XTRUE;
    }

    return DirectGate_WebRTC_ApplyAnswer(pChannel->pRTC, pSdp, nGeneration);
}

void DirectGate_Channel_OnTransport(directgate_channel_t *pChannel, xjson_obj_t *pHeader)
{
    XCHECK_VOID((pChannel != NULL && pChannel->pRTC != NULL && pHeader != NULL));

    /* A hint for a peer that is no longer the current one says nothing of the route */
    uint32_t nGeneration = DirectGate_Channel_Generation(pHeader);
    if (nGeneration && nGeneration != pChannel->pRTC->nSignalGeneration) return;

    if (XJSON_GetBool(XJSON_GetObject(pHeader, "p2pMigration"))) pChannel->bAgentMigrates = XTRUE;
    if (XJSON_GetBool(XJSON_GetObject(pHeader, "migrationDrain"))) pChannel->bAgentDrains = XTRUE;

    xbool_t bTurn = XJSON_GetBool(XJSON_GetObject(pHeader, "relay")) ? XTRUE : XFALSE;
    if (bTurn && !pChannel->bAgentTurn) xlogi("RTC: The agent's side of the route goes through TURN");
    pChannel->bAgentTurn = bTurn;
}

void DirectGate_Channel_OnReady(directgate_channel_t *pChannel, xjson_obj_t *pHeader)
{
    XCHECK_VOID((pChannel != NULL && pChannel->pRTC != NULL));
    uint32_t nGeneration = DirectGate_Channel_Generation(pHeader);
    if (!nGeneration || nGeneration != pChannel->pRTC->nPendingSignalGeneration) return;

    xlogi("RTC: The agent's half of the direct route is ready: generation(%u)", nGeneration);
    pChannel->nReadyGeneration = nGeneration;
}

/* The agent's last message on the old channel: everything it sent there has been dispatched, the swap is now */
void DirectGate_Channel_OnDrained(directgate_channel_t *pChannel, xjson_obj_t *pHeader)
{
    XCHECK_VOID((pChannel != NULL && pChannel->pRTC != NULL));
    uint32_t nGeneration = DirectGate_Channel_Generation(pHeader);
    XCHECK_VOID_NL((pChannel->nCommitGeneration && nGeneration == pChannel->nCommitGeneration));
    DirectGate_WebRTC_PromoteOffered(pChannel->pRTC, XTRUE);
}

void DirectGate_Channel_SetUnavailable(directgate_channel_t *pChannel)
{
    XCHECK_VOID((pChannel != NULL));
    pChannel->bUnavailable = XTRUE;
    pChannel->nAttemptMs = 0;
    pChannel->nRecoveryMs = 0;
    pChannel->nUpgradeDueMs = 0;
}

void DirectGate_Channel_OnHeard(directgate_channel_t *pChannel, uint64_t nNowMs)
{
    XCHECK_VOID_NL((pChannel != NULL));
    pChannel->nHeardMs = nNowMs;
}

void DirectGate_Channel_OnSent(directgate_channel_t *pChannel, uint64_t nNowMs)
{
    XCHECK_VOID_NL((pChannel != NULL));
    pChannel->nSentMs = nNowMs;
}

void DirectGate_Channel_OnPong(directgate_channel_t *pChannel, uint64_t nNowMs)
{
    XCHECK_VOID_NL((pChannel != NULL));
    pChannel->bProbeAnswered = XTRUE;
    pChannel->nHeardMs = nNowMs;
}

xbool_t DirectGate_Channel_IsHolding(const directgate_channel_t *pChannel)
{
    XCHECK_NL((pChannel != NULL), XFALSE);
    return pChannel->nCommitGeneration ? XTRUE : XFALSE;
}

/* 10 s for the first three, then twice as long each time, at most five times over, and never past five minutes */
static uint32_t DirectGate_Channel_UpgradeDelay(uint32_t nUpgrades)
{
    uint32_t nDoublings = nUpgrades >= DIRECTGATE_CHANNEL_UPGRADE_FAST ? nUpgrades - (DIRECTGATE_CHANNEL_UPGRADE_FAST - 1) : 0;
    if (nDoublings > DIRECTGATE_CHANNEL_UPGRADE_DOUBLINGS) nDoublings = DIRECTGATE_CHANNEL_UPGRADE_DOUBLINGS;

    uint64_t nDelay = (uint64_t)DIRECTGATE_CHANNEL_UPGRADE_MS << nDoublings;
    return nDelay > DIRECTGATE_CHANNEL_UPGRADE_MAX_MS ? DIRECTGATE_CHANNEL_UPGRADE_MAX_MS : (uint32_t)nDelay;
}

/* 5 s, 10 s, 20 s ... up to a minute between rounds */
static uint32_t DirectGate_Channel_RecoveryDelay(uint32_t nRound)
{
    uint32_t nShift = nRound > 4 ? 4 : nRound;
    uint64_t nDelay = (uint64_t)DIRECTGATE_CHANNEL_RECOVERY_MS << nShift;
    return nDelay > DIRECTGATE_CHANNEL_RECOVERY_MAX_MS ? DIRECTGATE_CHANNEL_RECOVERY_MAX_MS : (uint32_t)nDelay;
}

static int DirectGate_Channel_Signal(directgate_channel_t *pChannel, xjson_obj_t *pHeader)
{
    XCHECK((pHeader != NULL), XSTDERR);
    int nStatus = pChannel->sendFn != NULL ? pChannel->sendFn(pChannel->pCtx, pHeader) : XSTDERR;
    XJSON_FreeObject(pHeader);
    return nStatus;
}

/* The background peer is ready on both sides: the agent is told to move. One that drains moves its side now and
   marks the old channel's end, and this side moves when that mark comes; one that does not, now, on both sides. */
static directgate_channel_event_t DirectGate_Channel_Commit(directgate_channel_t *pChannel, uint64_t nNowMs)
{
    directgate_webrtc_t *pRTC = pChannel->pRTC;
    uint32_t nGeneration = pRTC->nPendingSignalGeneration;

    xjson_obj_t *pHeader = DirectGate_Proto_BuildWebRTC("migration-commit", 0);
    if (pHeader != NULL && XJSON_AddU32(pHeader, "generation", nGeneration) != XJSON_ERR_NONE)
    {
        XJSON_FreeObject(pHeader);
        pHeader = NULL;
    }

    if (pHeader != NULL && pChannel->bAgentDrains) XJSON_AddBool(pHeader, "drain", XTRUE);

    if (DirectGate_Channel_Signal(pChannel, pHeader) < 0)
    {
        xlogw("RTC: The move to the direct route could not be committed: generation(%u)", nGeneration);
        DirectGate_WebRTC_DropPending(pRTC);
        return DIRECTGATE_CHANNEL_NONE;
    }

    if (pChannel->bAgentDrains)
    {
        xlogi("RTC: Committed the move to the direct route, the old channel drains: generation(%u)", nGeneration);
        pRTC->bSwapCommitted = XTRUE;
        pChannel->nCommitGeneration = nGeneration;
        pChannel->nCommitMs = nNowMs;
        return DIRECTGATE_CHANNEL_NONE;
    }

    XCHECK_NL((DirectGate_WebRTC_PromoteOffered(pRTC, XTRUE) == XSTDOK), DIRECTGATE_CHANNEL_NONE);
    DirectGate_WebRTC_TakeSwapped(pRTC);
    return DIRECTGATE_CHANNEL_SWAPPED;
}

/* A channel through TURN looks for a direct route: a background peer is offered on schedule, and once both halves
   are ready the session moves - at once with an agent that drains, when nothing is in flight with one that does not */
static directgate_channel_event_t DirectGate_Channel_Upgrade(directgate_channel_t *pChannel,
                                                             const directgate_channel_policy_t *pPolicy,
                                                             uint64_t nNowMs)
{
    directgate_webrtc_t *pRTC = pChannel->pRTC;
    xbool_t bTurn = (DirectGate_WebRTC_IsRelay(pRTC) || pChannel->bAgentTurn) ? XTRUE : XFALSE;

    if (!bTurn || !pChannel->bAgentMigrates || !pPolicy->bUpgrade)
    {
        /* Back on a direct route: the next time it goes to TURN, the count starts over */
        if (!bTurn) pChannel->nUpgrades = 0;
        pChannel->nUpgradeDueMs = 0;
        DirectGate_WebRTC_DropPending(pRTC);
        return DIRECTGATE_CHANNEL_NONE;
    }

    if (!DirectGate_WebRTC_HasPending(pRTC))
    {
        if (!pChannel->nUpgradeDueMs)
        {
            uint32_t nDelayMs = DirectGate_Channel_UpgradeDelay(pChannel->nUpgrades);
            pChannel->nUpgradeDueMs = nNowMs + nDelayMs;
            xlogd("RTC: Looking for a direct route in %u ms: attempt(%u)", nDelayMs, pChannel->nUpgrades + 1);
            return DIRECTGATE_CHANNEL_NONE;
        }

        if (nNowMs < pChannel->nUpgradeDueMs) return DIRECTGATE_CHANNEL_NONE;
        pChannel->nUpgradeDueMs = 0;
        pChannel->nUpgrades++;
        pChannel->nReadyGeneration = 0;
        pChannel->nUpgradeMs = nNowMs;

        if (DirectGate_WebRTC_CreatePendingOffer(pRTC, pChannel->nGeneration + 1) == XSTDOK)
        {
            pChannel->nGeneration++;
            xlogi("RTC: Looking for a direct route in the background: generation(%u)", pChannel->nGeneration);
        }

        return DIRECTGATE_CHANNEL_NONE;
    }

    xbool_t bReady = (DirectGate_WebRTC_IsPendingReady(pRTC) &&
                      pChannel->nReadyGeneration == pRTC->nPendingSignalGeneration) ? XTRUE : XFALSE;

    if (!bReady)
    {
        if (nNowMs - pChannel->nUpgradeMs < DIRECTGATE_CHANNEL_ATTEMPT_MS) return DIRECTGATE_CHANNEL_NONE;
        xlogi("RTC: No direct route came up, staying on TURN: generation(%u)", pRTC->nPendingSignalGeneration);
        DirectGate_WebRTC_DropPending(pRTC);
        return DIRECTGATE_CHANNEL_NONE;
    }

    /* An agent that drops the old channel's tail is moved only with nothing in flight, either way */
    if (!pChannel->bAgentDrains)
    {
        uint64_t nLastMs = pChannel->nHeardMs > pChannel->nSentMs ? pChannel->nHeardMs : pChannel->nSentMs;
        if (!pPolicy->bIdle || nNowMs - nLastMs < DIRECTGATE_CHANNEL_QUIET_MS) return DIRECTGATE_CHANNEL_NONE;
    }

    return DirectGate_Channel_Commit(pChannel, nNowMs);
}

/* A silent channel is asked whether it lives; one that does not answer in time is given up */
static directgate_channel_event_t DirectGate_Channel_Probe(directgate_channel_t *pChannel, uint64_t nNowMs)
{
    if (pChannel->bProbeOff) return DIRECTGATE_CHANNEL_NONE;

    if (pChannel->nProbeMs && pChannel->nHeardMs < pChannel->nProbeMs)
    {
        if (nNowMs - pChannel->nProbeMs < DIRECTGATE_CHANNEL_PROBE_ANSWER_MS) return DIRECTGATE_CHANNEL_NONE;

        /* An agent that never answered one may not know them: its silence proves nothing, and it is not asked again */
        if (!pChannel->bProbeAnswered)
        {
            xlogd("RTC: The agent does not answer channel probes, none is sent again");
            pChannel->bProbeOff = XTRUE;
            return DIRECTGATE_CHANNEL_NONE;
        }

        xlogn("RTC: The data channel stopped answering, it is replaced: silentMs(%llu)",
            (unsigned long long)(nNowMs - pChannel->nHeardMs));

        DirectGate_WebRTC_Destroy(pChannel->pRTC);
        pChannel->nProbeMs = 0;
        pChannel->bUp = XFALSE;
        return DIRECTGATE_CHANNEL_LOST;
    }

    if (nNowMs - pChannel->nHeardMs < DIRECTGATE_CHANNEL_PROBE_MS) return DIRECTGATE_CHANNEL_NONE;
    if (pChannel->nProbeMs && nNowMs - pChannel->nProbeMs < DIRECTGATE_CHANNEL_PROBE_MS) return DIRECTGATE_CHANNEL_NONE;

    pChannel->nProbeMs = nNowMs;
    DirectGate_Channel_Signal(pChannel, DirectGate_Proto_BuildKeepalive("ping", 0));
    return DIRECTGATE_CHANNEL_NONE;
}

/* No channel: a kept session offers again, a round at a time, and after a round that failed, on the schedule */
static void DirectGate_Channel_Retry(directgate_channel_t *pChannel, const directgate_channel_policy_t *pPolicy, uint64_t nNowMs)
{
    if (pChannel->nAttemptMs && nNowMs - pChannel->nAttemptMs >= DIRECTGATE_CHANNEL_ATTEMPT_MS)
    {
        xlogn("RTC: No data channel came up in time: attempt(%u)", pChannel->nAttempts);
        pChannel->nAttemptMs = 0;

        if (pPolicy->bKeep)
        {
            DirectGate_WebRTC_Destroy(pChannel->pRTC);

            if (pChannel->nAttempts < DIRECTGATE_CHANNEL_ATTEMPTS) pChannel->nRecoveryMs = nNowMs;
            else
            {
                uint32_t nDelayMs = DirectGate_Channel_RecoveryDelay(pChannel->nRecoveryRound++);
                xlogn("RTC: The session stays on the relay, WebRTC is tried again in %u ms", nDelayMs);
                pChannel->nRecoveryMs = nNowMs + nDelayMs;
                pChannel->nAttempts = 0;
            }
        }
    }

    if (!pPolicy->bKeep || pPolicy->bDefer || !pChannel->nRecoveryMs || nNowMs < pChannel->nRecoveryMs) return;
    if (DirectGate_Channel_Offer(pChannel, nNowMs) != XSTDOK)
        pChannel->nRecoveryMs = nNowMs + DirectGate_Channel_RecoveryDelay(pChannel->nRecoveryRound++);
    else xlogn("RTC: P2P offer sent again: generation(%u)", pChannel->nGeneration);
}

directgate_channel_event_t DirectGate_Channel_Service(directgate_channel_t *pChannel,
                                                      const directgate_channel_policy_t *pPolicy,
                                                      uint64_t nNowMs)
{
    XCHECK((pChannel != NULL && pChannel->pRTC != NULL && pPolicy != NULL), DIRECTGATE_CHANNEL_NONE);
    directgate_webrtc_t *pRTC = pChannel->pRTC;
    DirectGate_WebRTC_Service(pRTC, nNowMs);

    /* The queue made the swap: the old channel's end came, or it closed */
    if (DirectGate_WebRTC_TakeSwapped(pRTC))
    {
        xlogn("RTC: The session moved to a direct route: generation(%u)", pRTC->nSignalGeneration);
        pChannel->nCommitGeneration = 0;
        pChannel->bAgentTurn = XFALSE;
        pChannel->nProbeMs = 0;
        pChannel->nHeardMs = nNowMs;
        return DIRECTGATE_CHANNEL_SWAPPED;
    }

    if (pChannel->nCommitGeneration)
    {
        /* The background peer failed after the commit: neither route can be counted on to have it all */
        if (!DirectGate_WebRTC_HasPending(pRTC))
        {
            xlogw("RTC: The direct route failed while the session moved to it: generation(%u)", pChannel->nCommitGeneration);
            pChannel->nCommitGeneration = 0;
            DirectGate_WebRTC_Destroy(pRTC);
            pChannel->bUp = XFALSE;
            if (pPolicy->bKeep) pChannel->nRecoveryMs = nNowMs;
            return DIRECTGATE_CHANNEL_LOST;
        }

        /* The old channel drains for as long as it brings something: what it brings is dispatched, so a channel
           heard from lately is one still at it. One silent for long, one gone, or one past the cap is not waited for. */
        uint64_t nLastMs = pChannel->nHeardMs > pChannel->nCommitMs ? pChannel->nHeardMs : pChannel->nCommitMs;
        if (!pRTC->bOldClosed && nNowMs - nLastMs < DIRECTGATE_CHANNEL_DRAIN_MS &&
            nNowMs - pChannel->nCommitMs < DIRECTGATE_CHANNEL_DRAIN_MAX_MS) return DIRECTGATE_CHANNEL_NONE;

        xlogw("RTC: The old channel's end never came, moving without it: generation(%u), closed(%d), drainMs(%llu)",
            pChannel->nCommitGeneration, pRTC->bOldClosed, (unsigned long long)(nNowMs - pChannel->nCommitMs));

        /* What the new channel brought meanwhile is handed on only where nothing exact is in flight: past a gap, it
           would be bytes out of place, and the operation that had them ends instead (DIRECTGATE_CHANNEL_SWAP_LOSSY) */
        pChannel->nCommitGeneration = 0;
        DirectGate_WebRTC_PromoteOffered(pRTC, pPolicy->bIdle);
        DirectGate_WebRTC_TakeSwapped(pRTC);
        pChannel->bAgentTurn = XFALSE;
        pChannel->nHeardMs = nNowMs;
        return DIRECTGATE_CHANNEL_SWAP_LOSSY;
    }

    if (DirectGate_WebRTC_IsConnected(pRTC))
    {
        if (!pChannel->bUp)
        {
            pChannel->bUp = XTRUE;
            pChannel->nAttemptMs = 0;
            pChannel->nAttempts = 0;
            pChannel->nRecoveryMs = 0;
            pChannel->nRecoveryRound = 0;
            pChannel->nHeardMs = nNowMs;
            pChannel->nProbeMs = 0;

            /* The first probe goes at once, while the channel is known to be good: the agent's answer is what makes
               its later silence on the channel mean a dead channel (DirectGate_Channel_Probe) */
            if (pPolicy->bProbe && !pChannel->bProbeAnswered && !pChannel->bProbeOff)
            {
                pChannel->nProbeMs = nNowMs;
                DirectGate_Channel_Signal(pChannel, DirectGate_Proto_BuildKeepalive("ping", 0));
            }

            return DIRECTGATE_CHANNEL_UP;
        }

        if (pPolicy->bProbe)
        {
            directgate_channel_event_t eEvent = DirectGate_Channel_Probe(pChannel, nNowMs);
            if (eEvent != DIRECTGATE_CHANNEL_NONE)
            {
                if (pPolicy->bKeep) pChannel->nRecoveryMs = nNowMs;
                return eEvent;
            }
        }

        return DirectGate_Channel_Upgrade(pChannel, pPolicy, nNowMs);
    }

    if (pChannel->bUp)
    {
        xlogn("RTC: The data channel was lost");
        pChannel->bUp = XFALSE;
        pChannel->nUpgradeDueMs = 0;
        DirectGate_WebRTC_DropPending(pRTC);

        /* A kept session offers again at once, as the workspace does, and carries on over the relay meanwhile */
        if (pPolicy->bKeep && !pChannel->bUnavailable)
        {
            pChannel->nAttempts = 0;
            pChannel->nRecoveryMs = nNowMs;
        }

        return DIRECTGATE_CHANNEL_LOST;
    }

    if (!pChannel->bUnavailable) DirectGate_Channel_Retry(pChannel, pPolicy, nNowMs);
    return DIRECTGATE_CHANNEL_NONE;
}
