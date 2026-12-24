/*
 * dg's data channel, on the side that makes the offers (src/client/channel.c): the tries and the rounds after a failed
 * one, the move from TURN to a direct route - drained, or at a quiet moment with an agent that does not drain - and
 * the probe of a silent channel. The peer under it is a stand-in, and the clock is the one each pass is given, so
 * every deadline is a number here and nothing depends on how fast the machine is.
 */

#include <stdio.h>
#include <string.h>

#include "src/client/channel.h"
#include "src/common/protocol.h"

#define CHECK(cond, msg) \
    do { \
        if (!(cond)) { \
            fprintf(stderr, "client_channel_smoke: %s (line %d)\n", msg, __LINE__); \
            return 1; \
        } \
    } while (0)

/* --- The peer: what the channel asks of it, and what the case makes it answer ---------------------------------- */

static int g_nOffers;
static int g_nPendingOffers;
static int g_nDestroys;
static int g_nDrops;
static uint32_t g_nAnswerGeneration;
static xbool_t g_bOfferFails;
static xbool_t g_bPendingFails;
static xbool_t g_bRelay;
static xbool_t g_bIceMoved;
static uint64_t g_nRouteMs;

XSTATUS DirectGate_WebRTC_CreateOffer(directgate_webrtc_t *pRTC)
{
    (void)pRTC;
    g_nOffers++;
    return g_bOfferFails ? XSTDERR : XSTDOK;
}

XSTATUS DirectGate_WebRTC_ApplyAnswer(directgate_webrtc_t *pRTC, const char *pSdp, uint32_t nGeneration)
{
    (void)pRTC;
    (void)pSdp;
    g_nAnswerGeneration = nGeneration;
    return XSTDOK;
}

xbool_t DirectGate_WebRTC_IsConnected(const directgate_webrtc_t *pRTC)
{
    return pRTC != NULL ? pRTC->bConnected : XFALSE;
}

xbool_t DirectGate_WebRTC_IsRelay(const directgate_webrtc_t *pRTC)
{
    (void)pRTC;
    return g_bRelay;
}

/* ICE moved to a direct pair since the last look, which is what a look finds out */
void DirectGate_WebRTC_Service(directgate_webrtc_t *pRTC, uint64_t nNowMs)
{
    (void)pRTC;
    g_nRouteMs = nNowMs;
    if (g_bIceMoved) g_bRelay = XFALSE;
    g_bIceMoved = XFALSE;
}

xbool_t DirectGate_WebRTC_HasPending(const directgate_webrtc_t *pRTC)
{
    return pRTC->nPendingPeerConnectionID >= 0 ? XTRUE : XFALSE;
}

XSTATUS DirectGate_WebRTC_CreatePendingOffer(directgate_webrtc_t *pRTC, uint32_t nGeneration)
{
    g_nPendingOffers++;
    if (g_bPendingFails) return XSTDERR;

    pRTC->nPendingPeerConnectionID = 100 + (int)nGeneration;
    pRTC->nPendingSignalGeneration = nGeneration;
    pRTC->bPendingDirect = XFALSE;
    pRTC->bPendingDataOpen = XFALSE;
    return XSTDOK;
}

xbool_t DirectGate_WebRTC_IsPendingReady(const directgate_webrtc_t *pRTC)
{
    return (pRTC->nPendingPeerConnectionID >= 0 && pRTC->bPendingDirect && pRTC->bPendingDataOpen) ? XTRUE : XFALSE;
}

void DirectGate_WebRTC_DropPending(directgate_webrtc_t *pRTC)
{
    if (pRTC->nPendingPeerConnectionID < 0) return;
    g_nDrops++;
    pRTC->nPendingPeerConnectionID = -1;
    pRTC->nPendingSignalGeneration = 0;
    pRTC->bPendingDirect = XFALSE;
    pRTC->bPendingDataOpen = XFALSE;
    pRTC->bSwapCommitted = XFALSE;
}

static int g_nReleased = -1;

XSTATUS DirectGate_WebRTC_PromoteOffered(directgate_webrtc_t *pRTC, xbool_t bRelease)
{
    if (!pRTC->bOfferer || pRTC->nPendingPeerConnectionID < 0 || !pRTC->bPendingDataOpen) return XSTDERR;
    g_nReleased = bRelease ? 1 : 0;
    pRTC->bOldClosed = XFALSE;
    pRTC->nSignalGeneration = pRTC->nPendingSignalGeneration;
    pRTC->nPendingPeerConnectionID = -1;
    pRTC->nPendingSignalGeneration = 0;
    pRTC->bSwapCommitted = XFALSE;
    pRTC->bSwapped = XTRUE;
    return XSTDOK;
}

xbool_t DirectGate_WebRTC_TakeSwapped(directgate_webrtc_t *pRTC)
{
    if (!pRTC->bSwapped) return XFALSE;
    pRTC->bSwapped = XFALSE;
    return XTRUE;
}

void DirectGate_WebRTC_Destroy(directgate_webrtc_t *pRTC)
{
    g_nDestroys++;
    pRTC->bConnected = XFALSE;
    pRTC->nPendingPeerConnectionID = -1;
    pRTC->nPendingSignalGeneration = 0;
}

/* --- The session's route for the channel's own signals --------------------------------------------------------- */

static int g_nSent;
static int g_nSendStatus = XAPI_CONTINUE;
static char g_sType[32];
static char g_sAction[64];
static uint32_t g_nSentGeneration;
static xbool_t g_bSentDrain;

static int send_signal(void *pCtx, xjson_obj_t *pHeader)
{
    (void)pCtx;
    g_nSent++;

    const char *pType = XJSON_GetString(XJSON_GetObject(pHeader, "type"));
    const char *pAction = XJSON_GetString(XJSON_GetObject(pHeader, "action"));
    xstrncpy(g_sType, sizeof(g_sType), pType != NULL ? pType : "");
    xstrncpy(g_sAction, sizeof(g_sAction), pAction != NULL ? pAction : "");
    g_nSentGeneration = XJSON_GetU32(XJSON_GetObject(pHeader, "generation"));
    g_bSentDrain = XJSON_GetBool(XJSON_GetObject(pHeader, "drain"));
    return g_nSendStatus;
}

static directgate_webrtc_t g_rtc;
static directgate_channel_t g_ch;

static void reset(void)
{
    memset(&g_rtc, 0, sizeof(g_rtc));
    g_rtc.nPeerConnectionID = -1;
    g_rtc.nDataChannelID = -1;
    g_rtc.nPendingPeerConnectionID = -1;
    DirectGate_Channel_Init(&g_ch, &g_rtc, send_signal, NULL);

    g_nOffers = 0;
    g_nPendingOffers = 0;
    g_nDestroys = 0;
    g_nDrops = 0;
    g_nSent = 0;
    g_nSendStatus = XAPI_CONTINUE;
    g_bOfferFails = XFALSE;
    g_bPendingFails = XFALSE;
    g_bRelay = XFALSE;
    g_bIceMoved = XFALSE;
    g_nReleased = -1;
    g_sAction[0] = '\0';
}

/* A terminal's channel: kept, probed, moved to a direct route when there is one, and idle */
static const directgate_channel_policy_t g_terminal = { XTRUE, XTRUE, XTRUE, XTRUE, XFALSE };

/* A remote operation's: its first channel only, and moved only when the case says it may be */
static const directgate_channel_policy_t g_remote = { XFALSE, XTRUE, XFALSE, XFALSE, XFALSE };

/* A terminal's, never probed: the moves are checked on a channel that is not pinged in its silences, check_probe's */
static const directgate_channel_policy_t g_moving = { XTRUE, XTRUE, XTRUE, XFALSE, XFALSE };

static directgate_channel_event_t pass(const directgate_channel_policy_t *pPolicy, uint64_t nNowMs)
{
    return DirectGate_Channel_Service(&g_ch, pPolicy, nNowMs);
}

static xjson_obj_t* header_with(const char *pFlag, xbool_t bValue, const char *pFlag2, uint32_t nGeneration)
{
    xjson_obj_t *pHeader = XJSON_NewObject(NULL, NULL, XTRUE);
    if (pHeader == NULL) return NULL;
    if (pFlag != NULL) XJSON_AddBool(pHeader, pFlag, bValue);
    if (pFlag2 != NULL) XJSON_AddBool(pHeader, pFlag2, XTRUE);
    if (nGeneration) XJSON_AddU32(pHeader, "generation", nGeneration);
    return pHeader;
}

/* --- The cases -------------------------------------------------------------------------------------------------- */

static int check_guards(void)
{
    reset();
    directgate_channel_policy_t policy = g_terminal;
    CHECK(DirectGate_Channel_Service(NULL, &policy, 0) == DIRECTGATE_CHANNEL_NONE &&
        DirectGate_Channel_Service(&g_ch, NULL, 0) == DIRECTGATE_CHANNEL_NONE, "a pass needs a channel and a policy");
    CHECK(DirectGate_Channel_Offer(NULL, 0) == XSTDERR, "an offer needs a channel");
    CHECK(DirectGate_Channel_OnAnswer(&g_ch, NULL, NULL) == XSTDERR, "an answer needs its description");
    CHECK(!DirectGate_Channel_IsHolding(NULL) && !DirectGate_Channel_IsHolding(&g_ch), "nothing is held at first");

    DirectGate_Channel_Init(NULL, &g_rtc, send_signal, NULL);
    DirectGate_Channel_OnTransport(&g_ch, NULL);
    DirectGate_Channel_OnTransport(NULL, NULL);
    DirectGate_Channel_OnReady(NULL, NULL);
    DirectGate_Channel_OnDrained(NULL, NULL);
    DirectGate_Channel_SetUnavailable(NULL);
    DirectGate_Channel_OnHeard(NULL, 0);
    DirectGate_Channel_OnSent(NULL, 0);
    DirectGate_Channel_OnPong(NULL, 0);
    return 0;
}

/* The workspace's schedule: three offers of 15 s a round, then 5, 10, 20, 40 and every 60 s between rounds. The
   clock starts at a second: a monotonic clock is never at 0, which the code takes for "not set". */
static int check_tries(void)
{
    reset();
    CHECK(DirectGate_Channel_Offer(&g_ch, 1000) == XSTDOK && g_rtc.bOfferer && g_ch.nGeneration == 0 && g_nOffers == 1,
        "the first offer names no generation, as dg's always did");

    xjson_obj_t *pAnswer = header_with("p2pMigration", XTRUE, "migrationDrain", 0);
    CHECK(DirectGate_Channel_OnAnswer(&g_ch, pAnswer, "v=0") == XSTDOK && g_nAnswerGeneration == 0 &&
        g_ch.bAgentMigrates && g_ch.bAgentDrains, "the answer says the agent moves channels and drains the old one");
    XJSON_FreeObject(pAnswer);

    CHECK(pass(&g_terminal, 15999) == DIRECTGATE_CHANNEL_NONE && g_nOffers == 1, "an offer has its 15 s");
    CHECK(pass(&g_terminal, 16000) == DIRECTGATE_CHANNEL_NONE && g_nOffers == 2 && g_nDestroys == 1 &&
        g_ch.nGeneration == 1 && g_rtc.nSignalGeneration == 1, "then the peer goes and the next offer names a newer one");
    CHECK(pass(&g_terminal, 31000) == DIRECTGATE_CHANNEL_NONE && g_nOffers == 3, "the round's third offer");

    /* The rounds after: each waits longer, up to a minute */
    static const uint64_t nRounds[] = { 5000, 10000, 20000, 40000, 60000, 60000 };
    uint64_t nNowMs = 46000;

    for (size_t i = 0; i < sizeof(nRounds) / sizeof(nRounds[0]); i++)
    {
        CHECK(pass(&g_terminal, nNowMs) == DIRECTGATE_CHANNEL_NONE, "a round ends without a channel");
        int nOffers = g_nOffers;
        uint64_t nDueMs = nNowMs + nRounds[i];
        CHECK(pass(&g_terminal, nDueMs - 1) == DIRECTGATE_CHANNEL_NONE && g_nOffers == nOffers, "the next waits its turn");
        CHECK(pass(&g_terminal, nDueMs) == DIRECTGATE_CHANNEL_NONE && g_nOffers == nOffers + 1, "and then is offered");
        CHECK(pass(&g_terminal, nDueMs + 15000) == DIRECTGATE_CHANNEL_NONE &&
            pass(&g_terminal, nDueMs + 30000) == DIRECTGATE_CHANNEL_NONE && g_nOffers == nOffers + 3,
            "a round is three offers");
        nNowMs = nDueMs + 45000;
    }

    /* An offer that cannot be made waits for the round after */
    g_bOfferFails = XTRUE;
    CHECK(pass(&g_terminal, nNowMs) == DIRECTGATE_CHANNEL_NONE, "the round ends");
    int nOffers = g_nOffers;
    CHECK(pass(&g_terminal, nNowMs + 60000) == DIRECTGATE_CHANNEL_NONE && g_nOffers == nOffers + 1, "an offer fails");
    CHECK(pass(&g_terminal, nNowMs + 60001) == DIRECTGATE_CHANNEL_NONE && g_nOffers == nOffers + 1,
        "and the next waits a round's time, not a pass");
    g_bOfferFails = XFALSE;

    /* The channel opens: the schedule starts over, and its loss is offered again at once */
    g_rtc.bConnected = XTRUE;
    CHECK(pass(&g_terminal, 1000000) == DIRECTGATE_CHANNEL_UP && g_ch.nAttempts == 0 && g_ch.nRecoveryRound == 0,
        "a channel up ends the tries");
    CHECK(pass(&g_terminal, 1000001) == DIRECTGATE_CHANNEL_NONE, "and is up only once");
    g_rtc.bConnected = XFALSE;
    nOffers = g_nOffers;
    CHECK(pass(&g_terminal, 1000002) == DIRECTGATE_CHANNEL_LOST, "its loss is said");
    CHECK(pass(&g_terminal, 1000002) == DIRECTGATE_CHANNEL_NONE && g_nOffers == nOffers + 1,
        "and a terminal offers again at once");

    /* The agent cannot set WebRTC up: nothing is offered again */
    DirectGate_Channel_SetUnavailable(&g_ch);
    CHECK(pass(&g_terminal, 2000000) == DIRECTGATE_CHANNEL_NONE && g_nOffers == nOffers + 1, "nothing after unavailable");
    CHECK(DirectGate_Channel_Offer(&g_ch, 2000000) == XSTDERR, "not even when asked");
    return 0;
}

/* A remote operation's channel is not kept: no round after its first offer, no new offer when it goes */
static int check_not_kept(void)
{
    reset();
    CHECK(DirectGate_Channel_Offer(&g_ch, 1000) == XSTDOK, "an operation's offer");
    CHECK(pass(&g_remote, 16000) == DIRECTGATE_CHANNEL_NONE && g_nOffers == 1 && g_nDestroys == 0,
        "its time runs out, and the operation's own wait decides");
    CHECK(pass(&g_remote, 100000) == DIRECTGATE_CHANNEL_NONE && g_nOffers == 1, "nothing is offered again");

    g_rtc.bConnected = XTRUE;
    CHECK(pass(&g_remote, 100001) == DIRECTGATE_CHANNEL_UP, "a channel that opens late is up");
    g_rtc.bConnected = XFALSE;
    CHECK(pass(&g_remote, 100002) == DIRECTGATE_CHANNEL_LOST && pass(&g_remote, 200000) == DIRECTGATE_CHANNEL_NONE &&
        g_nOffers == 1, "and lost, it is not offered again");
    return 0;
}

/* A worker on the relay: kept, never probed or moved. At work, an offer that is due waits until it is idle again. */
static int check_deferred(void)
{
    static const directgate_channel_policy_t busy = { XTRUE, XFALSE, XFALSE, XFALSE, XTRUE };
    static const directgate_channel_policy_t idle = { XTRUE, XFALSE, XTRUE, XFALSE, XFALSE };

    reset();
    CHECK(DirectGate_Channel_Offer(&g_ch, 1000) == XSTDOK && g_nOffers == 1, "the first offer");
    CHECK(pass(&busy, 16000) == DIRECTGATE_CHANNEL_NONE && g_nOffers == 1 && g_nDestroys == 1,
        "its time runs out, and the next one, due at once, waits while the worker is at work");
    CHECK(pass(&busy, 100000) == DIRECTGATE_CHANNEL_NONE && g_nOffers == 1, "for as long as that lasts");
    CHECK(pass(&idle, 100001) == DIRECTGATE_CHANNEL_NONE && g_nOffers == 2 && g_ch.nGeneration == 1,
        "then it goes, with a newer generation");

    /* Up, nothing is sent on it; lost while the worker is at work, it is offered again only once it is idle */
    g_rtc.bConnected = XTRUE;
    CHECK(pass(&busy, 100002) == DIRECTGATE_CHANNEL_UP && g_nSent == 0, "a channel up is not probed");
    g_rtc.bConnected = XFALSE;
    CHECK(pass(&busy, 100003) == DIRECTGATE_CHANNEL_LOST && pass(&busy, 100004) == DIRECTGATE_CHANNEL_NONE &&
        g_nOffers == 2, "lost while at work, it is not offered again yet");
    CHECK(pass(&idle, 100005) == DIRECTGATE_CHANNEL_NONE && g_nOffers == 3, "but at the first pass after");
    return 0;
}

/* An agent's channel up, through TURN, with nothing else going on */
static int up_on_turn(xbool_t bDrains)
{
    reset();
    CHECK(DirectGate_Channel_Offer(&g_ch, 1) == XSTDOK, "the offer");
    xjson_obj_t *pAnswer = header_with("p2pMigration", XTRUE, bDrains ? "migrationDrain" : NULL, 0);
    DirectGate_Channel_OnAnswer(&g_ch, pAnswer, "v=0");
    XJSON_FreeObject(pAnswer);

    g_rtc.bConnected = XTRUE;
    g_bRelay = XTRUE;
    CHECK(pass(&g_moving, 1000) == DIRECTGATE_CHANNEL_UP, "the channel is up");
    return 0;
}

/* The background peer, on the workspace's schedule: 10 s three times, then twice as long each time up to 5 minutes */
static int check_upgrade_schedule(void)
{
    if (up_on_turn(XTRUE)) return 1;

    static const uint64_t nDelays[] = { 10000, 10000, 10000, 20000, 40000, 80000, 160000, 300000, 300000 };
    uint64_t nNowMs = 2000;

    for (size_t i = 0; i < sizeof(nDelays) / sizeof(nDelays[0]); i++)
    {
        CHECK(pass(&g_moving, nNowMs) == DIRECTGATE_CHANNEL_NONE && g_ch.nUpgradeDueMs == nNowMs + nDelays[i],
            "the next look for a direct route is planned");
        CHECK(pass(&g_moving, nNowMs + nDelays[i] - 1) == DIRECTGATE_CHANNEL_NONE && g_nPendingOffers == (int)i,
            "and waits its time");
        CHECK(pass(&g_moving, nNowMs + nDelays[i]) == DIRECTGATE_CHANNEL_NONE && g_nPendingOffers == (int)i + 1 &&
            g_ch.nGeneration == (uint32_t)i + 1 && g_rtc.nPendingSignalGeneration == g_ch.nGeneration,
            "then a background peer is offered, a generation up");

        /* Never direct and open: dropped after an offer's time, the session staying on TURN */
        uint64_t nOfferMs = nNowMs + nDelays[i];
        CHECK(pass(&g_moving, nOfferMs + 14999) == DIRECTGATE_CHANNEL_NONE && DirectGate_WebRTC_HasPending(&g_rtc),
            "it has its time");
        CHECK(pass(&g_moving, nOfferMs + 15000) == DIRECTGATE_CHANNEL_NONE && !DirectGate_WebRTC_HasPending(&g_rtc) &&
            g_rtc.bConnected, "and is dropped after it, the session where it was");
        nNowMs = nOfferMs + 15001;
    }

    /* Back on a direct route: the count starts over for the next time it goes to TURN */
    g_bRelay = XFALSE;
    CHECK(pass(&g_moving, nNowMs) == DIRECTGATE_CHANNEL_NONE && g_ch.nUpgrades == 0 && !g_ch.nUpgradeDueMs,
        "a direct route needs no looking for");
    g_bRelay = XTRUE;
    CHECK(pass(&g_moving, nNowMs + 1) == DIRECTGATE_CHANNEL_NONE && g_ch.nUpgradeDueMs == nNowMs + 1 + 10000,
        "and on TURN again it looks after 10 s");

    /* ICE went over to a direct pair by itself: the pass that would have offered sees it first */
    g_bIceMoved = XTRUE;
    int nOffered = g_nPendingOffers;
    CHECK(pass(&g_moving, nNowMs + 10001) == DIRECTGATE_CHANNEL_NONE && g_nRouteMs == nNowMs + 10001 &&
        g_nPendingOffers == nOffered && !g_ch.nUpgradeDueMs, "the route is read before anything is decided on it");
    g_bRelay = XTRUE;
    CHECK(pass(&g_moving, nNowMs + 1) == DIRECTGATE_CHANNEL_NONE && g_ch.nUpgradeDueMs == nNowMs + 1 + 10000, "TURN once more");

    /* A background peer that cannot even be made counts as one looked for */
    g_bPendingFails = XTRUE;
    CHECK(pass(&g_moving, nNowMs + 10001) == DIRECTGATE_CHANNEL_NONE && g_ch.nUpgrades == 1 && !g_ch.nUpgradeDueMs,
        "an offer that fails");
    CHECK(pass(&g_moving, nNowMs + 10002) == DIRECTGATE_CHANNEL_NONE && g_ch.nUpgradeDueMs == nNowMs + 10002 + 10000,
        "and the next is planned");
    g_bPendingFails = XFALSE;

    /* Not while the session may not look: a background peer out is dropped */
    CHECK(pass(&g_moving, nNowMs + 20002) == DIRECTGATE_CHANNEL_NONE && DirectGate_WebRTC_HasPending(&g_rtc), "out");
    directgate_channel_policy_t still = g_terminal;
    still.bUpgrade = XFALSE;
    CHECK(pass(&still, nNowMs + 20003) == DIRECTGATE_CHANNEL_NONE && !DirectGate_WebRTC_HasPending(&g_rtc) &&
        !g_ch.nUpgradeDueMs, "a session that may not move drops what it looked for");

    /* An agent that takes no background offers is never sent one */
    g_ch.bAgentMigrates = XFALSE;
    int nPending = g_nPendingOffers;
    CHECK(pass(&g_moving, nNowMs + 20004) == DIRECTGATE_CHANNEL_NONE && pass(&g_moving, nNowMs + 400000) ==
        DIRECTGATE_CHANNEL_NONE && g_nPendingOffers == nPending, "an agent without migration is never asked");
    return 0;
}

/* The agent's side through TURN is a TURN route too, by its hint for the current peer and no other */
static int check_transport_hint(void)
{
    if (up_on_turn(XTRUE)) return 1;
    g_bRelay = XFALSE;

    xjson_obj_t *pStale = header_with("relay", XTRUE, NULL, 5);
    DirectGate_Channel_OnTransport(&g_ch, pStale);
    XJSON_FreeObject(pStale);
    CHECK(!g_ch.bAgentTurn, "a hint for another peer says nothing");

    xjson_obj_t *pHint = header_with("relay", XTRUE, "migrationDrain", 0);
    XJSON_AddBool(pHint, "p2pMigration", XTRUE);
    g_ch.bAgentDrains = XFALSE;
    g_ch.bAgentMigrates = XFALSE;
    DirectGate_Channel_OnTransport(&g_ch, pHint);
    XJSON_FreeObject(pHint);
    CHECK(g_ch.bAgentTurn && g_ch.bAgentDrains && g_ch.bAgentMigrates, "the agent's own route through TURN, and what it does");
    CHECK(pass(&g_moving, 2000) == DIRECTGATE_CHANNEL_NONE && g_ch.nUpgradeDueMs == 12000, "so a direct route is looked for");

    xjson_obj_t *pDirect = header_with("relay", XFALSE, NULL, 0);
    DirectGate_Channel_OnTransport(&g_ch, pDirect);
    XJSON_FreeObject(pDirect);
    CHECK(!g_ch.bAgentTurn && pass(&g_moving, 2001) == DIRECTGATE_CHANNEL_NONE && !g_ch.nUpgradeDueMs,
        "and not once both sides are direct");
    return 0;
}

/* A background peer offered, both halves ready: the generation the agent said is ready. Signals count from here. */
static int ready_peer(uint64_t nNowMs)
{
    g_nSent = 0;
    CHECK(pass(&g_moving, nNowMs) == DIRECTGATE_CHANNEL_NONE, "planned");
    CHECK(pass(&g_moving, nNowMs + 10000) == DIRECTGATE_CHANNEL_NONE && DirectGate_WebRTC_HasPending(&g_rtc), "offered");
    g_rtc.bPendingDirect = XTRUE;
    g_rtc.bPendingDataOpen = XTRUE;

    xjson_obj_t *pOther = header_with(NULL, XFALSE, NULL, g_ch.nGeneration + 1);
    DirectGate_Channel_OnReady(&g_ch, pOther);
    XJSON_FreeObject(pOther);
    DirectGate_Channel_OnReady(&g_ch, NULL);
    CHECK(!g_ch.nReadyGeneration, "ready for a peer that is not the one out, or for none, is passed over");
    CHECK(pass(&g_moving, nNowMs + 10001) == DIRECTGATE_CHANNEL_NONE && g_nSent == 0,
        "this side's half alone commits nothing");

    xjson_obj_t *pReady = header_with(NULL, XFALSE, NULL, g_ch.nGeneration);
    DirectGate_Channel_OnReady(&g_ch, pReady);
    XJSON_FreeObject(pReady);
    CHECK(g_ch.nReadyGeneration == g_ch.nGeneration, "the agent's half is ready");
    return 0;
}

/* An agent that drains: the commit asks for it, what dg sends is held, and the swap comes with the old channel's end */
static int check_drained_move(void)
{
    if (up_on_turn(XTRUE) || ready_peer(2000)) return 1;
    uint32_t nGeneration = g_ch.nGeneration;

    CHECK(pass(&g_moving, 12002) == DIRECTGATE_CHANNEL_NONE && g_nSent == 1 && !strcmp(g_sAction, "migration-commit") &&
        g_nSentGeneration == nGeneration && g_bSentDrain, "the commit names the peer and asks for the old channel's end");
    CHECK(DirectGate_Channel_IsHolding(&g_ch) && g_rtc.bSwapCommitted, "from here what the session sends is held");

    xjson_obj_t *pWrong = header_with(NULL, XFALSE, NULL, nGeneration + 1);
    DirectGate_Channel_OnDrained(&g_ch, pWrong);
    XJSON_FreeObject(pWrong);
    CHECK(pass(&g_moving, 12003) == DIRECTGATE_CHANNEL_NONE && DirectGate_Channel_IsHolding(&g_ch),
        "an end mark for another move moves nothing");

    xjson_obj_t *pDone = header_with(NULL, XFALSE, NULL, nGeneration);
    DirectGate_Channel_OnDrained(&g_ch, pDone);
    XJSON_FreeObject(pDone);
    CHECK(pass(&g_moving, 12004) == DIRECTGATE_CHANNEL_SWAPPED && !DirectGate_Channel_IsHolding(&g_ch) &&
        g_rtc.nSignalGeneration == nGeneration && g_nReleased == 1, "the old channel's end is the swap, nothing lost");

    g_bRelay = XFALSE;
    CHECK(pass(&g_moving, 12005) == DIRECTGATE_CHANNEL_NONE && !g_ch.nUpgradeDueMs, "on the direct route it stays");

    /* No end mark in time: the move is made anyway, and said to have maybe lost something */
    g_bRelay = XTRUE;
    if (ready_peer(20000)) return 1;
    CHECK(pass(&g_moving, 30001) == DIRECTGATE_CHANNEL_NONE && DirectGate_Channel_IsHolding(&g_ch), "committed again");
    CHECK(pass(&g_moving, 35000) == DIRECTGATE_CHANNEL_NONE, "a silent old channel has 5 s");
    CHECK(pass(&g_moving, 35001) == DIRECTGATE_CHANNEL_SWAP_LOSSY && !DirectGate_Channel_IsHolding(&g_ch) &&
        g_nReleased == 1, "and the move is made without its end, a terminal taking what the new channel brought");

    /* The background peer fails after the commit: neither channel can be trusted, the session offers anew */
    if (ready_peer(40000)) return 1;
    CHECK(pass(&g_moving, 50001) == DIRECTGATE_CHANNEL_NONE && DirectGate_Channel_IsHolding(&g_ch), "committed once more");
    g_rtc.nPendingPeerConnectionID = -1;
    int nDestroys = g_nDestroys, nOffers = g_nOffers;
    CHECK(pass(&g_moving, 50002) == DIRECTGATE_CHANNEL_LOST && g_nDestroys == nDestroys + 1 &&
        !DirectGate_Channel_IsHolding(&g_ch), "a failed move loses the channel");
    CHECK(pass(&g_moving, 50002) == DIRECTGATE_CHANNEL_NONE && g_nOffers == nOffers + 1, "and a terminal offers again");

    /* A commit that cannot be sent gives the background peer up */
    if (up_on_turn(XTRUE) || ready_peer(2000)) return 1;
    g_nSendStatus = XAPI_DISCONNECT;
    CHECK(pass(&g_moving, 12002) == DIRECTGATE_CHANNEL_NONE && !DirectGate_Channel_IsHolding(&g_ch) &&
        !DirectGate_WebRTC_HasPending(&g_rtc), "an unsent commit drops the peer, the session staying put");
    return 0;
}

/* The old channel's end is waited for while it still brings something - up to its last 5 s of silence, and a minute
   in all - and not at all once it is gone. Such a move is a lossy one: what the new channel brought meanwhile is
   handed on to a session with nothing exact in flight, and dropped for one that has bytes on the way. */
static int check_drain_progress(void)
{
    if (up_on_turn(XTRUE) || ready_peer(2000)) return 1;
    CHECK(pass(&g_moving, 12002) == DIRECTGATE_CHANNEL_NONE && DirectGate_Channel_IsHolding(&g_ch), "committed");

    DirectGate_Channel_OnHeard(&g_ch, 16000);
    CHECK(pass(&g_moving, 20999) == DIRECTGATE_CHANNEL_NONE && DirectGate_Channel_IsHolding(&g_ch),
        "an old channel still bringing something is waited for past 5 s");
    CHECK(pass(&g_moving, 21000) == DIRECTGATE_CHANNEL_SWAP_LOSSY && g_nReleased == 1,
        "until it has been silent for 5 s");

    if (ready_peer(30000)) return 1;
    uint64_t nCommitMs = 40001;
    CHECK(pass(&g_moving, nCommitMs) == DIRECTGATE_CHANNEL_NONE && DirectGate_Channel_IsHolding(&g_ch), "committed again");

    for (uint64_t nAtMs = nCommitMs + 4000; nAtMs < nCommitMs + DIRECTGATE_CHANNEL_DRAIN_MAX_MS; nAtMs += 4000)
    {
        DirectGate_Channel_OnHeard(&g_ch, nAtMs);
        CHECK(pass(&g_moving, nAtMs) == DIRECTGATE_CHANNEL_NONE, "one that keeps bringing something is waited for");
    }

    DirectGate_Channel_OnHeard(&g_ch, nCommitMs + DIRECTGATE_CHANNEL_DRAIN_MAX_MS - 1);
    CHECK(pass(&g_moving, nCommitMs + DIRECTGATE_CHANNEL_DRAIN_MAX_MS - 1) == DIRECTGATE_CHANNEL_NONE, "for a minute");
    CHECK(pass(&g_moving, nCommitMs + DIRECTGATE_CHANNEL_DRAIN_MAX_MS) == DIRECTGATE_CHANNEL_SWAP_LOSSY,
        "and no longer, however it goes on");

    if (ready_peer(200000)) return 1;
    directgate_channel_policy_t busy = g_moving;
    busy.bIdle = XFALSE;
    CHECK(pass(&busy, 210001) == DIRECTGATE_CHANNEL_NONE && pass(&busy, 210002) == DIRECTGATE_CHANNEL_NONE &&
        DirectGate_Channel_IsHolding(&g_ch), "committed with bytes in flight");

    g_rtc.bOldClosed = XTRUE;
    CHECK(pass(&busy, 210003) == DIRECTGATE_CHANNEL_SWAP_LOSSY && g_nReleased == 0 && !g_rtc.bOldClosed &&
        !DirectGate_Channel_IsHolding(&g_ch), "an old channel gone before its end is a lossy move at once, its bytes dropped");
    return 0;
}

/* An agent that does not drain drops the old channel's tail: it is moved only with nothing in flight, after a quiet
   second, and the swap is then at once on both sides */
static int check_quiet_move(void)
{
    if (up_on_turn(XFALSE) || ready_peer(2000)) return 1;

    directgate_channel_policy_t busy = g_moving;
    busy.bIdle = XFALSE;
    CHECK(pass(&busy, 20000) == DIRECTGATE_CHANNEL_NONE && g_nSent == 0, "not while something byte-exact is in flight");

    DirectGate_Channel_OnHeard(&g_ch, 19500);
    CHECK(pass(&g_moving, 20000) == DIRECTGATE_CHANNEL_NONE && g_nSent == 0, "nor within a second of something heard");
    DirectGate_Channel_OnSent(&g_ch, 19800);
    CHECK(pass(&g_moving, 20500) == DIRECTGATE_CHANNEL_NONE && g_nSent == 0, "or sent");

    CHECK(pass(&g_moving, 20800) == DIRECTGATE_CHANNEL_SWAPPED && g_nSent == 1 && !g_bSentDrain &&
        !strcmp(g_sAction, "migration-commit") && !DirectGate_Channel_IsHolding(&g_ch),
        "a quiet second: committed without a drain, and moved at once");
    return 0;
}

/* A terminal's silent channel is asked whether it lives, and replaced when it does not answer; an agent that never
   answered one is not asked again */
static int check_probe(void)
{
    reset();
    DirectGate_Channel_Offer(&g_ch, 1);
    g_rtc.bConnected = XTRUE;
    CHECK(pass(&g_terminal, 1000) == DIRECTGATE_CHANNEL_UP && g_nSent == 1 && !strcmp(g_sType, "keepalive") &&
        !strcmp(g_sAction, "ping"), "up, and pinged at once while it is known to be good");

    CHECK(pass(&g_terminal, 5999) == DIRECTGATE_CHANNEL_NONE && g_nSent == 1, "a channel heard within 5 s is not asked");
    CHECK(pass(&g_terminal, 6000) == DIRECTGATE_CHANNEL_NONE && g_nSent == 2 && !strcmp(g_sAction, "ping"),
        "a silent one is pinged");
    CHECK(pass(&g_terminal, 10999) == DIRECTGATE_CHANNEL_NONE && g_nSent == 2, "and has 5 s to answer");

    /* Never answered one: it may not know them, and its silence proves nothing */
    CHECK(pass(&g_terminal, 11000) == DIRECTGATE_CHANNEL_NONE && g_ch.bProbeOff && g_rtc.bConnected,
        "an agent that never answered keeps its channel");
    CHECK(pass(&g_terminal, 60000) == DIRECTGATE_CHANNEL_NONE && g_nSent == 2, "and is not pinged again");

    /* Nor is a later channel: the agent is known by now */
    int nOffered = g_nOffers;
    g_rtc.bConnected = XFALSE;
    CHECK(pass(&g_terminal, 61000) == DIRECTGATE_CHANNEL_LOST, "the silent agent's channel is lost");
    CHECK(pass(&g_terminal, 61000) == DIRECTGATE_CHANNEL_NONE && g_nOffers == nOffered + 1, "and offered again");

    int nBefore = g_nSent;
    g_rtc.bConnected = XTRUE;
    CHECK(pass(&g_terminal, 62000) == DIRECTGATE_CHANNEL_UP && g_nSent == nBefore && g_ch.bProbeOff,
        "the next channel is not pinged when it comes up");

    /* One that answered the first is pinged on every silence, and a channel that stops answering is replaced - however
       busy it was before, never once needing a probe of its own */
    reset();
    DirectGate_Channel_Offer(&g_ch, 1);
    g_rtc.bConnected = XTRUE;
    CHECK(pass(&g_terminal, 1000) == DIRECTGATE_CHANNEL_UP && g_nSent == 1, "up again, pinged at once");
    DirectGate_Channel_OnPong(&g_ch, 1050);
    CHECK(g_ch.bProbeAnswered, "the agent answers");

    for (uint64_t nAtMs = 2000; nAtMs <= 30000; nAtMs += 1000)
    {
        DirectGate_Channel_OnHeard(&g_ch, nAtMs);
        CHECK(pass(&g_terminal, nAtMs) == DIRECTGATE_CHANNEL_NONE && g_nSent == 1, "a busy channel is never asked");
    }

    CHECK(pass(&g_terminal, 35000) == DIRECTGATE_CHANNEL_NONE && g_nSent == 2, "the first silence is pinged");
    DirectGate_Channel_OnPong(&g_ch, 35100);
    CHECK(pass(&g_terminal, 40099) == DIRECTGATE_CHANNEL_NONE && g_nSent == 2, "answered, the channel lives");
    CHECK(pass(&g_terminal, 40100) == DIRECTGATE_CHANNEL_NONE && g_nSent == 3, "the next silence is pinged too");

    int nOffers = g_nOffers;
    CHECK(pass(&g_terminal, 45099) == DIRECTGATE_CHANNEL_NONE, "it has its time");
    CHECK(pass(&g_terminal, 45100) == DIRECTGATE_CHANNEL_LOST && !g_rtc.bConnected && g_nDestroys == 1,
        "unanswered, the channel is given up");
    CHECK(pass(&g_terminal, 45100) == DIRECTGATE_CHANNEL_NONE && g_nOffers == nOffers + 1, "and offered again at once");

    /* The agent answered already: the next channel has nothing to learn when it comes up, and waits for a silence */
    nBefore = g_nSent;
    g_rtc.bConnected = XTRUE;
    CHECK(pass(&g_terminal, 46000) == DIRECTGATE_CHANNEL_UP && g_nSent == nBefore, "the next channel is not pinged at once");
    CHECK(pass(&g_terminal, 51000) == DIRECTGATE_CHANNEL_NONE && g_nSent == nBefore + 1, "only once it is silent");

    /* Not probed: a remote operation's channel */
    reset();
    DirectGate_Channel_Offer(&g_ch, 1);
    g_rtc.bConnected = XTRUE;
    CHECK(pass(&g_remote, 1000) == DIRECTGATE_CHANNEL_UP && pass(&g_remote, 100000) == DIRECTGATE_CHANNEL_NONE &&
        g_nSent == 0, "an operation's channel is never pinged");
    return 0;
}

int main(void)
{
    xlog_init("client_channel_smoke", XLOG_NONE, XFALSE);
    int nFailed = check_guards() || check_tries() || check_not_kept() || check_deferred() || check_upgrade_schedule() ||
        check_transport_hint() || check_drained_move() || check_drain_progress() || check_quiet_move() || check_probe();
    xlog_destroy();
    if (nFailed) return 1;

    puts("client_channel_smoke: OK");
    return 0;
}
