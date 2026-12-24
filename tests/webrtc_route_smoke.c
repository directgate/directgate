/* The route of the active peer, and the search for a better one. ICE moves from TURN to a direct pair after it has
 * completed, and calls nobody: the route is read again on the event loop's passes, and a change of it reported. The
 * background peer that looks for a direct route is given STUN servers only, on the answering side as on the offering
 * one: with a TURN pair it was up through TURN within half a second, and refused for it. The answering side tells its
 * own outside address once it has the other side's, so that its NAT is open by the time the first check gets there.
 * Includes webrtc.c with the libdatachannel calls in question replaced, so that the pair and the candidates are what
 * the case says they are, whatever the network. */

#include <stdio.h>
#include <string.h>
#include <unistd.h>

#define rtcGetSelectedCandidatePair route_get_pair
#define rtcCreatePeerConnection route_create_peer
#define rtcAddRemoteCandidate route_add_candidate
#include "src/common/webrtc.c"
#undef rtcGetSelectedCandidatePair
#undef rtcCreatePeerConnection
#undef rtcAddRemoteCandidate
#include "webrtc_teardown.h"

extern int rtcCreatePeerConnection(const rtcConfiguration *config);

#define CHECK(c, msg) \
    do { if (!(c)) { fprintf(stderr, "webrtc_route_smoke: %s (line %d)\n", msg, __LINE__); return 1; } } while (0)

#define ROUTE_PC 900

static const char *g_pLocal;
static const char *g_pRemote;
static int g_nReads;

/* The ICE servers of the peer connection made last */
static char g_sServers[DIRECTGATE_MAX_ICE_SERVERS][DIRECTGATE_ICE_URL_SIZE];
static int g_nServers;

int route_get_pair(int pc, char *local, int localSize, char *remote, int remoteSize)
{
    (void)pc;
    g_nReads++;
    if (g_pLocal == NULL) return RTC_ERR_NOT_AVAIL;
    xstrncpy(local, (size_t)localSize, g_pLocal);
    xstrncpy(remote, (size_t)remoteSize, g_pRemote);
    return (int)strlen(local) + 1;
}

int route_create_peer(const rtcConfiguration *config)
{
    g_nServers = 0;
    for (int i = 0; i < config->iceServersCount && i < (int)DIRECTGATE_MAX_ICE_SERVERS; i++)
        xstrncpy(g_sServers[g_nServers++], DIRECTGATE_ICE_URL_SIZE, config->iceServers[i]);

    /* The peer is real, and asks no server anything */
    rtcConfiguration local = *config;
    local.iceServers = NULL;
    local.iceServersCount = 0;
    return rtcCreatePeerConnection(&local);
}

/* What adding the other side's candidate returns */
static int g_nAddResult;

int route_add_candidate(int pc, const char *cand, const char *mid)
{
    (void)pc;
    (void)cand;
    (void)mid;
    return g_nAddResult;
}

static int g_nHints;
static xbool_t g_bHintRelay;
static char g_sOffer[16384];

/* This side's candidates that went out, of the ones the cases make up */
static int g_nCandidates;
static uint32_t g_nCandidateGeneration;
static char g_sCandidate[256];

static void on_signal(const char *pData, size_t nLen, void *pCtx)
{
    (void)pCtx;
    xjson_t json;
    if (!XJSON_Parse(&json, NULL, pData, nLen)) return;

    const char *pAction = XJSON_GetString(XJSON_GetObject(json.pRootObj, "action"));
    if (pAction != NULL && !strcmp(pAction, "transport"))
    {
        g_nHints++;
        g_bHintRelay = XJSON_GetBool(XJSON_GetObject(json.pRootObj, "relay"));
    }
    else if (pAction != NULL && !strcmp(pAction, "offer"))
        xstrncpy(g_sOffer, sizeof(g_sOffer), XJSON_GetString(XJSON_GetObject(json.pRootObj, "sdp")));
    else if (pAction != NULL && !strcmp(pAction, "ice"))
    {
        const char *pCandidate = XJSON_GetString(XJSON_GetObject(json.pRootObj, "candidate"));
        if (pCandidate != NULL && strstr(pCandidate, " 192.0.2.") != NULL)
        {
            g_nCandidates++;
            g_nCandidateGeneration = XJSON_GetU32(XJSON_GetObject(json.pRootObj, "generation"));
            xstrncpy(g_sCandidate, sizeof(g_sCandidate), pCandidate);
        }
    }

    XJSON_Destroy(&json);
}

static void set_pair(const char *pLocal, const char *pRemote)
{
    g_pLocal = pLocal;
    g_pRemote = pRemote;
}

static void check_route(directgate_webrtc_t *pRTC, uint64_t nNowMs)
{
    DirectGate_WebRTC_Service(pRTC, nNowMs);
    DirectGate_WebRTC_ProcessQueue(pRTC);
}

static int check_changes(xbool_t bOfferer)
{
    static const char sHost[] = "a=candidate:1 1 UDP 2114977791 192.0.2.1 5000 typ srflx raddr 0.0.0.0 rport 0";
    static const char sPeer[] = "a=candidate:2 1 UDP 2114977791 192.0.2.2 5000 typ srflx raddr 0.0.0.0 rport 0";
    static const char sPeerMoved[] = "a=candidate:3 1 UDP 2114977791 192.0.2.2 5001 typ prflx raddr 0.0.0.0 rport 0";
    static const char sTurn[] = "a=candidate:4 1 UDP 1000 192.0.2.3 6000 typ relay raddr 0.0.0.0 rport 0";
    const uint64_t nStepMs = DIRECTGATE_RTC_ROUTE_CHECK_MS;

    directgate_webrtc_t rtc;
    DirectGate_WebRTC_Init(&rtc);
    rtc.signalCb = on_signal;
    rtc.bOfferer = bOfferer;
    int nHint = bOfferer ? 0 : 1;
    uint64_t nNowMs = 100000;
    g_nHints = 0;
    g_nReads = 0;
    g_bHintRelay = XFALSE;

    DirectGate_WebRTC_Service(NULL, nNowMs);
    check_route(&rtc, nNowMs);
    CHECK(g_nReads == 0, "without a peer there is no route to read");

    rtc.nPeerConnectionID = ROUTE_PC;
    set_pair(sHost, sTurn);
    check_route(&rtc, nNowMs);
    CHECK(g_nReads == 0 && !DirectGate_WebRTC_IsRelay(&rtc), "nor before ICE has reported the first one");

    DirectGate_WebRTC_OnIceStateChange(ROUTE_PC, RTC_ICE_COMPLETED, &rtc);
    DirectGate_WebRTC_ProcessQueue(&rtc);
    CHECK(DirectGate_WebRTC_IsRelay(&rtc) && g_nHints == nHint, "ICE completes through TURN, and the hint says so");
    CHECK(bOfferer || g_bHintRelay, "as a relay");

    check_route(&rtc, nNowMs);
    CHECK(DirectGate_WebRTC_IsRelay(&rtc) && g_nHints == nHint, "the same route is no news");

    /* The direct pair took over, and no state changed */
    set_pair(sHost, sPeer);
    int nReads = g_nReads;
    check_route(&rtc, nNowMs + nStepMs - 1);
    CHECK(g_nReads == nReads && DirectGate_WebRTC_IsRelay(&rtc), "the route is not read on every pass");
    check_route(&rtc, nNowMs += nStepMs);
    CHECK(!DirectGate_WebRTC_IsRelay(&rtc) && g_nHints == 2 * nHint, "a move to a direct pair is seen, and reported");
    CHECK(bOfferer || !g_bHintRelay, "as a direct route");
    check_route(&rtc, nNowMs += nStepMs);
    CHECK(g_nHints == 2 * nHint, "once");

    /* A pair that cannot be read says nothing of the route */
    set_pair(NULL, NULL);
    check_route(&rtc, nNowMs += nStepMs);
    CHECK(!DirectGate_WebRTC_IsRelay(&rtc) && g_nHints == 2 * nHint, "no pair is no change");

    set_pair(sHost, sPeerMoved);
    check_route(&rtc, nNowMs += nStepMs);
    CHECK(!DirectGate_WebRTC_IsRelay(&rtc) && g_nHints == 3 * nHint && !g_bHintRelay, "any other direct pair is direct");

    set_pair(sTurn, sPeer);
    check_route(&rtc, nNowMs += nStepMs);
    CHECK(DirectGate_WebRTC_IsRelay(&rtc) && g_nHints == 4 * nHint, "and a fall back to TURN is reported too");

    /* A replaced peer's route is not this one's */
    rtc.nPeerConnectionID = ROUTE_PC + 1;
    nReads = g_nReads;
    check_route(&rtc, nNowMs += nStepMs);
    CHECK(g_nReads == nReads, "a new peer is followed once ICE has reported on it");

    rtc.nPeerConnectionID = -1;
    DirectGate_WebRTC_Clear(&rtc);
    return 0;
}

static int check_servers(directgate_webrtc_t *pRTC, uint32_t nGeneration, xbool_t bBackground)
{
    g_nServers = 0;
    return DirectGate_WebRTC_HandleOffer(pRTC, g_sOffer, nGeneration, bBackground) == XSTDOK;
}

static int check_background(void)
{
    directgate_webrtc_t offerer, rtc;
    DirectGate_WebRTC_Init(&offerer);
    DirectGate_WebRTC_Init(&rtc);
    offerer.signalCb = rtc.signalCb = on_signal;

    CHECK(DirectGate_WebRTC_CreateOffer(&offerer) == XSTDOK, "an offer to answer");
    CHECK(g_nServers == 2 && !strcmp(g_sServers[0], g_pIceServers[0]), "without a configured server the built-in ones are used");
    for (int i = 0; i < 6000 && !g_sOffer[0]; i++)
    {
        DirectGate_WebRTC_ProcessQueue(&offerer);
        xusleep(10000);
    }
    CHECK(g_sOffer[0], "the offer is made");

    static const directgate_ice_server_t servers[] = {
        "stun:192.0.2.1:3478",
        "turn:user:pass@192.0.2.1:3478?transport=udp",
        "stuns:192.0.2.2:5349",
        "turns:user:pass@192.0.2.2:5349"
    };

    DirectGate_WebRTC_SetIceServers(&rtc, servers, XARR_SIZE(servers));
    CHECK(check_servers(&rtc, 1, XFALSE) && g_nServers == 4, "the active peer has every server");

    /* Nothing is connected yet: this one replaces the active peer, and needs its TURN servers */
    CHECK(check_servers(&rtc, 2, XTRUE) && g_nServers == 4 && !DirectGate_WebRTC_HasPending(&rtc),
        "a background offer with no session to keep makes an active peer");

    rtc.bConnected = XTRUE;
    CHECK(check_servers(&rtc, 3, XTRUE) && DirectGate_WebRTC_HasPending(&rtc), "a connected one gets a background peer");
    CHECK(g_nServers == 2 && !strcmp(g_sServers[0], servers[0]) && !strcmp(g_sServers[1], servers[2]),
        "which has the STUN servers and no TURN");

    DirectGate_WebRTC_SetIceServers(&rtc, servers + 1, 1);
    CHECK(check_servers(&rtc, 4, XTRUE) && DirectGate_WebRTC_HasPending(&rtc) && g_nServers == 2 &&
          !strcmp(g_sServers[0], g_pIceServers[0]) && !strcmp(g_sServers[1], g_pIceServers[1]),
        "and the built-in STUN servers when the configuration has TURN only");

    rtc.bConnected = XFALSE;
    DirectGate_WebRTC_Clear(&rtc);
    DirectGate_WebRTC_Clear(&offerer);
    return 0;
}

static const char g_sHost[] = "a=candidate:1 1 UDP 2114977791 192.0.2.1 5000 typ host";
static const char g_sReflexive[] = "a=candidate:2 1 UDP 1678769919 192.0.2.2 5000 typ srflx raddr 0.0.0.0 rport 0";
static const char g_sRelayed[] = "a=candidate:3 1 UDP 1048063 192.0.2.3 6000 typ relay raddr 0.0.0.0 rport 0";

/* ICE has found a candidate of this side. True when it went out just as it is, and at once. */
static xbool_t went_out(directgate_webrtc_t *pRTC, int nPC, const char *pCandidate)
{
    int nBefore = g_nCandidates;
    DirectGate_WebRTC_OnLocalCandidate(nPC, pCandidate, "0", pRTC);
    DirectGate_WebRTC_ProcessQueue(pRTC);
    return g_nCandidates == nBefore + 1 && !strcmp(g_sCandidate, pCandidate);
}

static int came_in(directgate_webrtc_t *pRTC, const char *pCandidate, uint32_t nGeneration)
{
    int nBefore = g_nCandidates;
    DirectGate_WebRTC_HandleIceCandidate(pRTC, pCandidate, "0", nGeneration);
    DirectGate_WebRTC_ProcessQueue(pRTC);
    return g_nCandidates - nBefore;
}

static int served(directgate_webrtc_t *pRTC, uint64_t nNowMs)
{
    int nBefore = g_nCandidates;
    check_route(pRTC, nNowMs);
    return g_nCandidates - nBefore;
}

static int check_held(void)
{
    directgate_webrtc_t rtc;
    DirectGate_WebRTC_Init(&rtc);
    rtc.signalCb = on_signal;
    g_nCandidates = 0;

    /* Kept back until the other side's own is in */
    CHECK(DirectGate_WebRTC_HandleOffer(&rtc, g_sOffer, 1, XFALSE) == XSTDOK, "an offer is taken");
    CHECK(went_out(&rtc, rtc.nPeerConnectionID, g_sHost), "a host candidate goes out at once");
    CHECK(went_out(&rtc, rtc.nPeerConnectionID, g_sRelayed), "and a relayed one");
    CHECK(!went_out(&rtc, rtc.nPeerConnectionID, g_sReflexive) && g_nCandidates == 2, "the outside address waits");
    CHECK(!came_in(&rtc, g_sHost, 1) && !came_in(&rtc, g_sRelayed, 1), "no other candidate opens the way");
    CHECK(!served(&rtc, rtc.nHeldIceDueMs - 1), "nor does time, before its due");

    g_nAddResult = RTC_ERR_FAILURE;
    CHECK(!came_in(&rtc, g_sReflexive, 1), "nor one that ICE did not take");
    g_nAddResult = RTC_ERR_SUCCESS;
    CHECK(came_in(&rtc, g_sReflexive, 1) == 1 && !strcmp(g_sCandidate, g_sReflexive) && g_nCandidateGeneration == 1,
        "the other side's outside address does, and this one's goes out");
    CHECK(went_out(&rtc, rtc.nPeerConnectionID, g_sReflexive), "the next one has nothing to wait for");
    CHECK(!served(&rtc, rtc.nHeldIceDueMs), "and nothing goes out twice");

    /* The other side may have none */
    CHECK(DirectGate_WebRTC_HandleOffer(&rtc, g_sOffer, 2, XFALSE) == XSTDOK, "a second offer is taken");
    CHECK(!went_out(&rtc, rtc.nPeerConnectionID, g_sReflexive), "its peer's outside address waits too");
    CHECK(served(&rtc, rtc.nHeldIceDueMs) == 1 && g_nCandidateGeneration == 2, "and goes out when its time is up");
    CHECK(went_out(&rtc, rtc.nPeerConnectionID, g_sReflexive), "as any later one does");

    /* What was kept back for a peer that is gone is of no use to the next one */
    CHECK(DirectGate_WebRTC_HandleOffer(&rtc, g_sOffer, 3, XFALSE) == XSTDOK, "a third offer is taken");
    CHECK(!went_out(&rtc, rtc.nPeerConnectionID, g_sReflexive), "its peer's outside address waits");
    int nBefore = g_nCandidates;
    CHECK(DirectGate_WebRTC_HandleOffer(&rtc, g_sOffer, 4, XFALSE) == XSTDOK, "and another offer replaces it");
    CHECK(!served(&rtc, rtc.nHeldIceDueMs) && g_nCandidates == nBefore, "the replaced peer's never goes out");

    /* The other side's candidate can get here ahead of its offer */
    CHECK(!came_in(&rtc, g_sReflexive, 5), "a candidate of the next offer is buffered");
    CHECK(DirectGate_WebRTC_HandleOffer(&rtc, g_sOffer, 5, XFALSE) == XSTDOK, "and used with it");
    CHECK(went_out(&rtc, rtc.nPeerConnectionID, g_sReflexive), "so this side's has nothing to wait for");

    /* Or be a part of it */
    char sOffer[sizeof(g_sOffer) + 256];
    snprintf(sOffer, sizeof(sOffer), "%s%s\r\n", g_sOffer, g_sReflexive);
    CHECK(DirectGate_WebRTC_HandleOffer(&rtc, sOffer, 6, XFALSE) == XSTDOK, "an offer with the candidate in it is taken");
    CHECK(went_out(&rtc, rtc.nPeerConnectionID, g_sReflexive), "and there is nothing to wait for either");

    /* A background offer does not cost the active peer its candidate, and has the same rule */
    CHECK(DirectGate_WebRTC_HandleOffer(&rtc, g_sOffer, 7, XFALSE) == XSTDOK, "one more active peer");
    CHECK(!went_out(&rtc, rtc.nPeerConnectionID, g_sReflexive), "whose outside address waits");
    rtc.bConnected = XTRUE;
    nBefore = g_nCandidates;
    CHECK(DirectGate_WebRTC_HandleOffer(&rtc, g_sOffer, 8, XTRUE) == XSTDOK, "a background peer comes next to it");
    DirectGate_WebRTC_ProcessQueue(&rtc);
    CHECK(DirectGate_WebRTC_HasPending(&rtc) && g_nCandidates == nBefore + 1 && g_nCandidateGeneration == 7,
        "the active one's goes out");
    CHECK(!went_out(&rtc, rtc.nPendingPeerConnectionID, g_sReflexive), "the background one's waits");
    CHECK(went_out(&rtc, rtc.nPeerConnectionID, g_sReflexive), "without holding up the active peer");
    CHECK(!came_in(&rtc, g_sReflexive, 7), "whose own remote candidate is another peer's");
    CHECK(came_in(&rtc, g_sReflexive, 8) == 1 && g_nCandidateGeneration == 8, "it goes out when the way is open");

    /* A background peer that was given up takes its candidate with it */
    CHECK(DirectGate_WebRTC_HandleOffer(&rtc, g_sOffer, 9, XTRUE) == XSTDOK, "another background peer");
    CHECK(!went_out(&rtc, rtc.nPendingPeerConnectionID, g_sReflexive), "has its outside address wait");
    DirectGate_WebRTC_DestroyPending(&rtc);
    CHECK(!served(&rtc, rtc.nHeldIceDueMs), "and once it is gone, nobody is told of it");

    /* Still held when everything ends: the sanitizers watch the memory */
    CHECK(DirectGate_WebRTC_HandleOffer(&rtc, g_sOffer, 10, XTRUE) == XSTDOK, "a last background peer");
    CHECK(!went_out(&rtc, rtc.nPendingPeerConnectionID, g_sReflexive) && rtc.pHeldIce != NULL, "leaves one behind");
    rtc.bConnected = XFALSE;
    DirectGate_WebRTC_Clear(&rtc);
    CHECK(rtc.pHeldIce == NULL, "which is freed with the rest");

    /* The side that offers is the one whose check has to find the way open */
    directgate_webrtc_t offerer;
    DirectGate_WebRTC_Init(&offerer);
    offerer.signalCb = on_signal;
    CHECK(DirectGate_WebRTC_CreateOffer(&offerer) == XSTDOK, "an offer is made");
    CHECK(went_out(&offerer, offerer.nPeerConnectionID, g_sReflexive), "the offering side keeps nothing back");
    DirectGate_WebRTC_Clear(&offerer);
    return 0;
}

int main(void)
{
    /* A failed case leaves its peers behind, and the cleanup would wait for them */
    if (check_changes(XFALSE) || check_changes(XTRUE) || check_background() || check_held()) _exit(1);
    webrtc_cleanup_settled();

    puts("webrtc_route_smoke: OK");
    return 0;
}
