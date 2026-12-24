/*
 * dg's session outliving its relay link, compiled straight from client.c (its main renamed away) as client_io_smoke
 * is: the next attempt on the workspace's schedule, and when there is none; what goes on without the link and what
 * cannot; the agent asked to move the session onto a new link with a proof only the session's keys could seal, and
 * its answer taken on its own proof alone; a forward that signs in afresh instead; the relay link probed once it falls
 * silent; and what the session sends while its data channel moves, held and sent on in order once the move is made.
 */

#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#define main dg_main
#include "src/client/client.c"
#undef main

#define CHECK(cond, msg) \
    do { \
        if (!(cond)) { \
            fprintf(stderr, "client_resilience_smoke: %s (line %d)\n", msg, __LINE__); \
            return 1; \
        } \
    } while (0)

#define DEVICE_ID   "dev-resilience"
#define OLD_SID     7U
#define NEW_SID     15U
#define KEY_SEED    0x11U

/* Generous: a relink job is done in milliseconds natively, and in seconds under valgrind on a slow runner */
#define WAIT_MS     30000U

static directgate_cfg_t g_cfg;
static xapi_t g_api;
static int g_nNull = -1;

static int on_event(xapi_ctx_t *pCtx, xapi_session_t *pSession)
{
    (void)pCtx;
    (void)pSession;
    return XAPI_CONTINUE;
}

/* --- The client ------------------------------------------------------------------------------------------------- */

/* What the client reads of its data channel. Nothing is sent on it, nor closed: there is no peer behind it. */
static void channel_up(directgate_ctx_t *pCli, xbool_t bUp)
{
    pCli->webrtc.bConnected = bUp;
    pCli->webrtc.nDataChannelID = bUp ? 4242 : -1;
}

/* A client on a relay link that only queues what is written to it: nothing is on an event loop */
static void client_init(directgate_ctx_t *pCli, xapi_session_t *pWs)
{
    memset(pCli, 0, sizeof(*pCli));
    pCli->pCfg = &g_cfg;
    pCli->pApi = &g_api;
    DirectGate_WebRTC_Init(&pCli->webrtc);
    DirectGate_Channel_Init(&pCli->channel, &pCli->webrtc, DirectGate_Client_ChannelSignal, pCli);
    DirectGate_E2E_Init(&pCli->e2e);
    XByteBuffer_Init(&pCli->held, XSTDNON, XFALSE);
    g_bFinish = XFALSE;

    if (pWs == NULL) return;
    memset(pWs, 0, sizeof(*pWs));
    pWs->sock.nFD = XSOCK_INVALID;
    pWs->eRole = XAPI_CLIENT;
    pWs->bHandshakeDone = XTRUE;
    pWs->nEvents = XPOLLIN | XPOLLOUT;
    pWs->pSessionData = pCli;
    XByteBuffer_Init(&pWs->txBuffer, XSTDNON, XFALSE);
    pCli->pWsSession = pWs;
}

static void client_clear(directgate_ctx_t *pCli, xapi_session_t *pWs)
{
    channel_up(pCli, XFALSE);
    DirectGate_Client_Release(pCli);
    DirectGate_E2E_Clear(&pCli->e2e);
    DirectGate_WebRTC_Clear(&pCli->webrtc);
    if (pWs != NULL) XByteBuffer_Clear(&pWs->txBuffer);
    g_bFinish = XFALSE;
}

/* Both ends of one session's keys, as SRP leaves them; another seed is another session */
static xbool_t keys(directgate_e2e_t *pClient, directgate_e2e_t *pHost, uint8_t nSeed)
{
    uint8_t sKey[DIRECTGATE_SRP_KEY_SIZE];
    uint8_t sAgentNonce[DIRECTGATE_SRP_NONCE_SIZE];
    uint8_t sClientNonce[DIRECTGATE_SRP_NONCE_SIZE];

    memset(sKey, nSeed, sizeof(sKey));
    memset(sAgentNonce, 0xA5, sizeof(sAgentNonce));
    memset(sClientNonce, 0x5A, sizeof(sClientNonce));
    DirectGate_E2E_Init(pHost);

    return ((pClient == NULL || DirectGate_E2E_DeriveFromSRP(pClient, sKey, sizeof(sKey), sAgentNonce, sClientNonce,
                sizeof(sClientNonce), DEVICE_ID, XFALSE)) &&
            DirectGate_E2E_DeriveFromSRP(pHost, sKey, sizeof(sKey), sAgentNonce, sClientNonce,
                sizeof(sClientNonce), DEVICE_ID, XTRUE)) ? XTRUE : XFALSE;
}

/* Signed in to a session the agent said it may resume, on a data channel */
static xbool_t signed_in(directgate_ctx_t *pCli, directgate_e2e_t *pHost)
{
    pCli->bAuthDone = XTRUE;
    pCli->bAgentResumes = XTRUE;
    pCli->nSessionId = OLD_SID;
    channel_up(pCli, XTRUE);
    return keys(&pCli->e2e, pHost, KEY_SEED);
}

/* The client's relay link was lost under its session, which goes on over the channel, and a new one is being made */
static void relinking(directgate_ctx_t *pCli, directgate_relink_t eRelink)
{
    pCli->eRelink = eRelink;
    pCli->nResumeSid = OLD_SID;
    pCli->nResumeNewSid = NEW_SID;
    pCli->nRelinkLostMs = XTime_GetMonoMs();
}

/* --- The wire --------------------------------------------------------------------------------------------------- */

/* The next frame the client queued on its relay link from *pOffset on: its type, and its payload */
static xbool_t next_frame(xapi_session_t *pWs, size_t *pOffset, xws_frame_type_t *pType, xbyte_buffer_t *pPayload)
{
    XByteBuffer_Clear(pPayload);
    XByteBuffer_Init(pPayload, XSTDNON, XFALSE);
    if (*pOffset >= pWs->txBuffer.nUsed) return XFALSE;

    xws_frame_t frame;
    xbool_t bParsed = XWebFrame_ParseData(&frame, pWs->txBuffer.pData + *pOffset, pWs->txBuffer.nUsed - *pOffset) ==
        XWS_FRAME_COMPLETE ? XTRUE : XFALSE;

    if (bParsed)
    {
        *pOffset += XWebFrame_GetFrameLength(&frame);
        *pType = frame.eType;
        size_t nLength = XWebFrame_GetPayloadLength(&frame);
        if (nLength) XByteBuffer_Add(pPayload, XWebFrame_GetPayload(&frame), nLength);
    }

    XWebFrame_Clear(&frame);
    return bParsed;
}

/* The next package the client queued on its relay link, as the relay reads it */
static xbool_t next_package(xapi_session_t *pWs, size_t *pOffset, xbyte_buffer_t *pPayload, directgate_pkg_t *pPkg)
{
    xws_frame_type_t eType = XWS_INVALID;
    return (next_frame(pWs, pOffset, &eType, pPayload) && eType == XWS_BINARY &&
            DirectGate_Package_Parse(pPkg, pPayload->pData, pPayload->nUsed)) ? XTRUE : XFALSE;
}

/* What the agent reads of a sealed package */
static xbool_t host_open(directgate_e2e_t *pHost, const directgate_pkg_t *pSealed, xbyte_buffer_t *pInner,
                         directgate_pkg_t *pPkg)
{
    return (pSealed->header.eType == DIRECTGATE_PKG_ENCRYPTED && DirectGate_Proto_DecryptPackage(pInner, pSealed, pHost) &&
            DirectGate_Package_Parse(pPkg, pInner->pData, pInner->nUsed)) ? XTRUE : XFALSE;
}

/* A message on the given transport, as the client's read hands it on. The header is the call's. */
static int feed(directgate_ctx_t *pCli, xjson_obj_t *pHeader, const char *pTransport)
{
    xbyte_buffer_t wire;
    XByteBuffer_Init(&wire, XSTDNON, XFALSE);

    int nStatus = -100;
    if (pHeader != NULL && DirectGate_Proto_Build(&wire, pHeader, NULL, 0, XFALSE))
        nStatus = DirectGate_Client_HandleMessage(pCli, wire.pData, wire.nUsed, pTransport);

    XJSON_FreeObject(pHeader);
    XByteBuffer_Clear(&wire);
    return nStatus;
}

static xjson_obj_t* with_action(xjson_obj_t *pHeader, const char *pAction)
{
    if (pHeader != NULL && XJSON_AddString(pHeader, "action", pAction) != XJSON_ERR_NONE)
    {
        XJSON_FreeObject(pHeader);
        return NULL;
    }

    return pHeader;
}

/* The agent's answer to a resume, right or wrong in the one way a case makes it */
typedef struct answer_ {
    const char *pStatus;            /* ok, or failed */
    const char *pAction;            /* What the proof says was done: resumed */
    const char *pDeviceId;          /* The device the proof names */
    const char *pRawProof;          /* In place of a sealed proof, when not NULL */
    uint32_t nSid;                  /* The answer's own id */
    uint32_t nSealSid;              /* The id the proof is sealed under, and names */
    uint32_t nPrevSid;              /* The id it says the session had */
    uint8_t nKeySeed;               /* The session it is sealed by */
    xbool_t bResumed;
    xbool_t bProof;
} answer_t;

static const answer_t g_resumed = {
    .pStatus = "ok",
    .pAction = "resumed",
    .pDeviceId = DEVICE_ID,
    .pRawProof = NULL,
    .nSid = NEW_SID,
    .nSealSid = NEW_SID,
    .nPrevSid = OLD_SID,
    .nKeySeed = KEY_SEED,
    .bResumed = XTRUE,
    .bProof = XTRUE
};

static xjson_obj_t* host_answer(const answer_t *pAnswer)
{
    directgate_e2e_t host;
    char sProof[XSTR_MID];
    sProof[0] = XSTR_NUL;

    xbyte_buffer_t sealed;
    XByteBuffer_Init(&sealed, XSTDNON, XFALSE);

    xjson_obj_t *pInner = with_action(DirectGate_Proto_NewHeader("auth", pAnswer->nSealSid), pAnswer->pAction);
    xbool_t bSealed = (keys(NULL, &host, pAnswer->nKeySeed) && pInner != NULL &&
        XJSON_AddU32(pInner, "prevSessionId", pAnswer->nPrevSid) == XJSON_ERR_NONE &&
        XJSON_AddString(pInner, "deviceId", pAnswer->pDeviceId) == XJSON_ERR_NONE &&
        DirectGate_Proto_AddCC(pInner, &host, 0) &&
        DirectGate_Proto_Build(&sealed, pInner, NULL, 0, XFALSE) &&
        DirectGate_Proto_EncryptPackage(&sealed, &host, pAnswer->nSealSid) &&
        DirectGate_KeyAuth_Base64Encode(sealed.pData, sealed.nUsed, sProof, sizeof(sProof))) ? XTRUE : XFALSE;

    XJSON_FreeObject(pInner);
    XByteBuffer_Clear(&sealed);
    DirectGate_E2E_Clear(&host);

    xjson_obj_t *pHeader = with_action(DirectGate_Proto_NewHeader("auth", pAnswer->nSid), "result");
    if (!bSealed || pHeader == NULL)
    {
        XJSON_FreeObject(pHeader);
        return NULL;
    }

    XJSON_AddString(pHeader, "status", pAnswer->pStatus);
    if (xstrcmp(pAnswer->pStatus, "failed")) XJSON_AddString(pHeader, "reason", "resume refused");
    if (pAnswer->bResumed) XJSON_AddBool(pHeader, "resumed", XTRUE);

    if (pAnswer->pRawProof != NULL) XJSON_AddString(pHeader, "proof", pAnswer->pRawProof);
    else if (pAnswer->bProof) XJSON_AddString(pHeader, "proof", sProof);
    return pHeader;
}

/* --- A forward --------------------------------------------------------------------------------------------------- */

static int forward_send(xjson_obj_t *pHeader, const uint8_t *pPayload, size_t nLength, void *pCtx)
{
    (void)pHeader;
    (void)pPayload;
    (void)nLength;
    (void)pCtx;
    return XSTDOK;
}

/* A forward whose one listener listens: the device answered its check. What it says goes nowhere. */
static xbool_t forward_listen(directgate_remote_t *pFwd, directgate_remote_req_t *pReq)
{
    char sError[XSTR_MID];
    memset(pReq, 0, sizeof(*pReq));
    pReq->eOp = DIRECTGATE_REMOTE_FORWARD;

    if (DirectGate_Forward_ParseSpec("0:127.0.0.1:9", &pReq->forwards[0], sError, sizeof(sError)) != XSTDOK) return XFALSE;
    pReq->nForwards = 1;

    DirectGate_Remote_Init(pFwd, pReq, forward_send, NULL);
    pFwd->pApi = &g_api;
    pFwd->nOutFd = g_nNull;
    pFwd->nErrFd = g_nNull;
    pFwd->nSessionId = OLD_SID;
    if (DirectGate_Forward_Prepare(pFwd) != XSTDOK || DirectGate_Forward_Start(pFwd) != XSTDOK) return XFALSE;

    directgate_pkg_forward_t pkg;
    memset(&pkg, 0, sizeof(pkg));
    pkg.pAction = "ready";
    pkg.nStreams = DIRECTGATE_TUNNEL_STREAMS;
    if (DirectGate_Forward_HandleMessage(pFwd, &pkg) != XAPI_CONTINUE) return XFALSE;

    pkg.pAction = "checked";
    pkg.pStatus = "ok";
    pkg.nRef = 1;
    return (DirectGate_Forward_HandleMessage(pFwd, &pkg) == XAPI_CONTINUE && DirectGate_Forward_IsListening(pFwd)) ?
        XTRUE : XFALSE;
}

/* --- The cases --------------------------------------------------------------------------------------------------- */

/* The workspace's schedule, capped; how long a session resumed over its channel is tried for, and one signing in */
static int check_schedule(void)
{
    directgate_ctx_t cli;
    client_init(&cli, NULL);

    uint64_t nNowMs = XTime_GetMonoMs();
    cli.nRelinkLostMs = nNowMs;

    static const uint32_t nWant[] = { 250, 1000, 2000, 4000, 8000, 15000, 15000, 15000 };
    for (uint32_t i = 0; i < XARR_SIZE(nWant); i++)
    {
        CHECK(DirectGate_Client_ScheduleRelink(&cli, nNowMs) && cli.eRelink == DIRECTGATE_RELINK_WAIT &&
              cli.nRelinkDueMs == nNowMs + nWant[i] && cli.nRelinkAttempt == i + 1, "the next attempt, on the schedule");
    }

    CHECK(DirectGate_Client_ScheduleRelink(&cli, nNowMs + DIRECTGATE_CLIENT_RESUME_MS - 1) && !g_bFinish,
        "a session resumed over its channel is tried for as long as the agent keeps it");
    CHECK(!DirectGate_Client_ScheduleRelink(&cli, nNowMs + DIRECTGATE_CLIENT_RESUME_MS) && g_bFinish && cli.bRelinkGaveUp &&
          cli.bSessionFailed && cli.eRelink == DIRECTGATE_RELINK_NONE, "and no longer: it ended, failed");
    client_clear(&cli, NULL);

    /* A forward signing in afresh has no session the agent keeps: it is tried for ten minutes */
    client_init(&cli, NULL);
    cli.nRelinkLostMs = nNowMs;
    cli.bRelinkFresh = XTRUE;
    CHECK(DirectGate_Client_ScheduleRelink(&cli, nNowMs + DIRECTGATE_CLIENT_RELINK_GIVE_UP_MS - 1) && !g_bFinish,
        "a fresh sign-in is tried past the resume's minute");
    CHECK(!DirectGate_Client_ScheduleRelink(&cli, nNowMs + DIRECTGATE_CLIENT_RELINK_GIVE_UP_MS) && g_bFinish &&
          cli.bRelinkGaveUp, "and given up after ten");
    client_clear(&cli, NULL);

    /* A forward whose session the agent no longer keeps signs in afresh, its listener kept */
    directgate_remote_req_t req;
    directgate_remote_t fwd;
    CHECK(forward_listen(&fwd, &req), "a forward that listens");

    directgate_e2e_t host;
    client_init(&cli, NULL);
    cli.pRemote = &fwd;
    CHECK(signed_in(&cli, &host), "a session's keys");
    relinking(&cli, DIRECTGATE_RELINK_WAIT);
    cli.nRelinkLostMs = nNowMs;
    channel_up(&cli, XFALSE);

    CHECK(DirectGate_Client_ScheduleRelink(&cli, nNowMs + DIRECTGATE_CLIENT_RESUME_MS) && !g_bFinish && cli.bRelinkFresh &&
          !cli.bAuthDone && !DirectGate_E2E_IsInitialized(&cli.e2e) && cli.eRelink == DIRECTGATE_RELINK_WAIT,
        "a forward past the resume's minute signs in afresh");
    CHECK(DirectGate_Forward_IsListening(&fwd), "with its listener kept");

    DirectGate_E2E_Clear(&host);
    client_clear(&cli, NULL);
    DirectGate_Remote_Clear(&fwd);
    return 0;
}

/* What may go on without its relay link, and what ends with it; a session that keeps dying young */
static int check_lose_link(void)
{
    directgate_ctx_t cli;
    directgate_e2e_t host;
    directgate_remote_req_t req;
    memset(&req, 0, sizeof(req));
    req.eOp = DIRECTGATE_REMOTE_EXEC;
    directgate_remote_t exec;
    DirectGate_Remote_Init(&exec, &req, NULL, NULL);

    directgate_worker_t worker;
    memset(&worker, 0, sizeof(worker));

    for (int nCase = 0; nCase < 9; nCase++)
    {
        client_init(&cli, NULL);
        CHECK(signed_in(&cli, &host), "a session's keys");

        if (nCase == 0) g_bFinish = XTRUE;
        if (nCase == 1) cli.bLink = XTRUE;
        if (nCase == 2) cli.pWorker = &worker;
        if (nCase == 3) cli.bAddKeyMode = XTRUE;
        if (nCase == 4) cli.bKeyAuthFailed = XTRUE;
        if (nCase == 5) cli.bAuthRefused = XTRUE;
        if (nCase == 6) cli.bAgentResumes = XFALSE;
        if (nCase == 7) cli.bRelayOnly = XTRUE;
        if (nCase == 8) channel_up(&cli, XFALSE);

        CHECK(!DirectGate_Client_LoseLink(&cli, XFALSE, "a case") && cli.eRelink == DIRECTGATE_RELINK_NONE &&
              !cli.bRelinkGaveUp, "a session that cannot be resumed ends with its link, as it always did");

        cli.pWorker = NULL;
        DirectGate_E2E_Clear(&host);
        client_clear(&cli, NULL);
    }

    /* An operation that ended, and one that is not a forward, are not started over either */
    client_init(&cli, NULL);
    CHECK(signed_in(&cli, &host), "a session's keys");
    cli.pRemote = &exec;
    exec.bDone = XTRUE;
    CHECK(!DirectGate_Client_LoseLink(&cli, XFALSE, "done"), "an operation that ended is over");
    exec.bDone = XFALSE;
    CHECK(!DirectGate_Client_LoseLink(&cli, XTRUE, "afresh"), "and nothing but a forward signs in afresh");
    CHECK(DirectGate_Client_LoseLink(&cli, XFALSE, "resumed") && cli.eRelink == DIRECTGATE_RELINK_WAIT,
        "while one the agent may resume goes on over its channel");
    DirectGate_E2E_Clear(&host);
    client_clear(&cli, NULL);
    DirectGate_Remote_Clear(&exec);

    /* The session goes on: the link's id is kept for the resume, and the schedule starts */
    client_init(&cli, NULL);
    CHECK(signed_in(&cli, &host), "a session's keys");
    uint64_t nBeforeMs = XTime_GetMonoMs();
    CHECK(DirectGate_Client_LoseLink(&cli, XFALSE, "a case") && cli.eRelink == DIRECTGATE_RELINK_WAIT &&
          cli.nResumeSid == OLD_SID && !cli.bRelinkFresh && cli.nRelinkLostMs >= nBeforeMs && cli.nRelinkAttempt == 1 &&
          cli.bAuthDone && DirectGate_E2E_IsInitialized(&cli.e2e), "a session resumed keeps all it has");
    CHECK(DirectGate_Client_IsLive(&cli) && !DirectGate_Client_RelayUsable(&cli),
        "and is live on its channel, with no relay to send on");

    /* Lost young, again and again: a flap, and the fifth ends it */
    for (uint32_t i = 1; i < DIRECTGATE_CLIENT_RELINK_FLAPS; i++)
    {
        cli.nLinkUpMs = XTime_GetMonoMs() - 1000;
        CHECK(DirectGate_Client_LoseLink(&cli, XFALSE, "a flap") && cli.nRelinkFlaps == i, "a link that died young is a flap");
    }

    cli.nLinkUpMs = XTime_GetMonoMs() - 1000;
    CHECK(!DirectGate_Client_LoseLink(&cli, XFALSE, "a flap") && g_bFinish && cli.bRelinkGaveUp, "the fifth ends it");
    DirectGate_E2E_Clear(&host);
    client_clear(&cli, NULL);

    /* One that lived long starts the schedule over */
    client_init(&cli, NULL);
    CHECK(signed_in(&cli, &host), "a session's keys");
    cli.nRelinkFlaps = 3;
    cli.nRelinkAttempt = 4;
    cli.nLinkUpMs = XTime_GetMonoMs() - DIRECTGATE_CLIENT_RELINK_STABLE_MS - 1000;
    CHECK(DirectGate_Client_LoseLink(&cli, XFALSE, "a healthy one") && !cli.nRelinkFlaps && cli.nRelinkAttempt == 1,
        "a session that lived long was a healthy one");
    DirectGate_E2E_Clear(&host);
    client_clear(&cli, NULL);
    return 0;
}

/* The link closing, at each step of the relink */
static int check_link_closed(void)
{
    directgate_ctx_t cli;
    directgate_e2e_t host;
    xapi_session_t ws;

    client_init(&cli, &ws);
    CHECK(signed_in(&cli, &host), "a session's keys");
    cli.pApi = NULL;
    cli.bRoleSent = XTRUE;
    cli.bDropLink = XTRUE;
    CHECK(!DirectGate_Client_OnLinkClosed(&cli) && cli.pWsSession == NULL && !cli.bRoleSent && !cli.bDropLink,
        "the loop being torn down: the link is let go, and nothing more");
    cli.pApi = &g_api;
    g_bFinish = XTRUE;
    CHECK(!DirectGate_Client_OnLinkClosed(&cli) && cli.eRelink == DIRECTGATE_RELINK_NONE, "nor while dg finishes");
    g_bFinish = XFALSE;

    CHECK(DirectGate_Client_OnLinkClosed(&cli) && cli.eRelink == DIRECTGATE_RELINK_WAIT, "the session's own link: resumed");
    cli.eRelink = DIRECTGATE_RELINK_PREPARE;
    CHECK(DirectGate_Client_OnLinkClosed(&cli) && cli.eRelink == DIRECTGATE_RELINK_PREPARE,
        "one closed while the next is prepared changes nothing");

    cli.eRelink = DIRECTGATE_RELINK_LINK;
    uint32_t nAttempt = cli.nRelinkAttempt;
    CHECK(DirectGate_Client_OnLinkClosed(&cli) && cli.eRelink == DIRECTGATE_RELINK_WAIT && cli.nRelinkAttempt == nAttempt + 1,
        "a new link that closed before the session was on it: the next attempt");

    /* A resume asked for and not answered is not asked for again */
    cli.eRelink = DIRECTGATE_RELINK_RESUME;
    CHECK(!DirectGate_Client_OnLinkClosed(&cli) && g_bFinish && cli.bRelinkGaveUp, "a terminal's ends");
    DirectGate_E2E_Clear(&host);
    client_clear(&cli, &ws);

    client_init(&cli, &ws);
    CHECK(signed_in(&cli, &host), "a session's keys");
    cli.eRelink = DIRECTGATE_RELINK_LINK;
    cli.bAuthRefused = XTRUE;
    CHECK(!DirectGate_Client_OnLinkClosed(&cli) && g_bFinish && cli.bRelinkGaveUp, "a sign-in the device refused ends it");
    DirectGate_E2E_Clear(&host);
    client_clear(&cli, &ws);

    directgate_remote_req_t req;
    directgate_remote_t fwd;
    CHECK(forward_listen(&fwd, &req), "a forward that listens");
    client_init(&cli, &ws);
    CHECK(signed_in(&cli, &host), "a session's keys");
    cli.pRemote = &fwd;
    relinking(&cli, DIRECTGATE_RELINK_RESUME);
    channel_up(&cli, XFALSE);
    CHECK(DirectGate_Client_OnLinkClosed(&cli) && !g_bFinish && cli.bRelinkFresh && !cli.bAuthDone &&
          cli.eRelink == DIRECTGATE_RELINK_WAIT, "a forward's signs in afresh on the next link");

    /* A forward with no channel to carry its session signs in afresh at once */
    cli.eRelink = DIRECTGATE_RELINK_NONE;
    cli.bRelinkFresh = XFALSE;
    CHECK(DirectGate_Client_OnLinkClosed(&cli) && cli.bRelinkFresh && cli.eRelink == DIRECTGATE_RELINK_WAIT,
        "a forward on the relay alone");
    DirectGate_E2E_Clear(&host);
    client_clear(&cli, &ws);
    DirectGate_Remote_Clear(&fwd);
    return 0;
}

/* The new link: the agent's start, the resume asked with its proof, the answer taken, refused, or not proven */
static int check_resume(void)
{
    directgate_ctx_t cli;
    directgate_e2e_t host;
    xapi_session_t ws;
    xbyte_buffer_t payload, inner;
    directgate_pkg_t pkg, proof;
    XByteBuffer_Init(&payload, XSTDNON, XFALSE);
    XByteBuffer_Init(&inner, XSTDNON, XFALSE);

    client_init(&cli, &ws);
    CHECK(signed_in(&cli, &host), "a session's keys");
    CHECK(DirectGate_Client_OnLinkClosed(&cli) && cli.eRelink == DIRECTGATE_RELINK_WAIT, "the link is lost");

    /* The new link connects: the session keeps all it has */
    xapi_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.pApi = &g_api;
    cli.eRelink = DIRECTGATE_RELINK_LINK;
    DirectGate_Client_InitSession(&ctx, &ws);
    CHECK(cli.pWsSession == &ws && cli.bAuthDone && cli.nSessionId == OLD_SID && DirectGate_E2E_IsInitialized(&cli.e2e),
        "a link a session is resumed on is only a new link");

    /* The relay's word on it, in the clear, and the agent's start: nothing else is taken there, not even answered */
    CHECK(feed(&cli, DirectGate_Proto_BuildKeepalive("ping", NEW_SID), "WebSocket") == XAPI_CONTINUE &&
          ws.txBuffer.nUsed == 0, "nothing else is taken on it");
    CHECK(feed(&cli, DirectGate_Proto_BuildData(NEW_SID), "WebSocket") == XAPI_DISCONNECT && cli.bSessionFailed,
        "and the session's own messages are never in the clear");
    cli.bSessionFailed = XFALSE;
    CHECK(feed(&cli, DirectGate_Proto_BuildError("relay says no", NEW_SID), "WebSocket") == XAPI_DISCONNECT &&
          cli.eRelink == DIRECTGATE_RELINK_LINK, "a refusal fails the attempt");
    CHECK(feed(&cli, DirectGate_Proto_BuildStatus("closed", NEW_SID), "WebSocket") == XAPI_DISCONNECT,
        "and so does the session closed on it");
    CHECK(feed(&cli, DirectGate_Proto_BuildStatus("busy", NEW_SID), "WebSocket") == XAPI_CONTINUE &&
          cli.eRelink == DIRECTGATE_RELINK_LINK, "any other status is not taken there");

    /* The agent's start names the new id: the resume goes out on the relay, its proof sealed under the old one */
    CHECK(feed(&cli, DirectGate_Proto_BuildCmd("start", NULL, NULL, NULL, 0), "WebSocket") == XAPI_DISCONNECT,
        "a start with no id is not one to resume on");
    CHECK(feed(&cli, DirectGate_Proto_BuildCmd("start", NULL, NULL, NULL, NEW_SID), "WebSocket") == XAPI_CONTINUE &&
          cli.eRelink == DIRECTGATE_RELINK_RESUME && cli.nResumeNewSid == NEW_SID, "the agent is asked to resume");

    size_t nOffset = 0;
    CHECK(next_package(&ws, &nOffset, &payload, &pkg) && pkg.header.eType == DIRECTGATE_PKG_AUTH &&
          pkg.header.nSessionId == NEW_SID, "a plain auth under the new id");
    directgate_pkg_auth_t *pAuth = (directgate_pkg_auth_t*)pkg.pPackage;
    xjson_obj_t *pRoot = pkg.jsonHeader.pRootObj;
    CHECK(pAuth != NULL && xstrcmp(pAuth->pAction, "resume") && XJSON_GetU32(XJSON_GetObject(pRoot, "resumeSid")) == OLD_SID,
        "a resume of the old id");

    uint8_t sDecoded[XSTR_MID];
    size_t nDecoded = 0;
    directgate_pkg_t sealed;
    const char *pProof = XJSON_GetString(XJSON_GetObject(pRoot, "proof"));
    CHECK(DirectGate_KeyAuth_Base64Decode(pProof, sDecoded, sizeof(sDecoded), &nDecoded) &&
          DirectGate_Package_Parse(&sealed, sDecoded, nDecoded) && sealed.header.nSessionId == OLD_SID, "its proof");
    CHECK(host_open(&host, &sealed, &inner, &proof), "opens under the session's keys");
    pAuth = (directgate_pkg_auth_t*)proof.pPackage;
    CHECK(proof.header.eType == DIRECTGATE_PKG_AUTH && proof.header.nSessionId == OLD_SID && pAuth != NULL &&
          xstrcmp(pAuth->pAction, "resume") && xstrcmp(pAuth->pDeviceId, DEVICE_ID) &&
          XJSON_GetU32(XJSON_GetObject(proof.jsonHeader.pRootObj, "newSessionId")) == NEW_SID,
        "and names the device and the new id, under the old");
    DirectGate_Package_Clear(&proof);
    DirectGate_Package_Clear(&sealed);
    DirectGate_Package_Clear(&pkg);

    /* The agent's proven answer: the session is on the new link, under the new id */
    channel_up(&cli, XFALSE);
    uint64_t nBeforeMs = XTime_GetMonoMs();
    CHECK(feed(&cli, host_answer(&g_resumed), "WebSocket") == XAPI_CONTINUE && cli.eRelink == DIRECTGATE_RELINK_NONE &&
          cli.nSessionId == NEW_SID && cli.nLinkUpMs >= nBeforeMs && DirectGate_Client_RelayUsable(&cli),
        "resumed on the new link");

    /* What the session sends from now on goes under the new id, whatever id it was built with */
    XByteBuffer_Clear(&ws.txBuffer);
    xjson_obj_t *pData = DirectGate_Proto_BuildData(OLD_SID);
    CHECK(pData != NULL && DirectGate_Client_SendMsg(&cli, pData, (const uint8_t*)"after", 5) == XAPI_CONTINUE, "a send");
    XJSON_FreeObject(pData);
    nOffset = 0;
    XByteBuffer_Clear(&inner);
    CHECK(next_package(&ws, &nOffset, &payload, &pkg) && pkg.header.nSessionId == NEW_SID &&
          host_open(&host, &pkg, &inner, &proof) && proof.header.nSessionId == NEW_SID, "goes under the new id");
    DirectGate_Package_Clear(&proof);
    DirectGate_Package_Clear(&pkg);

    XByteBuffer_Clear(&inner);
    XByteBuffer_Clear(&payload);
    DirectGate_E2E_Clear(&host);
    client_clear(&cli, &ws);
    return 0;
}

/* Every way an answer is not the agent's proven word: a terminal ends, a forward signs in afresh on the same link */
static int check_resume_refused(void)
{
    static const char *pWhy[] = {
        "a refusal",
        "another session's keys",
        "sealed under another id",
        "another previous id",
        "another device",
        "not a resume's",
        "no word that it resumed",
        "an answer for another id",
        "no proof",
        "a proof that is no proof"
    };

    for (int nCase = 0; nCase < (int)XARR_SIZE(pWhy); nCase++)
    {
        answer_t answer = g_resumed;
        if (nCase == 0) answer.pStatus = "failed";
        if (nCase == 0) answer.bResumed = XFALSE;
        if (nCase == 1) answer.nKeySeed = KEY_SEED + 1;
        if (nCase == 2) answer.nSealSid = NEW_SID + 1;
        if (nCase == 3) answer.nPrevSid = OLD_SID + 1;
        if (nCase == 4) answer.pDeviceId = "dev-other";
        if (nCase == 5) answer.pAction = "result";
        if (nCase == 6) answer.bResumed = XFALSE;
        if (nCase == 7) answer.nSid = NEW_SID + 1;
        if (nCase == 8) answer.bProof = XFALSE;
        if (nCase == 9) answer.pRawProof = "!!not base64!!";

        directgate_ctx_t cli;
        directgate_e2e_t host;
        xapi_session_t ws;
        client_init(&cli, &ws);
        if (!signed_in(&cli, &host)) return 1;
        relinking(&cli, DIRECTGATE_RELINK_RESUME);

        if (feed(&cli, host_answer(&answer), "WebSocket") != XAPI_DISCONNECT || !g_bFinish || !cli.bRelinkGaveUp ||
            cli.nSessionId != OLD_SID)
        {
            fprintf(stderr, "client_resilience_smoke: a terminal took an answer with %s\n", pWhy[nCase]);
            return 1;
        }

        DirectGate_E2E_Clear(&host);
        client_clear(&cli, &ws);
    }

    /* A forward signs in afresh on the very link, under the id it was given */
    directgate_remote_req_t req;
    directgate_remote_t fwd;
    CHECK(forward_listen(&fwd, &req), "a forward that listens");

    directgate_ctx_t cli;
    directgate_e2e_t host;
    xapi_session_t ws;
    client_init(&cli, &ws);
    CHECK(signed_in(&cli, &host), "a session's keys");
    cli.pRemote = &fwd;
    xstrncpy(g_cfg.sSecret, sizeof(g_cfg.sSecret), "kept-password");
    relinking(&cli, DIRECTGATE_RELINK_RESUME);
    channel_up(&cli, XFALSE);

    answer_t answer = g_resumed;
    answer.pStatus = "failed";
    answer.bResumed = XFALSE;
    CHECK(feed(&cli, host_answer(&answer), "WebSocket") == XAPI_CONTINUE && !g_bFinish && cli.bRelinkFresh &&
          !cli.bAuthDone && cli.eRelink == DIRECTGATE_RELINK_LINK && cli.nSessionId == NEW_SID,
        "a forward refused its resume signs in afresh");

    xbyte_buffer_t payload;
    XByteBuffer_Init(&payload, XSTDNON, XFALSE);
    directgate_pkg_t pkg;
    size_t nOffset = 0;
    CHECK(next_package(&ws, &nOffset, &payload, &pkg) && pkg.header.eType == DIRECTGATE_PKG_AUTH &&
          pkg.header.nSessionId == NEW_SID && xstrcmp(((directgate_pkg_auth_t*)pkg.pPackage)->pAction, "hello") &&
          XJSON_GetBool(XJSON_GetObject(pkg.jsonHeader.pRootObj, "resumable")), "with a hello that says it resumes");
    DirectGate_Package_Clear(&pkg);
    XByteBuffer_Clear(&payload);
    CHECK(DirectGate_Forward_IsListening(&fwd), "its listener kept");

    g_cfg.sSecret[0] = XSTR_NUL;
    DirectGate_E2E_Clear(&host);
    client_clear(&cli, &ws);

    /* Its channel went while the answer was on its way: the session is given up, and the link is closed at the next
       pass. An answer that comes in between - refused, or resumed - answers no sign-in: a key's is not refused by it. */
    for (int nCase = 0; nCase < 2; nCase++)
    {
        client_init(&cli, &ws);
        CHECK(signed_in(&cli, &host), "a session's keys");
        cli.pRemote = &fwd;
        cli.bUseKeyAuth = XTRUE;
        relinking(&cli, DIRECTGATE_RELINK_RESUME);
        channel_up(&cli, XFALSE);
        DirectGate_Client_ServiceRelink(&cli, XTime_GetMonoMs());
        CHECK(cli.bRelinkFresh && !cli.bAuthDone && cli.bDropLink && cli.eRelink == DIRECTGATE_RELINK_RESUME && !g_bFinish,
            "the channel went while the resume was asked: the session is given up, its link to be closed");

        answer_t late = g_resumed;
        if (nCase == 0) late.pStatus = "failed";
        if (nCase == 0) late.bResumed = XFALSE;
        CHECK(feed(&cli, host_answer(&late), "WebSocket") == XAPI_CONTINUE && !g_bFinish && !cli.bAuthRefused &&
              !cli.bKeyAuthFailed && !cli.bAuthDone && !ws.txBuffer.nUsed && cli.bDropLink,
            "an answer that comes after is dropped");
        CHECK(DirectGate_Forward_IsListening(&fwd), "and the forward goes on to sign in afresh on a new link");

        DirectGate_E2E_Clear(&host);
        client_clear(&cli, &ws);
    }

    DirectGate_Remote_Clear(&fwd);
    return 0;
}

/* Every pass while the link is away: the channel it goes on over, the next attempt when due, an attempt that hangs */
static int check_service_relink(void)
{
    directgate_ctx_t cli;
    directgate_e2e_t host;
    xapi_session_t ws;

    /* The channel went too: nothing is left to resume */
    client_init(&cli, NULL);
    CHECK(signed_in(&cli, &host), "a session's keys");
    relinking(&cli, DIRECTGATE_RELINK_WAIT);
    channel_up(&cli, XFALSE);
    DirectGate_Client_ServiceRelink(&cli, XTime_GetMonoMs());
    CHECK(g_bFinish && cli.bRelinkGaveUp, "a terminal ends");
    DirectGate_E2E_Clear(&host);
    client_clear(&cli, NULL);

    directgate_remote_req_t req;
    directgate_remote_t fwd;
    CHECK(forward_listen(&fwd, &req), "a forward that listens");
    client_init(&cli, &ws);
    CHECK(signed_in(&cli, &host), "a session's keys");
    cli.pRemote = &fwd;
    relinking(&cli, DIRECTGATE_RELINK_LINK);
    channel_up(&cli, XFALSE);
    DirectGate_Client_ServiceRelink(&cli, XTime_GetMonoMs());
    CHECK(!g_bFinish && cli.bRelinkFresh && cli.bDropLink, "a forward signs in afresh, on a link of its own");
    DirectGate_E2E_Clear(&host);
    client_clear(&cli, &ws);
    DirectGate_Remote_Clear(&fwd);

    /* Not due yet; due, with a token to fetch anew from an API there is none of: the next attempt */
    client_init(&cli, NULL);
    CHECK(signed_in(&cli, &host), "a session's keys");
    relinking(&cli, DIRECTGATE_RELINK_WAIT);
    uint64_t nNowMs = XTime_GetMonoMs();
    cli.nRelinkDueMs = nNowMs + 1000;
    DirectGate_Client_ServiceRelink(&cli, nNowMs);
    CHECK(cli.eRelink == DIRECTGATE_RELINK_WAIT && cli.pRelinkJob == NULL, "nothing before the attempt is due");

    DirectGate_Client_ServiceRelink(&cli, nNowMs + 1000);
    CHECK(cli.eRelink == DIRECTGATE_RELINK_PREPARE && cli.pRelinkJob != NULL, "due: the job prepares it");

    uint64_t nDeadline = XTime_GetMonoMs() + WAIT_MS;
    while (!DirectGate_Relink_Done(cli.pRelinkJob) && XTime_GetMonoMs() < nDeadline) xusleep(1000);
    CHECK(DirectGate_Relink_Done(cli.pRelinkJob), "the job is done");

    uint32_t nAttempt = cli.nRelinkAttempt;
    DirectGate_Client_ServiceRelink(&cli, nNowMs + 1000);
    CHECK(cli.eRelink == DIRECTGATE_RELINK_WAIT && cli.pRelinkJob == NULL && cli.nRelinkAttempt == nAttempt + 1,
        "it had nothing to give: the next attempt is scheduled");

    /* A relay the session may not link to: the next attempt, with nothing connected */
    char sJwt[256];
    size_t nPayload = strlen("{\"exp\":4000000000}");
    char *pPayloadB64 = XBase64_UrlEncrypt((const uint8_t*)"{\"exp\":4000000000}", &nPayload);
    CHECK(pPayloadB64 != NULL, "a token's payload");
    xstrncpyf(sJwt, sizeof(sJwt), "eyJhbGciOiJIUzI1NiJ9.%s.c2ln", pPayloadB64);
    free(pPayloadB64);
    xstrncpy(g_cfg.sAccessToken, sizeof(g_cfg.sAccessToken), sJwt);
    xstrncpy(g_cfg.sSignalingUrl, sizeof(g_cfg.sSignalingUrl), "http://203.0.113.1:9/websock");

    DirectGate_Client_ServiceRelink(&cli, cli.nRelinkDueMs);
    CHECK(cli.eRelink == DIRECTGATE_RELINK_PREPARE && cli.pRelinkJob != NULL, "a token still good: only the lookup");
    nDeadline = XTime_GetMonoMs() + WAIT_MS;
    while (!DirectGate_Relink_Done(cli.pRelinkJob) && XTime_GetMonoMs() < nDeadline) xusleep(1000);

    nAttempt = cli.nRelinkAttempt;
    DirectGate_Client_ServiceRelink(&cli, cli.nRelinkDueMs);
    CHECK(cli.eRelink == DIRECTGATE_RELINK_WAIT && !strcmp(cli.sRelinkAddr, "203.0.113.1") &&
          cli.nRelinkAttempt == nAttempt + 1 && cli.pWsSession == NULL, "a relay URL not allowed is not dialed");
    g_cfg.sAccessToken[0] = XSTR_NUL;
    g_cfg.sSignalingUrl[0] = XSTR_NUL;
    DirectGate_E2E_Clear(&host);
    client_clear(&cli, NULL);

    /* A link that came up and hangs before the session is on it */
    client_init(&cli, &ws);
    CHECK(signed_in(&cli, &host), "a session's keys");
    relinking(&cli, DIRECTGATE_RELINK_RESUME);
    nNowMs = XTime_GetMonoMs();
    cli.nRelinkAttemptMs = nNowMs;
    DirectGate_Client_ServiceRelink(&cli, nNowMs + DIRECTGATE_CLIENT_RELINK_ATTEMPT_MS - 1);
    CHECK(!cli.bDropLink, "an attempt has its time");
    DirectGate_Client_ServiceRelink(&cli, nNowMs + DIRECTGATE_CLIENT_RELINK_ATTEMPT_MS);
    CHECK(cli.bDropLink, "and is given up past it");

    /* Given up at the next pass, outside the link's own events */
    CHECK(DirectGate_Client_ServiceLinks(&cli) == XAPI_CONTINUE && !cli.bDropLink, "the link is closed at the next pass");
    cli.bDropLink = XTRUE;
    g_bFinish = XTRUE;
    CHECK(DirectGate_Client_ServiceLinks(&cli) == XAPI_DISCONNECT, "and the loop ends when dg finishes");
    g_bFinish = XFALSE;
    cli.bLink = XTRUE;
    cli.bDropLink = XTRUE;
    CHECK(DirectGate_Client_ServiceLinks(&cli) == XAPI_CONTINUE && cli.bDropLink, "a worker's operation has no link to keep");
    cli.bLink = XFALSE;
    DirectGate_E2E_Clear(&host);
    client_clear(&cli, &ws);
    return 0;
}

/* The relay link probed once it is silent - at once when the channel went - and given up when the probe is not
   answered with nothing queued ahead of it */
static int check_probe(void)
{
    directgate_ctx_t cli;
    xapi_session_t ws;
    xbyte_buffer_t payload;
    XByteBuffer_Init(&payload, XSTDNON, XFALSE);

    client_init(&cli, &ws);
    uint64_t nNowMs = XTime_GetMonoMs();
    cli.nRelayHeardMs = nNowMs;

    DirectGate_Client_ProbeRelay(&cli, nNowMs + DIRECTGATE_CLIENT_RELAY_PROBE_MS - 1, XFALSE);
    CHECK(ws.txBuffer.nUsed == 0 && !cli.nRelayProbeDueMs, "a link heard from lately is not probed");

    uint64_t nProbeMs = nNowMs + DIRECTGATE_CLIENT_RELAY_PROBE_MS;
    DirectGate_Client_ProbeRelay(&cli, nProbeMs, XFALSE);
    size_t nOffset = 0;
    xws_frame_type_t eType = XWS_INVALID;
    CHECK(next_frame(&ws, &nOffset, &eType, &payload) && eType == XWS_PING &&
          cli.nRelayProbeDueMs == nProbeMs + DIRECTGATE_CLIENT_RELAY_ANSWER_MS, "a silent one is pinged, with an answer owed");

    DirectGate_Client_ProbeRelay(&cli, nProbeMs + DIRECTGATE_CLIENT_RELAY_ANSWER_MS - 1, XFALSE);
    CHECK(!cli.bDropLink && nOffset == ws.txBuffer.nUsed, "the answer has its time, and one probe is out");
    DirectGate_Client_ProbeRelay(&cli, nProbeMs + DIRECTGATE_CLIENT_RELAY_ANSWER_MS, XFALSE);
    CHECK(cli.bDropLink && !cli.nRelayProbeDueMs, "a link that leaves it unanswered is given up");

    /* Answered: a new silent stretch is probed again; behind queued data, nothing is owed */
    cli.bDropLink = XFALSE;
    cli.nRelayHeardMs = nProbeMs + 100;
    XByteBuffer_Add(&ws.txBuffer, (const uint8_t*)"queued", 6);
    nOffset = ws.txBuffer.nUsed;
    DirectGate_Client_ProbeRelay(&cli, cli.nRelayHeardMs + DIRECTGATE_CLIENT_RELAY_PROBE_MS, XFALSE);
    CHECK(next_frame(&ws, &nOffset, &eType, &payload) && eType == XWS_PING && !cli.nRelayProbeDueMs,
        "one behind queued data waits for the kernel's verdict");
    DirectGate_Client_ProbeRelay(&cli, cli.nRelayHeardMs + 10 * DIRECTGATE_CLIENT_RELAY_PROBE_MS, XFALSE);
    CHECK(nOffset == ws.txBuffer.nUsed && !cli.bDropLink, "and is not sent again before the link is heard from");

    /* The channel went: the relay link is probed at once */
    cli.nRelayHeardMs = cli.nRelayProbeMs + 1;
    DirectGate_Client_ProbeRelay(&cli, cli.nRelayHeardMs + 1, XTRUE);
    CHECK(next_frame(&ws, &nOffset, &eType, &payload) && eType == XWS_PING, "at once when the channel went");

    /* Nothing to probe: no link, one not open yet, a worker's operation, a link being made again */
    size_t nUsed = ws.txBuffer.nUsed;
    cli.nRelayHeardMs = cli.nRelayProbeMs + 1;
    cli.nRelayProbeDueMs = 0;
    for (int nCase = 0; nCase < 4; nCase++)
    {
        if (nCase == 0) cli.pWsSession = NULL;
        if (nCase == 1) ws.bHandshakeDone = XFALSE;
        if (nCase == 2) cli.bLink = XTRUE;
        if (nCase == 3) cli.eRelink = DIRECTGATE_RELINK_RESUME;

        DirectGate_Client_ProbeRelay(&cli, cli.nRelayHeardMs + 1, XTRUE);
        CHECK(ws.txBuffer.nUsed == nUsed, "nothing is probed but the session's own open link");

        cli.pWsSession = &ws;
        ws.bHandshakeDone = XTRUE;
        cli.bLink = XFALSE;
        cli.eRelink = DIRECTGATE_RELINK_NONE;
    }

    XByteBuffer_Clear(&payload);
    client_clear(&cli, &ws);
    return 0;
}

/* What the session sends while its old channel drains waits, and goes out in order once the move is made */
static int check_hold(void)
{
    directgate_ctx_t cli;
    directgate_e2e_t host;
    xapi_session_t ws;
    xbyte_buffer_t payload, inner;
    XByteBuffer_Init(&payload, XSTDNON, XFALSE);
    XByteBuffer_Init(&inner, XSTDNON, XFALSE);

    client_init(&cli, &ws);
    CHECK(signed_in(&cli, &host), "a session's keys");
    channel_up(&cli, XFALSE);
    cli.channel.bOffered = XTRUE;
    cli.channel.nCommitGeneration = 2;
    cli.channel.nCommitMs = XTime_GetMonoMs();

    /* The background peer the move goes to, as the channel reads it: never touched, there is none behind it */
    cli.webrtc.nPendingPeerConnectionID = 4343;

    static const char *pSent[] = { "first", "", "third" };
    for (size_t i = 0; i < XARR_SIZE(pSent); i++)
    {
        xjson_obj_t *pData = DirectGate_Proto_BuildData(OLD_SID);
        CHECK(pData != NULL && DirectGate_Client_SendMsg(&cli, pData, (const uint8_t*)pSent[i], strlen(pSent[i])) ==
              XAPI_CONTINUE, "a send while the channel moves");
        XJSON_FreeObject(pData);
    }

    CHECK(cli.held.nUsed > 0 && ws.txBuffer.nUsed == 0, "waits, on neither route");
    CHECK(DirectGate_Client_ServiceChannel(&cli, XTime_GetMonoMs()) == XAPI_CONTINUE && cli.held.nUsed > 0,
        "for as long as the old channel drains");

    /* The move is made: the held messages go out, sealed, in the order they were sent */
    cli.webrtc.bSwapped = XTRUE;
    CHECK(DirectGate_Client_ServiceChannel(&cli, XTime_GetMonoMs()) == XAPI_CONTINUE && !cli.held.nUsed &&
          !cli.channel.nCommitGeneration, "the move is made");
    cli.webrtc.nPendingPeerConnectionID = -1;

    size_t nOffset = 0;
    for (size_t i = 0; i < XARR_SIZE(pSent); i++)
    {
        directgate_pkg_t pkg, data;
        XByteBuffer_Clear(&inner);
        CHECK(next_package(&ws, &nOffset, &payload, &pkg) && host_open(&host, &pkg, &inner, &data), "a held message");

        const directgate_pkg_data_t *pBody = (const directgate_pkg_data_t*)data.pPackage;
        size_t nLength = strlen(pSent[i]);
        CHECK(data.header.eType == DIRECTGATE_PKG_DATA && pBody != NULL && pBody->nPayloadLength == nLength &&
              (!nLength || !memcmp(pBody->pPayload, pSent[i], nLength)), "goes out whole, in its place");

        DirectGate_Package_Clear(&data);
        DirectGate_Package_Clear(&pkg);
    }

    CHECK(nOffset == ws.txBuffer.nUsed, "and nothing more");

    /* The direct route failed after the commit: what waited goes out on what is left */
    XByteBuffer_Clear(&ws.txBuffer);
    cli.channel.nCommitGeneration = 3;
    xjson_obj_t *pData = DirectGate_Proto_BuildData(OLD_SID);
    CHECK(pData != NULL && DirectGate_Client_SendMsg(&cli, pData, (const uint8_t*)"late", 4) == XAPI_CONTINUE &&
          cli.held.nUsed > 0, "held again");
    XJSON_FreeObject(pData);
    CHECK(DirectGate_Client_ServiceChannel(&cli, XTime_GetMonoMs()) == XAPI_CONTINUE && !cli.held.nUsed &&
          ws.txBuffer.nUsed > 0, "and sent on the relay once the move failed");

    /* A session not signed in, or on the relay alone, has no channel to look after */
    cli.channel.nCommitGeneration = 3;
    cli.bRelayOnly = XTRUE;
    CHECK(DirectGate_Client_ServiceChannel(&cli, XTime_GetMonoMs()) == XAPI_CONTINUE && cli.channel.nCommitGeneration,
        "the relay alone");
    cli.bRelayOnly = XFALSE;
    cli.channel.nCommitGeneration = 0;

    /* Nothing held is nothing to send; a held message that cannot be read back ends the session */
    CHECK(DirectGate_Client_FlushHeld(&cli) == XAPI_CONTINUE, "nothing held");
    uint32_t nLengths[2] = { 5, 0 };
    XByteBuffer_Add(&cli.held, (const uint8_t*)nLengths, sizeof(nLengths));
    XByteBuffer_Add(&cli.held, (const uint8_t*)"{oops", 5);
    CHECK(DirectGate_Client_FlushHeld(&cli) == XAPI_DISCONNECT && !cli.held.nUsed, "a held message gone bad");

    /* An operation that started on the channel and lost it ends: what it held is dropped, never sent on the relay
       behind a gap - the bad message shows nothing was read back */
    directgate_remote_t remote;
    memset(&remote, 0, sizeof(remote));
    cli.pRemote = &remote;
    cli.bChannelUsed = XTRUE;
    XByteBuffer_Clear(&ws.txBuffer);
    XByteBuffer_Add(&cli.held, (const uint8_t*)nLengths, sizeof(nLengths));
    XByteBuffer_Add(&cli.held, (const uint8_t*)"{oops", 5);
    CHECK(DirectGate_Client_FlushHeld(&cli) == XAPI_CONTINUE && !cli.held.nUsed && !ws.txBuffer.nUsed,
        "an operation's held messages go with its channel");

    /* With its channel still there they are read back, to go on over it */
    channel_up(&cli, XTRUE);
    XByteBuffer_Add(&cli.held, (const uint8_t*)nLengths, sizeof(nLengths));
    XByteBuffer_Add(&cli.held, (const uint8_t*)"{oops", 5);
    CHECK(DirectGate_Client_FlushHeld(&cli) == XAPI_DISCONNECT && !cli.held.nUsed, "an operation's channel kept");
    channel_up(&cli, XFALSE);

    /* A terminal goes on over the relay without its channel: what it held is read back and sent there */
    cli.pRemote = NULL;
    XByteBuffer_Add(&cli.held, (const uint8_t*)nLengths, sizeof(nLengths));
    XByteBuffer_Add(&cli.held, (const uint8_t*)"{oops", 5);
    CHECK(DirectGate_Client_FlushHeld(&cli) == XAPI_DISCONNECT && !cli.held.nUsed, "a terminal's held messages are kept");
    cli.bChannelUsed = XFALSE;

    XByteBuffer_Clear(&inner);
    XByteBuffer_Clear(&payload);
    DirectGate_E2E_Clear(&host);
    client_clear(&cli, &ws);
    return 0;
}

/* The next sealed message on the relay link, as the agent reads it: of this type, with this action; its seq, if any */
static xbool_t next_sealed(xapi_session_t *pWs, size_t *pOffset, directgate_e2e_t *pHost, directgate_pkg_type_t eType,
                           const char *pAction, uint32_t *pSeq)
{
    xbyte_buffer_t payload, inner;
    XByteBuffer_Init(&payload, XSTDNON, XFALSE);
    XByteBuffer_Init(&inner, XSTDNON, XFALSE);

    directgate_pkg_t pkg, msg;
    memset(&pkg, 0, sizeof(pkg));
    memset(&msg, 0, sizeof(msg));

    xbool_t bFound = (next_package(pWs, pOffset, &payload, &pkg) && host_open(pHost, &pkg, &inner, &msg) &&
                      msg.header.eType == eType && msg.pPackage != NULL) ? XTRUE : XFALSE;

    if (bFound && eType == DIRECTGATE_PKG_WEBRTC)
        bFound = xstrcmp(((const directgate_pkg_webrtc_t*)msg.pPackage)->pAction, pAction);
    else if (bFound && eType == DIRECTGATE_PKG_KEEPALIVE)
        bFound = xstrcmp(((const directgate_pkg_keepalive_t*)msg.pPackage)->pAction, pAction);

    if (pSeq != NULL) *pSeq = msg.jsonHeader.pRootObj != NULL ?
        XJSON_GetU32(XJSON_GetObject(msg.jsonHeader.pRootObj, "seq")) : 0;

    DirectGate_Package_Clear(&msg);
    DirectGate_Package_Clear(&pkg);
    XByteBuffer_Clear(&inner);
    XByteBuffer_Clear(&payload);
    return bFound;
}

/* The agent's pong, with the seq it echoes - 0 for none - on the given route */
static int pong(directgate_ctx_t *pCli, uint32_t nSeq, const char *pTransport)
{
    directgate_pkg_keepalive_t ka;
    memset(&ka, 0, sizeof(ka));
    ka.pAction = "pong";

    directgate_pkg_t pkg;
    memset(&pkg, 0, sizeof(pkg));
    pkg.header.eType = DIRECTGATE_PKG_KEEPALIVE;
    pkg.pPackage = &ka;
    pkg.jsonHeader.pRootObj = XJSON_NewObject(NULL, NULL, XFALSE);
    if (nSeq && pkg.jsonHeader.pRootObj != NULL) XJSON_AddU32(pkg.jsonHeader.pRootObj, "seq", nSeq);

    int nStatus = DirectGate_Client_HandleKeepaliveMsg(pCli, &pkg, pTransport);
    XJSON_FreeObject(pkg.jsonHeader.pRootObj);
    return nStatus;
}

/* A worker that took the relay: everything it sent there was taken - nothing let in since the offer, or since the
   answered mark - and it is idle */
static void relay_worker(directgate_ctx_t *pCli, directgate_worker_t *pWorker)
{
    pCli->bRelayOnly = XTRUE;
    pCli->bChannelUsed = XFALSE;
    pCli->nOfferLetIn = pWorker->nLetIn;
    pCli->bOfferLetIn = XTRUE;
    DirectGate_Client_ClearMark(pCli);
    pWorker->pLink = NULL;
    pWorker->pWaiting = NULL;
}

/* A worker that took the relay moves to a channel that came up only with nothing attached, and only once the agent has
   taken all it sent on the relay; a channel lost under an attached operation ends the worker, as one started there */
static int check_relay_worker(void)
{
    directgate_ctx_t cli;
    directgate_e2e_t host;
    xapi_session_t ws, link;
    client_init(&cli, &ws);
    CHECK(signed_in(&cli, &host), "a session's keys");
    channel_up(&cli, XFALSE);

    /* An operation's end of the worker's socket: what the worker writes to it is only queued */
    memset(&link, 0, sizeof(link));
    link.sock.nFD = XSOCK_INVALID;
    link.nEvents = XPOLLOUT;
    XByteBuffer_Init(&link.txBuffer, XSTDNON, XFALSE);

    directgate_remote_t remote;
    memset(&remote, 0, sizeof(remote));
    directgate_worker_t worker;
    memset(&worker, 0, sizeof(worker));
    worker.clockFn = XTime_GetMonoMs;
    worker.bOpen = XTRUE;
    cli.pRemote = &remote;
    cli.pWorker = &worker;
    cli.channel.bOffered = XTRUE;
    cli.channel.nGeneration = 1;
    cli.bRelayOnly = XTRUE;

    /* Only an open worker that took the relay, with an agent that can set WebRTC up */
    CHECK(DirectGate_Client_IsRelayWorker(&cli), "a worker on the relay");
    worker.bOpen = XFALSE;
    CHECK(!DirectGate_Client_IsRelayWorker(&cli), "not before it is open");
    worker.bOpen = XTRUE;
    worker.bOver = XTRUE;
    CHECK(!DirectGate_Client_IsRelayWorker(&cli), "nor once it is over");
    worker.bOver = XFALSE;
    cli.channel.bUnavailable = XTRUE;
    CHECK(!DirectGate_Client_IsRelayWorker(&cli), "nor with an agent that cannot set WebRTC up");
    cli.channel.bUnavailable = XFALSE;
    cli.bRelayOnly = XFALSE;
    CHECK(!DirectGate_Client_IsRelayWorker(&cli), "nor one on the channel");
    cli.bRelayOnly = XTRUE;

    /* A new offer: the operations let in so far are counted, and the agent keeps its bulk data on the relay */
    uint64_t nNowMs = XTime_GetMonoMs();
    directgate_channel_policy_t policy;
    memset(&policy, 0, sizeof(policy));
    worker.nLetIn = 3;
    cli.nMarkSeq = 9;
    size_t nOffset = 0;
    CHECK(DirectGate_Client_ServiceRelayWorker(&cli, &policy, DIRECTGATE_CHANNEL_NONE, 0, nNowMs) == XAPI_CONTINUE &&
          cli.bOfferLetIn && cli.nOfferLetIn == 3 && !cli.nMarkSeq, "an offer is the mark of all sent before it");
    CHECK(next_sealed(&ws, &nOffset, &host, DIRECTGATE_PKG_WEBRTC, "unavailable", NULL) && nOffset == ws.txBuffer.nUsed,
        "and the agent is told no channel carries the session yet");

    /* Up, with nothing let in since the offer: the worker moves at once */
    channel_up(&cli, XTRUE);
    CHECK(DirectGate_Client_ServiceChannel(&cli, nNowMs) == XAPI_CONTINUE && !cli.bRelayOnly && cli.bChannelUsed &&
          !cli.bOfferLetIn && nOffset == ws.txBuffer.nUsed, "a clean channel is moved to");
    CHECK(!DirectGate_Client_IsRelayWorker(&cli), "and the worker is on it");

    /* An operation was let in after the offer: not while one is attached, or waiting to be */
    relay_worker(&cli, &worker);
    worker.nLetIn = 4;
    worker.pLink = &link;
    CHECK(DirectGate_Client_ServiceChannel(&cli, nNowMs) == XAPI_CONTINUE && cli.bRelayOnly && !cli.nMarkSeq &&
          nOffset == ws.txBuffer.nUsed, "not with an operation attached");
    worker.pLink = NULL;
    worker.pWaiting = &link;
    CHECK(DirectGate_Client_ServiceChannel(&cli, nNowMs) == XAPI_CONTINUE && cli.bRelayOnly && !cli.nMarkSeq,
        "nor with one waiting");
    worker.pWaiting = NULL;

    /* Idle: a ping goes behind it all, with a seq, and one is out at a time */
    uint32_t nSeq = 0;
    CHECK(DirectGate_Client_ServiceChannel(&cli, nNowMs) == XAPI_CONTINUE && cli.bRelayOnly && cli.nMarkSeq &&
          cli.nMarkLetIn == 4, "idle, the worker marks what it sent");
    CHECK(next_sealed(&ws, &nOffset, &host, DIRECTGATE_PKG_KEEPALIVE, "ping", &nSeq) && nSeq == cli.nMarkSeq,
        "with a ping that carries the seq");
    CHECK(DirectGate_Client_ServiceChannel(&cli, nNowMs) == XAPI_CONTINUE && nOffset == ws.txBuffer.nUsed && cli.bRelayOnly,
        "one at a time");

    /* Another seq answers nothing, nor does a pong with none; the mark's own does, on either route */
    CHECK(pong(&cli, nSeq + 1, "WebSocket") == XAPI_CONTINUE && pong(&cli, 0, "WebSocket") == XAPI_CONTINUE &&
          !cli.bMarkAnswered, "a pong for another ping");
    CHECK(DirectGate_Client_ServiceChannel(&cli, nNowMs) == XAPI_CONTINUE && cli.bRelayOnly, "moves nothing");

    /* One let in after the mark went spoils it: a new one goes, and its own answer moves the worker */
    worker.nLetIn = 5;
    CHECK(pong(&cli, nSeq, "WebSocket") == XAPI_CONTINUE && cli.bMarkAnswered, "the mark answered");
    CHECK(DirectGate_Client_ServiceChannel(&cli, nNowMs) == XAPI_CONTINUE && cli.bRelayOnly && cli.nMarkSeq != nSeq &&
          cli.nMarkLetIn == 5 && !cli.bMarkAnswered, "but not for what was let in after it");
    CHECK(next_sealed(&ws, &nOffset, &host, DIRECTGATE_PKG_KEEPALIVE, "ping", &nSeq) && nSeq == cli.nMarkSeq,
        "a new mark");
    CHECK(pong(&cli, nSeq, "WebRTC") == XAPI_CONTINUE && cli.bMarkAnswered, "answered on the channel");
    CHECK(DirectGate_Client_ServiceChannel(&cli, nNowMs) == XAPI_CONTINUE && !cli.bRelayOnly && cli.bChannelUsed &&
          !cli.nMarkSeq && nOffset == ws.txBuffer.nUsed, "moves the worker");

    /* An agent that never answers: past the wait, the channel is taken as lost and offered afresh */
    relay_worker(&cli, &worker);
    worker.nLetIn = 6;
    CHECK(DirectGate_Client_ServiceChannel(&cli, nNowMs) == XAPI_CONTINUE && cli.nMarkSeq, "marked");
    CHECK(next_sealed(&ws, &nOffset, &host, DIRECTGATE_PKG_KEEPALIVE, "ping", NULL), "the mark");
    CHECK(DirectGate_Client_ServiceChannel(&cli, nNowMs + DIRECTGATE_CLIENT_MARK_MS - 1) == XAPI_CONTINUE &&
          cli.nMarkSeq && cli.channel.bUp && nOffset == ws.txBuffer.nUsed, "has its time");
    CHECK(DirectGate_Client_ServiceChannel(&cli, nNowMs + DIRECTGATE_CLIENT_MARK_MS) == XAPI_CONTINUE && cli.bRelayOnly &&
          !cli.nMarkSeq && !cli.channel.bUp && cli.channel.nRecoveryMs == nNowMs + DIRECTGATE_CLIENT_MARK_MS &&
          !DirectGate_WebRTC_IsConnected(&cli.webrtc) && !worker.bOver, "then the channel goes, and is offered again");
    CHECK(next_sealed(&ws, &nOffset, &host, DIRECTGATE_PKG_WEBRTC, "unavailable", NULL), "the agent told so");
    cli.channel.nRecoveryMs = 0;

    /* Lost with nothing attached: the agent is told, and the worker goes on */
    channel_up(&cli, XTRUE);
    relay_worker(&cli, &worker);
    cli.channel.bUp = XTRUE;
    channel_up(&cli, XFALSE);
    CHECK(DirectGate_Client_ServiceChannel(&cli, nNowMs) == XAPI_CONTINUE && !worker.bOver && !link.txBuffer.nUsed,
        "a channel lost while idle");
    CHECK(next_sealed(&ws, &nOffset, &host, DIRECTGATE_PKG_WEBRTC, "unavailable", NULL), "is said");
    cli.channel.nRecoveryMs = 0;

    /* Lost under an operation: the agent may have answered it there, and the worker ends with it */
    channel_up(&cli, XTRUE);
    relay_worker(&cli, &worker);
    cli.channel.bUp = XTRUE;
    worker.pLink = &link;
    channel_up(&cli, XFALSE);
    CHECK(DirectGate_Client_ServiceChannel(&cli, nNowMs) == XAPI_CONTINUE && worker.bOver && link.txBuffer.nUsed &&
          link.txBuffer.pData[0] == DIRECTGATE_WORKER_LOST, "a channel lost under an operation ends the worker");
    CHECK(next_sealed(&ws, &nOffset, &host, DIRECTGATE_PKG_WEBRTC, "unavailable", NULL), "and the agent is told");
    CHECK(!DirectGate_Client_IsRelayWorker(&cli) &&
          DirectGate_Client_ServiceChannel(&cli, nNowMs) == XAPI_CONTINUE && nOffset == ws.txBuffer.nUsed,
          "a worker that is over offers nothing");

    /* The agent cannot set up the peer a later offer asked for: the worker stays on the relay, and drops that peer */
    worker.bOver = XFALSE;
    worker.pLink = NULL;
    relay_worker(&cli, &worker);
    cli.webrtc.bConnected = XTRUE;
    directgate_pkg_webrtc_t rtc;
    memset(&rtc, 0, sizeof(rtc));
    rtc.pAction = "unavailable";
    directgate_pkg_t pkg;
    memset(&pkg, 0, sizeof(pkg));
    pkg.header.eType = DIRECTGATE_PKG_WEBRTC;
    pkg.pPackage = &rtc;
    CHECK(DirectGate_Client_HandleWebRTCMsg(&cli, &pkg) == XAPI_CONTINUE && cli.channel.bUnavailable &&
          !cli.webrtc.bConnected && !DirectGate_Client_IsRelayWorker(&cli), "a refused offer leaves no peer behind");
    CHECK(DirectGate_Client_ServiceChannel(&cli, nNowMs) == XAPI_CONTINUE && nOffset == ws.txBuffer.nUsed,
        "and nothing is offered again");
    cli.channel.bUnavailable = XFALSE;

    /* The relay cannot take what the worker says: the session is over */
    cli.pWsSession = NULL;
    CHECK(DirectGate_Client_ServiceRelayWorker(&cli, &policy, DIRECTGATE_CHANNEL_LOST, cli.channel.nGeneration, nNowMs) ==
          XAPI_DISCONNECT, "a loss it cannot tell the agent of");
    CHECK(DirectGate_Client_ServiceRelayWorker(&cli, &policy, DIRECTGATE_CHANNEL_NONE, 0, nNowMs) == XAPI_DISCONNECT,
        "an offer it cannot");
    channel_up(&cli, XTRUE);
    cli.channel.bUp = XTRUE;
    worker.nLetIn = 7;
    CHECK(DirectGate_Client_ServiceRelayWorker(&cli, &policy, DIRECTGATE_CHANNEL_NONE, cli.channel.nGeneration, nNowMs) ==
          XAPI_DISCONNECT && !cli.nMarkSeq, "a mark it cannot");
    channel_up(&cli, XFALSE);
    cli.pWsSession = &ws;

    cli.pWorker = NULL;
    cli.pRemote = NULL;
    XByteBuffer_Clear(&link.txBuffer);
    DirectGate_E2E_Clear(&host);
    client_clear(&cli, &ws);
    return 0;
}

/* A forward on its data channel sends as the channel goes - the send fails, or the channel is gone already: what it
   sent is lost with the channel and fails nothing. The next pass resets the streams and signs in afresh. */
static int check_forward_send_lost(void)
{
    directgate_ctx_t cli;
    directgate_e2e_t host;
    directgate_remote_req_t req;
    directgate_remote_t fwd;
    xapi_session_t ws;

    CHECK(forward_listen(&fwd, &req), "a forward that listens");
    client_init(&cli, &ws);
    CHECK(signed_in(&cli, &host), "a session's keys");
    cli.pRemote = &fwd;
    cli.bChannelUsed = XTRUE;

    xjson_obj_t *pHeader = DirectGate_Proto_BuildForward("data", 1, OLD_SID);
    CHECK(pHeader != NULL, "a stream's bytes to send");

    /* The channel's own word that it closed has not come yet: the send meets the close */
    CHECK(DirectGate_Client_Transfer_SendCb(pHeader, (const uint8_t*)"x", 1, &cli) == XSTDOK &&
          !DirectGate_WebRTC_IsConnected(&cli.webrtc), "a send the closed channel failed is the channel's loss, not an error");
    CHECK(DirectGate_Client_Transfer_SendCb(pHeader, (const uint8_t*)"y", 1, &cli) == XSTDOK && !ws.txBuffer.nUsed,
        "and what is sent after it goes nowhere: none of it to the relay");
    CHECK(!g_bFinish && !DirectGate_Remote_IsDone(&fwd) && DirectGate_Forward_IsListening(&fwd), "the forward goes on");

    CHECK(DirectGate_Client_ServiceRemote(&cli) == XAPI_CONTINUE && !g_bFinish && !cli.bAuthDone && cli.bDropLink &&
          cli.eRelink == DIRECTGATE_RELINK_WAIT && DirectGate_Forward_IsListening(&fwd),
        "the next pass takes the loss: the session is dropped, a new one is on its way, the listener kept");
    DirectGate_E2E_Clear(&host);
    client_clear(&cli, &ws);

    /* On the relay, a send that fails is the forward's failure, as it was */
    client_init(&cli, &ws);
    CHECK(signed_in(&cli, &host), "a session's keys");
    cli.pRemote = &fwd;
    cli.pWsSession = NULL;
    channel_up(&cli, XFALSE);
    CHECK(DirectGate_Client_Transfer_SendCb(pHeader, (const uint8_t*)"z", 1, &cli) == XSTDERR,
        "a forward on the relay, with no route left, fails its send");

    XJSON_FreeObject(pHeader);
    DirectGate_E2E_Clear(&host);
    cli.pWsSession = &ws;
    client_clear(&cli, &ws);
    DirectGate_Remote_Clear(&fwd);
    return 0;
}

/* The pieces the schedule leans on: what is idle, how a session that cannot go on ends, the channel's pong */
static int check_parts(void)
{
    directgate_ctx_t cli;
    xapi_session_t ws;
    client_init(&cli, &ws);

    /* Idle: nothing byte-exact in flight */
    directgate_worker_t worker;
    memset(&worker, 0, sizeof(worker));
    CHECK(DirectGate_Client_IsIdle(&cli), "a terminal is idle to a move");
    cli.pWorker = &worker;
    CHECK(DirectGate_Client_IsIdle(&cli), "a worker with nothing attached");
    worker.pLink = &ws;
    CHECK(!DirectGate_Client_IsIdle(&cli), "and not with an operation attached");
    cli.pWorker = NULL;

    directgate_remote_req_t req;
    memset(&req, 0, sizeof(req));
    req.eOp = DIRECTGATE_REMOTE_EXEC;
    directgate_remote_t exec;
    DirectGate_Remote_Init(&exec, &req, NULL, NULL);
    exec.nErrFd = g_nNull;
    cli.pRemote = &exec;
    CHECK(!DirectGate_Client_IsIdle(&cli), "an operation moving bytes is not");
    cli.bServe = XTRUE;
    CHECK(DirectGate_Client_IsIdle(&cli), "a session between operations is");
    cli.bServeBusy = XTRUE;
    CHECK(!DirectGate_Client_IsIdle(&cli), "and not during one");

    /* Ends: an operation says it on its own stderr, a session's answer - on stdout, here nowhere - says it failed */
    fflush(stdout);
    int nStdout = dup(STDOUT_FILENO);
    dup2(g_nNull, STDOUT_FILENO);
    DirectGate_Client_GiveUp(&cli, "a case");
    dup2(nStdout, STDOUT_FILENO);
    close(nStdout);
    CHECK(g_bFinish && cli.bRelinkGaveUp && cli.bSessionFailed && cli.nServeExit == DIRECTGATE_REMOTE_EXIT_FAILED &&
          !cli.bServeBusy, "a session ends with the operation it ran");
    g_bFinish = XFALSE;
    DirectGate_Remote_Init(&exec, &req, NULL, NULL);
    exec.nErrFd = g_nNull;
    cli.bServe = XFALSE;
    cli.bServeBusy = XFALSE;
    DirectGate_Client_GiveUp(&cli, "a case");
    CHECK(g_bFinish && DirectGate_Remote_IsDone(&exec), "an operation fails");
    DirectGate_Remote_Clear(&exec);
    cli.pRemote = NULL;
    g_bFinish = XFALSE;

    /* A terminal's output muted the log: it is given back, to say on the terminal why the session ended */
    cli.bLogMuted = XTRUE;
    int nStderr = dup(STDERR_FILENO);
    dup2(g_nNull, STDERR_FILENO);
    DirectGate_Client_GiveUp(&cli, "a case");
    dup2(nStderr, STDERR_FILENO);
    close(nStderr);
    CHECK(g_bFinish && cli.bSessionFailed && !cli.bLogMuted, "a terminal ends, and says why where it can be read");
    g_bFinish = XFALSE;

    /* A probe on the channel answered over it, and nothing else */
    directgate_pkg_keepalive_t ka;
    memset(&ka, 0, sizeof(ka));
    ka.pAction = "pong";
    directgate_pkg_t pkg;
    memset(&pkg, 0, sizeof(pkg));
    pkg.header.eType = DIRECTGATE_PKG_KEEPALIVE;
    pkg.pPackage = &ka;

    CHECK(DirectGate_Client_HandleKeepaliveMsg(&cli, &pkg, "WebSocket") == XAPI_CONTINUE && !cli.channel.bProbeAnswered,
        "a pong on the relay answers no channel probe");
    CHECK(DirectGate_Client_HandleKeepaliveMsg(&cli, &pkg, "WebRTC") == XAPI_CONTINUE && cli.channel.bProbeAnswered,
        "one on the channel does");

    /* The loop's errors are quiet while a new link is made: the next attempt follows */
    xapi_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.pApi = &g_api;
    g_api.pUserCtx = &cli;
    CHECK(DirectGate_Client_LogError(&ctx, &ws) == XAPI_CONTINUE, "an error with the link up");
    cli.eRelink = DIRECTGATE_RELINK_LINK;
    CHECK(DirectGate_Client_LogError(&ctx, &ws) == XAPI_CONTINUE, "and one while it is made again");
    cli.eRelink = DIRECTGATE_RELINK_NONE;
    g_api.pUserCtx = NULL;

    client_clear(&cli, &ws);
    return 0;
}

/* A small message - what is typed, a pointer that moved - leaves at once, not after the one before it is acknowledged */
static int check_link_delay(void)
{
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t nLen = sizeof(addr);

    int nListen = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(nListen >= 0 && bind(nListen, (struct sockaddr*)&addr, sizeof(addr)) == 0 && listen(nListen, 1) == 0 &&
          getsockname(nListen, (struct sockaddr*)&addr, &nLen) == 0, "a relay to connect to");

    directgate_ctx_t cli;
    xapi_session_t ws;
    xapi_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.pApi = &g_api;
    client_init(&cli, &ws);
    cli.eRelink = DIRECTGATE_RELINK_LINK;

    CHECK(XSock_Create(&ws.sock, XSOCK_TCP_CLIENT, "127.0.0.1", ntohs(addr.sin_port)) != XSOCK_INVALID, "the link is made");
    DirectGate_Client_InitSession(&ctx, &ws);

    int nNoDelay = 0;
    nLen = sizeof(nNoDelay);
    CHECK(getsockopt(ws.sock.nFD, IPPROTO_TCP, TCP_NODELAY, &nNoDelay, &nLen) == 0 && nNoDelay, "it holds no small message back");

    XSock_Close(&ws.sock);
    close(nListen);
    client_clear(&cli, &ws);
    return 0;
}

int main(void)
{
    memset(&g_cfg, 0, sizeof(g_cfg));
    xstrncpy(g_cfg.sDeviceId, sizeof(g_cfg.sDeviceId), DEVICE_ID);

    g_nNull = open("/dev/null", O_WRONLY);
    if (g_nNull < 0 || XAPI_Init(&g_api, on_event, NULL) != XSTDOK) return 1;

    int nFailed = check_schedule() || check_lose_link() || check_link_closed() || check_resume() ||
                  check_resume_refused() || check_service_relink() || check_probe() || check_hold() || check_relay_worker() ||
                  check_forward_send_lost() || check_parts() || check_link_delay();

    XAPI_Destroy(&g_api);
    close(g_nNull);
    if (nFailed) return 1;

    puts("client_resilience_smoke: OK");
    return 0;
}
