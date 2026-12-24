#include <stdio.h>
#include <string.h>

#include "src/agent/session.h"

#define CHECK(cond, msg) \
    do { \
        if (!(cond)) { \
            fprintf(stderr, "session_smoke: %s\n", msg); \
            return 1; \
        } \
    } while (0)

void DirectGate_Term_Init(directgate_term_t *pTerm)
{
    memset(pTerm, 0, sizeof(*pTerm));
    pTerm->nMasterFd = XSOCK_INVALID;
    pTerm->nPid = -1;
}

void DirectGate_Term_Clear(directgate_term_t *pTerm)
{
    memset(pTerm, 0, sizeof(*pTerm));
    pTerm->nMasterFd = XSOCK_INVALID;
    pTerm->nPid = -1;
}

void DirectGate_CMD_Init(directgate_command_t *pCmd)
{
    memset(pCmd, 0, sizeof(*pCmd));
}

xbool_t DirectGate_CMD_IsRunning(const directgate_command_t *pCmd)
{
    return pCmd != NULL && pCmd->eState == DIRECTGATE_COMMAND_RUNNING ? XTRUE : XFALSE;
}

void DirectGate_CMD_Clear(directgate_command_t *pCmd)
{
    memset(pCmd, 0, sizeof(*pCmd));
}

void DirectGate_Forward_Init(directgate_forward_t *pFwd)
{
    memset(pFwd, 0, sizeof(*pFwd));
}

void DirectGate_Forward_Clear(directgate_forward_t *pFwd)
{
    if (pFwd != NULL) pFwd->bStarted = XFALSE;
}

xbool_t DirectGate_Forward_IsActive(const directgate_forward_t *pFwd)
{
    return pFwd != NULL ? pFwd->bStarted : XFALSE;
}

int DirectGate_Forward_Start(directgate_session_t *pSession)
{
    pSession->forward.bStarted = XTRUE;
    return XAPI_CONTINUE;
}

int DirectGate_WebRTC_GetBufferedAmount(const directgate_webrtc_t *pRTC)
{
    (void)pRTC;
    return 0;
}

void DirectGate_Term_RequestStop(directgate_term_t *pTerm)
{
    if (pTerm != NULL) pTerm->bRunning = XFALSE;
}

xbool_t DirectGate_Term_IsRunning(const directgate_term_t *pTerm)
{
    return pTerm != NULL ? pTerm->bRunning : XFALSE;
}

XSTATUS DirectGate_Term_StartNoEndpoint(directgate_term_t *pTerm, xapi_t *pApi, xapi_session_t *pWsSession)
{
    (void)pApi;
    if (pTerm == NULL || pWsSession == NULL) return XSTDINV;
    pTerm->bRunning = XTRUE;
    pTerm->pWsSession = pWsSession;
    return XSTDOK;
}

void DirectGate_Term_SetLink(directgate_term_t *pTerm, xapi_session_t *pWsSession, uint32_t nSessionId)
{
    pTerm->pWsSession = pWsSession;
    pTerm->nSessionId = nSessionId;
}

void DirectGate_Term_Shutdown(directgate_term_t *pTerm, xbool_t bCloseFd)
{
    (void)bCloseFd;
    if (pTerm != NULL) pTerm->bRunning = XFALSE;
}

void DirectGate_Search_Init(directgate_search_t *pSearch)
{
    memset(pSearch, 0, sizeof(*pSearch));
    pSearch->nPipeFds[0] = -1;
    pSearch->nPipeFds[1] = -1;
}

void DirectGate_Search_Clear(directgate_search_t *pSearch)
{
    if (pSearch != NULL)
    {
        pSearch->nPipeFds[0] = -1;
        pSearch->nPipeFds[1] = -1;
    }
}

int DirectGate_Search_GetPipeFd(const directgate_search_t *pSearch)
{
    return pSearch != NULL ? pSearch->nPipeFds[0] : XSTDERR;
}

void DirectGate_WebRTC_Init(directgate_webrtc_t *pRTC)
{
    memset(pRTC, 0, sizeof(*pRTC));
    pRTC->nPeerConnectionID = -1;
    pRTC->nDataChannelID = -1;
    pRTC->nInputDataChannelID = -1;
    pRTC->nPipeFds[0] = -1;
    pRTC->nPipeFds[1] = -1;
}

void DirectGate_WebRTC_Clear(directgate_webrtc_t *pRTC)
{
    DirectGate_WebRTC_Init(pRTC);
}

void DirectGate_WebRTC_Destroy(directgate_webrtc_t *pRTC)
{
    DirectGate_WebRTC_Clear(pRTC);
}

xbool_t DirectGate_WebRTC_IsConnected(const directgate_webrtc_t *pRTC)
{
    return pRTC != NULL ? pRTC->bConnected : XFALSE;
}

void DirectGate_Files_ReleaseOp(directgate_session_t *pSession)
{
    (void)pSession;
}

void DirectGate_WebRTC_NoteSendFailure(directgate_webrtc_t *pRTC)
{
    if (pRTC != NULL) pRTC->bConnected = XFALSE;
}

XSTATUS DirectGate_WebRTC_Send(directgate_webrtc_t *pRTC, const uint8_t *pData, size_t nLen)
{
    (void)pRTC;
    (void)pData;
    (void)nLen;
    return XSTDERR;
}

int DirectGate_WebRTC_GetPipeFd(const directgate_webrtc_t *pRTC)
{
    return pRTC != NULL ? pRTC->nPipeFds[0] : XSTDERR;
}

/* What the retiring channel was given: the migration's end marker, sealed - or nothing it takes, when it is gone */
static uint32_t g_nRetiringSends;
static xbool_t g_bRetiringSealed;
static xbool_t g_bRetiringGone;

XSTATUS DirectGate_WebRTC_SendRetiring(directgate_webrtc_t *pRTC, const uint8_t *pData, size_t nLen)
{
    (void)pRTC;
    directgate_pkg_t pkg;
    g_nRetiringSends++;
    xbool_t bParsed = pData != NULL && DirectGate_Package_Parse(&pkg, pData, nLen);
    g_bRetiringSealed = bParsed && pkg.header.eType == DIRECTGATE_PKG_ENCRYPTED;
    if (bParsed) DirectGate_Package_Clear(&pkg);
    return g_bRetiringGone ? XSTDERR : XSTDOK;
}

void DirectGate_Desktop_Init(directgate_desktop_t *pDesktop)
{
    if (pDesktop != NULL) memset(pDesktop, 0, sizeof(*pDesktop));
}

void DirectGate_Desktop_Clear(directgate_desktop_t *pDesktop)
{
    (void)pDesktop;
}

int DirectGate_Desktop_GetTimerFd(const directgate_desktop_t *pDesktop)
{
    (void)pDesktop;
    return XSOCK_INVALID;
}

int DirectGate_Desktop_Start(directgate_session_t *pSession)
{
    (void)pSession;
    return XSTDERR;
}

/* What the relay socket answers a send: a test can make it refuse */
static int g_nWsSendStatus = XSTDOK;

int DirectGate_WebSock_Send(xapi_session_t *pSession, const uint8_t *pPkg, size_t nLen)
{
    (void)pSession;
    (void)pPkg;
    (void)nLen;
    return g_nWsSendStatus;
}

int DirectGate_WebSock_SendBuff(xapi_session_t *pSession, const xbyte_buffer_t *pPkg)
{
    (void)pSession;
    (void)pPkg;
    return XSTDOK;
}

static void fill_key_material(directgate_session_t *pSession)
{
    for (size_t i = 0; i < sizeof(pSession->keyauth.sharedSecret); i++)
        pSession->keyauth.sharedSecret[i] = (uint8_t)(0x20 + i);
    for (size_t i = 0; i < sizeof(pSession->keyauth.localNonce); i++)
    {
        pSession->keyauth.localNonce[i] = (uint8_t)(0x40 + i);
        pSession->keyauth.peerNonce[i] = (uint8_t)(0x80 + i);
    }
    for (size_t i = 0; i < sizeof(pSession->srp.K); i++)
        pSession->srp.K[i] = (uint8_t)(0xa0 + i);
    for (size_t i = 0; i < sizeof(pSession->srp.nonce); i++)
    {
        pSession->srp.nonce[i] = (uint8_t)(0xc0 + i);
        pSession->srp.clientNonce[i] = (uint8_t)(0xe0 + i);
    }
}

/* One data message of the session's over the relay, with a header of its own */
static int DirectGate_Test_PaceSend(directgate_session_t *pSession, const uint8_t *pData, size_t nLength)
{
    xjson_obj_t *pHeader = DirectGate_Proto_BuildData(pSession->nSessionId);
    if (pHeader == NULL) return XAPI_DISCONNECT;

    int nStatus = DirectGate_Session_Send(pSession, pHeader, pData, nLength);
    XJSON_FreeObject(pHeader);
    return nStatus;
}

int main(void)
{
    CHECK(DirectGate_SessionMode_FromString(NULL) == DIRECTGATE_SESSION_MODE_NONE,
        "NULL mode should map to none");
    CHECK(DirectGate_SessionMode_FromString("terminal") == DIRECTGATE_SESSION_MODE_TERMINAL,
        "terminal mode parse");
    CHECK(DirectGate_SessionMode_FromString("file-manager") == DIRECTGATE_SESSION_MODE_FILE_MANAGER,
        "file-manager mode parse");
    CHECK(DirectGate_SessionMode_FromString("Terminal") == DIRECTGATE_SESSION_MODE_NONE,
        "mode parsing should be case-sensitive");
    CHECK(strcmp(DirectGate_SessionMode_ToString(DIRECTGATE_SESSION_MODE_NONE), "none") == 0,
        "none mode string");
    CHECK(strcmp(DirectGate_SessionMode_ToString(DIRECTGATE_SESSION_MODE_TERMINAL), "terminal") == 0,
        "terminal mode string");
    CHECK(strcmp(DirectGate_SessionMode_ToString(DIRECTGATE_SESSION_MODE_FILE_MANAGER), "file-manager") == 0,
        "file-manager mode string");

    directgate_cfg_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.log.nRTCLevel = RTC_LOG_NONE;
    cfg.bAllowTCP = XTRUE;
    xstrncpy(cfg.sShellUser, sizeof(cfg.sShellUser), "session-user");
    xstrncpy(cfg.sShellHome, sizeof(cfg.sShellHome), "/tmp");

    directgate_session_mgr_t mgr;
    DirectGate_SessionMgr_Init(&mgr, &cfg);
    CHECK(DirectGate_SessionMgr_Create(&mgr, 0) == NULL,
        "zero session id should not create session");

    directgate_session_t *pFirst = DirectGate_SessionMgr_Create(&mgr, 1);
    CHECK(pFirst != NULL, "create first session");
    CHECK(pFirst->nSessionId == 1, "first session id");
    CHECK(pFirst->nCreatedMs > 0, "new session should have a creation timestamp");
    CHECK(pFirst->nCreatedMs <= XTime_GetMonoMs() && XTime_GetMonoMs() - pFirst->nCreatedMs < 60000ULL,
        "the pre-auth timeout should be measured on the monotonic clock");
    CHECK(pFirst->pMgr == &mgr, "session manager back pointer");
    CHECK(pFirst->pCfg == &cfg, "session config pointer");
    CHECK(pFirst->eActiveMode == DIRECTGATE_SESSION_MODE_NONE,
        "new session active mode");
    CHECK(pFirst->webrtc.bAllowTCP == XTRUE,
        "new session should inherit TCP ICE flag");
    CHECK(pFirst->term.pE2E == &pFirst->e2e,
        "term should reference session e2e state");
    CHECK(DirectGate_SessionMgr_Find(&mgr, 1) == pFirst,
        "find created session");
    CHECK(DirectGate_SessionMgr_Find(&mgr, 999) == NULL,
        "find missing session");

    for (uint32_t i = 2; i <= DIRECTGATE_MAX_SESSIONS; i++)
        CHECK(DirectGate_SessionMgr_Create(&mgr, i) != NULL,
            "fill session manager");
    CHECK(DirectGate_SessionMgr_Create(&mgr, DIRECTGATE_MAX_SESSIONS + 1) == NULL,
        "full session manager should reject new session");

    DirectGate_SessionMgr_RemoveWithId(&mgr, 2);
    CHECK(DirectGate_SessionMgr_Find(&mgr, 2) == NULL,
        "remove by id should clear slot");
    directgate_session_t *pReplacement = DirectGate_SessionMgr_Create(&mgr, 100);
    CHECK(pReplacement != NULL && pReplacement->nSessionId == 100,
        "removed slot should be reusable");

    fill_key_material(pFirst);
    CHECK(!DirectGate_E2E_IsInitialized(&pFirst->e2e),
        "session E2E should start clear");
    CHECK(!DirectGate_Session_DeriveE2EFromKey(pFirst, NULL),
        "key E2E derivation should require device id");
    CHECK(DirectGate_Session_DeriveE2EFromKey(pFirst, "device-session"),
        "key E2E derivation should succeed");
    CHECK(DirectGate_E2E_IsInitialized(&pFirst->e2e),
        "key E2E derivation should initialize E2E");
    DirectGate_E2E_Clear(&pFirst->e2e);
    CHECK(DirectGate_Session_DeriveE2EFromSRP(pFirst, "device-session"),
        "SRP E2E derivation should succeed");
    CHECK(DirectGate_E2E_IsInitialized(&pFirst->e2e),
        "SRP E2E derivation should initialize E2E");

    /* A drained swap's end mark: sealed, on the retired channel; one that no longer takes it changes nothing else */
    CHECK(DirectGate_Session_SendDrained(NULL, 3) == XAPI_DISCONNECT, "no session marks nothing");
    CHECK(DirectGate_Session_SendDrained(pFirst, 3) == XAPI_CONTINUE && g_nRetiringSends == 1 && g_bRetiringSealed,
        "the end mark goes sealed to the retired channel");
    g_bRetiringGone = XTRUE;
    CHECK(DirectGate_Session_SendDrained(pFirst, 0) == XAPI_CONTINUE && g_nRetiringSends == 2,
        "a retired channel already gone leaves the session as it is");
    g_bRetiringGone = XFALSE;

    DirectGate_SessionMgr_Destroy(&mgr);

    directgate_session_mgr_t noAuthMgr;
    DirectGate_SessionMgr_Init(&noAuthMgr, &cfg);
    xapi_session_t apiSession;
    memset(&apiSession, 0, sizeof(apiSession));
    CHECK(DirectGate_SessionMgr_GetOrCreate(&noAuthMgr, &apiSession, 200) == NULL,
        "get-or-create should require at least one auth method");

    cfg.keyauth.nAuthorizedKeyCount = 1;
    xstrncpy(cfg.keyauth.sIdentitySeedB64, sizeof(cfg.keyauth.sIdentitySeedB64),
        "ISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0+P0A=");
    xstrncpy(cfg.keyauth.sIdentityPubB64, sizeof(cfg.keyauth.sIdentityPubB64),
        "MTIzNDU2Nzg5Ojs8PT4/QEFCQ0RFRkdISUpLTE1OT1A=");
    xstrncpy(cfg.keyauth.sAuthorizedKeys[0], sizeof(cfg.keyauth.sAuthorizedKeys[0]),
        "G8tzS4EVKlvTqIPkKxTV/jJMHCvQkQCnYJO1B4EFRzE=");

    directgate_session_t *pCreated = DirectGate_SessionMgr_GetOrCreate(&noAuthMgr, &apiSession, 200);
    CHECK(pCreated != NULL, "get-or-create should accept key-auth config");
    CHECK(pCreated->pWsSession == &apiSession,
        "get-or-create should attach websocket session");
    CHECK(strcmp(pCreated->term.sShellUser, "session-user") == 0,
        "get-or-create should copy shell user");
    CHECK(strcmp(pCreated->term.sShellHome, "/tmp") == 0,
        "get-or-create should copy shell home");
    CHECK(DirectGate_SessionMgr_GetOrCreate(&noAuthMgr, &apiSession, 200) == pCreated,
        "get-or-create should return existing session");
    for (uint8_t i = 0; i < DIRECTGATE_AUTH_MAX_MESSAGES; i++)
        CHECK(DirectGate_Session_ConsumeAuthMessage(pCreated),
            "auth messages below the per-session limit should be accepted");
    CHECK(!DirectGate_Session_ConsumeAuthMessage(pCreated),
        "auth messages above the per-session limit should be rejected");

    pCreated->nCreatedMs = XTime_GetMonoMs() - DIRECTGATE_AUTH_TIMEOUT_MS;
    CHECK(DirectGate_SessionMgr_ExpireUnauthenticated(&noAuthMgr, XTime_GetMonoMs()) == 1,
        "expired pre-auth session should be removed");
    CHECK(DirectGate_SessionMgr_Find(&noAuthMgr, 200) == NULL,
        "expired pre-auth session slot should be cleared");
    DirectGate_SessionMgr_Destroy(&noAuthMgr);

    /* Pre-logon: the Windows launcher runs the agent as SYSTEM when nobody is
       logged on, so the only mode it may serve is the one that lets an
       operator log on. Everything else has to be refused at StartMode, which
       is the single door every mode goes through. */
    CHECK(!DirectGate_Session_IsPreLogon(), "pre-logon should be off by default");

    directgate_session_mgr_t preLogonMgr;
    DirectGate_SessionMgr_Init(&preLogonMgr, &cfg);

    directgate_session_t *pPreLogon =
        DirectGate_SessionMgr_GetOrCreate(&preLogonMgr, &apiSession, 300);
    CHECK(pPreLogon != NULL, "create pre-logon session");

    DirectGate_Session_SetPreLogon(XTRUE);
    CHECK(DirectGate_Session_IsPreLogon(), "pre-logon should report as on");

    CHECK(DirectGate_Session_StartMode(pPreLogon, DIRECTGATE_SESSION_MODE_TERMINAL) == XAPI_CONTINUE,
        "pre-logon should refuse a terminal without dropping the session");
    CHECK(pPreLogon->eActiveMode == DIRECTGATE_SESSION_MODE_NONE,
        "refused terminal should leave the session mode unset");

    CHECK(DirectGate_Session_StartMode(pPreLogon, DIRECTGATE_SESSION_MODE_FILE_MANAGER) == XAPI_CONTINUE,
        "pre-logon should refuse the file manager without dropping the session");
    CHECK(pPreLogon->eActiveMode == DIRECTGATE_SESSION_MODE_NONE,
        "refused file manager should leave the session mode unset");

    DirectGate_Session_SetPreLogon(XFALSE);
    CHECK(!DirectGate_Session_IsPreLogon(), "pre-logon should be clearable");
    DirectGate_SessionMgr_Destroy(&preLogonMgr);

    directgate_session_mgr_t rateMgr;
    DirectGate_SessionMgr_Init(&rateMgr, &cfg);
    for (uint32_t i = 0; i < DIRECTGATE_AUTH_RATE_MAX_ATTEMPTS; i++)
    {
        directgate_session_t *pRateSession =
            DirectGate_SessionMgr_GetOrCreate(&rateMgr, &apiSession, 1000 + i);
        CHECK(pRateSession != NULL, "pre-auth session below rate limit should be accepted");
        DirectGate_SessionMgr_Remove(&rateMgr, pRateSession);
    }
    CHECK(DirectGate_SessionMgr_GetOrCreate(&rateMgr, &apiSession, 2000) == NULL,
        "pre-auth session above rate limit should be rejected");
    DirectGate_SessionMgr_Destroy(&rateMgr);
    CHECK(DirectGate_SessionMgr_GetOrCreate(&rateMgr, &apiSession, 2000) == NULL,
        "session cleanup should not reset the pre-auth rate limit");
    rateMgr.nAuthWindowStartMs = 0;
    CHECK(DirectGate_SessionMgr_GetOrCreate(&rateMgr, &apiSession, 2001) != NULL,
        "pre-auth rate limit should reset for a new window");
    DirectGate_SessionMgr_Destroy(&rateMgr);

    /* Repeated rejected proofs have to cost the next attempt time, and a relay that drops the link must not be able
       to buy back a clean slate: the count lives on the manager, which outlives a reconnect. */
    directgate_session_mgr_t lockMgr;
    DirectGate_SessionMgr_Init(&lockMgr, &cfg);

    for (uint32_t i = 0; i < DIRECTGATE_AUTH_FAILURE_GRACE; i++)
    {
        DirectGate_SessionMgr_NoteAuthFailure(&lockMgr);
        CHECK(!DirectGate_SessionMgr_IsAuthLocked(&lockMgr, NULL), "failures within the grace should not throttle");
    }

    DirectGate_SessionMgr_NoteAuthFailure(&lockMgr);
    CHECK(DirectGate_SessionMgr_IsAuthLocked(&lockMgr, NULL), "the failure past the grace should throttle");
    CHECK(DirectGate_SessionMgr_GetOrCreate(&lockMgr, &apiSession, 3000) == NULL,
        "a throttled manager should refuse new pre-auth sessions");

    uint64_t nFirstMs = 0;
    CHECK(DirectGate_SessionMgr_IsAuthLocked(&lockMgr, &nFirstMs), "throttle should report its remaining time");

    DirectGate_SessionMgr_NoteAuthFailure(&lockMgr);
    uint64_t nSecondMs = 0;
    CHECK(DirectGate_SessionMgr_IsAuthLocked(&lockMgr, &nSecondMs), "another failure should still throttle");
    CHECK(nSecondMs > nFirstMs, "each further failure should cost more time than the last");

    DirectGate_SessionMgr_Destroy(&lockMgr);
    CHECK(DirectGate_SessionMgr_IsAuthLocked(&lockMgr, NULL),
        "dropping the relay connection should not clear the throttle");

    /* What opens less than the password does not wash its failures away: its holder could guess on for ever */
    uint32_t nFailures = lockMgr.nAuthFailures;
    DirectGate_SessionMgr_NoteAuthSuccess(&lockMgr, XFALSE);
    CHECK(DirectGate_SessionMgr_IsAuthLocked(&lockMgr, NULL) && lockMgr.nAuthFailures == nFailures,
        "a scoped key or a share should not clear the throttle");

    DirectGate_SessionMgr_NoteAuthSuccess(&lockMgr, XTRUE);
    CHECK(!DirectGate_SessionMgr_IsAuthLocked(&lockMgr, NULL), "a successful proof should clear the throttle");
    CHECK(DirectGate_SessionMgr_GetOrCreate(&lockMgr, &apiSession, 3001) != NULL,
        "a cleared throttle should accept pre-auth sessions again");
    DirectGate_SessionMgr_Destroy(&lockMgr);

    /* The attempts a minute allows are the failed ones: a script running command after command is never refused */
    directgate_session_mgr_t busyMgr;
    DirectGate_SessionMgr_Init(&busyMgr, &cfg);
    for (uint32_t i = 0; i < DIRECTGATE_AUTH_RATE_MAX_ATTEMPTS * 3U; i++)
    {
        directgate_session_t *pBusy = DirectGate_SessionMgr_GetOrCreate(&busyMgr, &apiSession, 3100 + i);
        CHECK(pBusy != NULL, "a sign-in after many good ones should be let in");
        DirectGate_SessionMgr_NoteAuthSuccess(&busyMgr, i % 2U ? XTRUE : XFALSE);
        DirectGate_SessionMgr_Remove(&busyMgr, pBusy);
    }

    CHECK(busyMgr.nAuthAttempts == 0, "a success should give its attempt back");
    DirectGate_SessionMgr_NoteAuthSuccess(&busyMgr, XTRUE);
    CHECK(busyMgr.nAuthAttempts == 0, "and one counted in an earlier minute should take nothing from this one");

    /* Failures that no owner's sign-in cleared are held for an hour, not for ever */
    for (uint32_t i = 0; i < DIRECTGATE_AUTH_FAILURE_GRACE; i++) DirectGate_SessionMgr_NoteAuthFailure(&busyMgr);
    busyMgr.nAuthFailedMs -= XSTD_MIN(busyMgr.nAuthFailedMs, DIRECTGATE_AUTH_FAILURE_FORGET_MS - 60000ULL);
    DirectGate_SessionMgr_NoteAuthFailure(&busyMgr);
    CHECK(busyMgr.nAuthFailures == DIRECTGATE_AUTH_FAILURE_GRACE + 1U && DirectGate_SessionMgr_IsAuthLocked(&busyMgr, NULL),
        "a failure within the hour should add to the row");

    /* Kept to a machine that has been up for longer than that, as the clock starts with it */
    if (busyMgr.nAuthFailedMs > DIRECTGATE_AUTH_FAILURE_FORGET_MS)
    {
        busyMgr.nAuthFailedMs -= DIRECTGATE_AUTH_FAILURE_FORGET_MS;
        busyMgr.nAuthLockoutUntilMs = 0;
        DirectGate_SessionMgr_NoteAuthFailure(&busyMgr);
        CHECK(busyMgr.nAuthFailures == 1 && !DirectGate_SessionMgr_IsAuthLocked(&busyMgr, NULL),
            "a failure after a quiet hour should start a new row");
    }
    DirectGate_SessionMgr_Destroy(&busyMgr);

    /* However many failures there were, the wait stops growing at its ceiling and the count stops at its maximum */
    directgate_session_mgr_t capMgr;
    DirectGate_SessionMgr_Init(&capMgr, &cfg);
    for (uint32_t i = 0; i < DIRECTGATE_AUTH_FAILURE_GRACE + 40; i++) DirectGate_SessionMgr_NoteAuthFailure(&capMgr);
    uint64_t nCapMs = 0;
    CHECK(DirectGate_SessionMgr_IsAuthLocked(&capMgr, &nCapMs) && nCapMs <= DIRECTGATE_AUTH_LOCKOUT_MAX_MS &&
          nCapMs + 60000ULL > DIRECTGATE_AUTH_LOCKOUT_MAX_MS, "the throttle should stop at its ceiling");
    capMgr.nAuthFailures = UINT32_MAX;
    DirectGate_SessionMgr_NoteAuthFailure(&capMgr);
    CHECK(capMgr.nAuthFailures == UINT32_MAX && DirectGate_SessionMgr_IsAuthLocked(&capMgr, NULL),
        "the failure count should saturate and keep throttling");

    /* A lockout further away than any could be came from a clock that jumped back, and must not lock the door */
    capMgr.nAuthLockoutUntilMs = XTime_GetMonoMs() + DIRECTGATE_AUTH_LOCKOUT_MAX_MS + 60000ULL;
    CHECK(!DirectGate_SessionMgr_IsAuthLocked(&capMgr, NULL) && capMgr.nAuthLockoutUntilMs == 0,
        "an impossible lockout should be dropped");
    DirectGate_SessionMgr_Destroy(&capMgr);

    /* A password login whose verifier does not load creates no session, and leaves its slot free */
    directgate_cfg_t badCfg;
    memcpy(&badCfg, &cfg, sizeof(badCfg));
    badCfg.keyauth.nAuthorizedKeyCount = 0;
    xstrncpy(badCfg.auth.sSaltHex, sizeof(badCfg.auth.sSaltHex),
        "0000000000000000000000000000000000000000000000000000000000000000");
    xstrncpy(badCfg.auth.sVerifierHex, sizeof(badCfg.auth.sVerifierHex), "0");

    directgate_session_mgr_t badMgr;
    DirectGate_SessionMgr_Init(&badMgr, &badCfg);
    CHECK(DirectGate_SessionMgr_GetOrCreate(&badMgr, &apiSession, 4000) == NULL &&
          DirectGate_SessionMgr_Find(&badMgr, 4000) == NULL && DirectGate_SessionMgr_IsEmpty(&badMgr),
        "a verifier that does not load should create no session");
    DirectGate_SessionMgr_Destroy(&badMgr);

    /* The manager's entry points refuse what is not there */
    directgate_session_mgr_t guardMgr;
    DirectGate_SessionMgr_Init(&guardMgr, &cfg);
    DirectGate_SessionMgr_Init(NULL, &cfg);
    DirectGate_SessionMgr_Destroy(NULL);
    DirectGate_SessionMgr_Remove(NULL, NULL);
    DirectGate_SessionMgr_Remove(&guardMgr, NULL);
    DirectGate_SessionMgr_RemoveWithId(NULL, 1);
    DirectGate_SessionMgr_RemoveWithId(&guardMgr, 0);
    DirectGate_SessionMgr_NoteAuthFailure(NULL);
    DirectGate_SessionMgr_NoteAuthSuccess(NULL, XTRUE);
    CHECK(!DirectGate_SessionMgr_IsEmpty(NULL) && DirectGate_SessionMgr_Find(NULL, 1) == NULL &&
          DirectGate_SessionMgr_Create(NULL, 1) == NULL, "no manager holds no session");
    CHECK(DirectGate_SessionMgr_GetOrCreate(NULL, &apiSession, 1) == NULL &&
          DirectGate_SessionMgr_GetOrCreate(&guardMgr, &apiSession, 0) == NULL, "get-or-create needs a manager and an id");
    CHECK(DirectGate_SessionMgr_ExpireUnauthenticated(NULL, 0) == 0 && !DirectGate_SessionMgr_IsAuthLocked(NULL, NULL),
        "no manager expires or locks anything");
    CHECK(DirectGate_SessionMgr_Close(NULL, 1, "x") == XAPI_CONTINUE && DirectGate_SessionMgr_Close(&guardMgr, 0, "x") ==
          XAPI_CONTINUE && DirectGate_SessionMgr_Close(&guardMgr, 77, "x") == XAPI_CONTINUE,
        "closing nothing is a no-op");
    CHECK(!DirectGate_Session_ConsumeAuthMessage(NULL), "no session consumes an auth message");

    directgate_session_t *pClosing = DirectGate_SessionMgr_Create(&guardMgr, 78);
    CHECK(pClosing != NULL, "create a session to close");
    pClosing->bAuthenticated = XTRUE;
    CHECK(!DirectGate_Session_ConsumeAuthMessage(pClosing), "an authenticated session takes no auth message");
    CHECK(DirectGate_SessionMgr_Close(&guardMgr, 78, "test") == XAPI_CONTINUE, "close a session by id");
    CHECK(DirectGate_SessionMgr_Find(&guardMgr, 78) == NULL, "closing by id removes the session");
    DirectGate_SessionMgr_Destroy(&guardMgr);

    /* ---- remote mode: what an exec session and a file-manager session do, on one session ---- */
    CHECK(DirectGate_SessionMode_FromString("remote") == DIRECTGATE_SESSION_MODE_REMOTE, "remote names the remote mode");
    CHECK(strcmp(DirectGate_SessionMode_ToString(DIRECTGATE_SESSION_MODE_REMOTE), "remote") == 0, "and back");

    directgate_session_t remote;
    memset(&remote, 0, sizeof(remote));
    remote.bAuthenticated = XTRUE;
    remote.eActiveMode = DIRECTGATE_SESSION_MODE_REMOTE;
    CHECK(DirectGate_Session_EnsureMode(&remote, DIRECTGATE_SESSION_MODE_EXEC, NULL) == XSTDOK, "a remote session runs commands");
    CHECK(DirectGate_Session_EnsureMode(&remote, DIRECTGATE_SESSION_MODE_FILE_MANAGER, NULL) == XSTDOK,
        "and file operations");
    CHECK(DirectGate_Session_EnsureMode(&remote, DIRECTGATE_SESSION_MODE_TERMINAL, NULL) != XSTDOK, "but is no terminal");
    CHECK(DirectGate_Session_EnsureMode(&remote, DIRECTGATE_SESSION_MODE_DESKTOP, NULL) != XSTDOK, "and no desktop");
    remote.eActiveMode = DIRECTGATE_SESSION_MODE_EXEC;
    CHECK(DirectGate_Session_EnsureMode(&remote, DIRECTGATE_SESSION_MODE_FILE_MANAGER, NULL) != XSTDOK,
        "an exec session does no file operations");

    /* ---- the bulk-data route ---- */
    CHECK(DirectGate_Session_GetBulkRoute(NULL, 1) == DIRECTGATE_BULK_WAIT, "no session has no route");
    CHECK(DirectGate_Session_GetBulkWaitMs(NULL, 1) == DIRECTGATE_COMMAND_WAIT_NONE, "nor a wait");
    CHECK(DirectGate_Session_SendBulk(NULL, DIRECTGATE_BULK_RELAY, NULL, NULL, 0) == XAPI_DISCONNECT, "nor sends anything");
    CHECK(DirectGate_Session_Send(NULL, NULL, NULL, 0) == XAPI_DISCONNECT, "no session sends nothing");
    CHECK(!DirectGate_Session_HasBulk(NULL), "no session has no bulk data");
    DirectGate_Session_ReleaseBulk(NULL);
    DirectGate_Session_SetBulkRelay(NULL);

    directgate_session_t bulk;
    memset(&bulk, 0, sizeof(bulk));
    DirectGate_WebRTC_Init(&bulk.webrtc);
    const uint64_t nT = 5000000;
    CHECK(DirectGate_Session_SendBulk(&bulk, DIRECTGATE_BULK_WAIT, NULL, NULL, 0) == XAPI_DISCONNECT,
        "bulk data is never sent to nowhere");
    CHECK(DirectGate_Session_GetBulkWaitMs(&bulk, nT) == DIRECTGATE_COMMAND_WAIT_NONE, "nothing waits before anything asked");
    CHECK(DirectGate_Session_GetBulkRoute(&bulk, nT) == DIRECTGATE_BULK_WAIT && bulk.nBulkWaitMs == nT,
        "the first ask for a route starts the wait");
    CHECK(DirectGate_Session_GetBulkWaitMs(&bulk, nT + 1000) == DIRECTGATE_BULK_CHANNEL_WAIT_MS - 1000,
        "the wait counts down from the first ask");
    CHECK(DirectGate_Session_GetBulkRoute(&bulk, nT + 1000) == DIRECTGATE_BULK_WAIT && bulk.nBulkWaitMs == nT,
        "asking again does not restart it");
    CHECK(DirectGate_Session_GetBulkWaitMs(&bulk, nT + DIRECTGATE_BULK_CHANNEL_WAIT_MS + 5) == 1,
        "a wait already over asks for the next pass, never for a spin");

    bulk.bDetached = XTRUE;
    CHECK(DirectGate_Session_GetBulkRoute(&bulk, nT + DIRECTGATE_BULK_CHANNEL_WAIT_MS) == DIRECTGATE_BULK_WAIT &&
          !bulk.bBulkRelay, "a detached session never falls back to the relay it no longer has");
    CHECK(DirectGate_Session_GetBulkWaitMs(&bulk, nT) == DIRECTGATE_COMMAND_WAIT_NONE, "nor waits for one");
    bulk.bDetached = XFALSE;

    CHECK(DirectGate_Session_GetBulkRoute(&bulk, nT + DIRECTGATE_BULK_CHANNEL_WAIT_MS - 1) == DIRECTGATE_BULK_WAIT,
        "the relay is not taken a moment early");
    CHECK(DirectGate_Session_GetBulkRoute(&bulk, nT + DIRECTGATE_BULK_CHANNEL_WAIT_MS) == DIRECTGATE_BULK_RELAY &&
          bulk.bBulkRelay, "once the wait runs out the relay is the route");
    CHECK(DirectGate_Session_GetBulkWaitMs(&bulk, nT) == DIRECTGATE_COMMAND_WAIT_NONE, "and nothing waits any more");

    bulk.eBulkPin = DIRECTGATE_BULK_RELAY;
    bulk.bDetached = XTRUE;
    CHECK(DirectGate_Session_GetBulkRoute(&bulk, nT) == DIRECTGATE_BULK_WAIT, "a detached session's relay pin goes nowhere");
    bulk.bDetached = XFALSE;
    bulk.webrtc.bConnected = XTRUE;
    bulk.webrtc.nDataChannelID = 1;
    CHECK(DirectGate_Session_GetBulkRoute(&bulk, nT) == DIRECTGATE_BULK_RELAY, "a relay pin outlasts a channel that came up");
    CHECK(DirectGate_Session_GetBulkWaitMs(&bulk, nT) == DIRECTGATE_COMMAND_WAIT_NONE, "nothing waits on a relay pin");

    DirectGate_Session_ReleaseBulk(&bulk);
    CHECK(DirectGate_Session_GetBulkRoute(&bulk, nT) == DIRECTGATE_BULK_CHANNEL && !bulk.bBulkRelay && !bulk.nBulkWaitMs,
        "released, the next bulk data takes the open channel, and the relay is forgotten");
    bulk.nBulkWaitMs = nT;
    CHECK(DirectGate_Session_GetBulkWaitMs(&bulk, nT) == DIRECTGATE_COMMAND_WAIT_NONE, "nothing waits while a channel is open");

    bulk.webrtc.bConnected = XFALSE;
    bulk.webrtc.nDataChannelID = -1;
    bulk.nBulkWaitMs = 0;
    DirectGate_Session_SetBulkRelay(&bulk);
    CHECK(bulk.bBulkRelay && DirectGate_Session_GetBulkRoute(&bulk, nT) == DIRECTGATE_BULK_RELAY,
        "a client's word that WebRTC is impossible makes the relay the route at once");

    bulk.transfer.eState = XTRANSFER_STATE_SENDING;
    CHECK(DirectGate_Session_HasBulk(&bulk), "a download is bulk data");
    bulk.transfer.eState = XTRANSFER_STATE_IDLE;
    bulk.bPendingOpen = XTRUE;
    CHECK(DirectGate_Session_HasBulk(&bulk), "so is one held for its route");
    bulk.bPendingOpen = XFALSE;
    bulk.command.eState = DIRECTGATE_COMMAND_RUNNING;
    CHECK(DirectGate_Session_HasBulk(&bulk), "so is a running command");
    bulk.command.eState = DIRECTGATE_COMMAND_DONE;
    CHECK(!DirectGate_Session_HasBulk(&bulk), "a finished command is not");

    /* ---- bulk data on the relay keeps below the relay's limit ---- */
    CHECK(DirectGate_Session_GetRelayWaitMs(NULL, nT) == 0 && !DirectGate_Session_IsBulkOnRelay(NULL), "no session, no limit");
    DirectGate_SessionMgr_SetRelayLimit(NULL, 1, 1);

    directgate_session_mgr_t paceMgr;
    memset(&paceMgr, 0, sizeof(paceMgr));
    directgate_session_t pace;
    memset(&pace, 0, sizeof(pace));
    DirectGate_WebRTC_Init(&pace.webrtc);
    pace.nSessionId = 9;
    pace.nRelayTokens = -1000000;
    pace.nRelayTokensMs = nT;
    CHECK(DirectGate_Session_GetRelayWaitMs(&pace, nT) == 0, "a session without a manager has no limit");
    pace.pMgr = &paceMgr;
    CHECK(DirectGate_Session_GetRelayWaitMs(&pace, nT) == 0, "nor one whose relay has none, whatever it counted");

    /* 16000 B/s after 64000: kept to 15000 a second - 15 bytes a millisecond - after 32000 */
    DirectGate_SessionMgr_SetRelayLimit(&paceMgr, 16000, 64000);
    CHECK(paceMgr.nRelayRateBytes == 16000 && paceMgr.nRelayBurstBytes == 64000, "the relay's limit is kept");
    DirectGate_SessionMgr_SetRelayLimit(&paceMgr, 16000, 64000);
    CHECK(paceMgr.nRelayRateBytes == 16000 && paceMgr.nRelayBurstBytes == 64000, "told again, it stays");
    pace.nRelayTokens = -150000;
    CHECK(DirectGate_Session_GetRelayWaitMs(&pace, nT) == 10, "150 bytes owed take 10 ms at a sixteenth below the rate");
    CHECK(DirectGate_Session_GetRelayWaitMs(&pace, nT + 4) == 6, "and count down");
    CHECK(DirectGate_Session_GetRelayWaitMs(&pace, nT - 5) == 10, "a clock before the count adds nothing");
    CHECK(DirectGate_Session_GetRelayWaitMs(&pace, nT + 10) == 0, "paid, more may go");
    pace.nRelayTokens = -150001;
    CHECK(DirectGate_Session_GetRelayWaitMs(&pace, nT) == 11, "rounded up, never early");
    pace.nRelayTokens = DIRECTGATE_RELAY_PACE_FLOOR;
    CHECK(DirectGate_Session_GetRelayWaitMs(&pace, nT) == DIRECTGATE_COMMAND_WAIT_NONE - 1,
        "the deepest debt is a long wait, never no wait");
    CHECK(DirectGate_Session_GetRelayWaitMs(&pace, UINT64_MAX) == 0, "and the longest idle pays it, in range");

    /* Topped up a whole millisecond of rate at a time, and to the burst exactly: never past it */
    pace.nRelayTokens = 32000000 - 30500;
    CHECK(DirectGate_Session_TestRelayLevel(&pace, nT + 2) == 32000000 - 500, "room for two and a third milliseconds: two added");
    CHECK(DirectGate_Session_TestRelayLevel(&pace, nT + 3) == 32000000, "a third fills it, and no more");
    pace.nRelayTokens = 32000000 - 30000;
    CHECK(DirectGate_Session_TestRelayLevel(&pace, nT + 2) == 32000000, "room for exactly two: full");
    CHECK(DirectGate_Session_TestRelayLevel(&pace, nT) == 32000000 - 30000, "no time, nothing added");

    /* Routes: only bulk data the relay carries is paced */
    pace.nRelayTokens = -150000;
    CHECK(!DirectGate_Session_IsBulkOnRelay(&pace) && DirectGate_Session_GetBulkWaitMs(&pace, nT) == DIRECTGATE_COMMAND_WAIT_NONE,
        "bulk data with no route yet is not paced");
    pace.bBulkRelay = XTRUE;
    CHECK(DirectGate_Session_IsBulkOnRelay(&pace) && DirectGate_Session_GetBulkWaitMs(&pace, nT) == 10,
        "on the relay it waits for its room, and the loop with it");
    CHECK(DirectGate_Session_GetBulkWaitMs(&pace, nT + 10) == DIRECTGATE_COMMAND_WAIT_NONE, "with room, nothing waits");
    pace.webrtc.bConnected = XTRUE;
    pace.webrtc.nDataChannelID = 1;
    CHECK(!DirectGate_Session_IsBulkOnRelay(&pace) && DirectGate_Session_GetBulkWaitMs(&pace, nT) == DIRECTGATE_COMMAND_WAIT_NONE,
        "the data channel is not paced");
    pace.eBulkPin = DIRECTGATE_BULK_RELAY;
    CHECK(DirectGate_Session_IsBulkOnRelay(&pace) && DirectGate_Session_GetBulkWaitMs(&pace, nT) == 10,
        "bulk data pinned to the relay is, whatever came up since");
    pace.bDetached = XTRUE;
    CHECK(!DirectGate_Session_IsBulkOnRelay(&pace) && DirectGate_Session_GetBulkWaitMs(&pace, nT) == DIRECTGATE_COMMAND_WAIT_NONE,
        "a detached session has no relay to keep below");
    pace.bDetached = XFALSE;
    pace.webrtc.bConnected = XFALSE;
    pace.webrtc.nDataChannelID = -1;

    /* What the session sends the relay is counted as the relay counts it: the frame's payload, the package */
    xapi_session_t paceLink;
    memset(&paceLink, 0, sizeof(paceLink));
    XByteBuffer_Init(&paceLink.txBuffer, XSTDNON, XFALSE);
    paceLink.nEvents = XPOLLOUT;
    pace.pWsSession = &paceLink;
    pace.nRelayTokens = 0;
    pace.nRelayTokensMs = 0;

    uint8_t sPaceData[1000];
    memset(sPaceData, 'p', sizeof(sPaceData));
    xjson_obj_t *pPaceHeader = DirectGate_Proto_BuildData(9);
    xbyte_buffer_t paceExpect;
    XByteBuffer_Init(&paceExpect, XSTDNON, XFALSE);
    CHECK(pPaceHeader != NULL && DirectGate_Proto_Build(&paceExpect, pPaceHeader, sPaceData, sizeof(sPaceData), XFALSE),
        "the package the relay will see");
    int64_t nCost = (int64_t)paceExpect.nUsed * DIRECTGATE_RELAY_PACE_UNIT;

    /* Building adds payloadSize to the header it is given: each send gets one of its own */
    XJSON_FreeObject(pPaceHeader);
#define PACE_SEND() DirectGate_Test_PaceSend(&pace, sPaceData, sizeof(sPaceData))

    uint64_t nBefore = XTime_GetMonoMs();
    CHECK(PACE_SEND() >= 0, "a message over the relay");
    CHECK(pace.nRelayTokensMs >= nBefore && pace.nRelayTokens == 32000000 - nCost, "is counted from a full bucket");

    pace.nRelayTokens = 40000000;
    pace.nRelayTokensMs = XTime_GetMonoMs();
    CHECK(PACE_SEND() >= 0 && pace.nRelayTokens == 32000000 - nCost, "from no more than the burst of a limit lowered since");

    g_nWsSendStatus = XAPI_DISCONNECT;
    CHECK(PACE_SEND() < 0 && pace.nRelayTokens == 32000000 - nCost, "a send the relay socket refused counts nothing");
    g_nWsSendStatus = XSTDOK;

    pace.nRelayTokens = DIRECTGATE_RELAY_PACE_FLOOR + 1;
    pace.nRelayTokensMs = XTime_GetMonoMs() + 1000000;
    CHECK(PACE_SEND() >= 0 && pace.nRelayTokens == DIRECTGATE_RELAY_PACE_FLOOR, "down to the floor and no further");

    DirectGate_SessionMgr_SetRelayLimit(&paceMgr, 0, 0);
    pace.nRelayTokens = 5;
    pace.nRelayTokensMs = 7;
    CHECK(PACE_SEND() >= 0 && pace.nRelayTokens == 5 && pace.nRelayTokensMs == 7, "without a limit nothing is counted");
#undef PACE_SEND

    XByteBuffer_Clear(&paceExpect);
    XByteBuffer_Clear(&paceLink.txBuffer);

    puts("session_smoke: OK");
    return 0;
}
