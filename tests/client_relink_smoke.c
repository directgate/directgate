/*
 * What dg readies on a thread of its own before it makes a new relay link (src/client/relink.c): the relay's access
 * token kept while it is good for a while yet, a new connect envelope - the account's token renewed first - when it
 * is not, and the relay host's address. Against a stand-in API; nothing reaches the network.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <dirent.h>
#include <unistd.h>

#include "src/client/relink.h"
#include "src/client/login.h"

#include "fake_https.h"

#define CHECK(cond, msg) \
    do { \
        if (!(cond)) { \
            fprintf(stderr, "client_relink_smoke: %s (line %d)\n", msg, __LINE__); \
            return 1; \
        } \
    } while (0)

/* Generous: a job is done in milliseconds natively, and in seconds under valgrind on a slow runner */
#define WAIT_MS 30000U

/* A JWT with the payload given, its signature not one: the relay checks that, dg does not */
static void make_jwt(char *pOut, size_t nSize, const char *pPayload)
{
    const char *pHeader = "{\"alg\":\"HS256\",\"typ\":\"JWT\"}";
    size_t nHeader = strlen(pHeader);
    size_t nPayload = strlen(pPayload);
    char *pHeaderB64 = XBase64_UrlEncrypt((const uint8_t*)pHeader, &nHeader);
    char *pPayloadB64 = XBase64_UrlEncrypt((const uint8_t*)pPayload, &nPayload);

    snprintf(pOut, nSize, "%s.%s.c2lnbmF0dXJl", pHeaderB64 != NULL ? pHeaderB64 : "", pPayloadB64 != NULL ? pPayloadB64 : "");
    free(pHeaderB64);
    free(pPayloadB64);
}

static int check_token(void)
{
    char sToken[512], sPayload[128];
    uint64_t nNowSec = 1800000000ULL;

    CHECK(!DirectGate_Relink_TokenUsable(NULL, nNowSec) && !DirectGate_Relink_TokenUsable("", nNowSec),
        "no token is no usable one");
    CHECK(!DirectGate_Relink_TokenUsable("not-a-jwt", nNowSec), "nor is one that is not a JWT");

    snprintf(sPayload, sizeof(sPayload), "{\"rk\":\"rk-1\",\"exp\":%llu}", (unsigned long long)(nNowSec + 3600));
    make_jwt(sToken, sizeof(sToken), sPayload);
    CHECK(DirectGate_Relink_TokenUsable(sToken, nNowSec), "a token good for an hour is used again");

    snprintf(sPayload, sizeof(sPayload), "{\"exp\":%llu}", (unsigned long long)(nNowSec + DIRECTGATE_RELINK_TOKEN_SKEW_SEC + 1));
    make_jwt(sToken, sizeof(sToken), sPayload);
    CHECK(DirectGate_Relink_TokenUsable(sToken, nNowSec), "and one good for just past the margin");

    snprintf(sPayload, sizeof(sPayload), "{\"exp\":%llu}", (unsigned long long)(nNowSec + DIRECTGATE_RELINK_TOKEN_SKEW_SEC));
    make_jwt(sToken, sizeof(sToken), sPayload);
    CHECK(!DirectGate_Relink_TokenUsable(sToken, nNowSec), "one that runs out within the margin is not");

    snprintf(sPayload, sizeof(sPayload), "{\"exp\":%llu}", (unsigned long long)(nNowSec - 10));
    make_jwt(sToken, sizeof(sToken), sPayload);
    CHECK(!DirectGate_Relink_TokenUsable(sToken, nNowSec), "nor one already out");

    make_jwt(sToken, sizeof(sToken), "{\"rk\":\"rk-1\"}");
    CHECK(!DirectGate_Relink_TokenUsable(sToken, nNowSec), "and one that says no expiry is asked for anew");
    return 0;
}

static int wait_done(directgate_relink_job_t *pJob)
{
    uint64_t nDeadline = XTime_GetMonoMs() + WAIT_MS;
    while (!DirectGate_Relink_Done(pJob) && XTime_GetMonoMs() < nDeadline) xusleep(1000);
    return DirectGate_Relink_Done(pJob);
}

/* This process's threads, -1 where that cannot be told: a detached job's is gone once it freed what it was left */
static int thread_count(void)
{
    DIR *pDir = opendir("/proc/self/task");
    if (pDir == NULL) return -1;

    int nCount = 0;
    struct dirent *pEntry;
    while ((pEntry = readdir(pDir)) != NULL) if (pEntry->d_name[0] != '.') nCount++;

    closedir(pDir);
    return nCount;
}

static int wait_threads(int nWant)
{
    uint64_t nDeadline = XTime_GetMonoMs() + WAIT_MS;
    int nCount = thread_count();
    while (nCount > nWant && XTime_GetMonoMs() < nDeadline)
    {
        xusleep(1000);
        nCount = thread_count();
    }

    return nCount < 0 || nCount <= nWant;
}

/* The token kept: only the relay host is looked up, and nothing of the configuration changes */
static int check_lookup(void)
{
    CHECK(DirectGate_Relink_Start(NULL, XFALSE) == NULL, "a job needs a configuration");
    CHECK(!DirectGate_Relink_Done(NULL), "no job is not done");
    DirectGate_Relink_Release(NULL);

    directgate_cfg_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    xstrncpy(cfg.sSignalingUrl, sizeof(cfg.sSignalingUrl), "wss://127.0.0.1:9/websock");
    xstrncpy(cfg.sAccessToken, sizeof(cfg.sAccessToken), "kept-token");

    char sAddr[XSOCK_ADDR_MAX];
    CHECK(!DirectGate_Relink_Take(NULL, &cfg, sAddr, sizeof(sAddr)), "nothing is taken from no job");

    directgate_relink_job_t *pJob = DirectGate_Relink_Start(&cfg, XFALSE);
    CHECK(pJob != NULL && wait_done(pJob), "the lookup is done");
    CHECK(!DirectGate_Relink_Take(pJob, NULL, sAddr, sizeof(sAddr)) && !DirectGate_Relink_Take(pJob, &cfg, NULL, 0),
        "a take needs somewhere to put it");
    CHECK(DirectGate_Relink_Take(pJob, &cfg, sAddr, sizeof(sAddr)) && !strcmp(sAddr, "127.0.0.1"),
        "the relay host's address is what the connect dials");
    CHECK(!strcmp(cfg.sAccessToken, "kept-token") && !strcmp(cfg.sSignalingUrl, "wss://127.0.0.1:9/websock"),
        "and the configuration is as it was");
    DirectGate_Relink_Release(pJob);

    /* A relay URL that does not parse: done, with no address to dial - the connect looks it up itself */
    xstrncpy(cfg.sSignalingUrl, sizeof(cfg.sSignalingUrl), "");
    pJob = DirectGate_Relink_Start(&cfg, XFALSE);
    CHECK(pJob != NULL && wait_done(pJob) && DirectGate_Relink_Take(pJob, &cfg, sAddr, sizeof(sAddr)) && sAddr[0] == '\0',
        "no relay URL, no address");
    DirectGate_Relink_Release(pJob);

    /* Left before it was done: its own thread frees it */
    int nThreads = thread_count();
    xstrncpy(cfg.sSignalingUrl, sizeof(cfg.sSignalingUrl), "wss://127.0.0.1:9/websock");
    pJob = DirectGate_Relink_Start(&cfg, XFALSE);
    CHECK(pJob != NULL, "a job left at once");
    DirectGate_Relink_Release(pJob);
    CHECK(wait_threads(nThreads), "goes with its thread");
    return 0;
}

/* The token ran out: a new envelope, asked with the account's token renewed first when that ran out too */
static int check_fetch(fake_https_t *pApi, const char *pDir)
{
    char sAuthPath[256], sJwt[512], sReply[2048];
    snprintf(sAuthPath, sizeof(sAuthPath), "%s/account.json", pDir);
    make_jwt(sJwt, sizeof(sJwt), "{\"rk\":\"rk-new\",\"exp\":4000000000}");

    directgate_cfg_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    xstrncpy(cfg.sApiUrl, sizeof(cfg.sApiUrl), pApi->sUrl);
    xstrncpy(cfg.sApiToken, sizeof(cfg.sApiToken), "configured-token");
    xstrncpy(cfg.sDeviceId, sizeof(cfg.sDeviceId), "dev-relink");
    xstrncpy(cfg.sSignalingUrl, sizeof(cfg.sSignalingUrl), "wss://old.example.test/websock");
    xstrncpy(cfg.sAccessToken, sizeof(cfg.sAccessToken), "old-token");
    cfg.remote.eOp = DIRECTGATE_REMOTE_FORWARD;

    /* A refused connect: no envelope, nothing taken */
    fake_https_reply(pApi, 403, "application/json", "{\"message\":\"no\"}");
    directgate_relink_job_t *pJob = DirectGate_Relink_Start(&cfg, XTRUE);
    char sAddr[XSOCK_ADDR_MAX];
    CHECK(pJob != NULL && wait_done(pJob), "the refused fetch is done");
    CHECK(!DirectGate_Relink_Take(pJob, &cfg, sAddr, sizeof(sAddr)) && sAddr[0] == '\0' &&
        !strcmp(cfg.sAccessToken, "old-token"), "and gives nothing");
    DirectGate_Relink_Release(pJob);

    /* One reply for every request: the token renewal's fields and the connect envelope's */
    snprintf(sReply, sizeof(sReply), "{\"accessToken\":\"renewed-token\",\"refreshToken\":\"refresh-2\",\"expiresAt\":4000000000,"
        "\"sessionId\":\"s-9\",\"relay\":{\"relayUrl\":\"wss://127.0.0.1:9/websock\",\"browserJwt\":\"%s\","
        "\"routingKey\":\"rk-new\",\"iceServers\":[\"stun:stun.example.test:3478\"]}}", sJwt);
    fake_https_reply(pApi, 200, "application/json", sReply);

    /* A configured token: asked with as it is */
    pJob = DirectGate_Relink_Start(&cfg, XTRUE);
    CHECK(pJob != NULL && wait_done(pJob) && DirectGate_Relink_Take(pJob, &cfg, sAddr, sizeof(sAddr)), "a new envelope");
    CHECK(!strcmp(cfg.sAccessToken, sJwt) && !strcmp(cfg.sRoutingKey, "rk-new") &&
        !strcmp(cfg.sSignalingUrl, "wss://127.0.0.1:9/websock") && cfg.nIceSrvCount == 1 && !strcmp(sAddr, "127.0.0.1"),
        "takes the envelope's token, routing key, relay and ICE servers, and the new relay's address");
    DirectGate_Relink_Release(pJob);

    fake_https_t last;
    CHECK(fake_https_last(pApi, &last) == 2 && !strcmp(last.sAuth, "Bearer configured-token") &&
        strstr(last.sBody, "\"kind\": \"forward\"") != NULL, "asked with the configured token, as the forward it is");

    /* The account's token, out of date in its file: renewed, saved, and the connect asked with the new one */
    directgate_account_t account;
    DirectGate_Account_Init(&account);
    xstrncpy(account.sAccessToken, sizeof(account.sAccessToken), "expired-token");
    xstrncpy(account.sRefreshToken, sizeof(account.sRefreshToken), "refresh-1");
    account.nExpiresAt = 1000;
    CHECK(DirectGate_Account_Save(&account, sAuthPath), "an expired account is saved");
    DirectGate_Account_Cleanse(&account);

    cfg.bAccountToken = XTRUE;
    xstrncpy(cfg.sAuthPath, sizeof(cfg.sAuthPath), sAuthPath);
    xstrncpy(cfg.sApiToken, sizeof(cfg.sApiToken), "expired-token");
    pJob = DirectGate_Relink_Start(&cfg, XTRUE);
    CHECK(pJob != NULL && wait_done(pJob) && DirectGate_Relink_Take(pJob, &cfg, sAddr, sizeof(sAddr)), "renewed and fetched");
    DirectGate_Relink_Release(pJob);

    CHECK(fake_https_last(pApi, &last) == 4 && !strcmp(last.sAuth, "Bearer renewed-token"),
        "the connect went with the renewed token");
    CHECK(!strcmp(cfg.sApiToken, "renewed-token"), "which the session keeps for the next time");
    CHECK(DirectGate_Account_Load(&account, sAuthPath) && !strcmp(account.sAccessToken, "renewed-token") &&
        !strcmp(account.sRefreshToken, "refresh-2"), "and the account file has it, for every other dg");
    DirectGate_Account_Cleanse(&account);

    /* Good still: taken from the file as it is, with nothing renewed */
    pJob = DirectGate_Relink_Start(&cfg, XTRUE);
    CHECK(pJob != NULL && wait_done(pJob) && DirectGate_Relink_Take(pJob, &cfg, sAddr, sizeof(sAddr)), "fetched again");
    DirectGate_Relink_Release(pJob);
    CHECK(fake_https_last(pApi, &last) == 5 && !strcmp(last.sUri, "/api/v1/sessions/connect"),
        "a token still good is not renewed");

    /* An account file that cannot be read: the token the session has is the one asked with */
    xstrncpy(cfg.sAuthPath, sizeof(cfg.sAuthPath), "/nonexistent/dg/account.json");
    pJob = DirectGate_Relink_Start(&cfg, XTRUE);
    CHECK(pJob != NULL && wait_done(pJob) && DirectGate_Relink_Take(pJob, &cfg, sAddr, sizeof(sAddr)), "fetched without it");
    DirectGate_Relink_Release(pJob);
    CHECK(fake_https_last(pApi, &last) == 6 && !strcmp(last.sAuth, "Bearer renewed-token"), "with the session's token");

    unlink(sAuthPath);
    return 0;
}

int main(void)
{
    xlog_init("client_relink_smoke", XLOG_NONE, XFALSE);

    char sDir[64];
    xstrncpy(sDir, sizeof(sDir), "/tmp/dg_relink_smoke.XXXXXX");
    if (mkdtemp(sDir) == NULL) return 1;

    int nFailed = check_token() || check_lookup();
    if (!nFailed)
    {
        fake_https_t api;
        nFailed = !fake_https_begin(&api);
        if (!nFailed) nFailed = check_fetch(&api, sDir);
        fake_https_end(&api);
    }

    rmdir(sDir);
    xlog_destroy();
    if (nFailed) return 1;

    puts("client_relink_smoke: OK");
    return 0;
}
