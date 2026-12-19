#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "src/agent/config.h"

#define CHECK(cond, msg) \
    do { \
        if (!(cond)) { \
            fprintf(stderr, "config_extra_smoke: %s\n", msg); \
            return 1; \
        } \
    } while (0)

static int write_file(const char *pPath, const char *pData)
{
    FILE *pFile = fopen(pPath, "wb");
    if (pFile == NULL) return 0;

    size_t nLen = strlen(pData);
    int nOk = fwrite(pData, 1, nLen, pFile) == nLen;
    fclose(pFile);
    return nOk;
}

static int allows(const directgate_fwd_policy_t *pPolicy, const char *pHost, uint32_t nPort)
{
    directgate_fwd_target_t target;
    const char *pReason = NULL;
    return DirectGate_FwdPolicy_ParseTarget(pHost, nPort, &target, &pReason) == XSTDOK &&
        DirectGate_FwdPolicy_Allows(pPolicy, &target, &pReason);
}

static int load_text(directgate_cfg_t *pCfg, const char *pPath, const char *pJson)
{
    DirectGate_InitConfig(pCfg);
    xstrncpy(pCfg->sCfgPath, sizeof(pCfg->sCfgPath), pPath);
    return write_file(pPath, pJson) && DirectGate_LoadConfig(pCfg, pPath);
}

/* Saved, and loaded back from what was saved */
static int round_trip(directgate_cfg_t *pCfg, directgate_cfg_t *pReloaded, char *pText, size_t nSize)
{
    if (!DirectGate_SaveConfig(pCfg)) return 0;

    FILE *pFile = fopen(pCfg->sCfgPath, "rb");
    if (pFile == NULL) return 0;
    size_t nRead = fread(pText, 1, nSize - 1, pFile);
    fclose(pFile);
    pText[nRead] = '\0';

    DirectGate_InitConfig(pReloaded);
    xstrncpy(pReloaded->sCfgPath, sizeof(pReloaded->sCfgPath), pCfg->sCfgPath);
    return DirectGate_LoadConfig(pReloaded, pCfg->sCfgPath);
}

/* The "forward" object: whether the agent forwards, and where it may connect. What a config names replaces the
   default list and comes back from a save as it was written - an empty list too, which allows nothing. */
static int check_forward(const char *pRoot)
{
    char sPath[512];
    char sText[8192];
    snprintf(sPath, sizeof(sPath), "%s/agent-forward.json", pRoot);
    directgate_cfg_t cfg, reloaded;

    CHECK(load_text(&cfg, sPath, "{\"deviceId\":\"fwd\"}"), "a config with no forward object");
    CHECK(cfg.forward.bEnabled && !cfg.forward.bConfigured && allows(&cfg.forward, "localhost", 5432) &&
        allows(&cfg.forward, "::1", 22) && !allows(&cfg.forward, "10.0.0.1", 22), "forwarding is on, to localhost only");
    CHECK(round_trip(&cfg, &reloaded, sText, sizeof(sText)) && strstr(sText, "\"forward\"") == NULL,
        "and a save writes nothing of it");

    CHECK(load_text(&cfg, sPath, "{\"forward\":{\"enabled\":false}}"), "forwarding turned off");
    CHECK(!cfg.forward.bEnabled && cfg.forward.bConfigured && !cfg.forward.bTextSet && cfg.forward.nRuleCount == 1 &&
        !strcmp(cfg.forward.sText[0], "localhost") && !allows(&cfg.forward, "localhost", 22),
        "is off - nothing is allowed - with the default list kept");
    CHECK(round_trip(&cfg, &reloaded, sText, sizeof(sText)) && !reloaded.forward.bEnabled && reloaded.forward.bConfigured &&
        strstr(sText, "\"allow\"") == NULL, "and stays off through a save, with no list written for it");

    CHECK(load_text(&cfg, sPath, "{\"forward\":{\"enabled\":true,\"allow\":"
        "[\"10.0.0.0/8:5432\",7,\"bogus entry\",\"localhost:22\"]}}"), "a list of the operator's");
    CHECK(cfg.forward.bEnabled && cfg.forward.nRuleCount == 2 && cfg.forward.nTextCount == 3, "takes the entries that parse");
    CHECK(allows(&cfg.forward, "10.1.2.3", 5432) && !allows(&cfg.forward, "10.1.2.3", 22) &&
        allows(&cfg.forward, "localhost", 22) && !allows(&cfg.forward, "localhost", 80), "and allows only what they say");
    CHECK(round_trip(&cfg, &reloaded, sText, sizeof(sText)) && reloaded.forward.nRuleCount == 2 &&
        reloaded.forward.nTextCount == 3 && !strcmp(reloaded.forward.sText[1], "bogus entry") &&
        strstr(sText, "bogus entry") != NULL, "a save keeps the list as written, an entry that did not parse too");

    CHECK(load_text(&cfg, sPath, "{\"forward\":{\"allow\":\"10.1.2.3:80\"}}"), "a single entry, not in a list");
    CHECK(cfg.forward.nRuleCount == 1 && allows(&cfg.forward, "10.1.2.3", 80) && !allows(&cfg.forward, "localhost", 80),
        "is a list of one, in place of the default");

    CHECK(load_text(&cfg, sPath, "{\"forward\":{\"allow\":[]}}"), "an empty list");
    CHECK(cfg.forward.nRuleCount == 0 && cfg.forward.bTextSet && !allows(&cfg.forward, "localhost", 22), "allows nothing");
    CHECK(round_trip(&cfg, &reloaded, sText, sizeof(sText)) && reloaded.forward.bTextSet &&
        reloaded.forward.nRuleCount == 0 && !allows(&reloaded.forward, "localhost", 22),
        "and still nothing after a save: the default does not come back");

    CHECK(load_text(&cfg, sPath, "{\"forward\":{\"allow\":{\"localhost\":true}}}"), "a list that is not one");
    CHECK(cfg.forward.nRuleCount == 0 && !allows(&cfg.forward, "localhost", 22), "allows nothing either");

    CHECK(load_text(&cfg, sPath, "{\"forward\":\"yes\"}"), "a forward that is not an object");
    CHECK(!cfg.forward.bConfigured && cfg.forward.bEnabled && allows(&cfg.forward, "localhost", 22), "is passed over");

    /* Past the most a list holds, the rest is left out */
    char sJson[4096];
    size_t nUsed = (size_t)snprintf(sJson, sizeof(sJson), "{\"forward\":{\"allow\":[");
    for (uint32_t i = 0; i < DIRECTGATE_FWD_RULES_MAX + 8; i++)
        nUsed += (size_t)snprintf(sJson + nUsed, sizeof(sJson) - nUsed, "%s\"10.0.%u.0/24\"", i ? "," : "", i);
    snprintf(sJson + nUsed, sizeof(sJson) - nUsed, "]}}");
    CHECK(load_text(&cfg, sPath, sJson), "a list too long");
    CHECK(cfg.forward.nRuleCount == DIRECTGATE_FWD_RULES_MAX && cfg.forward.nTextCount == DIRECTGATE_FWD_RULES_MAX &&
        allows(&cfg.forward, "10.0.31.9", 22) && !allows(&cfg.forward, "10.0.32.9", 22), "is cut at the most it holds");

    unlink(sPath);
    return 0;
}

int main(void)
{
    char sRoot[] = "/tmp/directgate_config_extra.XXXXXX";
    CHECK(mkdtemp(sRoot) != NULL, "mkdtemp root");

    char sPath[512];
    char sInvalidPath[512];
    char sSavedPath[512];
    snprintf(sPath, sizeof(sPath), "%s/agent-rich.json", sRoot);
    snprintf(sInvalidPath, sizeof(sInvalidPath), "%s/agent-invalid.json", sRoot);
    snprintf(sSavedPath, sizeof(sSavedPath), "%s/nested/saved-agent.json", sRoot);

    const char *pKey1 = "G8tzS4EVKlvTqIPkKxTV/jJMHCvQkQCnYJO1B4EFRzE=";
    const char *pKey2 = "QkNERUZHSElKS0xNTk9QUVJTVFVWV1hZWltcXV5fYGE=";
    const char *pSeed = "ISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0+P0A=";
    const char *pPub = "MTIzNDU2Nzg5Ojs8PT4/QEFCQ0RFRkdISUpLTE1OT1A=";
    const char *pSalt = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

    char sJson[4096];
    int nJson = snprintf(sJson, sizeof(sJson),
        "{"
            "\"signalingUrl\":\"wss://legacy.example.test/websock\","
            "\"routingKey\":\"rk-rich\","
            "\"deviceId\":\"dev-rich\","
            "\"kaInterval\":33,"
            "\"allowTCP\":true,"
            "\"iceServers\":["
                "\"turn:one.example.test\","
                "\"\","
                "\"turn:three.example.test\","
                "\"turn:four.example.test\","
                "\"turn:five.example.test\","
                "\"turn:six.example.test\","
                "\"turn:seven.example.test\","
                "\"turn:eight.example.test\","
                "\"turn:nine.example.test\""
            "],"
            "\"shell\":{\"user\":\"shell-user\",\"home\":\"/tmp\"},"
            "\"auth\":{"
                "\"srp\":{\"salt\":\"%s\",\"verifier\":\"verifier-rich\"},"
                "\"key\":{"
                    "\"agentIdentity\":{\"seed\":\"%s\",\"pub\":\"%s\"},"
                    "\"authorizedKeys\":[\"%s\",\"\",\"%s\"]"
                "}"
            "},"
            "\"enrollment\":{"
                "\"apiUrl\":\"https://api.rich.example.test\","
                "\"accessToken\":\"access-rich\","
                "\"refreshToken\":\"refresh-rich\","
                "\"accessTokenExp\":\"1234567890\","
                "\"refreshTokenExp\":\"2234567890\","
                "\"enrollmentExpiresAt\":\"2099-01-01T00:00:00.000Z\","
                "\"refreshSkewSec\":77,"
                "\"enrolled\":true"
            "}"
        "}",
        pSalt, pSeed, pPub, pKey1, pKey2);

    CHECK(nJson > 0 && (size_t)nJson < sizeof(sJson), "rich JSON fits");
    CHECK(write_file(sPath, sJson), "write rich config");
    CHECK(write_file(sInvalidPath, "{"), "write invalid config");

    directgate_cfg_t cfg;
    DirectGate_InitConfig(&cfg);
    xstrncpy(cfg.sCfgPath, sizeof(cfg.sCfgPath), sPath);
    CHECK(DirectGate_LoadConfig(&cfg, sPath), "load rich config");
    CHECK(strcmp(cfg.sRelayUrl, "wss://legacy.example.test/websock") == 0,
        "signalingUrl fallback should load as relayUrl");
    CHECK(strcmp(cfg.sRoutingKey, "rk-rich") == 0, "routing key should load");
    CHECK(strcmp(cfg.sDeviceId, "dev-rich") == 0, "device id should load");
    CHECK(cfg.nKAInterval == 33, "ka interval should load");
    CHECK(cfg.bAllowTCP == XTRUE, "allowTCP true should load");
    CHECK(cfg.nIceSrvCount == 7, "ICE loader should skip empty capped entries");
    CHECK(strcmp(cfg.sIceServers[1], "turn:three.example.test") == 0,
        "ICE loader should compact non-empty entries");
    CHECK(strcmp(cfg.sShellUser, "shell-user") == 0, "shell user should load");
    CHECK(strcmp(cfg.sShellHome, "/tmp") == 0, "shell home should load");
    CHECK(strcmp(cfg.auth.sSaltHex, pSalt) == 0, "SRP salt should load");
    CHECK(strcmp(cfg.auth.sVerifierHex, "verifier-rich") == 0,
        "SRP verifier should load");
    CHECK(strcmp(cfg.keyauth.sIdentitySeedB64, pSeed) == 0,
        "agent identity seed should load");
    CHECK(strcmp(cfg.keyauth.sIdentityPubB64, pPub) == 0,
        "agent identity pub should load");
    CHECK(cfg.keyauth.nAuthorizedKeyCount == 2,
        "authorized key loader should skip empty strings");
    CHECK(strcmp(cfg.keyauth.sAuthorizedKeys[0], pKey1) == 0,
        "authorized key 1 should load");
    CHECK(strcmp(cfg.keyauth.sAuthorizedKeys[1], pKey2) == 0,
        "authorized key 2 should load");
    CHECK(strcmp(cfg.enroll.sApiUrl, "https://api.rich.example.test") == 0,
        "enrollment api should load");
    CHECK(strcmp(cfg.enroll.sAccessToken, "access-rich") == 0,
        "access token should load");
    CHECK(strcmp(cfg.enroll.sRefreshToken, "refresh-rich") == 0,
        "refresh token should load");
    CHECK(cfg.enroll.nAccessTokenExp == 1234567890ULL,
        "access exp should load");
    CHECK(cfg.enroll.nRefreshTokenExp == 2234567890ULL,
        "refresh exp should load");
    CHECK(cfg.enroll.nRefreshSkewSec == 77, "refresh skew should load");
    CHECK(cfg.enroll.bEnrolled == XTRUE, "enrolled flag should load");

    directgate_cfg_t invalid;
    DirectGate_InitConfig(&invalid);
    xstrncpy(invalid.sCfgPath, sizeof(invalid.sCfgPath), sInvalidPath);
    CHECK(!DirectGate_LoadConfig(&invalid, sInvalidPath),
        "invalid JSON config should fail");

    xstrncpy(cfg.sCfgPath, sizeof(cfg.sCfgPath), sSavedPath);
    xstrncpy(cfg.sRelayUrl, sizeof(cfg.sRelayUrl), "wss://saved.example.test/websock");
    CHECK(DirectGate_SaveConfig(&cfg), "save rich config");

    directgate_cfg_t reloaded;
    DirectGate_InitConfig(&reloaded);
    xstrncpy(reloaded.sCfgPath, sizeof(reloaded.sCfgPath), sSavedPath);
    CHECK(DirectGate_LoadConfig(&reloaded, sSavedPath), "reload saved config");
    CHECK(strcmp(reloaded.sRelayUrl, "wss://saved.example.test/websock") == 0,
        "saved relay should reload");
    CHECK(strcmp(reloaded.sRoutingKey, cfg.sRoutingKey) == 0,
        "saved routing key should reload");
    CHECK(reloaded.nIceSrvCount == cfg.nIceSrvCount,
        "saved ICE count should reload");
    CHECK(strcmp(reloaded.keyauth.sIdentityPubB64, pPub) == 0,
        "saved agent pub should reload");
    CHECK(reloaded.keyauth.nAuthorizedKeyCount == 2,
        "saved authorized key count should reload");
    CHECK(strcmp(reloaded.enroll.sRefreshToken, "refresh-rich") == 0,
        "saved refresh token should reload");

    CHECK(check_forward(sRoot) == 0, "the forward object");

    unlink(sPath);
    unlink(sInvalidPath);
    unlink(sSavedPath);
    char sNested[512];
    snprintf(sNested, sizeof(sNested), "%s/nested", sRoot);
    rmdir(sNested);
    rmdir(sRoot);

    puts("config_extra_smoke: OK");
    return 0;
}
