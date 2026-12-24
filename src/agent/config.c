/*!
 * @file directgate-agent/src/agent/config.c
 * @brief Agent config and CLI parsing.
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

#include "includes.h"
#include "common.h"
#include "config.h"
#include "enroll.h"
#include "keyauth.h"
#include "version.h"

extern char *optarg;
extern int optind;
extern int opterr;
extern int optopt;

#define DIRECTGATE_AGENT_CONFIG     ".config/directgate/agent.json"
#define DIRECTGATE_RELAY_URL        "wss://relay1.directgate.io/websock"
#define DIRECTGATE_API_URL          "https://api.directgate.io"
#define DIRECTGATE_HOST_OPTSTRING   "a:c:d:g:l:m:t:v:u:e1:i1:r1:s1:v:w1:h1"

static xbool_t DirectGate_EnsureagentIdentity(directgate_cfg_t *pCfg);

static void DirectGate_LogRestartHint(void)
{
    printf("\nYou might need to restart the running directgate to apply the new enrollment.\n");
#ifdef __APPLE__
    printf("Try running: %sbrew services restart directgate%s\n", XSTR_FMT_DIM, XSTR_FMT_RESET);
#elif defined(__linux__)
    printf("Try running: %ssudo systemctl restart directgate-agent%s\n", XSTR_FMT_DIM, XSTR_FMT_RESET);
#endif
}

void DirectGate_DisplayUsage(const char *pName)
{
    printf("DirectGate agent: v%s\n", DirectGate_GetVersionShort());
    printf("XUtils library: v%s\n", XUtils_VersionShort());
    printf("WebRTC library: v%s\n\n", RTC_VERSION);

    printf("Usage: %s [options]\n", pName);
    printf("Options are:\n");
    printf("  -d <id>              # Device ID for this agent\n");
    printf("  -u <url>             # WebSocket relay URL\n");
    printf("  -c <path>            # Config JSON path\n");
    printf("  -l <path>            # Log directory path\n");
    printf("  -t <token>           # Pairing token for enrollment\n");
    printf("  -v <number>          # Set/override verbosity level\n");
    printf("  -g <path>            # Generate a client key file and exit\n");
    printf("  -a <path>            # Authorize this agent against an existing key file and exit\n");
    printf("  -m <org_id>          # Enable organization-managed client keys for this organization (\"\" disables)\n");
    printf("  -r                   # Rotate agent identity keypair and push new pub to API, then exit\n");
    printf("  -w                   # Enable WebRTC verbose logging (works with -v)\n");
    printf("  -i                   # Init config and exit\n");
    printf("  -e                   # Enroll device and exit\n");
    printf("  -s                   # Init SRP verifier and exit\n");
    printf("  -h                   # Version and usage\n\n");
}

static void DirectGate_SetDefaultConfigPath(directgate_cfg_t *pCfg)
{
#ifdef _WIN32
    /* Windows convention: per-user roaming application data. Forward
       slashes keep the path JSON-safe wherever it gets serialized. */
    const char *pAppData = getenv("APPDATA");
    if (xstrused(pAppData))
    {
        xstrncpyf(pCfg->sCfgPath, sizeof(pCfg->sCfgPath),
            "%s/directgate/agent.json", pAppData);

        DirectGate_PathToSlash(pCfg->sCfgPath);
        return;
    }
#endif

    char sHomeDir[XPATH_MAX];
    DirectGate_GetHomeDir(sHomeDir, sizeof(sHomeDir));

    if (!xstrused(sHomeDir)) xstrncpy(pCfg->sCfgPath, sizeof(pCfg->sCfgPath), "./agent.json");
    else xstrncpyf(pCfg->sCfgPath, sizeof(pCfg->sCfgPath), "%s/%s", sHomeDir, DIRECTGATE_AGENT_CONFIG);
}

static xbool_t DirectGate_PromptAPIUrl(directgate_cfg_t *pCfg)
{
    return DirectGate_PromptString("API URL", pCfg->enroll.sApiUrl,
        sizeof(pCfg->enroll.sApiUrl), DIRECTGATE_API_URL, XTRUE);
}

static xbool_t DirectGate_PromptRelayUrl(directgate_cfg_t *pCfg)
{
    return DirectGate_PromptString("Relay URL", pCfg->sRelayUrl,
        sizeof(pCfg->sRelayUrl), DIRECTGATE_RELAY_URL, XTRUE);
}

static xbool_t DirectGate_PromptDeviceId(directgate_cfg_t *pCfg)
{
    return DirectGate_PromptString("Device ID", pCfg->sDeviceId,
        sizeof(pCfg->sDeviceId), pCfg->sDeviceId, XTRUE);
}

static xbool_t DirectGate_PromptAuth(directgate_cfg_t *pCfg, xbool_t bForce)
{
    XCHECK((pCfg != NULL), XFALSE);

    if (!xstrused(pCfg->sDeviceId) && !DirectGate_PromptDeviceId(pCfg))
    {
        xloge("SRP auth setup requires device id: cfg(%s)", pCfg->sCfgPath);
        return XFALSE;
    }

    if (bForce)
    {
        pCfg->auth.sSaltHex[0] = XSTR_NUL;
        pCfg->auth.sVerifierHex[0] = XSTR_NUL;
    }
    else if (DirectGate_AuthIsConfigured(&pCfg->auth))
    {
        xlogd("SRP auth already configured: cfg(%s), dev(%s)", pCfg->sCfgPath, pCfg->sDeviceId);
        return XTRUE;
    }

    char sPassword1[XSTR_MID];
    char sPassword2[XSTR_MID];

    if (XCLI_GetPass("Set new auth password: ", sPassword1, sizeof(sPassword1)) <= 0)
    {
        xloge("Failed to read SRP password from CLI: cfg(%s), dev(%s)", pCfg->sCfgPath, pCfg->sDeviceId);
        OPENSSL_cleanse(sPassword1, sizeof(sPassword1));
        return XFALSE;
    }

    if (XCLI_GetPass("Repeat password: ", sPassword2, sizeof(sPassword2)) <= 0)
    {
        xloge("Failed to read SRP password confirmation from CLI: cfg(%s), dev(%s)", pCfg->sCfgPath, pCfg->sDeviceId);
        OPENSSL_cleanse(sPassword1, sizeof(sPassword1));
        OPENSSL_cleanse(sPassword2, sizeof(sPassword2));
        return XFALSE;
    }

    if (strcmp(sPassword1, sPassword2) != 0)
    {
        xloge("SRP password mismatch: cfg(%s), dev(%s)", pCfg->sCfgPath, pCfg->sDeviceId);
        OPENSSL_cleanse(sPassword1, sizeof(sPassword1));
        OPENSSL_cleanse(sPassword2, sizeof(sPassword2));
        return XFALSE;
    }

    if (!DirectGate_AuthGenerateRecord(&pCfg->auth, sPassword1))
    {
        xloge("Failed to generate SRP auth record: cfg(%s), dev(%s)", pCfg->sCfgPath, pCfg->sDeviceId);
        OPENSSL_cleanse(sPassword1, sizeof(sPassword1));
        OPENSSL_cleanse(sPassword2, sizeof(sPassword2));
        return XFALSE;
    }

    OPENSSL_cleanse(sPassword1, sizeof(sPassword1));
    OPENSSL_cleanse(sPassword2, sizeof(sPassword2));
    return XTRUE;
}

static int DirectGate_StoreAuthFromPrompt(directgate_cfg_t *pCfg)
{
    XCHECK((pCfg != NULL), XSTDERR);

    XCHECK(DirectGate_PromptAuth(pCfg, XTRUE), XSTDERR);
    XCHECK(DirectGate_SaveConfig(pCfg), XSTDERR);

    xlogn("SRP auth updated: cfg(%s), dev(%s)", pCfg->sCfgPath, pCfg->sDeviceId);
    return XSTDOK;
}

/* Says what the configuration means for organization-managed keys. The allowance is the operator's -m and nothing
   else; the organization the API enrolled the device in only has to be that one for the lease to apply. */
static void DirectGate_ReportManagedKeys(const directgate_cfg_t *pCfg)
{
    XCHECK_VOID_NL((pCfg != NULL));
    const char *pAllowed = pCfg->keyauth.sManagedOrgId;
    const char *pEnrolled = pCfg->enroll.sOrganizationId;

    if (xstrused(pAllowed) && xstrcmp(pAllowed, pEnrolled))
    {
        xlogn("Organization-managed keys enabled: dev(%s), org(%s)", pCfg->sDeviceId, pAllowed);
    }
    else if (xstrused(pAllowed) && xstrused(pEnrolled))
    {
        xlogw("Organization-managed keys stay off, the device is enrolled in another organization than -m names: "
            "dev(%s), org(%s), allowed(%s)", pCfg->sDeviceId, pEnrolled, pAllowed);
    }
    else if (xstrused(pAllowed))
    {
        xlogn("Organization-managed keys allowed, they start once the device is enrolled in that organization: "
            "dev(%s), allowed(%s)", pCfg->sDeviceId, pAllowed);
    }
    else if (xstrused(pEnrolled))
    {
        xlogn("Device is in an organization, its managed keys stay off until enabled with -m <organization id>: "
            "dev(%s), org(%s)", pCfg->sDeviceId, pEnrolled);
    }
}

/* -m <organization id> on its own: saves the allowance into the existing configuration and exits. An empty value
   takes it back. Pairing with -m saves it with the enrollment instead, so it needs no configuration beforehand. */
static int DirectGate_SetManagedOrgFromCli(const directgate_cfg_t *pCfg)
{
    XCHECK((pCfg != NULL), XSTDERR);

    if (!DirectGate_SaveConfig(pCfg))
    {
        xloge("Failed to save the organization-managed key setting: cfg(%s), dev(%s)", pCfg->sCfgPath, pCfg->sDeviceId);
        return XSTDERR;
    }

    if (xstrused(pCfg->keyauth.sManagedOrgId)) DirectGate_ReportManagedKeys(pCfg);
    else xlogn("Organization-managed keys disabled: cfg(%s), dev(%s)", pCfg->sCfgPath, pCfg->sDeviceId);

    DirectGate_LogRestartHint();
    return XSTDOK;
}

/* An organization id as the API issues it: a UUID, kept in lowercase so it compares with what the API reports.
   Checked before anything is saved or sent, so a typo fails here and not after the pairing token is spent. */
static xbool_t DirectGate_SetManagedOrgArg(directgate_cfg_t *pCfg, const char *pValue)
{
    XCHECK_NL((pCfg != NULL), XFALSE);
    pCfg->bSetManagedOrg = XTRUE;
    pCfg->keyauth.sManagedOrgId[0] = XSTR_NUL;
    if (!xstrused(pValue)) return XTRUE;

    size_t nLength = strlen(pValue);
    xbool_t bValid = (nLength == 36);

    for (size_t i = 0; bValid && i < nLength; i++)
    {
        xbool_t bDash = (i == 8 || i == 13 || i == 18 || i == 23);
        bValid = bDash ? (pValue[i] == '-') : (isxdigit((unsigned char)pValue[i]) != 0);
    }

    if (!bValid)
    {
        xloge("Invalid organization id for -m, expected a UUID like 11111111-2222-3333-4444-555555555555");
        return XFALSE;
    }

    for (size_t i = 0; i < nLength; i++)
        pCfg->keyauth.sManagedOrgId[i] = (char)tolower((unsigned char)pValue[i]);

    pCfg->keyauth.sManagedOrgId[nLength] = XSTR_NUL;
    return XTRUE;
}

static int DirectGate_EnrollFromPrompt(const directgate_cfg_t *pCfg)
{
    XCHECK((pCfg != NULL), XSTDERR);
    directgate_cfg_t cfg = *pCfg;

    if (!xstrused(cfg.enroll.sApiUrl) && !DirectGate_PromptAPIUrl(&cfg))
    {
        xloge("Enrollment requires API URL: cfg(%s), dev(%s)", cfg.sCfgPath, cfg.sDeviceId);
        return XSTDERR;
    }

    if (!xstrused(cfg.sDeviceId) && !DirectGate_PromptDeviceId(&cfg))
    {
        xloge("Enrollment requires device id: cfg(%s), api(%s)", cfg.sCfgPath, cfg.enroll.sApiUrl);
        return XSTDERR;
    }

    char sPairingToken[XSTR_MID];
    sPairingToken[0] = XSTR_NUL;

    if (xstrused(cfg.sPairingToken))
    {
        xstrncpy(sPairingToken, sizeof(sPairingToken), cfg.sPairingToken);
        cfg.sPairingToken[0] = XSTR_NUL;
    }
    else if (XCLI_GetPass("Pairing token: ", sPairingToken, sizeof(sPairingToken)) <= 0)
    {
        xloge("Failed to read pairing token from CLI: cfg(%s), dev(%s), api(%s)",
            cfg.sCfgPath, cfg.sDeviceId, cfg.enroll.sApiUrl);

        return XSTDERR;
    }

    if (!DirectGate_AuthIsConfigured(&cfg.auth) || cfg.bSetSRP)
    {
        if (DirectGate_StoreAuthFromPrompt(&cfg) != XSTDOK)
        {
            xloge("Failed to store SRP auth credentials: cfg(%s), dev(%s), api(%s)",
                cfg.sCfgPath, cfg.sDeviceId, cfg.enroll.sApiUrl);

            OPENSSL_cleanse(sPairingToken, sizeof(sPairingToken));
            return XSTDERR;
        }
    }

    if (!DirectGate_EnsureagentIdentity(&cfg))
    {
        OPENSSL_cleanse(sPairingToken, sizeof(sPairingToken));
        return XSTDERR;
    }

    if (!DirectGate_Enroll_Pair(&cfg, sPairingToken))
    {
        xloge("Device enrollment failed: cfg(%s), dev(%s), api(%s)",
            cfg.sCfgPath, cfg.sDeviceId, cfg.enroll.sApiUrl);

        OPENSSL_cleanse(sPairingToken, sizeof(sPairingToken));
        return XSTDERR;
    }

    xlogn("Device enrolled and config saved: cfg(%s), dev(%s), relay(%s)",
        cfg.sCfgPath, cfg.sDeviceId, cfg.sRelayUrl);

    OPENSSL_cleanse(sPairingToken, sizeof(sPairingToken));
    DirectGate_ReportManagedKeys(&cfg);
    DirectGate_LogRestartHint();

    return XSTDOK;
}

static xbool_t DirectGate_GenerateagentIdentity(directgate_cfg_t *pCfg)
{
    XCHECK((pCfg != NULL), XFALSE);

    uint8_t seed[DIRECTGATE_KEYAUTH_ED25519_SEED_SIZE];
    uint8_t pub[DIRECTGATE_KEYAUTH_ED25519_PUB_SIZE];

    if (!DirectGate_KeyAuth_Ed25519Generate(pub, seed))
    {
        OPENSSL_cleanse(seed, sizeof(seed));
        xloge("Failed to generate agent identity keypair: cfg(%s)", pCfg->sCfgPath);
        return XFALSE;
    }

    if (!DirectGate_KeyAuth_Base64Encode(seed, sizeof(seed),
            pCfg->keyauth.sIdentitySeedB64, sizeof(pCfg->keyauth.sIdentitySeedB64)) ||
        !DirectGate_KeyAuth_Base64Encode(pub, sizeof(pub),
            pCfg->keyauth.sIdentityPubB64, sizeof(pCfg->keyauth.sIdentityPubB64)))
    {
        pCfg->keyauth.sIdentitySeedB64[0] = XSTR_NUL;
        pCfg->keyauth.sIdentityPubB64[0] = XSTR_NUL;
        OPENSSL_cleanse(seed, sizeof(seed));

        xloge("Failed to encode agent identity keypair: cfg(%s)", pCfg->sCfgPath);
        return XFALSE;
    }

    OPENSSL_cleanse(seed, sizeof(seed));
    return XTRUE;
}

static xbool_t DirectGate_EnsureagentIdentity(directgate_cfg_t *pCfg)
{
    XCHECK((pCfg != NULL), XFALSE);
    if (xstrused(pCfg->keyauth.sIdentitySeedB64) &&
        xstrused(pCfg->keyauth.sIdentityPubB64)) return XTRUE;

    return DirectGate_GenerateagentIdentity(pCfg);
}

static void DirectGate_LoadKeyAuthConfig(directgate_keyauth_cfg_t *pKeyAuth, xjson_obj_t *pRoot)
{
    XCHECK_VOID_NL((pKeyAuth != NULL));
    XCHECK_VOID_NL((pRoot != NULL));

    xjson_obj_t *pAuth = XJSON_GetObject(pRoot, "auth");
    xjson_obj_t *pKeyAuthObj = NULL;
    if (pAuth != NULL && pAuth->nType == XJSON_TYPE_OBJECT)
    {
        pKeyAuthObj = XJSON_GetObject(pAuth, "key");
        if (pKeyAuthObj != NULL && pKeyAuthObj->nType != XJSON_TYPE_OBJECT)
            pKeyAuthObj = NULL;
    }

    xjson_obj_t *pIdentity = NULL;
    xjson_obj_t *pAuthKeys = NULL;
    xjson_obj_t *pKeyDetails = NULL;
    if (pKeyAuthObj != NULL)
    {
        pIdentity = XJSON_GetObject(pKeyAuthObj, "agentIdentity");
        pAuthKeys = XJSON_GetObject(pKeyAuthObj, "authorizedKeys");
        pKeyDetails = XJSON_GetObject(pKeyAuthObj, "keyDetails");
        if (pKeyDetails != NULL && pKeyDetails->nType != XJSON_TYPE_OBJECT) pKeyDetails = NULL;
    }

    /* Backward compatibility for configs written before auth.key existed. */
    if (pIdentity == NULL) pIdentity = XJSON_GetObject(pRoot, "agentIdentity");
    if (pAuthKeys == NULL) pAuthKeys = XJSON_GetObject(pRoot, "authorizedKeys");

    /* Only this file and the operator's own -m put it here; a value that does not fit is dropped, not cut short. */
    const char *pManagedOrgId = pKeyAuthObj != NULL ?
        XJSON_GetString(XJSON_GetObject(pKeyAuthObj, "managedOrganizationId")) : NULL;

    if (xstrused(pManagedOrgId) && strlen(pManagedOrgId) < sizeof(pKeyAuth->sManagedOrgId))
        xstrncpy(pKeyAuth->sManagedOrgId, sizeof(pKeyAuth->sManagedOrgId), pManagedOrgId);

    if (pIdentity != NULL && pIdentity->nType == XJSON_TYPE_OBJECT)
    {
        const char *pSeed = XJSON_GetString(XJSON_GetObject(pIdentity, "seed"));
        if (xstrused(pSeed)) xstrncpy(pKeyAuth->sIdentitySeedB64,
            sizeof(pKeyAuth->sIdentitySeedB64), pSeed);

        const char *pPub = XJSON_GetString(XJSON_GetObject(pIdentity, "pub"));
        if (xstrused(pPub)) xstrncpy(pKeyAuth->sIdentityPubB64,
            sizeof(pKeyAuth->sIdentityPubB64), pPub);
    }

    if (pAuthKeys != NULL && pAuthKeys->nType == XJSON_TYPE_ARRAY)
    {
        pKeyAuth->nAuthorizedKeyCount = 0;
        size_t nEntries = XJSON_GetArrayLength(pAuthKeys);

        for (size_t i = 0; i < nEntries && pKeyAuth->nAuthorizedKeyCount < DIRECTGATE_MAX_AUTHORIZED_KEYS; i++)
        {
            /* A key on its own opens everything, as every key did before scopes; one with a scope is an object */
            xjson_obj_t *pEntry = XJSON_GetArrayItem(pAuthKeys, i);
            xbool_t bObject = (pEntry != NULL && pEntry->nType == XJSON_TYPE_OBJECT) ? XTRUE : XFALSE;
            const char *pKey = XJSON_GetString(bObject ? XJSON_GetObject(pEntry, "key") : pEntry);
            if (!xstrused(pKey) || strlen(pKey) >= sizeof(pKeyAuth->sAuthorizedKeys[0])) continue;

            uint8_t nScope = DIRECTGATE_KEY_SCOPE_FULL;
            xjson_obj_t *pScope = bObject ? XJSON_GetObject(pEntry, "scope") : NULL;

            /* A scope this agent cannot read - a newer one's, or a damaged one - leaves the key out, never in with
               more than it was given; so does an object without one, as only a scoped key is ever written as one.
               A version that limits a key some other way names its field otherwise than "key", so this one skips
               such an entry whole instead of taking it for a key without the limit. */
            if (bObject && (pScope == NULL || !DirectGate_KeyScope_FromJson(pScope, &nScope)))
            {
                xlogw("Skipping an authorized key whose scope is not understood: entry(%zu)", i);
                continue;
            }

            /* What people call the key and when it came, kept beside the list, where an older agent ignores it */
            xjson_obj_t *pDetails = pKeyDetails != NULL ? XJSON_GetObject(pKeyDetails, pKey) : NULL;
            const char *pLabel = pDetails != NULL ? XJSON_GetString(XJSON_GetObject(pDetails, "label")) : NULL;

            uint8_t nAt = pKeyAuth->nAuthorizedKeyCount;
            xstrncpy(pKeyAuth->sAuthorizedKeys[nAt], sizeof(pKeyAuth->sAuthorizedKeys[0]), pKey);
            pKeyAuth->nAuthorizedKeyScopes[nAt] = nScope;
            pKeyAuth->nAuthorizedKeyAdded[nAt] = pDetails != NULL ? XJSON_GetU64(XJSON_GetObject(pDetails, "added")) : 0;
            pKeyAuth->sAuthorizedKeyLabels[nAt][0] = XSTR_NUL;

            if (xstrused(pLabel) && DirectGate_KeyLabel_IsValid(pLabel))
                xstrncpy(pKeyAuth->sAuthorizedKeyLabels[nAt], sizeof(pKeyAuth->sAuthorizedKeyLabels[0]), pLabel);

            pKeyAuth->nAuthorizedKeyCount++;
        }
    }
}

static int DirectGate_RotateagentIdentity(const directgate_cfg_t *pCfg)
{
    XCHECK((pCfg != NULL), XSTDERR);

    if (!xstrused(pCfg->enroll.sApiUrl))
    {
        xloge("Agent key rotation requires API URL: cfg(%s), dev(%s)",
            pCfg->sCfgPath, pCfg->sDeviceId);
        return XSTDERR;
    }

    if (!xstrused(pCfg->sDeviceId))
    {
        xloge("Agent key rotation requires device id: cfg(%s), api(%s)",
            pCfg->sCfgPath, pCfg->enroll.sApiUrl);
        return XSTDERR;
    }

    if (!xstrused(pCfg->enroll.sRefreshToken))
    {
        xloge("Agent key rotation requires an active enrollment refresh token: cfg(%s), dev(%s)",
            pCfg->sCfgPath, pCfg->sDeviceId);
        return XSTDERR;
    }

    directgate_cfg_t cfg = *pCfg;
    char sPrevSeed[DIRECTGATE_KEYAUTH_PUB_B64_SIZE];
    char sPrevPub[DIRECTGATE_KEYAUTH_PUB_B64_SIZE];
    xstrncpy(sPrevSeed, sizeof(sPrevSeed), cfg.keyauth.sIdentitySeedB64);
    xstrncpy(sPrevPub, sizeof(sPrevPub), cfg.keyauth.sIdentityPubB64);

    cfg.keyauth.sIdentitySeedB64[0] = XSTR_NUL;
    cfg.keyauth.sIdentityPubB64[0] = XSTR_NUL;

    if (!DirectGate_GenerateagentIdentity(&cfg))
    {
        OPENSSL_cleanse(sPrevSeed, sizeof(sPrevSeed));
        xstrncpy(cfg.keyauth.sIdentitySeedB64, sizeof(cfg.keyauth.sIdentitySeedB64), sPrevSeed);
        xstrncpy(cfg.keyauth.sIdentityPubB64, sizeof(cfg.keyauth.sIdentityPubB64), sPrevPub);
        return XSTDERR;
    }

    if (!DirectGate_Enroll_RotateAgentKey(&cfg))
    {
        OPENSSL_cleanse(sPrevSeed, sizeof(sPrevSeed));
        xloge("Agent key rotation failed; keeping previous identity: cfg(%s), dev(%s), api(%s)",
            cfg.sCfgPath, cfg.sDeviceId, cfg.enroll.sApiUrl);
        return XSTDERR;
    }

    if (!DirectGate_SaveConfig(&cfg))
    {
        OPENSSL_cleanse(sPrevSeed, sizeof(sPrevSeed));
        xloge("Failed to persist rotated agent identity: cfg(%s), dev(%s)",
            cfg.sCfgPath, cfg.sDeviceId);
        return XSTDERR;
    }

    OPENSSL_cleanse(sPrevSeed, sizeof(sPrevSeed));

    xlogn("Agent identity rotated and persisted: cfg(%s), dev(%s), api(%s)",
        cfg.sCfgPath, cfg.sDeviceId, cfg.enroll.sApiUrl);

    return XSTDOK;
}

int DirectGate_FindAuthorizedKey(const directgate_cfg_t *pCfg, const char *pClientPubB64)
{
    XCHECK_NL((pCfg != NULL && xstrused(pClientPubB64)), XSTDERR);

    uint8_t raw[DIRECTGATE_KEYAUTH_ED25519_PUB_SIZE];
    size_t nRawLen = 0;

    if (!DirectGate_KeyAuth_Base64Decode(pClientPubB64, raw, sizeof(raw), &nRawLen) ||
        nRawLen != DIRECTGATE_KEYAUTH_ED25519_PUB_SIZE) return XSTDERR;

    const char *pKeys[DIRECTGATE_MAX_AUTHORIZED_KEYS];
    for (uint8_t i = 0; i < pCfg->keyauth.nAuthorizedKeyCount; i++) pKeys[i] = pCfg->keyauth.sAuthorizedKeys[i];

    return DirectGate_KeyAuth_FindClient(raw, pKeys, pCfg->keyauth.nAuthorizedKeyCount);
}

directgate_add_key_result_t DirectGate_PutAuthorizedKey(directgate_cfg_t *pCfg, const char *pClientPubB64, xbool_t bSetScope,
                                                        uint8_t nScope, const char *pLabel, uint64_t nAddedSec)
{
    XCHECK((pCfg != NULL && xstrused(pClientPubB64)), DIRECTGATE_ADD_KEY_INVALID);
    XCHECK_NL((strlen(pClientPubB64) < sizeof(pCfg->keyauth.sAuthorizedKeys[0])), DIRECTGATE_ADD_KEY_INVALID);
    XCHECK_NL((pLabel == NULL || DirectGate_KeyLabel_IsValid(pLabel)), DIRECTGATE_ADD_KEY_INVALID);

    uint8_t raw[DIRECTGATE_KEYAUTH_ED25519_PUB_SIZE];
    size_t nRawLen = 0;

    if (!DirectGate_KeyAuth_Base64Decode(pClientPubB64, raw, sizeof(raw), &nRawLen) ||
        nRawLen != DIRECTGATE_KEYAUTH_ED25519_PUB_SIZE)
    {
        return DIRECTGATE_ADD_KEY_INVALID;
    }

    directgate_keyauth_cfg_t *pKeyAuth = &pCfg->keyauth;
    int nAt = DirectGate_FindAuthorizedKey(pCfg, pClientPubB64);

    /* Already there: only what the request names changes - a scope never widens or narrows by being left out */
    if (nAt >= 0)
    {
        xbool_t bChanged = XFALSE;

        if (bSetScope && pKeyAuth->nAuthorizedKeyScopes[nAt] != nScope)
        {
            pKeyAuth->nAuthorizedKeyScopes[nAt] = nScope;
            bChanged = XTRUE;
        }

        /* An empty label clears it: compared as bytes, since xstrcmp holds no two empty strings equal */
        if (pLabel != NULL && strcmp(pKeyAuth->sAuthorizedKeyLabels[nAt], pLabel) != 0)
        {
            xstrncpy(pKeyAuth->sAuthorizedKeyLabels[nAt], sizeof(pKeyAuth->sAuthorizedKeyLabels[0]), pLabel);
            bChanged = XTRUE;
        }

        return bChanged ? DIRECTGATE_ADD_KEY_UPDATED : DIRECTGATE_ADD_KEY_ALREADY;
    }

    if (pKeyAuth->nAuthorizedKeyCount >= DIRECTGATE_MAX_AUTHORIZED_KEYS)
        return DIRECTGATE_ADD_KEY_FULL;

    uint8_t nNew = pKeyAuth->nAuthorizedKeyCount;
    xstrncpy(pKeyAuth->sAuthorizedKeys[nNew], sizeof(pKeyAuth->sAuthorizedKeys[0]), pClientPubB64);
    pKeyAuth->nAuthorizedKeyScopes[nNew] = bSetScope ? nScope : DIRECTGATE_KEY_SCOPE_FULL;
    pKeyAuth->nAuthorizedKeyAdded[nNew] = nAddedSec;
    pKeyAuth->sAuthorizedKeyLabels[nNew][0] = XSTR_NUL;
    if (pLabel != NULL) xstrncpy(pKeyAuth->sAuthorizedKeyLabels[nNew], sizeof(pKeyAuth->sAuthorizedKeyLabels[0]), pLabel);

    pKeyAuth->nAuthorizedKeyCount++;
    return DIRECTGATE_ADD_KEY_ADDED;
}

directgate_add_key_result_t DirectGate_AddAuthorizedKey(directgate_cfg_t *pCfg, const char *pClientPubB64)
{
    return DirectGate_PutAuthorizedKey(pCfg, pClientPubB64, XFALSE, DIRECTGATE_KEY_SCOPE_FULL, NULL, (uint64_t)time(NULL));
}

xbool_t DirectGate_RemoveAuthorizedKey(directgate_cfg_t *pCfg, const char *pClientPubB64)
{
    int nAt = DirectGate_FindAuthorizedKey(pCfg, pClientPubB64);
    XCHECK_NL((nAt >= 0), XFALSE);

    /* The entries after it move up one, so the list keeps its order and has no gap */
    directgate_keyauth_cfg_t *pKeyAuth = &pCfg->keyauth;
    for (uint8_t i = (uint8_t)nAt; i + 1 < pKeyAuth->nAuthorizedKeyCount; i++)
    {
        memcpy(pKeyAuth->sAuthorizedKeys[i], pKeyAuth->sAuthorizedKeys[i + 1], sizeof(pKeyAuth->sAuthorizedKeys[0]));
        memcpy(pKeyAuth->sAuthorizedKeyLabels[i], pKeyAuth->sAuthorizedKeyLabels[i + 1],
            sizeof(pKeyAuth->sAuthorizedKeyLabels[0]));
        pKeyAuth->nAuthorizedKeyScopes[i] = pKeyAuth->nAuthorizedKeyScopes[i + 1];
        pKeyAuth->nAuthorizedKeyAdded[i] = pKeyAuth->nAuthorizedKeyAdded[i + 1];
    }

    pKeyAuth->nAuthorizedKeyCount--;
    uint8_t nLast = pKeyAuth->nAuthorizedKeyCount;
    memset(pKeyAuth->sAuthorizedKeys[nLast], 0, sizeof(pKeyAuth->sAuthorizedKeys[0]));
    memset(pKeyAuth->sAuthorizedKeyLabels[nLast], 0, sizeof(pKeyAuth->sAuthorizedKeyLabels[0]));
    pKeyAuth->nAuthorizedKeyScopes[nLast] = DIRECTGATE_KEY_SCOPE_FULL;
    pKeyAuth->nAuthorizedKeyAdded[nLast] = 0;
    return XTRUE;
}

static xbool_t DirectGate_AppendAuthorizedKey(directgate_cfg_t *pCfg, const char *pClientPubB64)
{
    directgate_add_key_result_t eResult = DirectGate_AddAuthorizedKey(pCfg, pClientPubB64);
    if (eResult == DIRECTGATE_ADD_KEY_FULL)
    {
        xloge("authorizedKeys is full: cfg(%s), max(%d)",
            pCfg->sCfgPath, DIRECTGATE_MAX_AUTHORIZED_KEYS);
        return XFALSE;
    }

    if (eResult == DIRECTGATE_ADD_KEY_INVALID) return XFALSE;
    return XTRUE;
}

static int DirectGate_GenKeyFile(const directgate_cfg_t *pCfg)
{
    XCHECK((pCfg != NULL), XSTDERR);
    XCHECK((xstrused(pCfg->sGenKeyPath)),
        xthrowr(XSTDERR, "Client key generation requires output path"));

    if (XPath_Exists(pCfg->sGenKeyPath))
    {
        xloge("Client key file already exists: path(%s). "
            "Use -a <path> to authorize this agent against an existing key.",
            pCfg->sGenKeyPath);
        return XSTDERR;
    }

    directgate_cfg_t cfg = *pCfg;
    if (!DirectGate_EnsureagentIdentity(&cfg)) return XSTDERR;

    directgate_client_key_t key;
    if (!DirectGate_KeyAuth_KeyGenerate(&key))
    {
        xloge("Failed to generate client keypair: cfg(%s)", cfg.sCfgPath);
        return XSTDERR;
    }

    char sClientPubB64[DIRECTGATE_KEYAUTH_PUB_B64_SIZE];
    if (!DirectGate_KeyAuth_Base64Encode(key.clientPub, sizeof(key.clientPub), sClientPubB64, sizeof(sClientPubB64)))
    {
        DirectGate_KeyAuth_KeyCleanse(&key);
        xloge("Failed to encode client public key: cfg(%s)", cfg.sCfgPath);
        return XSTDERR;
    }

    if (!DirectGate_AppendAuthorizedKey(&cfg, sClientPubB64))
    {
        DirectGate_KeyAuth_KeyCleanse(&key);
        return XSTDERR;
    }

    if (!DirectGate_SaveConfig(&cfg))
    {
        DirectGate_KeyAuth_KeyCleanse(&key);
        xloge("Failed to persist updated agent config: cfg(%s)", cfg.sCfgPath);
        return XSTDERR;
    }

    xbool_t bWrote = DirectGate_KeyAuth_KeySave(&key, cfg.sGenKeyPath);
    DirectGate_KeyAuth_KeyCleanse(&key);
    if (!bWrote) return XSTDERR;

    xlogn("Client key file written: path(%s), dev(%s), cfg(%s)",
        cfg.sGenKeyPath, cfg.sDeviceId, cfg.sCfgPath);

    return XSTDOK;
}

static int DirectGate_EnrollKeyFile(const directgate_cfg_t *pCfg)
{
    XCHECK((pCfg != NULL), XSTDERR);
    XCHECK((xstrused(pCfg->sEnrollKeyPath)),
        xthrowr(XSTDERR, "Key enrollment requires existing key file path"));

    if (!XPath_Exists(pCfg->sEnrollKeyPath))
    {
        xloge("Client key file not found: path(%s). "
            "Use -g <path> to generate a new key first.",
            pCfg->sEnrollKeyPath);

        return XSTDERR;
    }

    directgate_cfg_t cfg = *pCfg;
    if (!DirectGate_EnsureagentIdentity(&cfg)) return XSTDERR;

    directgate_client_key_t key;
    if (!DirectGate_KeyAuth_KeyLoad(&key, cfg.sEnrollKeyPath)) return XSTDERR;

    char sClientPubB64[DIRECTGATE_KEYAUTH_PUB_B64_SIZE];
    xbool_t bEncoded = DirectGate_KeyAuth_Base64Encode(key.clientPub,
        sizeof(key.clientPub), sClientPubB64, sizeof(sClientPubB64));

    DirectGate_KeyAuth_KeyCleanse(&key);

    if (!bEncoded)
    {
        xloge("Failed to encode client public key: path(%s)", cfg.sEnrollKeyPath);
        return XSTDERR;
    }

    if (!DirectGate_AppendAuthorizedKey(&cfg, sClientPubB64)) return XSTDERR;

    if (!DirectGate_SaveConfig(&cfg))
    {
        xloge("Failed to persist updated agent config: cfg(%s)", cfg.sCfgPath);
        return XSTDERR;
    }

    xlogn("Agent authorized against existing key file: key(%s), dev(%s), cfg(%s)",
        cfg.sEnrollKeyPath, cfg.sDeviceId, cfg.sCfgPath);

    return XSTDOK;
}

void DirectGate_InitConfig(directgate_cfg_t *pCfg)
{
    XCHECK_VOID_NL((pCfg != NULL));
    memset(pCfg, 0, sizeof(*pCfg));

    DirectGate_AuthInit(&pCfg->auth);
    DirectGate_LogInit(&pCfg->log, "directgate-agent", (uint16_t)XLOG_DEFAULT);

    pCfg->desktop.bElevatedInput = XTRUE;
    pCfg->desktop.bLockScreen = XTRUE;
    pCfg->desktop.bPreLogon = XTRUE;
    DirectGate_FwdPolicy_Init(&pCfg->forward);

    pCfg->nKAInterval = DIRECTGATE_KA_INTERVAL_SEC;
    pCfg->bRotateAgentKey = XFALSE;
    pCfg->bWebRTCVerbose = XFALSE;
    pCfg->nVerbose = XSTDNON;
    pCfg->bAllowTCP = XFALSE;
    pCfg->bSetSRP = XFALSE;
    pCfg->bEnroll = XFALSE;
    pCfg->bHelp = XFALSE;
    pCfg->bInit = XFALSE;

    xstrncpy(pCfg->enroll.sApiUrl, sizeof(pCfg->enroll.sApiUrl), DIRECTGATE_API_URL);
    pCfg->enroll.nRefreshSkewSec = DIRECTGATE_JWT_REFRESH_SKEW_SEC;
    pCfg->enroll.bEnrolled = XFALSE;

#ifdef _WIN32
    DirectGate_GetUserName(pCfg->sShellUser, sizeof(pCfg->sShellUser));
    DirectGate_GetHomeDir(pCfg->sShellHome, sizeof(pCfg->sShellHome));
#else
    struct passwd *pUser = getpwuid(getuid());
    if (pUser != NULL)
    {
        if (xstrused(pUser->pw_name))
            xstrncpy(pCfg->sShellUser, sizeof(pCfg->sShellUser), pUser->pw_name);

        if (xstrused(pUser->pw_dir))
            xstrncpy(pCfg->sShellHome, sizeof(pCfg->sShellHome), pUser->pw_dir);
    }

    if (!xstrused(pCfg->sShellHome))
    {
        const char *pHomeDir = getenv("HOME");
        if (xstrused(pHomeDir))
            xstrncpy(pCfg->sShellHome, sizeof(pCfg->sShellHome), pHomeDir);
    }
#endif

    DirectGate_SetDefaultConfigPath(pCfg);
}

static void DirectGate_AddForwardRule(directgate_cfg_t *pCfg, xjson_obj_t *pItem)
{
    const char *pText = (pItem != NULL && pItem->nType == XJSON_TYPE_STRING) ? XJSON_GetString(pItem) : NULL;
    if (pText == NULL)
    {
        xlogw("Ignoring a forward.allow entry that is not a string: cfg(%s)", pCfg->sCfgPath);
        return;
    }

    char sError[XSTR_TINY] = { 0 };
    XSTATUS nStatus = DirectGate_FwdPolicy_AddText(&pCfg->forward, pText, sError, sizeof(sError));

    if (nStatus == XSTDNON)
    {
        xlogw("Ignoring a forward.allow entry past the first %u: cfg(%s), entry(%.64s)",
            DIRECTGATE_FWD_RULES_MAX, pCfg->sCfgPath, pText);
    }
    else if (nStatus != XSTDOK)
    {
        xlogw("Ignoring a forward.allow entry, it allows nothing: cfg(%s), entry(%.64s), reason(%s)",
            pCfg->sCfgPath, pText, sError);
    }
}

/* An "allow" given replaces the default list - an empty one allows nothing. A single string is taken as a list of
   one: the operator who wrote it meant that entry, not the default. */
static void DirectGate_LoadForwardConfig(directgate_cfg_t *pCfg, xjson_obj_t *pForward)
{
    pCfg->forward.bConfigured = XTRUE;

    xjson_obj_t *pEnabled = XJSON_GetObject(pForward, "enabled");
    if (pEnabled != NULL) pCfg->forward.bEnabled = XJSON_GetBool(pEnabled);

    xjson_obj_t *pAllow = XJSON_GetObject(pForward, "allow");
    if (pAllow == NULL) return;

    DirectGate_FwdPolicy_ClearRules(&pCfg->forward);

    if (pAllow->nType != XJSON_TYPE_ARRAY)
    {
        DirectGate_AddForwardRule(pCfg, pAllow);
        return;
    }

    size_t nCount = XJSON_GetArrayLength(pAllow);
    for (size_t i = 0; i < nCount; i++) DirectGate_AddForwardRule(pCfg, XJSON_GetArrayItem(pAllow, i));
}

xbool_t DirectGate_LoadConfig(directgate_cfg_t *pCfg, const char *pPath)
{
    XCHECK((pCfg != NULL), XFALSE);
    XCHECK((xstrused(pCfg->sCfgPath)), XFALSE);

    xbyte_buffer_t buffer;
    if (XPath_LoadBuffer(pPath, &buffer) <= 0)
    {
        xloge("Failed to load agent config: path(%s), errno(%d)", pPath, errno);
        return XFALSE;
    }

    xjson_t json;
    if (!XJSON_Parse(&json, NULL, (const char*)buffer.pData, buffer.nUsed))
    {
        char sError[256];
        XJSON_GetErrorStr(&json, sError, sizeof(sError));
        xloge("Failed to parse agent config: path(%s), error(%s)", pPath, sError);

        XByteBuffer_Clear(&buffer);
        XJSON_Destroy(&json);
        return XFALSE;
    }

    xjson_obj_t *pRoot = json.pRootObj;
    const char *pRelayUrl = XJSON_GetString(XJSON_GetObject(pRoot, "relayUrl"));
    if (xstrused(pRelayUrl)) xstrncpy(pCfg->sRelayUrl, sizeof(pCfg->sRelayUrl), pRelayUrl);

    const char *pRoutingKey = XJSON_GetString(XJSON_GetObject(pRoot, "routingKey"));
    if (xstrused(pRoutingKey)) xstrncpy(pCfg->sRoutingKey, sizeof(pCfg->sRoutingKey), pRoutingKey);

    const char *pUrl = XJSON_GetString(XJSON_GetObject(pRoot, "signalingUrl"));
    if (!xstrused(pCfg->sRelayUrl) && xstrused(pUrl))
        xstrncpy(pCfg->sRelayUrl, sizeof(pCfg->sRelayUrl), pUrl);

    const char *pDeviceId = XJSON_GetString(XJSON_GetObject(pRoot, "deviceId"));
    if (xstrused(pDeviceId)) xstrncpy(pCfg->sDeviceId, sizeof(pCfg->sDeviceId), pDeviceId);

    uint16_t nKAInterval = XJSON_GetU16(XJSON_GetObject(pRoot, "kaInterval"));
    if (nKAInterval > 0) pCfg->nKAInterval = nKAInterval;

    xbool_t bAllowTCP = XJSON_GetBool(XJSON_GetObject(pRoot, "allowTCP"));
    if (bAllowTCP) pCfg->bAllowTCP = bAllowTCP;

    DirectGate_AuthLoad(&pCfg->auth, pRoot);
    DirectGate_LogLoad(&pCfg->log, pRoot);
    DirectGate_WebRTC_LoadIceServers(pCfg->sIceServers, &pCfg->nIceSrvCount, pRoot);
    DirectGate_LoadKeyAuthConfig(&pCfg->keyauth, pRoot);

    xjson_obj_t *pShell = XJSON_GetObject(pRoot, "shell");
    if (pShell != NULL && pShell->nType == XJSON_TYPE_OBJECT)
    {
        const char *pUser = XJSON_GetString(XJSON_GetObject(pShell, "user"));
        if (xstrused(pUser)) xstrncpy(pCfg->sShellUser, sizeof(pCfg->sShellUser), pUser);

        const char *pHome = XJSON_GetString(XJSON_GetObject(pShell, "home"));
        if (xstrused(pHome)) xstrncpy(pCfg->sShellHome, sizeof(pCfg->sShellHome), pHome);
    }

    xjson_obj_t *pDesktop = XJSON_GetObject(pRoot, "desktop");
    if (pDesktop != NULL && pDesktop->nType == XJSON_TYPE_OBJECT)
    {
        xjson_obj_t *pElevated = XJSON_GetObject(pDesktop, "elevatedInput");
        if (pElevated != NULL) pCfg->desktop.bElevatedInput = XJSON_GetBool(pElevated);

        xjson_obj_t *pLockScreen = XJSON_GetObject(pDesktop, "lockScreen");
        if (pLockScreen != NULL) pCfg->desktop.bLockScreen = XJSON_GetBool(pLockScreen);

        xjson_obj_t *pPreLogon = XJSON_GetObject(pDesktop, "preLogon");
        if (pPreLogon != NULL) pCfg->desktop.bPreLogon = XJSON_GetBool(pPreLogon);
    }

    xjson_obj_t *pForward = XJSON_GetObject(pRoot, "forward");
    if (pForward != NULL && pForward->nType == XJSON_TYPE_OBJECT) DirectGate_LoadForwardConfig(pCfg, pForward);

    xjson_obj_t *pEnroll = XJSON_GetObject(pRoot, "enrollment");
    if (pEnroll != NULL && pEnroll->nType == XJSON_TYPE_OBJECT)
    {
        const char *pApiUrl = XJSON_GetString(XJSON_GetObject(pEnroll, "apiUrl"));
        if (xstrused(pApiUrl)) xstrncpy(pCfg->enroll.sApiUrl, sizeof(pCfg->enroll.sApiUrl), pApiUrl);

        const char *pOrganizationId = XJSON_GetString(XJSON_GetObject(pEnroll, "organizationId"));
        if (xstrused(pOrganizationId)) xstrncpy(pCfg->enroll.sOrganizationId, sizeof(pCfg->enroll.sOrganizationId), pOrganizationId);

        const char *pAccToken = XJSON_GetString(XJSON_GetObject(pEnroll, "accessToken"));
        if (xstrused(pAccToken)) xstrncpy(pCfg->enroll.sAccessToken, sizeof(pCfg->enroll.sAccessToken), pAccToken);

        const char *pRefToken = XJSON_GetString(XJSON_GetObject(pEnroll, "refreshToken"));
        if (xstrused(pRefToken)) xstrncpy(pCfg->enroll.sRefreshToken, sizeof(pCfg->enroll.sRefreshToken), pRefToken);

        const char *pAccExp = XJSON_GetString(XJSON_GetObject(pEnroll, "accessTokenExp"));
        if (xstrused(pAccExp)) pCfg->enroll.nAccessTokenExp = (uint64_t)strtoull(pAccExp, NULL, 10);

        const char *pRefExp = XJSON_GetString(XJSON_GetObject(pEnroll, "refreshTokenExp"));
        if (xstrused(pRefExp)) pCfg->enroll.nRefreshTokenExp = (uint64_t)strtoull(pRefExp, NULL, 10);

        const char *pExpAt = XJSON_GetString(XJSON_GetObject(pEnroll, "enrollmentExpiresAt"));
        if (xstrused(pExpAt)) xstrncpy(pCfg->enroll.sEnrollExpiresAt, sizeof(pCfg->enroll.sEnrollExpiresAt), pExpAt);

        uint16_t nSkew = XJSON_GetU16(XJSON_GetObject(pEnroll, "refreshSkewSec"));
        if (nSkew > 0) pCfg->enroll.nRefreshSkewSec = nSkew;

        xjson_obj_t *pEnrolled = XJSON_GetObject(pEnroll, "enrolled");
        if (pEnrolled != NULL) pCfg->enroll.bEnrolled = XJSON_GetBool(pEnrolled);
    }

    XByteBuffer_Clear(&buffer);
    XJSON_Destroy(&json);
    return XTRUE;
}

/* One entry of authorizedKeys. A full key is the bare key, as every agent reads it, so one rolled back to keeps using
   it; a scoped one is an object, which those agents skip rather than read as a key that opens everything. */
static xjson_obj_t* DirectGate_NewAuthorizedKeyEntry(const directgate_keyauth_cfg_t *pKeyAuth, uint8_t nAt, xpool_t *pPool)
{
    const char *pKey = pKeyAuth->sAuthorizedKeys[nAt];
    uint8_t nScope = pKeyAuth->nAuthorizedKeyScopes[nAt];
    if (nScope == DIRECTGATE_KEY_SCOPE_FULL) return XJSON_NewString(pPool, NULL, pKey);

    xjson_obj_t *pEntry = XJSON_NewObject(pPool, NULL, XFALSE);
    XCHECK_NL((pEntry != NULL), NULL);

    if (XJSON_AddString(pEntry, "key", pKey) == XJSON_ERR_NONE && DirectGate_KeyScope_AddJson(pEntry, "scope", nScope))
        return pEntry;

    XJSON_FreeObject(pEntry);
    return NULL;
}

/* keyDetails: a key's label and the time it came, by the key, for those that have either. XFALSE when one could
   not be written for want of memory. */
static xbool_t DirectGate_AddKeyDetails(xjson_obj_t *pKeyAuth, const directgate_keyauth_cfg_t *pCfg)
{
    xjson_obj_t *pDetails = NULL;

    for (uint8_t i = 0; i < pCfg->nAuthorizedKeyCount; i++)
    {
        const char *pLabel = pCfg->sAuthorizedKeyLabels[i];
        uint64_t nAdded = pCfg->nAuthorizedKeyAdded[i];
        if (!xstrused(pCfg->sAuthorizedKeys[i]) || (!xstrused(pLabel) && !nAdded)) continue;

        if (pDetails == NULL) pDetails = XJSON_GetOrCreateObject(pKeyAuth, "keyDetails", 1);
        xjson_obj_t *pEntry = pDetails != NULL ? XJSON_NewObject(pDetails->pPool, pCfg->sAuthorizedKeys[i], XFALSE) : NULL;
        if (pEntry == NULL) return XFALSE;

        xbool_t bOk = (!xstrused(pLabel) || XJSON_AddString(pEntry, "label", pLabel) == XJSON_ERR_NONE) &&
            (!nAdded || XJSON_AddU64(pEntry, "added", nAdded) == XJSON_ERR_NONE) &&
            XJSON_AddObject(pDetails, pEntry) == XJSON_ERR_NONE;

        if (!bOk)
        {
            XJSON_FreeObject(pEntry);
            return XFALSE;
        }
    }

    return XTRUE;
}

/* The configuration as the text of its file, for the caller to cleanse and free */
static char* DirectGate_DumpConfig(const directgate_cfg_t *pCfg, size_t *pLength)
{
    xjson_obj_t *pRoot = XJSON_NewObject(NULL, NULL, XFALSE);
    XCHECK((pRoot != NULL), xthrowp(NULL, "Failed to create JSON object for config"));

    /* A field lost for want of memory makes the dump below fail and leaves the file as it
       was, rather than saving a config without the relay, the tokens or the identity it had */
    XJSON_SetStrict(pRoot, XTRUE);

    /* The same for a key, whose entry is built before it is added: a list saved without one locks its holder out */
    xbool_t bKeysOk = XTRUE;

    if (xstrused(pCfg->sRelayUrl)) XJSON_AddString(pRoot, "relayUrl", pCfg->sRelayUrl);
    if (xstrused(pCfg->sRoutingKey)) XJSON_AddString(pRoot, "routingKey", pCfg->sRoutingKey);
    if (xstrused(pCfg->sDeviceId)) XJSON_AddString(pRoot, "deviceId", pCfg->sDeviceId);
    if (pCfg->nKAInterval) XJSON_AddU16(pRoot, "kaInterval", pCfg->nKAInterval);
    if (pCfg->bAllowTCP) XJSON_AddBool(pRoot, "allowTCP", pCfg->bAllowTCP);

    if (pCfg->nIceSrvCount > 0)
    {
        xjson_obj_t *pIce = XJSON_GetOrCreateArray(pRoot, "iceServers", 1);
        if (pIce != NULL)
        {
            for (uint8_t i = 0; i < pCfg->nIceSrvCount; i++)
            {
                xjson_obj_t *pItem = XJSON_NewString(pIce->pPool, NULL, pCfg->sIceServers[i]);
                if (pItem != NULL) XJSON_AddObject(pIce, pItem);
            }
        }
    }

    xbool_t bHasSrpAuth = xstrused(pCfg->auth.sSaltHex) ||
        xstrused(pCfg->auth.sVerifierHex);
    xbool_t bHasKeyAuth = xstrused(pCfg->keyauth.sIdentitySeedB64) ||
        xstrused(pCfg->keyauth.sIdentityPubB64) ||
        xstrused(pCfg->keyauth.sManagedOrgId) ||
        pCfg->keyauth.nAuthorizedKeyCount > 0;

    if (bHasSrpAuth || bHasKeyAuth)
    {
        xjson_obj_t *pAuth = XJSON_GetOrCreateObject(pRoot, "auth", 1);
        if (pAuth != NULL && bHasSrpAuth)
        {
            xjson_obj_t *pSrp = XJSON_GetOrCreateObject(pAuth, "srp", 1);
            if (pSrp != NULL)
            {
                if (xstrused(pCfg->auth.sVerifierHex))
                    XJSON_AddString(pSrp, "verifier", pCfg->auth.sVerifierHex);
                if (xstrused(pCfg->auth.sSaltHex))
                    XJSON_AddString(pSrp, "salt", pCfg->auth.sSaltHex);
                if (pCfg->auth.nSuite != XSTDNON)
                    XJSON_AddU32(pSrp, "suite", pCfg->auth.nSuite);
            }
        }

        if (pAuth != NULL && bHasKeyAuth)
        {
            xjson_obj_t *pKeyAuth = XJSON_GetOrCreateObject(pAuth, "key", 1);
            if (pKeyAuth != NULL)
            {
                if (xstrused(pCfg->keyauth.sIdentitySeedB64) ||
                    xstrused(pCfg->keyauth.sIdentityPubB64))
                {
                    xjson_obj_t *pIdentity = XJSON_GetOrCreateObject(pKeyAuth, "agentIdentity", 1);
                    if (pIdentity != NULL)
                    {
                        if (xstrused(pCfg->keyauth.sIdentitySeedB64))
                            XJSON_AddString(pIdentity, "seed", pCfg->keyauth.sIdentitySeedB64);
                        if (xstrused(pCfg->keyauth.sIdentityPubB64))
                            XJSON_AddString(pIdentity, "pub", pCfg->keyauth.sIdentityPubB64);
                    }
                }

                if (xstrused(pCfg->keyauth.sManagedOrgId))
                    XJSON_AddString(pKeyAuth, "managedOrganizationId", pCfg->keyauth.sManagedOrgId);

                if (pCfg->keyauth.nAuthorizedKeyCount > 0)
                {
                    xjson_obj_t *pKeys = XJSON_GetOrCreateArray(pKeyAuth, "authorizedKeys", 1);
                    if (pKeys != NULL)
                    {
                        for (uint8_t i = 0; i < pCfg->keyauth.nAuthorizedKeyCount; i++)
                        {
                            const char *pKey = pCfg->keyauth.sAuthorizedKeys[i];
                            if (!xstrused(pKey)) continue;

                            xjson_obj_t *pItem = DirectGate_NewAuthorizedKeyEntry(&pCfg->keyauth, i, pKeys->pPool);
                            if (pItem != NULL && XJSON_AddObject(pKeys, pItem) == XJSON_ERR_NONE) continue;

                            XJSON_FreeObject(pItem);
                            bKeysOk = XFALSE;
                        }
                    }

                    if (bKeysOk) bKeysOk = DirectGate_AddKeyDetails(pKeyAuth, &pCfg->keyauth);
                }
            }
        }
    }

    if (xstrused(pCfg->sShellUser) || xstrused(pCfg->sShellHome))
    {
        xjson_obj_t *pShell = XJSON_GetOrCreateObject(pRoot, "shell", 1);
        if (pShell != NULL)
        {
            if (xstrused(pCfg->sShellUser)) XJSON_AddString(pShell, "user", pCfg->sShellUser);
            if (xstrused(pCfg->sShellHome)) XJSON_AddString(pShell, "home", pCfg->sShellHome);
        }
    }

    xjson_obj_t *pDesktop = XJSON_GetOrCreateObject(pRoot, "desktop", 1);
    if (pDesktop != NULL)
    {
        XJSON_AddBool(pDesktop, "elevatedInput", pCfg->desktop.bElevatedInput);
        XJSON_AddBool(pDesktop, "lockScreen", pCfg->desktop.bLockScreen);
        XJSON_AddBool(pDesktop, "preLogon", pCfg->desktop.bPreLogon);
    }

    /* The operator's own, written back as it was read: never the defaults, which a later version may change */
    xjson_obj_t *pForward = pCfg->forward.bConfigured ? XJSON_GetOrCreateObject(pRoot, "forward", 1) : NULL;
    if (pForward != NULL)
    {
        XJSON_AddBool(pForward, "enabled", pCfg->forward.bEnabled);
        xjson_obj_t *pAllow = pCfg->forward.bTextSet ? XJSON_GetOrCreateArray(pForward, "allow", 1) : NULL;

        for (uint32_t i = 0; pAllow != NULL && i < pCfg->forward.nTextCount; i++)
        {
            xjson_obj_t *pItem = XJSON_NewString(pAllow->pPool, NULL, pCfg->forward.sText[i]);
            if (pItem != NULL) XJSON_AddObject(pAllow, pItem);
        }
    }

    if (xstrused(pCfg->enroll.sApiUrl) ||
        xstrused(pCfg->enroll.sOrganizationId) ||
        xstrused(pCfg->enroll.sAccessToken) ||
        xstrused(pCfg->enroll.sRefreshToken) ||
        xstrused(pCfg->enroll.sEnrollExpiresAt) ||
        pCfg->enroll.nAccessTokenExp > 0 ||
        pCfg->enroll.nRefreshTokenExp > 0 ||
        pCfg->enroll.nRefreshSkewSec > 0 ||
        pCfg->enroll.bEnrolled)
    {
        xjson_obj_t *pEnroll = XJSON_GetOrCreateObject(pRoot, "enrollment", 1);
        if (pEnroll != NULL)
        {
            if (xstrused(pCfg->enroll.sApiUrl))
                XJSON_AddString(pEnroll, "apiUrl", pCfg->enroll.sApiUrl);

            if (xstrused(pCfg->enroll.sOrganizationId))
                XJSON_AddString(pEnroll, "organizationId", pCfg->enroll.sOrganizationId);

            if (xstrused(pCfg->enroll.sAccessToken))
                XJSON_AddString(pEnroll, "accessToken", pCfg->enroll.sAccessToken);

            if (xstrused(pCfg->enroll.sRefreshToken))
                XJSON_AddString(pEnroll, "refreshToken", pCfg->enroll.sRefreshToken);

            if (xstrused(pCfg->enroll.sEnrollExpiresAt))
                XJSON_AddString(pEnroll, "enrollmentExpiresAt", pCfg->enroll.sEnrollExpiresAt);

            if (pCfg->enroll.nAccessTokenExp > 0)
            {
                char sExp[32];
                snprintf(sExp, sizeof(sExp), "%" PRIu64, pCfg->enroll.nAccessTokenExp);
                XJSON_AddString(pEnroll, "accessTokenExp", sExp);
            }

            if (pCfg->enroll.nRefreshTokenExp > 0)
            {
                char sExp[32];
                snprintf(sExp, sizeof(sExp), "%" PRIu64, pCfg->enroll.nRefreshTokenExp);
                XJSON_AddString(pEnroll, "refreshTokenExp", sExp);
            }

            XJSON_AddU16(pEnroll, "refreshSkewSec", pCfg->enroll.nRefreshSkewSec);
            XJSON_AddBool(pEnroll, "enrolled", pCfg->enroll.bEnrolled);
        }
    }

    DirectGate_LogSave(&pCfg->log, pRoot);
    size_t nLength = 0;
    char *pDump;

    pDump = bKeysOk ? XJSON_DumpObj(pRoot, 2, &nLength) : NULL;
    XJSON_FreeObject(pRoot);

    XCHECK((pDump != NULL), xthrowp(NULL, "Failed to serialize config to JSON"));
    *pLength = nLength;
    return pDump;
}

static xbool_t DirectGate_WriteConfig(const char *pPath, const char *pDump, size_t nLength)
{
    if (!DirectGate_EnsurePrivateFileParent(pPath))
    {
        xloge("Failed to create private agent config directory: cfg(%s), errno(%d)", pPath, errno);
        return XFALSE;
    }

    return DirectGate_WritePrivateFile(pPath, (const uint8_t*)pDump, nLength);
}

/* The text holds the tokens and the identity seed. What went wrong writing it is still in errno afterwards. */
static void DirectGate_FreeConfigDump(char *pDump, size_t nLength)
{
    int nSavedErrno = errno;
    OPENSSL_cleanse(pDump, nLength);
    free(pDump);
    errno = nSavedErrno;
}

xbool_t DirectGate_SaveConfig(const directgate_cfg_t *pCfg)
{
    XCHECK((pCfg != NULL), XFALSE);
    XCHECK((xstrused(pCfg->sCfgPath)), XFALSE);

    size_t nLength = 0;
    char *pDump = DirectGate_DumpConfig(pCfg, &nLength);
    XCHECK_NL((pDump != NULL), XFALSE);

    xbool_t bOk = DirectGate_WriteConfig(pCfg->sCfgPath, pDump, nLength);
    DirectGate_FreeConfigDump(pDump, nLength);
    return bOk;
}

/* Everything but nDone belongs to the thread from its start until it is joined */
struct directgate_save_job_ {
    xthread_t thread;
    xatomic_t nDone;
    char sPath[XPATH_MAX];
    char *pDump;
    size_t nLength;
    xbool_t bSaved;
    int nErrno;
};

static void* DirectGate_SaveConfigWorker(void *pArg)
{
    directgate_save_job_t *pJob = (directgate_save_job_t*)pArg;
    errno = 0;
    pJob->bSaved = DirectGate_WriteConfig(pJob->sPath, pJob->pDump, pJob->nLength);
    pJob->nErrno = errno;
    XSYNC_ATOMIC_SET(&pJob->nDone, XTRUE);
    return NULL;
}

directgate_save_job_t* DirectGate_StartSaveConfig(const directgate_cfg_t *pCfg)
{
    XCHECK((pCfg != NULL), NULL);
    XCHECK((xstrused(pCfg->sCfgPath)), NULL);

    directgate_save_job_t *pJob = (directgate_save_job_t*)calloc(1, sizeof(directgate_save_job_t));
    XCHECK_NL((pJob != NULL), NULL);
    xstrncpy(pJob->sPath, sizeof(pJob->sPath), pCfg->sCfgPath);

    pJob->pDump = DirectGate_DumpConfig(pCfg, &pJob->nLength);
    if (pJob->pDump == NULL)
    {
        free(pJob);
        return NULL;
    }

    if (XThread_Create(&pJob->thread, DirectGate_SaveConfigWorker, pJob, XFALSE) != XSTDOK)
    {
        xlogw("Failed to start the config save worker: cfg(%s), errno(%d)", pJob->sPath, errno);
        DirectGate_FreeConfigDump(pJob->pDump, pJob->nLength);
        free(pJob);
        return NULL;
    }

    return pJob;
}

xbool_t DirectGate_SaveConfigDone(directgate_save_job_t *pJob)
{
    XCHECK((pJob != NULL), XTRUE);
    return XSYNC_ATOMIC_GET(&pJob->nDone) ? XTRUE : XFALSE;
}

xbool_t DirectGate_FinishSaveConfig(directgate_save_job_t *pJob)
{
    XCHECK((pJob != NULL), XFALSE);
    XThread_Join(&pJob->thread);

    xbool_t bSaved = pJob->bSaved;
    int nErrno = pJob->nErrno;

    DirectGate_FreeConfigDump(pJob->pDump, pJob->nLength);
    free(pJob);

    errno = nErrno;
    return bSaved;
}

static xbool_t DirectGate_FindConfigArg(int argc, char *argv[], directgate_cfg_t *pCfg, xbool_t *pExplicit)
{
    XCHECK((pCfg != NULL), XFALSE);
    XCHECK((pExplicit != NULL), XFALSE);
    *pExplicit = XFALSE;

    char *pSavedOptarg = optarg;
    int nSavedOptind = optind;
    int nSavedOpterr = opterr;
    int nSavedOptopt = optopt;
    int nChar = XSTDNON;

    optind = 1;
    opterr = 0;
    while ((nChar = getopt(argc, argv, ":" DIRECTGATE_HOST_OPTSTRING)) != -1)
    {
        if (nChar == 'c')
        {
            xstrncpy(pCfg->sCfgPath, sizeof(pCfg->sCfgPath), optarg);
            *pExplicit = XTRUE;
            break;
        }

        if (nChar == ':' && optopt == 'c')
        {
            optind = nSavedOptind;
            opterr = nSavedOpterr;
            optarg = pSavedOptarg;
            optopt = nSavedOptopt;
            return XFALSE;
        }
    }

    optind = nSavedOptind;
    opterr = nSavedOpterr;
    optarg = pSavedOptarg;
    optopt = nSavedOptopt;
    return XTRUE;
}

static xbool_t DirectGate_ArgsAllowMissingConfig(int argc, char *argv[])
{
    for (int i = 1; i < argc; i++)
    {
        const char *pArg = argv[i];
        if (!xstrused(pArg)) continue;
        if (xstrcmp(pArg, "--")) break;
        if (pArg[0] != '-' || pArg[1] == XSTR_NUL) continue;
        if (pArg[1] == '-') continue;

        for (size_t j = 1; pArg[j] != XSTR_NUL; j++)
        {
            char ch = pArg[j];
            if (ch == 'e' || ch == 'i') return XTRUE;

            /* The options that take a value, exactly as the option string has them:
               the rest of this word, or the next one, is that value and not options. */
            if (ch == 'a' || ch == 'c' || ch == 'd' || ch == 'g' ||
                ch == 'l' || ch == 'm' || ch == 't' || ch == 'u' || ch == 'v')
            {
                if (pArg[j + 1] == XSTR_NUL && i + 1 < argc)
                    i++;

                break;
            }
        }
    }

    return XFALSE;
}

xbool_t DirectGate_ParseArgs(directgate_cfg_t *pCfg, int argc, char *argv[])
{
    DirectGate_InitConfig(pCfg);
    xbool_t bConfigLoaded = XFALSE;
    xbool_t bExplicit = XFALSE;
    int nChar = XSTDNON;

    if (!DirectGate_FindConfigArg(argc, argv, pCfg, &bExplicit))
        return XFALSE;

    xbool_t bConfigExists = XPath_Exists(pCfg->sCfgPath);
    if (bConfigExists || (bExplicit && !DirectGate_ArgsAllowMissingConfig(argc, argv)))
    {
        if (!DirectGate_LoadConfig(pCfg, pCfg->sCfgPath)) return XFALSE;
        bConfigLoaded = XTRUE;
    }

    optind = 1;
    while ((nChar = getopt(argc, argv, DIRECTGATE_HOST_OPTSTRING)) != -1)
    {
        switch (nChar)
        {
            case 'u':
                xstrncpy(pCfg->sRelayUrl, sizeof(pCfg->sRelayUrl), optarg);
                break;
            case 'd':
                xstrncpy(pCfg->sDeviceId, sizeof(pCfg->sDeviceId), optarg);
                break;
            case 't':
                xstrncpy(pCfg->sPairingToken, sizeof(pCfg->sPairingToken), optarg);
                break;
            case 'l':
                xstrncpy(pCfg->log.sPath, sizeof(pCfg->log.sPath), optarg);
                pCfg->log.bPathFromConfig = XFALSE;
                break;
            case 'g':
                xstrncpy(pCfg->sGenKeyPath, sizeof(pCfg->sGenKeyPath), optarg);
                pCfg->bGenKey = XTRUE;
                break;
            case 'a':
                xstrncpy(pCfg->sEnrollKeyPath, sizeof(pCfg->sEnrollKeyPath), optarg);
                pCfg->bEnrollKey = XTRUE;
                break;
            case 'm':
                if (!DirectGate_SetManagedOrgArg(pCfg, optarg)) return XFALSE;
                break;
            case 'v':
                pCfg->nVerbose = (uint16_t)atoi(optarg);
                break;
            case 'w':
                pCfg->bWebRTCVerbose = XTRUE;
                break;
            case 'e':
                pCfg->bEnroll = XTRUE;
                break;
            case 'r':
                pCfg->bRotateAgentKey = XTRUE;
                break;
            case 's':
                pCfg->bSetSRP = XTRUE;
                break;
            case 'i':
                pCfg->bInit = XTRUE;
                break;
            case 'c':
                break;
            case 'h':
            default:
                DirectGate_DisplayUsage(argv[0]);
                pCfg->bHelp = XTRUE;
                return XFALSE;
        }
    }

    if (pCfg->nVerbose != XSTDNON)
    {
        pCfg->log.bToScreen = XTRUE;
        pCfg->log.nFlags = XLOG_FATAL | XLOG_ERROR;
        pCfg->log.nFlags |= XLOG_WARN | XLOG_NONE;

        if (pCfg->nVerbose > 1) pCfg->log.nFlags |= XLOG_NOTE;
        if (pCfg->nVerbose > 2) pCfg->log.nFlags |= XLOG_INFO;
        if (pCfg->nVerbose > 3) pCfg->log.nFlags |= XLOG_DEBUG;
        if (pCfg->nVerbose > 4) pCfg->log.nFlags |= XLOG_TRACE;

        pCfg->log.bLogRTC = pCfg->bWebRTCVerbose;
        pCfg->log.nRTCLevel = DirectGate_LogGetRTCLevel(&pCfg->log);

        xlog_setfl(pCfg->log.nFlags);
        xlog_screen(XTRUE);
    }

    if (pCfg->bEnroll ||
        pCfg->bSetManagedOrg ||
        pCfg->bSetSRP ||
        pCfg->bGenKey ||
        pCfg->bEnrollKey ||
        pCfg->bRotateAgentKey)
    {
        if (pCfg->bEnroll) return XTRUE;
        if (bConfigLoaded) return XTRUE;
        return DirectGate_LoadConfig(pCfg, pCfg->sCfgPath);
    }

    if (pCfg->bInit)
    {
        xlog_timing(XLOG_DISABLE);
        if (!DirectGate_PromptRelayUrl(pCfg)) return XFALSE;
        if (!DirectGate_PromptDeviceId(pCfg)) return XFALSE;
        if (!DirectGate_PromptAuth(pCfg, XTRUE)) return XFALSE;

        if (!DirectGate_PromptU16("KA Interval", &pCfg->nKAInterval)) return XFALSE;
        if (!DirectGate_PromptBool("Log to screen", &pCfg->log.bToScreen)) return XFALSE;
        if (!DirectGate_PromptBool("Log to file", &pCfg->log.bToFile)) return XFALSE;

        if (pCfg->log.bToFile)
        {
            if (!DirectGate_PromptString("Log path", pCfg->log.sPath,
                sizeof(pCfg->log.sPath), pCfg->log.sPath, XFALSE))
                return XFALSE;

            pCfg->log.bPathFromConfig = XTRUE;
        }

        if (!DirectGate_PromptString("Shell user", pCfg->sShellUser,
            sizeof(pCfg->sShellUser), pCfg->sShellUser, XFALSE))
            return XFALSE;

        if (!DirectGate_PromptString("Shell home", pCfg->sShellHome,
            sizeof(pCfg->sShellHome), pCfg->sShellHome, XFALSE))
            return XFALSE;

        if (!DirectGate_SaveConfig(pCfg))
        {
            xloge("Failed to create initial agent config: cfg(%s), dev(%s), relay(%s)",
                pCfg->sCfgPath, pCfg->sDeviceId, pCfg->sRelayUrl);
            return XFALSE;
        }

        return XTRUE;
    }

    if (!xstrused(pCfg->sRelayUrl) && !DirectGate_PromptRelayUrl(pCfg))
    {
        xloge("Relay URL is not configured: cfg(%s), dev(%s)", pCfg->sCfgPath, pCfg->sDeviceId);
        return XFALSE;
    }

    if (!xstrused(pCfg->sDeviceId) && !DirectGate_PromptDeviceId(pCfg))
    {
        xloge("Device id is not configured: cfg(%s), relay(%s)", pCfg->sCfgPath, pCfg->sRelayUrl);
        return XFALSE;
    }

    /* XFALSE, not XSTDERR: this returns xbool_t, where -1 becomes 255 and reads as success, and the agent then
       ran on without credentials or enrollment, retrying a connection that could never be made. */
    if (!DirectGate_PromptAuth(pCfg, XFALSE))
    {
        xloge("Failed to prepare SRP auth credentials: cfg(%s), dev(%s)", pCfg->sCfgPath, pCfg->sDeviceId);
        return XFALSE;
    }

    if (!DirectGate_AuthIsConfigured(&pCfg->auth))
    {
        xloge("SRP auth is not configured: cfg(%s), dev(%s)", pCfg->sCfgPath, pCfg->sDeviceId);
        return XFALSE;
    }

    if (!DirectGate_Enroll_IsEnrolled(pCfg))
    {
        xloge("Agent is not enrolled or routing data is missing: dev(%s), cfg(%s)", pCfg->sDeviceId, pCfg->sCfgPath);
        return XFALSE;
    }

    return XTRUE;
}

XSTATUS DirectGate_ApplyConfig(const directgate_cfg_t *pCfg)
{
    XCHECK((pCfg != NULL), XSTDERR);
    if (pCfg->bInit) return XSTDNON;

    if (pCfg->bEnroll)
    {
        xlog_timing(XLOG_DISABLE);
        if (DirectGate_EnrollFromPrompt(pCfg) != XSTDOK) return XSTDERR;
        return XSTDNON;
    }

    if (pCfg->bSetManagedOrg)
    {
        xlog_timing(XLOG_DISABLE);
        if (DirectGate_SetManagedOrgFromCli(pCfg) != XSTDOK) return XSTDERR;
        return XSTDNON;
    }

    if (pCfg->bSetSRP)
    {
        directgate_cfg_t cfg = *pCfg;
        xlog_timing(XLOG_DISABLE);
        if (DirectGate_StoreAuthFromPrompt(&cfg) != XSTDOK) return XSTDERR;
        return XSTDNON;
    }

    if (pCfg->bGenKey)
    {
        xlog_timing(XLOG_DISABLE);
        if (DirectGate_GenKeyFile(pCfg) != XSTDOK) return XSTDERR;
        return XSTDNON;
    }

    if (pCfg->bEnrollKey)
    {
        xlog_timing(XLOG_DISABLE);
        if (DirectGate_EnrollKeyFile(pCfg) != XSTDOK) return XSTDERR;
        return XSTDNON;
    }

    if (pCfg->bRotateAgentKey)
    {
        xlog_timing(XLOG_DISABLE);
        if (DirectGate_RotateagentIdentity(pCfg) != XSTDOK) return XSTDERR;
        return XSTDNON;
    }

    DirectGate_LogApply(&pCfg->log);
    return XSTDOK;
}
