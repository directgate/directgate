/*!
 * @file directgate-agent/src/agent/fwdpolicy.c
 * @brief What a "forward" session may connect to on the agent's side: the operator's allow list.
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

#include "fwdpolicy.h"

#define DIRECTGATE_FWD_LOCALHOST_NAME   "localhost"

void DirectGate_FwdPolicy_ClearRules(directgate_fwd_policy_t *pPolicy)
{
    XCHECK_VOID_NL((pPolicy != NULL));
    memset(pPolicy->rules, 0, sizeof(pPolicy->rules));
    memset(pPolicy->sText, 0, sizeof(pPolicy->sText));
    pPolicy->nRuleCount = 0;
    pPolicy->nTextCount = 0;
    pPolicy->bTextSet = XTRUE;
}

void DirectGate_FwdPolicy_Init(directgate_fwd_policy_t *pPolicy)
{
    XCHECK_VOID_NL((pPolicy != NULL));
    memset(pPolicy, 0, sizeof(*pPolicy));
    pPolicy->bEnabled = XTRUE;

    DirectGate_FwdPolicy_AddText(pPolicy, DIRECTGATE_FWD_LOCALHOST_NAME, NULL, 0);
    pPolicy->bTextSet = XFALSE;
}

static xbool_t DirectGate_FwdPolicy_IsLocalhost(const char *pName)
{
    size_t nLength = sizeof(DIRECTGATE_FWD_LOCALHOST_NAME) - 1;
    return (strlen(pName) == nLength && xstrncasecmp(pName, DIRECTGATE_FWD_LOCALHOST_NAME, nLength)) ? XTRUE : XFALSE;
}

static XSTATUS DirectGate_FwdPolicy_Fail(char *pError, size_t nSize, const char *pReason)
{
    if (pError != NULL && nSize) xstrncpy(pError, nSize, pReason);
    return XSTDERR;
}

/* A whole decimal number of at most five digits, no sign, no spaces: nothing strtoul would also take */
static XSTATUS DirectGate_FwdPolicy_ParseNumber(const char *pText, size_t nLength, uint32_t nMax, uint32_t *pValue)
{
    XCHECK_NL((nLength > 0 && nLength <= 5), XSTDERR);
    uint32_t nValue = 0;

    for (size_t i = 0; i < nLength; i++)
    {
        if (pText[i] < '0' || pText[i] > '9') return XSTDERR;
        nValue = nValue * 10 + (uint32_t)(pText[i] - '0');
    }

    XCHECK_NL((nValue <= nMax), XSTDERR);
    *pValue = nValue;
    return XSTDOK;
}

static XSTATUS DirectGate_FwdPolicy_ParsePorts(const char *pText, uint16_t *pMin, uint16_t *pMax)
{
    if (xstrcmp(pText, "*"))
    {
        *pMin = 1;
        *pMax = UINT16_MAX;
        return XSTDOK;
    }

    const char *pDash = strchr(pText, '-');
    size_t nFirst = pDash != NULL ? (size_t)(pDash - pText) : strlen(pText);
    uint32_t nMin = 0, nMax = 0;

    XCHECK_NL((DirectGate_FwdPolicy_ParseNumber(pText, nFirst, UINT16_MAX, &nMin) == XSTDOK && nMin), XSTDERR);
    nMax = nMin;

    if (pDash != NULL)
    {
        XCHECK_NL((DirectGate_FwdPolicy_ParseNumber(pDash + 1, strlen(pDash + 1), UINT16_MAX, &nMax) == XSTDOK), XSTDERR);
        XCHECK_NL((nMax >= nMin), XSTDERR);
    }

    *pMin = (uint16_t)nMin;
    *pMax = (uint16_t)nMax;
    return XSTDOK;
}

static void DirectGate_FwdPolicy_Mask(uint8_t *pAddr, size_t nBytes, uint8_t nPrefix)
{
    for (size_t i = 0; i < nBytes; i++)
    {
        size_t nBit = i * 8;
        if (nBit >= nPrefix) pAddr[i] = 0;
        else if (nPrefix - nBit < 8) pAddr[i] &= (uint8_t)(0xFFU << (8 - (nPrefix - nBit)));
    }
}

static xbool_t DirectGate_FwdPolicy_InPrefix(const uint8_t *pAddr, const uint8_t *pNet, uint8_t nPrefix)
{
    size_t nFull = nPrefix / 8;
    if (nFull && memcmp(pAddr, pNet, nFull)) return XFALSE;

    uint8_t nRest = nPrefix % 8;
    if (!nRest) return XTRUE;

    uint8_t nMask = (uint8_t)(0xFFU << (8 - nRest));
    return ((pAddr[nFull] & nMask) == (pNet[nFull] & nMask)) ? XTRUE : XFALSE;
}

XSTATUS DirectGate_FwdPolicy_ParseRule(const char *pText, directgate_fwd_rule_t *pRule, char *pError, size_t nSize)
{
    XCHECK_NL((pRule != NULL), XSTDERR);
    memset(pRule, 0, sizeof(*pRule));

    if (!xstrused(pText)) return DirectGate_FwdPolicy_Fail(pError, nSize, "empty entry");
    if (strlen(pText) >= DIRECTGATE_FWD_RULE_TEXT) return DirectGate_FwdPolicy_Fail(pError, nSize, "entry is too long");

    char sHost[DIRECTGATE_FWD_RULE_TEXT];
    const char *pPorts = NULL;
    const char *pPrefix = NULL;
    xbool_t bBracket = pText[0] == '[' ? XTRUE : XFALSE;

    if (bBracket)
    {
        /* [address]/prefix:ports, the last two optional */
        const char *pClose = strchr(pText, ']');
        if (pClose == NULL) return DirectGate_FwdPolicy_Fail(pError, nSize, "unclosed '['");

        size_t nHost = (size_t)(pClose - pText - 1);
        memcpy(sHost, pText + 1, nHost);
        sHost[nHost] = '\0';

        const char *pRest = pClose + 1;
        if (*pRest == '/')
        {
            pPrefix = pRest + 1;
            pRest = strchr(pPrefix, ':');
            if (pRest == NULL) pRest = pPrefix + strlen(pPrefix);
        }

        if (*pRest == ':') pPorts = pRest + 1;
        else if (*pRest != '\0') return DirectGate_FwdPolicy_Fail(pError, nSize, "unexpected text after ']'");
    }
    else
    {
        xstrncpy(sHost, sizeof(sHost), pText);

        /* Bare IPv6 has no port: its own colons would be taken for one */
        char *pColon = strchr(sHost, ':');
        if (pColon != NULL && strchr(pColon + 1, ':') == NULL)
        {
            *pColon = '\0';
            pPorts = pText + (pColon - sHost) + 1;
        }
    }

    /* The prefix of a bracketed entry stood outside the brackets; any other's is still in the host */
    char *pSlash = strchr(sHost, '/');
    if (pSlash != NULL)
    {
        if (bBracket) return DirectGate_FwdPolicy_Fail(pError, nSize, "the prefix goes after ']'");
        *pSlash = '\0';
        pPrefix = pText + (pSlash - sHost) + 1;
    }

    size_t nPrefixLen = 0;
    if (pPrefix != NULL)
    {
        const char *pEnd = strchr(pPrefix, ':');
        nPrefixLen = pEnd != NULL ? (size_t)(pEnd - pPrefix) : strlen(pPrefix);
    }

    uint32_t nMaxPrefix = 0;
    if (!bBracket && DirectGate_FwdPolicy_IsLocalhost(sHost))
    {
        if (pPrefix != NULL) return DirectGate_FwdPolicy_Fail(pError, nSize, "localhost takes no prefix");
        pRule->eKind = DIRECTGATE_FWD_LOCALHOST;
    }
    else if (!bBracket && inet_pton(AF_INET, sHost, pRule->addr) == 1)
    {
        pRule->eKind = DIRECTGATE_FWD_IPV4;
        nMaxPrefix = 32;
    }
    else if (inet_pton(AF_INET6, sHost, pRule->addr) == 1)
    {
        pRule->eKind = DIRECTGATE_FWD_IPV6;
        nMaxPrefix = 128;
    }
    else
    {
        return DirectGate_FwdPolicy_Fail(pError, nSize, "not localhost or an IP address");
    }

    uint32_t nPrefix = nMaxPrefix;
    if (pPrefix != NULL && DirectGate_FwdPolicy_ParseNumber(pPrefix, nPrefixLen, nMaxPrefix, &nPrefix) != XSTDOK)
        return DirectGate_FwdPolicy_Fail(pError, nSize, "invalid prefix length");

    pRule->nPrefix = (uint8_t)nPrefix;
    pRule->nPortMin = 1;
    pRule->nPortMax = UINT16_MAX;

    if (pPorts != NULL && DirectGate_FwdPolicy_ParsePorts(pPorts, &pRule->nPortMin, &pRule->nPortMax) != XSTDOK)
        return DirectGate_FwdPolicy_Fail(pError, nSize, "invalid port or port range");

    if (pRule->eKind != DIRECTGATE_FWD_LOCALHOST)
        DirectGate_FwdPolicy_Mask(pRule->addr, pRule->eKind == DIRECTGATE_FWD_IPV4 ? 4 : 16, pRule->nPrefix);

    return XSTDOK;
}

XSTATUS DirectGate_FwdPolicy_AddText(directgate_fwd_policy_t *pPolicy, const char *pText, char *pError, size_t nSize)
{
    XCHECK_NL((pPolicy != NULL), XSTDERR);
    if (pPolicy->nTextCount >= DIRECTGATE_FWD_RULES_MAX) return XSTDNON;

    directgate_fwd_rule_t rule;
    XSTATUS nStatus = DirectGate_FwdPolicy_ParseRule(pText, &rule, pError, nSize);

    /* An entry too long to keep is not kept: it could only be saved back cut short, as another entry */
    if (xstrused(pText) && strlen(pText) < DIRECTGATE_FWD_RULE_TEXT)
        xstrncpy(pPolicy->sText[pPolicy->nTextCount++], DIRECTGATE_FWD_RULE_TEXT, pText);

    if (nStatus == XSTDOK) pPolicy->rules[pPolicy->nRuleCount++] = rule;
    return nStatus;
}

static const uint8_t g_v4Mapped[12] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF };
static const uint8_t g_v6Loopback[16] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };

static void DirectGate_FwdPolicy_Format(directgate_fwd_target_t *pTarget)
{
    int nFamily = pTarget->eKind == DIRECTGATE_FWD_IPV6 ? AF_INET6 : AF_INET;
    if (inet_ntop(nFamily, pTarget->addr, pTarget->sAddr, sizeof(pTarget->sAddr)) == NULL) pTarget->sAddr[0] = '\0';
}

XSTATUS DirectGate_FwdPolicy_ParseTarget(const char *pHost, uint32_t nPort,
                                         directgate_fwd_target_t *pTarget,
                                         const char **ppReason)
{
    XCHECK_NL((pTarget != NULL), XSTDERR);
    memset(pTarget, 0, sizeof(*pTarget));
    if (ppReason != NULL) *ppReason = "invalid";

    XCHECK_NL((xstrused(pHost) && strlen(pHost) < INET6_ADDRSTRLEN), XSTDERR);
    XCHECK_NL((nPort > 0 && nPort <= UINT16_MAX), XSTDERR);
    pTarget->nPort = (uint16_t)nPort;

    if (DirectGate_FwdPolicy_IsLocalhost(pHost))
    {
        pTarget->eKind = DIRECTGATE_FWD_IPV4;
        pTarget->bLocalhost = XTRUE;
        pTarget->addr[0] = 127;
        pTarget->addr[3] = 1;
    }
    else if (inet_pton(AF_INET, pHost, pTarget->addr) == 1)
    {
        pTarget->eKind = DIRECTGATE_FWD_IPV4;
    }
    else if (inet_pton(AF_INET6, pHost, pTarget->addr) == 1)
    {
        pTarget->eKind = DIRECTGATE_FWD_IPV6;

        /* ::ffff:a.b.c.d is the IPv4 address, and is judged as one: the list's IPv4 entries and refusals hold */
        if (!memcmp(pTarget->addr, g_v4Mapped, sizeof(g_v4Mapped)))
        {
            memmove(pTarget->addr, pTarget->addr + 12, 4);
            memset(pTarget->addr + 4, 0, 12);
            pTarget->eKind = DIRECTGATE_FWD_IPV4;
        }
    }
    else
    {
        return XSTDERR;
    }

    DirectGate_FwdPolicy_Format(pTarget);
    XCHECK_NL((xstrused(pTarget->sAddr)), XSTDERR);

    if (ppReason != NULL) *ppReason = NULL;
    return XSTDOK;
}

/* Never dialed, whatever the list: the host itself under another name, and addresses that are not one peer */
static xbool_t DirectGate_FwdPolicy_IsForbidden(const directgate_fwd_target_t *pTarget)
{
    const uint8_t *pAddr = pTarget->addr;

    if (pTarget->eKind == DIRECTGATE_FWD_IPV4)
    {
        if (pAddr[0] == 0) return XTRUE; /* 0.0.0.0/8: "this host" */
        if (pAddr[0] >= 224) return XTRUE; /* 224.0.0.0/4 multicast, 240.0.0.0/4 and broadcast */
        return XFALSE;
    }

    static const uint8_t zero[16] = { 0 };
    if (!memcmp(pAddr, zero, sizeof(zero))) return XTRUE; /* :: */
    if (pAddr[0] == 0xFF) return XTRUE; /* ff00::/8 multicast */

    /* ::a.b.c.d, the deprecated IPv4-compatible form (::1 aside):
       no system routes it, and it says nothing a plain IPv4 address would not */
    if (!memcmp(pAddr, zero, 12) && memcmp(pAddr, g_v6Loopback, sizeof(g_v6Loopback))) return XTRUE;
    return XFALSE;
}

static xbool_t DirectGate_FwdPolicy_IsLinkLocal(directgate_fwd_kind_t eKind, const uint8_t *pAddr)
{
    if (eKind == DIRECTGATE_FWD_IPV4) return (pAddr[0] == 169 && pAddr[1] == 254) ? XTRUE : XFALSE;
    if (eKind == DIRECTGATE_FWD_IPV6) return (pAddr[0] == 0xFE && (pAddr[1] & 0xC0) == 0x80) ? XTRUE : XFALSE;
    return XFALSE;
}

/* A network inside the link-local range: only such an entry reaches it */
static xbool_t DirectGate_FwdPolicy_RuleIsLinkLocal(const directgate_fwd_rule_t *pRule)
{
    if (pRule->eKind == DIRECTGATE_FWD_IPV4 && pRule->nPrefix < 16) return XFALSE;
    if (pRule->eKind == DIRECTGATE_FWD_IPV6 && pRule->nPrefix < 10) return XFALSE;
    return DirectGate_FwdPolicy_IsLinkLocal(pRule->eKind, pRule->addr);
}

static xbool_t DirectGate_FwdPolicy_Matches(const directgate_fwd_rule_t *pRule, const directgate_fwd_target_t *pTarget)
{
    if (pTarget->nPort < pRule->nPortMin || pTarget->nPort > pRule->nPortMax) return XFALSE;

    if (pRule->eKind == DIRECTGATE_FWD_LOCALHOST)
    {
        if (pTarget->eKind == DIRECTGATE_FWD_IPV4) return pTarget->addr[0] == 127 ? XTRUE : XFALSE;
        return !memcmp(pTarget->addr, g_v6Loopback, sizeof(g_v6Loopback)) ? XTRUE : XFALSE;
    }

    if (pRule->eKind != pTarget->eKind) return XFALSE;
    if (!DirectGate_FwdPolicy_InPrefix(pTarget->addr, pRule->addr, pRule->nPrefix)) return XFALSE;

    if (DirectGate_FwdPolicy_IsLinkLocal(pTarget->eKind, pTarget->addr) && !DirectGate_FwdPolicy_RuleIsLinkLocal(pRule))
        return XFALSE;

    return XTRUE;
}

xbool_t DirectGate_FwdPolicy_Allows(const directgate_fwd_policy_t *pPolicy,
                                    const directgate_fwd_target_t *pTarget,
                                    const char **ppReason)
{
    if (ppReason != NULL) *ppReason = "denied";
    XCHECK_NL((pPolicy != NULL && pTarget != NULL && pPolicy->bEnabled), XFALSE);
    XCHECK_NL((!DirectGate_FwdPolicy_IsForbidden(pTarget)), XFALSE);

    for (uint32_t i = 0; i < pPolicy->nRuleCount; i++)
    {
        if (!DirectGate_FwdPolicy_Matches(&pPolicy->rules[i], pTarget)) continue;
        if (ppReason != NULL) *ppReason = NULL;
        return XTRUE;
    }

    return XFALSE;
}

xbool_t DirectGate_FwdPolicy_LoopbackV6(const directgate_fwd_policy_t *pPolicy,
                                        const directgate_fwd_target_t *pTarget,
                                        directgate_fwd_target_t *pFallback)
{
    XCHECK_NL((pTarget != NULL && pFallback != NULL && pTarget->bLocalhost), XFALSE);
    memset(pFallback, 0, sizeof(*pFallback));

    pFallback->eKind = DIRECTGATE_FWD_IPV6;
    pFallback->nPort = pTarget->nPort;
    memcpy(pFallback->addr, g_v6Loopback, sizeof(g_v6Loopback));
    DirectGate_FwdPolicy_Format(pFallback);

    return DirectGate_FwdPolicy_Allows(pPolicy, pFallback, NULL);
}
