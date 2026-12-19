/*!
 * @file directgate-agent/src/agent/fwdpolicy.h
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

#ifndef __DIRECTGATE_FWDPOLICY_H__
#define __DIRECTGATE_FWDPOLICY_H__

#include "includes.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
    The agent connects to what a client asks for only where the operator's "forward.allow" list says it may. An entry
    is "localhost", an IPv4 or IPv6 address, or a network in CIDR form, with an optional port or port range:

        localhost               127.0.0.0/8 and ::1, every port (the default list)
        localhost:5432          ... port 5432 only
        10.0.0.0/8:80-443       a network, a port range
        [fd00::]/8:22           IPv6 with a port takes brackets; without one it may go bare (fd00::/8)

    Targets are numeric addresses or "localhost" - the agent never resolves a name a client sends. Some are refused
    whatever the list says: the unspecified address (0.0.0.0/8 and ::, which reach the host itself on some systems),
    multicast, broadcast and the reserved 240.0.0.0/4. Link-local addresses (169.254.0.0/16, fe80::/10) - where a
    cloud's metadata service answers - are reached only through an entry inside the link-local range itself: an
    entry as wide as 0.0.0.0/0 does not cover them.
*/

#define DIRECTGATE_FWD_RULES_MAX        32U
#define DIRECTGATE_FWD_RULE_TEXT        96U

typedef enum directgate_fwd_kind_ {
    DIRECTGATE_FWD_LOCALHOST = 0,
    DIRECTGATE_FWD_IPV4,
    DIRECTGATE_FWD_IPV6
} directgate_fwd_kind_t;

typedef struct directgate_fwd_rule_ {
    directgate_fwd_kind_t eKind;
    uint8_t addr[16];                       /* The network, masked to its prefix: 4 bytes for IPv4 */
    uint8_t nPrefix;
    uint16_t nPortMin;
    uint16_t nPortMax;
} directgate_fwd_rule_t;

typedef struct directgate_fwd_policy_ {
    xbool_t bEnabled;
    uint32_t nRuleCount;
    directgate_fwd_rule_t rules[DIRECTGATE_FWD_RULES_MAX];

    /* The entries as the config has them, the ones that did not parse too: saved back as they were, so that a
       token refresh rewriting the file never drops an operator's typo before the operator has seen the warning */
    uint32_t nTextCount;
    char sText[DIRECTGATE_FWD_RULES_MAX][DIRECTGATE_FWD_RULE_TEXT];
    xbool_t bTextSet;                       /* The config named a list (an empty one allows nothing) */
    xbool_t bConfigured;                    /* The config has a "forward" object, saved back; else nothing is */
} directgate_fwd_policy_t;

typedef struct directgate_fwd_target_ {
    directgate_fwd_kind_t eKind;            /* IPV4 or IPV6, as dialed; LOCALHOST is dialed as 127.0.0.1 */
    uint8_t addr[16];
    uint16_t nPort;
    xbool_t bLocalhost;                     /* Named "localhost": 127.0.0.1, then ::1 where that is allowed too */
    char sAddr[XSTR_TINY];                  /* The numeric form dialed */
} directgate_fwd_target_t;

/* Enabled, with the default list: "localhost" */
void DirectGate_FwdPolicy_Init(directgate_fwd_policy_t *pPolicy);

/* Empties the list: what DirectGate_FwdPolicy_AddText adds to replaces the default */
void DirectGate_FwdPolicy_ClearRules(directgate_fwd_policy_t *pPolicy);

/* One entry of the list. XSTDOK when it parsed; XSTDERR with pError saying why when it did not - it is kept for
   saving and allows nothing - and XSTDNON when the list is full and it was left out. */
XSTATUS DirectGate_FwdPolicy_AddText(directgate_fwd_policy_t *pPolicy, const char *pText, char *pError, size_t nSize);

XSTATUS DirectGate_FwdPolicy_ParseRule(const char *pText, directgate_fwd_rule_t *pRule, char *pError, size_t nSize);

/* What a client named, as the agent would dial it. XSTDERR, with ppReason "invalid", for a name that is not an
   address or "localhost", or a port outside 1-65535. */
XSTATUS DirectGate_FwdPolicy_ParseTarget(const char *pHost, uint32_t nPort, directgate_fwd_target_t *pTarget,
                                         const char **ppReason);

/* Whether the list lets the agent dial the target: "denied" in ppReason when it does not */
xbool_t DirectGate_FwdPolicy_Allows(const directgate_fwd_policy_t *pPolicy, const directgate_fwd_target_t *pTarget,
                                    const char **ppReason);

/* The ::1 a "localhost" target falls back to, when the list allows it */
xbool_t DirectGate_FwdPolicy_LoopbackV6(const directgate_fwd_policy_t *pPolicy, const directgate_fwd_target_t *pTarget,
                                        directgate_fwd_target_t *pFallback);

#ifdef __cplusplus
}
#endif

#endif /* __DIRECTGATE_FWDPOLICY_H__ */
