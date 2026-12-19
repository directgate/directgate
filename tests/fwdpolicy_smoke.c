/*
 * The operator's forward.allow list: what its entries mean, what a client may name as a target, and the targets
 * the agent never dials whatever the list says - the host itself under another name, multicast and broadcast,
 * and link-local addresses (a cloud's metadata service) unless an entry inside link-local names them.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "src/agent/fwdpolicy.h"

#define CHECK(cond, msg) \
    do { \
        if (!(cond)) { \
            fprintf(stderr, "fwdpolicy_smoke: %s\n", msg); \
            return 1; \
        } \
    } while (0)

static int rule_ok(const char *pText, directgate_fwd_kind_t eKind, uint8_t nPrefix, uint16_t nMin, uint16_t nMax)
{
    directgate_fwd_rule_t rule;
    char sError[128];

    if (DirectGate_FwdPolicy_ParseRule(pText, &rule, sError, sizeof(sError)) != XSTDOK)
    {
        fprintf(stderr, "fwdpolicy_smoke: '%s' refused: %s\n", pText, sError);
        return 0;
    }

    return rule.eKind == eKind && rule.nPrefix == nPrefix && rule.nPortMin == nMin && rule.nPortMax == nMax;
}

static int rule_refused(const char *pText, const char *pReason)
{
    directgate_fwd_rule_t rule;
    char sError[128] = "";

    if (DirectGate_FwdPolicy_ParseRule(pText, &rule, sError, sizeof(sError)) == XSTDOK) return 0;
    if (pReason != NULL && strcmp(sError, pReason))
    {
        fprintf(stderr, "fwdpolicy_smoke: '%s' refused with '%s', not '%s'\n", pText, sError, pReason);
        return 0;
    }

    return 1;
}

/* The policy's word on one target: 1 allowed, 0 denied, -1 not a target at all */
static int judge(const directgate_fwd_policy_t *pPolicy, const char *pHost, uint32_t nPort)
{
    directgate_fwd_target_t target;
    const char *pReason = NULL;

    if (DirectGate_FwdPolicy_ParseTarget(pHost, nPort, &target, &pReason) != XSTDOK)
        return (pReason != NULL && !strcmp(pReason, "invalid")) ? -1 : -2;

    if (DirectGate_FwdPolicy_Allows(pPolicy, &target, &pReason)) return pReason == NULL ? 1 : -3;
    return (pReason != NULL && !strcmp(pReason, "denied")) ? 0 : -4;
}

static void policy_of(directgate_fwd_policy_t *pPolicy, const char *const *pEntries, size_t nEntries)
{
    DirectGate_FwdPolicy_Init(pPolicy);
    DirectGate_FwdPolicy_ClearRules(pPolicy);
    for (size_t i = 0; i < nEntries; i++) DirectGate_FwdPolicy_AddText(pPolicy, pEntries[i], NULL, 0);
}

int main(void)
{
    /* ---- the default: enabled, localhost only ------------------------------------------------------------- */
    directgate_fwd_policy_t policy;
    DirectGate_FwdPolicy_Init(&policy);
    CHECK(policy.bEnabled, "forwarding is on by default");
    CHECK(policy.nRuleCount == 1 && policy.nTextCount == 1 && !strcmp(policy.sText[0], "localhost"),
        "the default list is localhost");
    CHECK(!policy.bTextSet && !policy.bConfigured, "the default list is not the config's, and is not saved");

    CHECK(judge(&policy, "localhost", 5432) == 1, "localhost is allowed by default");
    CHECK(judge(&policy, "LocalHost", 22) == 1, "localhost in any case");
    CHECK(judge(&policy, "127.0.0.1", 80) == 1, "127.0.0.1 is localhost");
    CHECK(judge(&policy, "127.9.8.7", 80) == 1, "so is the rest of 127.0.0.0/8");
    CHECK(judge(&policy, "::1", 80) == 1, "so is ::1");
    CHECK(judge(&policy, "::ffff:127.0.0.1", 80) == 1, "an IPv4-mapped loopback is the IPv4 loopback");
    CHECK(judge(&policy, "10.0.0.1", 80) == 0, "another host is denied by default");
    CHECK(judge(&policy, "192.168.1.1", 443) == 0, "a LAN host is denied by default");
    CHECK(judge(&policy, "fd00::1", 22) == 0, "an IPv6 host is denied by default");

    /* ---- what a target may be --------------------------------------------------------------------------------- */
    {
        directgate_fwd_target_t target;
        const char *pReason = NULL;

        CHECK(DirectGate_FwdPolicy_ParseTarget("localhost", 5432, &target, &pReason) == XSTDOK && pReason == NULL,
            "localhost is a target");
        CHECK(target.bLocalhost && target.eKind == DIRECTGATE_FWD_IPV4 && !strcmp(target.sAddr, "127.0.0.1") &&
            target.nPort == 5432, "localhost is dialed as 127.0.0.1 first");

        CHECK(DirectGate_FwdPolicy_ParseTarget("::ffff:10.1.2.3", 80, &target, &pReason) == XSTDOK,
            "an IPv4-mapped address is a target");
        CHECK(target.eKind == DIRECTGATE_FWD_IPV4 && !strcmp(target.sAddr, "10.1.2.3") && !target.bLocalhost,
            "and it is judged and dialed as the IPv4 address it is");

        CHECK(DirectGate_FwdPolicy_ParseTarget("fd00::5", 22, &target, &pReason) == XSTDOK &&
            target.eKind == DIRECTGATE_FWD_IPV6 && !strcmp(target.sAddr, "fd00::5"), "IPv6 is a target");

        CHECK(judge(&policy, "db.internal", 5432) == -1, "a name is never resolved: not a target");
        CHECK(judge(&policy, "localhost.", 5432) == -1, "not even localhost spelled another way");
        CHECK(judge(&policy, "fe80::1%eth0", 22) == -1, "a scoped address is not a target");
        CHECK(judge(&policy, "127.1", 22) == -1, "a short IPv4 form is not a target");
        CHECK(judge(&policy, "0x7f.0.0.1", 22) == -1, "a hexadecimal IPv4 form is not a target");
        CHECK(judge(&policy, "", 22) == -1, "an empty host is not a target");
        CHECK(judge(&policy, NULL, 22) == -1, "no host is not a target");
        CHECK(judge(&policy, "localhost", 0) == -1, "port 0 is not a target");
        CHECK(judge(&policy, "localhost", 65536) == -1, "a port past 65535 is not a target");

        char sLong[128];
        memset(sLong, '1', sizeof(sLong) - 1);
        sLong[sizeof(sLong) - 1] = '\0';
        CHECK(judge(&policy, sLong, 22) == -1, "an overlong host is not a target");
    }

    /* ---- entries ---------------------------------------------------------------------------------------------- */
    CHECK(rule_ok("localhost", DIRECTGATE_FWD_LOCALHOST, 0, 1, 65535), "localhost, every port");
    CHECK(rule_ok("localhost:5432", DIRECTGATE_FWD_LOCALHOST, 0, 5432, 5432), "localhost, one port");
    CHECK(rule_ok("LOCALHOST:*", DIRECTGATE_FWD_LOCALHOST, 0, 1, 65535), "localhost in capitals, * for every port");
    CHECK(rule_ok("10.0.0.0/8:80-443", DIRECTGATE_FWD_IPV4, 8, 80, 443), "a network and a port range");
    CHECK(rule_ok("192.168.1.10", DIRECTGATE_FWD_IPV4, 32, 1, 65535), "one IPv4 address");
    CHECK(rule_ok("[fd00::]/8:22", DIRECTGATE_FWD_IPV6, 8, 22, 22), "IPv6 with a port takes brackets");
    CHECK(rule_ok("fd00::/8", DIRECTGATE_FWD_IPV6, 8, 1, 65535), "IPv6 without a port may go bare");
    CHECK(rule_ok("::1", DIRECTGATE_FWD_IPV6, 128, 1, 65535), "a bare IPv6 address");
    CHECK(rule_ok("[::1]:22", DIRECTGATE_FWD_IPV6, 128, 22, 22), "a bracketed IPv6 address and a port");
    CHECK(rule_ok("0.0.0.0/0", DIRECTGATE_FWD_IPV4, 0, 1, 65535), "every IPv4 address");

    {
        directgate_fwd_rule_t rule;
        CHECK(DirectGate_FwdPolicy_ParseRule("10.1.2.3/8", &rule, NULL, 0) == XSTDOK, "a network written from a host");
        CHECK(rule.addr[0] == 10 && rule.addr[1] == 0 && rule.addr[2] == 0 && rule.addr[3] == 0,
            "is masked to its prefix");
        CHECK(DirectGate_FwdPolicy_ParseRule("10.255.255.255/12", &rule, NULL, 0) == XSTDOK && rule.addr[1] == 0xF0,
            "a prefix that ends inside a byte masks that byte");
    }

    CHECK(rule_refused("", "empty entry"), "an empty entry");
    CHECK(rule_refused(NULL, "empty entry"), "no entry");
    CHECK(rule_refused("db.internal", "not localhost or an IP address"), "a name is not an entry");
    CHECK(rule_refused("localhost/8", "localhost takes no prefix"), "localhost takes no prefix");
    CHECK(rule_refused("10.0.0.0/33", "invalid prefix length"), "an IPv4 prefix past 32");
    CHECK(rule_refused("fd00::/129", "invalid prefix length"), "an IPv6 prefix past 128");
    CHECK(rule_refused("10.0.0.0/", "invalid prefix length"), "an empty prefix");
    CHECK(rule_refused("10.0.0.0/8x", "invalid prefix length"), "a prefix that is not a number");
    CHECK(rule_refused("10.0.0.0:0", "invalid port or port range"), "port 0");
    CHECK(rule_refused("10.0.0.0:70000", "invalid port or port range"), "a port past 65535");
    CHECK(rule_refused("10.0.0.0:443-80", "invalid port or port range"), "a range the wrong way round");
    CHECK(rule_refused("10.0.0.0:+80", "invalid port or port range"), "a signed port");
    CHECK(rule_refused("10.0.0.0: 80", "invalid port or port range"), "a port with a space");
    CHECK(rule_refused("10.0.0.0:80-", "invalid port or port range"), "a range with no end");
    CHECK(rule_refused("[fd00::", "unclosed '['"), "an unclosed bracket");
    CHECK(rule_refused("[fd00::]x", "unexpected text after ']'"), "text after the bracket");
    CHECK(rule_refused("[fd00::1/64]:22", "the prefix goes after ']'"), "a prefix inside the brackets");
    CHECK(rule_refused("[10.0.0.1]:80", "not localhost or an IP address"), "brackets are for IPv6");
    CHECK(rule_refused("[localhost]", "not localhost or an IP address"), "and not for localhost");

    {
        char sLong[DIRECTGATE_FWD_RULE_TEXT + 8];
        memset(sLong, '1', sizeof(sLong) - 1);
        sLong[sizeof(sLong) - 1] = '\0';
        CHECK(rule_refused(sLong, "entry is too long"), "an entry too long to keep");
    }

    /* ---- the list as the config gives it ------------------------------------------------------------------- */
    {
        directgate_fwd_policy_t list;
        DirectGate_FwdPolicy_Init(&list);
        DirectGate_FwdPolicy_ClearRules(&list);
        CHECK(list.bTextSet && !list.nRuleCount && !list.nTextCount, "a list the config names replaces the default");
        CHECK(judge(&list, "localhost", 22) == 0, "an empty list allows nothing");

        char sError[128] = "";
        CHECK(DirectGate_FwdPolicy_AddText(&list, "localhost:22", sError, sizeof(sError)) == XSTDOK, "an entry is added");
        CHECK(DirectGate_FwdPolicy_AddText(&list, "db.internal:5432", sError, sizeof(sError)) == XSTDERR &&
            !strcmp(sError, "not localhost or an IP address"), "an entry that does not parse is refused, with why");
        CHECK(list.nRuleCount == 1 && list.nTextCount == 2 && !strcmp(list.sText[1], "db.internal:5432"),
            "but kept as the operator wrote it, to be saved back");
        CHECK(judge(&list, "localhost", 22) == 1 && judge(&list, "localhost", 23) == 0, "the port is the entry's");

        char sLong[DIRECTGATE_FWD_RULE_TEXT + 8];
        memset(sLong, '1', sizeof(sLong) - 1);
        sLong[sizeof(sLong) - 1] = '\0';
        CHECK(DirectGate_FwdPolicy_AddText(&list, sLong, NULL, 0) == XSTDERR && list.nTextCount == 2,
            "an entry too long to keep is not kept: it could only come back cut short");

        for (uint32_t i = list.nTextCount; i < DIRECTGATE_FWD_RULES_MAX; i++)
            CHECK(DirectGate_FwdPolicy_AddText(&list, "127.0.0.1:1", NULL, 0) == XSTDOK, "the list fills up");

        CHECK(DirectGate_FwdPolicy_AddText(&list, "10.0.0.1", NULL, 0) == XSTDNON, "a full list takes no more");
        CHECK(list.nTextCount == DIRECTGATE_FWD_RULES_MAX && judge(&list, "10.0.0.1", 80) == 0,
            "and what was left out allows nothing");
    }

    /* ---- what the agent never dials ----------------------------------------------------------------------- */
    {
        static const char *const pEverything[] = {
            "0.0.0.0/0",
            "::/0"
        };

        directgate_fwd_policy_t open;
        policy_of(&open, pEverything, 2);

        CHECK(judge(&open, "10.0.0.1", 80) == 1 && judge(&open, "8.8.8.8", 53) == 1, "every address, as asked");
        CHECK(judge(&open, "2001:db8::1", 443) == 1, "every IPv6 address, as asked");
        CHECK(judge(&open, "0.0.0.0", 80) == 0, "never 0.0.0.0: the host itself on some systems");
        CHECK(judge(&open, "0.1.2.3", 80) == 0, "never 0.0.0.0/8");
        CHECK(judge(&open, "224.0.0.1", 80) == 0, "never multicast");
        CHECK(judge(&open, "239.255.255.250", 1900) == 0, "never multicast, to its end");
        CHECK(judge(&open, "240.0.0.1", 80) == 0, "never the reserved 240.0.0.0/4");
        CHECK(judge(&open, "255.255.255.255", 80) == 0, "never broadcast");
        CHECK(judge(&open, "::", 80) == 0, "never ::");
        CHECK(judge(&open, "ff02::1", 80) == 0, "never IPv6 multicast");
        CHECK(judge(&open, "::10.0.0.1", 80) == 0, "never the IPv4-compatible form");
        CHECK(judge(&open, "::ffff:0.0.0.0", 80) == 0, "never 0.0.0.0 mapped into IPv6");
        CHECK(judge(&open, "::ffff:224.0.0.1", 80) == 0, "never multicast mapped into IPv6");

        /* Link-local: the metadata service, reached only by an entry inside link-local itself */
        CHECK(judge(&open, "169.254.169.254", 80) == 0, "0.0.0.0/0 does not reach the metadata service");
        CHECK(judge(&open, "::ffff:169.254.169.254", 80) == 0, "nor does it mapped into IPv6");
        CHECK(judge(&open, "fe80::1", 22) == 0, "::/0 does not reach IPv6 link-local");

        static const char *const pWide[] = {
            "169.254.0.0/15",
            "fe80::/9"
        };

        directgate_fwd_policy_t wide;
        policy_of(&wide, pWide, 2);
        CHECK(judge(&wide, "169.254.169.254", 80) == 0, "an entry wider than link-local does not reach it");
        CHECK(judge(&wide, "169.255.0.1", 80) == 1, "though it reaches the rest of what it names");
        CHECK(judge(&wide, "fe80::1", 22) == 0, "nor in IPv6");

        static const char *const pMetadata[] = {
            "169.254.169.254:80",
            "fe80::/10"
        };

        directgate_fwd_policy_t metadata;
        policy_of(&metadata, pMetadata, 2);
        CHECK(judge(&metadata, "169.254.169.254", 80) == 1, "an entry inside link-local reaches it");
        CHECK(judge(&metadata, "169.254.169.254", 81) == 0, "on its own ports only");
        CHECK(judge(&metadata, "169.254.1.1", 80) == 0, "and its own addresses only");
        CHECK(judge(&metadata, "fe80::1", 22) == 1, "fe80::/10 reaches IPv6 link-local");
    }

    /* ---- networks and ranges ---------------------------------------------------------------------------- */
    {
        static const char *const pEntries[] = {
            "10.0.0.0/8:80-443",
            "[fd00::]/16:22",
            "192.168.1.10:5432"
        };

        directgate_fwd_policy_t list;
        policy_of(&list, pEntries, 3);
        CHECK(judge(&list, "10.200.3.4", 80) == 1 && judge(&list, "10.200.3.4", 443) == 1, "a range takes both ends");
        CHECK(judge(&list, "10.200.3.4", 79) == 0 && judge(&list, "10.200.3.4", 444) == 0, "and nothing past them");
        CHECK(judge(&list, "11.0.0.1", 80) == 0, "nor another network");
        CHECK(judge(&list, "fd00:1::5", 22) == 1 && judge(&list, "fd01::5", 22) == 0, "an IPv6 prefix");
        CHECK(judge(&list, "192.168.1.10", 5432) == 1 && judge(&list, "192.168.1.11", 5432) == 0, "one address");
        CHECK(judge(&list, "localhost", 22) == 0, "localhost is not in this list");

        list.bEnabled = XFALSE;
        CHECK(judge(&list, "10.200.3.4", 80) == 0, "nothing at all when forwarding is off");
    }

    /* ---- localhost on ::1, when 127.0.0.1 refuses -------------------------------------------------------- */
    {
        directgate_fwd_target_t target, fallback;
        CHECK(DirectGate_FwdPolicy_ParseTarget("localhost", 8080, &target, NULL) == XSTDOK, "a localhost target");
        CHECK(DirectGate_FwdPolicy_LoopbackV6(&policy, &target, &fallback), "the default list lets it try ::1");
        CHECK(fallback.eKind == DIRECTGATE_FWD_IPV6 && !strcmp(fallback.sAddr, "::1") && fallback.nPort == 8080,
            "::1 on the same port");

        static const char *const pV4Only[] = {
            "127.0.0.1"
        };

        directgate_fwd_policy_t v4;
        policy_of(&v4, pV4Only, 1);
        CHECK(!DirectGate_FwdPolicy_LoopbackV6(&v4, &target, &fallback), "not where the list allows 127.0.0.1 only");

        CHECK(DirectGate_FwdPolicy_ParseTarget("127.0.0.1", 8080, &target, NULL) == XSTDOK, "an address target");
        CHECK(!DirectGate_FwdPolicy_LoopbackV6(&policy, &target, &fallback), "an address named is the one dialed");
    }

    printf("fwdpolicy_smoke: ok\n");
    return 0;
}
