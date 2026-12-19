/* libFuzzer entry point. All inputs are memory-only; no connection, process,
 * file transfer or platform capture is started. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "src/common/e2e.h"
#include "src/common/protocol.h"
#include "src/common/webrtc.h"
#include "src/agent/keymgr.h"
#include "src/agent/fwdpolicy.h"

/* Messages are formatted and dropped: a log argument that points into freed memory is caught by ASan
   only when the message is actually written. */
static int discard_log(const char *pLog, size_t nLength, xlog_flag_t eFlag, void *pCtx)
{
    (void)pLog; (void)nLength; (void)eFlag; (void)pCtx;
    return 0;
}

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc; (void)argv;
    xlog_init(NULL, XLOG_ALL, 0);
    xlog_screen(XFALSE);
    xlog_callback(discard_log, NULL);
    return 0;
}

/* The routing parse against the full one: a packet it takes has to parse in full to the same header */
static void check_route(const uint8_t *data, size_t size)
{
    directgate_pkg_t route = {0};
    directgate_pkg_t full = {0};
    xbool_t parsed = DirectGate_Package_Parse(&full, data, size);

    if (DirectGate_Package_ParseRoute(&route, data, size) &&
        (!parsed || route.pPackage != NULL || route.header.eType != full.header.eType ||
         route.header.nSessionId != full.header.nSessionId || route.header.nPacketId != full.header.nPacketId ||
         route.header.nProtoVersion != full.header.nProtoVersion || strcmp(route.header.pType, full.header.pType))) abort();

    DirectGate_Package_Clear(&route);
    DirectGate_Package_Clear(&full);
}

static xbool_t check_cc_once(const uint8_t *header, size_t size, const char *pad, size_t padLen, directgate_e2e_t *e2e)
{
    xbyte_buffer_t packet;
    XByteBuffer_Init(&packet, size + padLen + 5, XFALSE);
    uint32_t len = (uint32_t)(size + padLen);
    uint8_t preamble[4] = { (uint8_t)len, (uint8_t)(len >> 8), (uint8_t)(len >> 16), (uint8_t)(len >> 24) };

    /* The pad goes right behind the opening brace */
    size_t brace = 0;
    while (padLen && header[brace] != '{') brace++;

    XByteBuffer_Add(&packet, preamble, sizeof(preamble));
    XByteBuffer_Add(&packet, header, padLen ? brace + 1 : size);
    if (padLen)
    {
        XByteBuffer_Add(&packet, (const uint8_t*)pad, padLen);
        XByteBuffer_Add(&packet, header + brace + 1, size - brace - 1);
    }

    xbool_t accepted = DirectGate_Proto_CheckCC(&packet, e2e);
    XByteBuffer_Clear(&packet);
    return accepted;
}

/* CheckCC reads a flat header in place and parses anything else. With a nested member in front, which only
   the parser takes, a flat header has to get the same verdict twice over (the second time as a replay) and
   leave the windows exactly as the scan did. */
static void check_cc(const uint8_t *header, size_t size)
{
    directgate_e2e_t scanned, parsed;
    DirectGate_E2E_Init(&scanned);
    DirectGate_E2E_Init(&parsed);

    xjson_field_t field[1] = { { "~pad~", NULL, 0, 0 } };
    xbool_t flat = size && XJSON_ScanFlat((const char*)header, size, field, 1) && field[0].nType == XJSON_TYPE_INVALID;

    /* An empty object takes the member without a comma after it */
    const char *pad = "\"~pad~\":{},";
    if (flat)
    {
        size_t i = 0;
        while (header[i] != '{') i++;
        for (i++; header[i] == ' ' || header[i] == '\t' || header[i] == '\r' || header[i] == '\n'; i++);
        if (header[i] == '}') pad = "\"~pad~\":{}";
    }

    for (int round = 0; round < 2; round++)
    {
        xbool_t a = check_cc_once(header, size, NULL, 0, &scanned);
        xbool_t b = flat ? check_cc_once(header, size, pad, strlen(pad), &parsed) : check_cc_once(header, size, NULL, 0, &parsed);
        if (a != b || memcmp(&scanned, &parsed, sizeof(scanned))) abort();
    }
}

/* Loopback, as the default allow list means it: 127.0.0.0/8 and ::1 */
static int fwd_is_loopback(const directgate_fwd_target_t *target)
{
    static const uint8_t loopback6[16] = { [15] = 1 };
    if (target->eKind == DIRECTGATE_FWD_IPV4) return target->addr[0] == 127;
    return target->eKind == DIRECTGATE_FWD_IPV6 && !memcmp(target->addr, loopback6, 16);
}

/* What no entry wider than link-local may reach: written apart from fwdpolicy.c, so the two must agree */
static int fwd_never_wide(const directgate_fwd_target_t *target)
{
    static const uint8_t zero[16] = { 0 };
    static const uint8_t mapped[12] = { [10] = 0xFF, [11] = 0xFF };
    const uint8_t *a = target->addr;

    if (target->eKind == DIRECTGATE_FWD_IPV4) return a[0] == 0 || a[0] >= 224 || (a[0] == 169 && a[1] == 254);
    if (!memcmp(a, mapped, 12)) return 1;                         /* IPv4-mapped: judged as IPv4, never as IPv6 */
    if (!memcmp(a, zero, 12)) return a[12] || a[13] || a[14] || a[15] != 1;  /* ::, ::a.b.c.d; ::1 is fine */
    return a[0] == 0xFF || (a[0] == 0xFE && (a[1] & 0xC0) == 0x80);
}

/* A target as a client names it, and an allow-list entry as an operator writes one */
static void check_forward(const uint8_t *data, size_t size)
{
    if (size < 2) return;
    uint32_t port = ((uint32_t)data[0] << 8) | data[1];
    char *text = malloc(size - 1);
    if (!text) return;
    memcpy(text, data + 2, size - 2);
    text[size - 2] = 0;

    char error[128];
    const char *reason = NULL;
    directgate_fwd_target_t target;
    directgate_fwd_policy_t *policy = malloc(sizeof(*policy));
    if (!policy)
    {
        free(text);
        return;
    }

    DirectGate_FwdPolicy_Init(policy);
    if (DirectGate_FwdPolicy_ParseTarget(text, port, &target, &reason) == XSTDOK)
    {
        if (!port || target.nPort != port || !target.sAddr[0]) abort();
        if (DirectGate_FwdPolicy_Allows(policy, &target, &reason) && !fwd_is_loopback(&target)) abort();

        DirectGate_FwdPolicy_ClearRules(policy);
        if (DirectGate_FwdPolicy_AddText(policy, "0.0.0.0/0", error, sizeof(error)) != XSTDOK ||
            DirectGate_FwdPolicy_AddText(policy, "::/0", error, sizeof(error)) != XSTDOK) abort();
        if (DirectGate_FwdPolicy_Allows(policy, &target, &reason) && fwd_never_wide(&target)) abort();
    }

    directgate_fwd_rule_t rule;
    if (DirectGate_FwdPolicy_ParseRule(text, &rule, error, sizeof(error)) == XSTDOK)
    {
        unsigned bits = rule.eKind == DIRECTGATE_FWD_IPV4 ? 32 : 128;
        if (!rule.nPortMin || rule.nPortMin > rule.nPortMax) abort();
        if (rule.eKind != DIRECTGATE_FWD_LOCALHOST && rule.nPrefix > bits) abort();

        /* The network is stored masked to its prefix */
        for (unsigned bit = rule.nPrefix; rule.eKind != DIRECTGATE_FWD_LOCALHOST && bit < bits; bit++)
        {
            if (rule.addr[bit / 8] & (0x80 >> (bit % 8))) abort();
        }
    }

    free(policy);
    free(text);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (!size) return 0;
    unsigned mode = *data++ % 8;
    size--;
    if (mode == 0)
    {
        xjson_t json = {0};
        if (XJSON_Parse(&json, NULL, (const char*)data, size))
        {
            size_t len;
            char *dump = XJSON_DumpObj(json.pRootObj, 0, &len);
            free(dump);
        }
        XJSON_Destroy(&json);
    }
    else if (mode == 1 || mode == 2)
    {
        if (mode == 1) check_route(data, size);
        else
        {
            uint8_t *packet = malloc(size + 4);
            if (!packet) return 0;
            uint32_t len = (uint32_t)size;
            for (int i = 0; i < 4; i++) packet[i] = (uint8_t)(len >> (8 * i));
            memcpy(packet + 4, data, size);
            check_route(packet, size + 4);
            check_cc(data, size);
            free(packet);
        }
    }
    else if (mode == 3)
    {
        uint8_t *copy = malloc(size + 1);
        if (!copy) return 0;
        memcpy(copy, data, size);
        xws_frame_t frame = {0};
        (void)XWebFrame_ParseData(&frame, copy, size);
        XWebFrame_Clear(&frame);
        free(copy);
    }
    else if (mode == 6)
    {
        /* An API answer as the managed-key worker sees one: the lease stays inside its caps, and a key it
           carries is authorized once installed for its own organization. */
        directgate_keymgr_lease_t lease;
        if (DirectGate_KeyManager_ParseLease(data, size, 1700000000ULL, &lease))
        {
            if (lease.nKeyCount > DIRECTGATE_KEYMGR_MAX || lease.nTtlMs > DIRECTGATE_KEYMGR_LEASE_MAX_MS) abort();

            directgate_keymgr_t keyMgr;
            directgate_keymgr_key_t first;
            int hasKey = lease.nKeyCount > 0;
            if (hasKey) memcpy(first, lease.pKeys[0], sizeof(first));

            DirectGate_KeyManager_Init(&keyMgr);
            xstrncpy(keyMgr.sOrganizationId, sizeof(keyMgr.sOrganizationId), lease.sPolicyId);
            if (DirectGate_KeyManager_Install(&keyMgr, &lease, 1) && hasKey &&
                !DirectGate_KeyManager_IsAuthorized(&keyMgr, keyMgr.sOrganizationId, first, 1)) abort();

            DirectGate_KeyManager_Destroy(&keyMgr);
        }

        DirectGate_KeyManager_FreeLease(&lease);
        char reason[64];
        (void)DirectGate_KeyManager_Classify(403, data, size, reason, sizeof(reason));
    }
    else if (mode == 7)
    {
        check_forward(data, size);
    }
    else if (mode == 4)
    {
        xbool_t keyframe;
        int lost;
        DirectGate_WebRTC_ParseRtcp(data, size, 42, &keyframe, &lost);
    }
    else
    {
        char *sdp = malloc(size + 1);
        if (!sdp) return 0;
        memcpy(sdp, data, size); sdp[size] = 0;
        uint8_t pt; char mid[64];
        (void)DirectGate_WebRTC_ParseRemoteOpus(sdp, &pt, mid, sizeof(mid));
        free(sdp);
    }
    return 0;
}
