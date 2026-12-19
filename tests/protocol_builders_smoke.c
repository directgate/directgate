/* Build -> serialize -> parse roundtrips for every protocol header
 * builder that protocol_smoke does not already cover, plus a battery of
 * malformed-wire cases. Package_Parse consumes bytes straight from the
 * relay, so it must reject anything inconsistent without crashing. */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "src/common/protocol.h"

#define CHECK(cond, msg) \
    do { \
        if (!(cond)) { \
            fprintf(stderr, "protocol_builders_smoke: %s\n", msg); \
            return 1; \
        } \
    } while (0)

#define STREQ(a, b) ((a) != NULL && strcmp((a), (b)) == 0)

/* Serialize the header (consuming it) and parse the wire bytes back */
static int roundtrip(directgate_pkg_t *pPkg, xbyte_buffer_t *pWire,
                     xjson_obj_t *pHeader, const uint8_t *pPayload, size_t nPayload)
{
    CHECK(pHeader != NULL, "builder returned NULL");

    XByteBuffer_Reset(pWire);
    xbool_t bOk = DirectGate_Proto_Build(pWire, pHeader, pPayload, nPayload, XFALSE);
    XJSON_FreeObject(pHeader);
    CHECK(bOk, "serialize package");

    CHECK(DirectGate_Package_Parse(pPkg, pWire->pData, pWire->nUsed),
        "parse package");

    return 0;
}

int main(void)
{
    xbyte_buffer_t wire;
    XByteBuffer_Init(&wire, XSTDNON, XFALSE);

    directgate_pkg_t pkg;
    memset(&pkg, 0, sizeof(pkg));

    /* ---- role ---- */
    CHECK(roundtrip(&pkg, &wire,
        DirectGate_Proto_BuildRole("agent", "dev-42"), NULL, 0) == 0, "role");
    CHECK(pkg.header.eType == DIRECTGATE_PKG_ROLE, "role type");
    {
        directgate_pkg_role_t *pRole = (directgate_pkg_role_t*)pkg.pPackage;
        CHECK(pRole != NULL && STREQ(pRole->pRole, "agent"), "role value");
        CHECK(STREQ(pRole->pDeviceId, "dev-42"), "role device id");
    }
    DirectGate_Package_Clear(&pkg);

    /* ---- error ---- */
    CHECK(roundtrip(&pkg, &wire,
        DirectGate_Proto_BuildError("session not found", 3), NULL, 0) == 0, "error");
    CHECK(pkg.header.eType == DIRECTGATE_PKG_ERROR, "error type");
    CHECK(pkg.header.nSessionId == 3, "error session id");
    {
        directgate_pkg_error_t *pErr = (directgate_pkg_error_t*)pkg.pPackage;
        CHECK(pErr != NULL && STREQ(pErr->pReason, "session not found"), "error reason");
    }
    DirectGate_Package_Clear(&pkg);

    /* ---- status ---- */
    CHECK(roundtrip(&pkg, &wire,
        DirectGate_Proto_BuildStatus("ready", 4), NULL, 0) == 0, "status");
    CHECK(pkg.header.eType == DIRECTGATE_PKG_STATUS, "status type");
    {
        directgate_pkg_status_t *pStatus = (directgate_pkg_status_t*)pkg.pPackage;
        CHECK(pStatus != NULL && STREQ(pStatus->pStatus, "ready"), "status value");
    }
    DirectGate_Package_Clear(&pkg);

    /* ---- keepalive ---- */
    CHECK(roundtrip(&pkg, &wire,
        DirectGate_Proto_BuildKeepalive("ping", 0), NULL, 0) == 0, "keepalive");
    CHECK(pkg.header.eType == DIRECTGATE_PKG_KEEPALIVE, "keepalive type");
    {
        directgate_pkg_keepalive_t *pKA = (directgate_pkg_keepalive_t*)pkg.pPackage;
        CHECK(pKA != NULL && STREQ(pKA->pAction, "ping"), "keepalive action");
    }
    DirectGate_Package_Clear(&pkg);

    /* ---- cmd ---- */
    CHECK(roundtrip(&pkg, &wire,
        DirectGate_Proto_BuildCmd("start", "ok", NULL, "terminal", 9), NULL, 0) == 0, "cmd");
    CHECK(pkg.header.eType == DIRECTGATE_PKG_CMD, "cmd type");
    {
        directgate_pkg_cmd_t *pCmd = (directgate_pkg_cmd_t*)pkg.pPackage;
        CHECK(pCmd != NULL && STREQ(pCmd->pAction, "start"), "cmd action");
        CHECK(STREQ(pCmd->pMode, "terminal"), "cmd mode");
    }
    DirectGate_Package_Clear(&pkg);

    /* ---- SRP auth handshake headers ---- */
    CHECK(roundtrip(&pkg, &wire,
        DirectGate_Proto_BuildAuthHello("dev-42", "0aff", "n0nce", 5), NULL, 0) == 0,
        "auth hello");
    CHECK(pkg.header.eType == DIRECTGATE_PKG_AUTH, "auth hello type");
    {
        directgate_pkg_auth_t *pAuth = (directgate_pkg_auth_t*)pkg.pPackage;
        CHECK(pAuth != NULL && STREQ(pAuth->pAction, "hello"), "auth hello action");
        CHECK(STREQ(pAuth->pDeviceId, "dev-42"), "auth hello device");
        CHECK(STREQ(pAuth->pA, "0aff"), "auth hello A");
        CHECK(STREQ(pAuth->pNonce, "n0nce"), "auth hello nonce");
    }
    DirectGate_Package_Clear(&pkg);

    CHECK(roundtrip(&pkg, &wire,
        DirectGate_Proto_BuildAuthChallenge("5a17", "0bff", "n0nce2", 2048, 5),
        NULL, 0) == 0, "auth challenge");
    {
        directgate_pkg_auth_t *pAuth = (directgate_pkg_auth_t*)pkg.pPackage;
        CHECK(pAuth != NULL && STREQ(pAuth->pSalt, "5a17"), "challenge salt");
        CHECK(STREQ(pAuth->pB, "0bff"), "challenge B");
        CHECK(pAuth->nSuite == 2048, "challenge suite");
    }
    DirectGate_Package_Clear(&pkg);

    CHECK(roundtrip(&pkg, &wire,
        DirectGate_Proto_BuildAuthProof("m1-proof", 5), NULL, 0) == 0, "auth proof");
    {
        directgate_pkg_auth_t *pAuth = (directgate_pkg_auth_t*)pkg.pPackage;
        CHECK(pAuth != NULL && STREQ(pAuth->pM1, "m1-proof"), "proof M1");
    }
    DirectGate_Package_Clear(&pkg);

    CHECK(roundtrip(&pkg, &wire,
        DirectGate_Proto_BuildAuthResult("ok", "m2-proof", NULL, 5, XFALSE), NULL, 0) == 0,
        "auth result");
    {
        directgate_pkg_auth_t *pAuth = (directgate_pkg_auth_t*)pkg.pPackage;
        CHECK(pAuth != NULL && STREQ(pAuth->pStatus, "ok"), "result status");
        CHECK(STREQ(pAuth->pM2, "m2-proof"), "result M2");
        CHECK(pAuth->bPreLogon == XFALSE, "result preLogon absent");
    }
    DirectGate_Package_Clear(&pkg);

    CHECK(roundtrip(&pkg, &wire,
        DirectGate_Proto_BuildAuthResult("ok", "m2-proof", NULL, 5, XTRUE), NULL, 0) == 0,
        "auth result pre-logon");
    {
        directgate_pkg_auth_t *pAuth = (directgate_pkg_auth_t*)pkg.pPackage;
        CHECK(pAuth != NULL && pAuth->bPreLogon == XTRUE, "result preLogon set");
    }
    DirectGate_Package_Clear(&pkg);

    /* ---- key auth headers ---- */
    CHECK(roundtrip(&pkg, &wire,
        DirectGate_Proto_BuildAuthKeyHello("dev-42", "cpubB64", "cephB64", "ab12", 6),
        NULL, 0) == 0, "key hello");
    {
        directgate_pkg_auth_t *pAuth = (directgate_pkg_auth_t*)pkg.pPackage;
        CHECK(pAuth != NULL && STREQ(pAuth->pMethod, "key"), "key hello method");
        CHECK(STREQ(pAuth->pClientPub, "cpubB64"), "key hello client pub");
        CHECK(STREQ(pAuth->pClientEph, "cephB64"), "key hello client eph");
    }
    DirectGate_Package_Clear(&pkg);

    CHECK(roundtrip(&pkg, &wire,
        DirectGate_Proto_BuildAuthKeyProof("sigB64", 6), NULL, 0) == 0, "key proof");
    {
        directgate_pkg_auth_t *pAuth = (directgate_pkg_auth_t*)pkg.pPackage;
        CHECK(pAuth != NULL && STREQ(pAuth->pClientSig, "sigB64"), "key proof sig");
    }
    DirectGate_Package_Clear(&pkg);

    /* ---- admin ---- */
    CHECK(roundtrip(&pkg, &wire,
        DirectGate_Proto_BuildAdmin("addkey", "cpubB64", "ok", NULL, 8), NULL, 0) == 0,
        "admin");
    CHECK(pkg.header.eType == DIRECTGATE_PKG_ADMIN, "admin type");
    {
        directgate_pkg_admin_t *pAdmin = (directgate_pkg_admin_t*)pkg.pPackage;
        CHECK(pAdmin != NULL && STREQ(pAdmin->pAction, "addkey"), "admin action");
        CHECK(STREQ(pAdmin->pClientPub, "cpubB64"), "admin client pub");
        CHECK(STREQ(pAdmin->pStatus, "ok"), "admin status");
    }
    DirectGate_Package_Clear(&pkg);

    /*
     * The exact shape `dg -A` puts on the wire. The agent keys its handler
     * off action == "add-key" and reads clientPub, so a rename on either side
     * would silently stop authorizing keys.
     */
    CHECK(roundtrip(&pkg, &wire,
        DirectGate_Proto_BuildAdmin("add-key", "AAAAB3NzaC1lZDI1NTE5", NULL, NULL, 42), NULL, 0) == 0,
        "admin add-key");
    CHECK(pkg.header.eType == DIRECTGATE_PKG_ADMIN, "add-key type");
    CHECK(pkg.header.nSessionId == 42, "add-key session id");
    {
        directgate_pkg_admin_t *pAdmin = (directgate_pkg_admin_t*)pkg.pPackage;
        CHECK(pAdmin != NULL && STREQ(pAdmin->pAction, "add-key"), "add-key action");
        CHECK(STREQ(pAdmin->pClientPub, "AAAAB3NzaC1lZDI1NTE5"), "add-key carries the public key");
        CHECK(!xstrused(pAdmin->pStatus), "a request carries no status");
    }
    DirectGate_Package_Clear(&pkg);

    /* And the answer the agent sends back */
    CHECK(roundtrip(&pkg, &wire,
        DirectGate_Proto_BuildAdmin("add-key-result", NULL, "already", NULL, 42), NULL, 0) == 0,
        "add-key result");
    {
        directgate_pkg_admin_t *pAdmin = (directgate_pkg_admin_t*)pkg.pPackage;
        CHECK(pAdmin != NULL && STREQ(pAdmin->pAction, "add-key-result"), "result action");
        CHECK(STREQ(pAdmin->pStatus, "already"), "result status");
    }
    DirectGate_Package_Clear(&pkg);

    /* ---- file ack / cancel ---- */
    CHECK(roundtrip(&pkg, &wire,
        DirectGate_Proto_BuildFileAck("tid-1", 12), NULL, 0) == 0, "file ack");
    CHECK(pkg.header.eType == DIRECTGATE_PKG_FILE, "file ack type");
    {
        directgate_pkg_file_t *pFile = (directgate_pkg_file_t*)pkg.pPackage;
        CHECK(pFile != NULL && STREQ(pFile->transfer.pTransferId, "tid-1"), "ack tid");
        CHECK(pFile->transfer.nChunkIndex == 12, "ack chunk index");
    }
    DirectGate_Package_Clear(&pkg);

    CHECK(roundtrip(&pkg, &wire,
        DirectGate_Proto_BuildFileCancel("tid-1", "user abort"), NULL, 0) == 0,
        "file cancel");
    DirectGate_Package_Clear(&pkg);

    /* ---- manager package with the full criteria set ---- */
    {
        xjson_obj_t *pHeader = DirectGate_Proto_BuildManager("search", NULL, "/tmp", NULL, 2);
        CHECK(pHeader != NULL, "manager header");
        XJSON_AddString(pHeader, "fileName", "*.log");
        XJSON_AddString(pHeader, "text", "error");
        XJSON_AddBool(pHeader, "recursive", XTRUE);
        XJSON_AddBool(pHeader, "insensitive", XTRUE);

        CHECK(roundtrip(&pkg, &wire, pHeader, NULL, 0) == 0, "manager");
        CHECK(pkg.header.eType == DIRECTGATE_PKG_MANAGER, "manager type");

        directgate_pkg_manager_t *pMgr = (directgate_pkg_manager_t*)pkg.pPackage;
        CHECK(pMgr != NULL && STREQ(pMgr->pAction, "search"), "manager action");
        CHECK(STREQ(pMgr->pPath, "/tmp"), "manager path");
        CHECK(STREQ(pMgr->pFileName, "*.log"), "manager file name");
        CHECK(STREQ(pMgr->pText, "error"), "manager text");
        CHECK(pMgr->bRecursive == XTRUE, "manager recursive");
        CHECK(pMgr->bInsensitive == XTRUE, "manager insensitive");
        DirectGate_Package_Clear(&pkg);
    }

    /* ---- exec: the request, a stream chunk and the exit ---- */
    {
        xjson_obj_t *pHeader = DirectGate_Proto_BuildExec("start", NULL, NULL, 7);
        CHECK(pHeader != NULL, "exec start header");
        XJSON_AddString(pHeader, "command", "ls -la");
        XJSON_AddString(pHeader, "cwd", "/srv");
        XJSON_AddU32(pHeader, "timeoutMs", 30000);
        XJSON_AddBool(pHeader, "stdin", XTRUE);

        CHECK(roundtrip(&pkg, &wire, pHeader, NULL, 0) == 0, "exec start");
        CHECK(pkg.header.eType == DIRECTGATE_PKG_EXEC && pkg.header.nSessionId == 7, "exec type and session");

        directgate_pkg_exec_t *pExec = (directgate_pkg_exec_t*)pkg.pPackage;
        CHECK(pExec != NULL && STREQ(pExec->pAction, "start"), "exec action");
        CHECK(STREQ(pExec->pCommand, "ls -la") && STREQ(pExec->pCwd, "/srv"), "exec command and directory");
        CHECK(pExec->nTimeoutMs == 30000 && pExec->bStdin == XTRUE, "exec timeout and stdin flag");
        CHECK(!pExec->bHasExitCode && pExec->data.nPayloadLength == 0, "a start carries no exit and no bytes");
        CHECK(!pExec->bHasOutputMax && !pExec->bBadOutputMax && !pExec->bTruncated, "a start without a limit has none");
        DirectGate_Package_Clear(&pkg);

        /* An output limit: 0 and the largest 32-bit count are limits too; anything else is malformed, never "none" */
        const uint64_t nGood[3] = { 0, 131073, 4294967295ULL };
        for (int i = 0; i < 3; i++)
        {
            pHeader = DirectGate_Proto_BuildExec("start", NULL, NULL, 7);
            CHECK(pHeader != NULL, "exec start header with a limit");
            XJSON_AddU64(pHeader, "outputMax", nGood[i]);
            CHECK(roundtrip(&pkg, &wire, pHeader, NULL, 0) == 0, "exec start with a limit");
            pExec = (directgate_pkg_exec_t*)pkg.pPackage;
            CHECK(pExec != NULL && pExec->bHasOutputMax && !pExec->bBadOutputMax && pExec->nOutputMax == (uint32_t)nGood[i],
                "a whole number of bytes is read as the limit");
            DirectGate_Package_Clear(&pkg);
        }

        for (int i = 0; i < 7; i++)
        {
            pHeader = DirectGate_Proto_BuildExec("start", NULL, NULL, 7);
            CHECK(pHeader != NULL, "exec start header with a malformed limit");
            if (i == 0) XJSON_AddString(pHeader, "outputMax", "100");
            else if (i == 6) XJSON_AddString(pHeader, "outputMax", "0");
            else if (i == 1) XJSON_AddInt(pHeader, "outputMax", -1);
            else if (i == 2) XJSON_AddFloat(pHeader, "outputMax", 2.5);
            else if (i == 3) XJSON_AddU64(pHeader, "outputMax", 4294967296ULL);
            else if (i == 4) XJSON_AddBool(pHeader, "outputMax", XTRUE);
            else XJSON_AddNull(pHeader, "outputMax");
            CHECK(roundtrip(&pkg, &wire, pHeader, NULL, 0) == 0, "exec start with a malformed limit");
            pExec = (directgate_pkg_exec_t*)pkg.pPackage;
            CHECK(pExec != NULL && pExec->bHasOutputMax && pExec->bBadOutputMax && pExec->nOutputMax == 0,
                "a limit that is not a whole number of bytes is marked malformed");
            DirectGate_Package_Clear(&pkg);
        }

        const uint8_t sChunk[5] = { 'o', 'u', 't', 0x00, 0xff };
        pHeader = DirectGate_Proto_BuildExec("output", NULL, NULL, 7);
        CHECK(pHeader != NULL, "exec output header");
        XJSON_AddString(pHeader, "stream", "stderr");
        CHECK(roundtrip(&pkg, &wire, pHeader, sChunk, sizeof(sChunk)) == 0, "exec output");
        pExec = (directgate_pkg_exec_t*)pkg.pPackage;
        CHECK(pExec != NULL && STREQ(pExec->pStream, "stderr"), "exec output stream");
        CHECK(pExec->data.nPayloadLength == sizeof(sChunk) && !memcmp(pExec->data.pPayload, sChunk, sizeof(sChunk)),
            "exec output bytes, binary included, arrive as sent");
        DirectGate_Package_Clear(&pkg);

        /* An exit code of 0 is still an exit code: present is not the same as non-zero */
        pHeader = DirectGate_Proto_BuildExec("exit", "ok", NULL, 7);
        CHECK(pHeader != NULL, "exec exit header");
        XJSON_AddInt(pHeader, "exitCode", 0);
        CHECK(roundtrip(&pkg, &wire, pHeader, NULL, 0) == 0, "exec exit");
        pExec = (directgate_pkg_exec_t*)pkg.pPackage;
        CHECK(pExec != NULL && pExec->bHasExitCode && pExec->nExitCode == 0 && STREQ(pExec->pStatus, "ok"),
            "a zero exit code is reported as present");
        CHECK(!pExec->bTruncated, "an exit that says nothing of dropped output dropped none");
        DirectGate_Package_Clear(&pkg);

        pHeader = DirectGate_Proto_BuildExec("exit", "ok", NULL, 7);
        CHECK(pHeader != NULL, "exec exit header with dropped output");
        XJSON_AddInt(pHeader, "exitCode", 0);
        XJSON_AddBool(pHeader, "truncated", XTRUE);
        CHECK(roundtrip(&pkg, &wire, pHeader, NULL, 0) == 0, "exec exit with dropped output");
        pExec = (directgate_pkg_exec_t*)pkg.pPackage;
        CHECK(pExec != NULL && pExec->bTruncated, "an exit reports output dropped past the limit");
        DirectGate_Package_Clear(&pkg);

        pHeader = DirectGate_Proto_BuildExec("exit", "ok", NULL, 7);
        XJSON_AddInt(pHeader, "exitCode", 137);
        XJSON_AddString(pHeader, "signal", "KILL");
        XJSON_AddBool(pHeader, "timedOut", XTRUE);
        CHECK(roundtrip(&pkg, &wire, pHeader, NULL, 0) == 0, "exec timed-out exit");
        pExec = (directgate_pkg_exec_t*)pkg.pPackage;
        CHECK(pExec != NULL && pExec->nExitCode == 137 && STREQ(pExec->pSignal, "KILL") && pExec->bTimedOut,
            "a killed command reports its code, its signal and its timeout");
        DirectGate_Package_Clear(&pkg);

        /* A payload larger than the bytes that follow the header is refused, not read past */
        pHeader = DirectGate_Proto_BuildExec("input", NULL, NULL, 7);
        CHECK(pHeader != NULL, "exec input header");
        XByteBuffer_Reset(&wire);
        CHECK(DirectGate_Proto_Build(&wire, pHeader, sChunk, sizeof(sChunk), XFALSE), "serialize exec input");
        XJSON_FreeObject(pHeader);
        CHECK(!DirectGate_Package_Parse(&pkg, wire.pData, wire.nUsed - 1), "a truncated exec payload is rejected");
        CHECK(pkg.pPackage == NULL, "a rejected exec package leaves nothing allocated");
        CHECK(DirectGate_Package_Parse(&pkg, wire.pData, wire.nUsed), "the complete exec input parses");
        DirectGate_Package_Clear(&pkg);

        /* Never one of the types a client takes in the clear, before authentication or after */
        CHECK(!DirectGate_Proto_ClientAcceptsPlain(DIRECTGATE_PKG_EXEC, XFALSE), "exec is never taken in the clear pre-auth");
        CHECK(!DirectGate_Proto_ClientAcceptsPlain(DIRECTGATE_PKG_EXEC, XTRUE), "exec is never taken in the clear post-auth");
        CHECK(!DirectGate_Proto_IsClientPreAuthType("exec"), "a client never sends exec before authenticating");
    }

    /* ---- forward: a request, its answers and a stream's bytes; every count a whole number that fits ---- */
    {
        xjson_obj_t *pHeader = DirectGate_Proto_BuildForward("open", 3, 9);
        CHECK(pHeader != NULL, "forward open header");
        XJSON_AddString(pHeader, "host", "localhost");
        XJSON_AddU32(pHeader, "port", 65535);
        XJSON_AddU32(pHeader, "window", 1048576);
        CHECK(roundtrip(&pkg, &wire, pHeader, NULL, 0) == 0, "forward open");
        CHECK(pkg.header.eType == DIRECTGATE_PKG_FORWARD && pkg.header.nSessionId == 9, "forward type and session");

        directgate_pkg_forward_t *pFwd = (directgate_pkg_forward_t*)pkg.pPackage;
        CHECK(pFwd != NULL && STREQ(pFwd->pAction, "open") && pFwd->nStream == 3, "forward action and stream");
        CHECK(STREQ(pFwd->pHost, "localhost") && pFwd->nPort == 65535 && pFwd->nWindow == 1048576 && !pFwd->bBadNumber,
            "forward target and window, the highest port included");
        CHECK(!pFwd->nRef && !pFwd->nBytes && !pFwd->nStreams && !xstrused(pFwd->pStatus) && !xstrused(pFwd->pReason) &&
            !pFwd->data.nPayloadLength, "what an open does not carry reads as none");
        DirectGate_Package_Clear(&pkg);

        pHeader = DirectGate_Proto_BuildForward("checked", 0, 9);
        CHECK(pHeader != NULL, "forward checked header");
        CHECK(XJSON_GetObject(pHeader, "stream") == NULL, "a message for no stream names none");
        XJSON_AddU32(pHeader, "ref", 4);
        XJSON_AddString(pHeader, "status", "failed");
        XJSON_AddString(pHeader, "reason", "denied");
        CHECK(roundtrip(&pkg, &wire, pHeader, NULL, 0) == 0, "forward checked");
        pFwd = (directgate_pkg_forward_t*)pkg.pPackage;
        CHECK(pFwd != NULL && !pFwd->nStream && pFwd->nRef == 4 && STREQ(pFwd->pStatus, "failed") &&
            STREQ(pFwd->pReason, "denied"), "a check's answer carries its ref, status and reason, and no stream");
        DirectGate_Package_Clear(&pkg);

        pHeader = DirectGate_Proto_BuildForward("ready", 0, 9);
        CHECK(pHeader != NULL, "forward ready header");
        XJSON_AddU32(pHeader, "streams", 64);
        CHECK(roundtrip(&pkg, &wire, pHeader, NULL, 0) == 0, "forward ready");
        pFwd = (directgate_pkg_forward_t*)pkg.pPackage;
        CHECK(pFwd != NULL && pFwd->nStreams == 64, "ready says how many streams a session may have");
        DirectGate_Package_Clear(&pkg);

        pHeader = DirectGate_Proto_BuildForward("window", 5, 9);
        CHECK(pHeader != NULL, "forward window header");
        XJSON_AddU32(pHeader, "bytes", 4294967295U);
        CHECK(roundtrip(&pkg, &wire, pHeader, NULL, 0) == 0, "forward window");
        pFwd = (directgate_pkg_forward_t*)pkg.pPackage;
        CHECK(pFwd != NULL && pFwd->nStream == 5 && pFwd->nBytes == 4294967295U && !pFwd->bBadNumber,
            "a grant is read whole, up to the largest 32-bit count");
        DirectGate_Package_Clear(&pkg);

        const uint8_t sBytes[4] = { 0x00, 0xff, '\n', 0x1b };
        pHeader = DirectGate_Proto_BuildForward("data", 7, 9);
        CHECK(pHeader != NULL, "forward data header");
        CHECK(roundtrip(&pkg, &wire, pHeader, sBytes, sizeof(sBytes)) == 0, "forward data");
        pFwd = (directgate_pkg_forward_t*)pkg.pPackage;
        CHECK(pFwd != NULL && pFwd->data.nPayloadLength == sizeof(sBytes) && !memcmp(pFwd->data.pPayload, sBytes, sizeof(sBytes)),
            "a stream's bytes, binary included, arrive as sent");
        DirectGate_Package_Clear(&pkg);

        /* Anything but a whole number that fits marks the message malformed, and reads as none: never truncated */
        const char *pFields[] = { "stream", "ref", "port", "window", "bytes", "streams" };
        for (size_t nField = 0; nField < sizeof(pFields) / sizeof(pFields[0]); nField++)
        {
            for (int i = 0; i < 6; i++)
            {
                pHeader = DirectGate_Proto_BuildForward("open", 0, 9);
                CHECK(pHeader != NULL, "forward header with a malformed count");
                if (i == 0) XJSON_AddString(pHeader, pFields[nField], "1");
                else if (i == 1) XJSON_AddInt(pHeader, pFields[nField], -1);
                else if (i == 2) XJSON_AddFloat(pHeader, pFields[nField], 2.5);
                else if (i == 3) XJSON_AddU64(pHeader, pFields[nField], 4294967296ULL);
                else if (i == 4) XJSON_AddBool(pHeader, pFields[nField], XTRUE);
                else XJSON_AddNull(pHeader, pFields[nField]);

                CHECK(roundtrip(&pkg, &wire, pHeader, NULL, 0) == 0, "forward with a malformed count");
                pFwd = (directgate_pkg_forward_t*)pkg.pPackage;
                if (pFwd == NULL || !pFwd->bBadNumber)
                    fprintf(stderr, "protocol_builders_smoke: forward %s, case %d, not marked malformed\n", pFields[nField], i);
                CHECK(pFwd != NULL && pFwd->bBadNumber, "a malformed count marks the message");
                CHECK(!pFwd->nStream && !pFwd->nRef && !pFwd->nPort && !pFwd->nWindow && !pFwd->nBytes && !pFwd->nStreams,
                    "and is read as none");
                DirectGate_Package_Clear(&pkg);
            }
        }

        /* A port past 65535 is no port: refused, never truncated into one */
        pHeader = DirectGate_Proto_BuildForward("check", 0, 9);
        CHECK(pHeader != NULL, "forward check header");
        XJSON_AddU32(pHeader, "port", 65536 + 22);
        CHECK(roundtrip(&pkg, &wire, pHeader, NULL, 0) == 0, "forward check past the last port");
        pFwd = (directgate_pkg_forward_t*)pkg.pPackage;
        CHECK(pFwd != NULL && pFwd->bBadNumber && pFwd->nPort == 0, "a port past 65535 is malformed, not port 22");
        DirectGate_Package_Clear(&pkg);

        /* A payload larger than the bytes that follow the header is refused, not read past */
        pHeader = DirectGate_Proto_BuildForward("data", 7, 9);
        CHECK(pHeader != NULL, "forward data header");
        XByteBuffer_Reset(&wire);
        CHECK(DirectGate_Proto_Build(&wire, pHeader, sBytes, sizeof(sBytes), XFALSE), "serialize forward data");
        XJSON_FreeObject(pHeader);
        CHECK(!DirectGate_Package_Parse(&pkg, wire.pData, wire.nUsed - 1), "a truncated forward payload is rejected");
        CHECK(pkg.pPackage == NULL, "a rejected forward package leaves nothing allocated");
        CHECK(DirectGate_Package_Parse(&pkg, wire.pData, wire.nUsed), "the complete forward data parses");
        DirectGate_Package_Clear(&pkg);

        /* Sealed always: never taken in the clear, never sent before authenticating */
        CHECK(!DirectGate_Proto_ClientAcceptsPlain(DIRECTGATE_PKG_FORWARD, XFALSE), "forward is never taken plain pre-auth");
        CHECK(!DirectGate_Proto_ClientAcceptsPlain(DIRECTGATE_PKG_FORWARD, XTRUE), "forward is never taken plain post-auth");
        CHECK(!DirectGate_Proto_IsClientPreAuthType("forward"), "a client never sends forward before authenticating");
    }

    /*
     * What a client is allowed to put on the wire before it authenticates.
     * The relay disconnects a client session that sends anything but role or
     * auth while unauthenticated, and dg's Windows tick used to poll the
     * console geometry from the moment the socket connected - so the first
     * resize, one second in, killed every Windows session before the password
     * was ever checked. The types are taken off real builders through the
     * wire, so renaming one is caught here too.
     */
    {
        struct { xjson_obj_t *pHdr; xbool_t bAllowed; const char *pName; } cases[] = {
            { DirectGate_Proto_BuildRole("client", "dev-42"), XTRUE, "role" },
            { DirectGate_Proto_BuildAuthHello("dev-42", "0aff", "n0nce", 5), XTRUE, "auth hello" },
            { DirectGate_Proto_BuildAuthKeyHello("dev-42", "cpub", "ceph", "ab12", 5), XTRUE, "key hello" },
            { DirectGate_Proto_BuildResize(30, 120, 0, 0, 5), XFALSE, "resize" },
            { DirectGate_Proto_BuildCmd("start", NULL, NULL, "terminal", 5), XFALSE, "cmd start" },
            { DirectGate_Proto_BuildKeepalive("pong", 5), XFALSE, "keepalive pong" },
            { DirectGate_Proto_BuildData(5), XFALSE, "data" },
            { DirectGate_Proto_BuildAdmin("add-key", "cpub", NULL, NULL, 5), XFALSE, "admin add-key" },
        };

        size_t nCases = sizeof(cases) / sizeof(cases[0]);
        for (size_t i = 0; i < nCases; i++)
        {
            CHECK(roundtrip(&pkg, &wire, cases[i].pHdr, NULL, 0) == 0, cases[i].pName);
            CHECK(DirectGate_Proto_IsClientPreAuthType(pkg.header.pType) == cases[i].bAllowed,
                cases[i].pName);
            DirectGate_Package_Clear(&pkg);
        }

        CHECK(!DirectGate_Proto_IsClientPreAuthType(NULL), "NULL type is not sendable");
        CHECK(!DirectGate_Proto_IsClientPreAuthType(""), "empty type is not sendable");
        CHECK(!DirectGate_Proto_IsClientPreAuthType("no-such-type"),
            "unknown type is not sendable");
    }

    /*
     * What a client takes in the clear. dg used to gate only data, file, manager, resize, webrtc and admin, and
     * only once authenticated and only when the header carried a session id - so before auth the relay could write
     * to the terminal, drop a file into the working directory or answer add-key with "ok", and after auth a sid of
     * 0 got the same through, as did an unencrypted auth that restarts the handshake.
     */
    {
        struct { directgate_pkg_type_t eType; xbool_t bPreAuth; xbool_t bPostAuth; const char *pName; } cases[] = {
            { DIRECTGATE_PKG_ERROR, XTRUE, XTRUE, "error" },
            { DIRECTGATE_PKG_STATUS, XTRUE, XTRUE, "status" },
            { DIRECTGATE_PKG_AUTH, XTRUE, XFALSE, "auth" },
            { DIRECTGATE_PKG_CMD, XTRUE, XFALSE, "cmd" },
            { DIRECTGATE_PKG_KEEPALIVE, XTRUE, XFALSE, "keepalive" },
            { DIRECTGATE_PKG_DATA, XFALSE, XFALSE, "data" },
            { DIRECTGATE_PKG_FILE, XFALSE, XFALSE, "file" },
            { DIRECTGATE_PKG_WEBRTC, XFALSE, XFALSE, "webrtc" },
            { DIRECTGATE_PKG_ADMIN, XFALSE, XFALSE, "admin" },
            { DIRECTGATE_PKG_MANAGER, XFALSE, XFALSE, "manager" },
            { DIRECTGATE_PKG_RESIZE, XFALSE, XFALSE, "resize" },
            { DIRECTGATE_PKG_ROLE, XFALSE, XFALSE, "role" },
            { DIRECTGATE_PKG_VERIFY, XFALSE, XFALSE, "verify" },
            { DIRECTGATE_PKG_NONE, XFALSE, XFALSE, "none" },
        };

        size_t nCases = sizeof(cases) / sizeof(cases[0]);
        for (size_t i = 0; i < nCases; i++)
        {
            CHECK(DirectGate_Proto_ClientAcceptsPlain(cases[i].eType, XFALSE) == cases[i].bPreAuth, cases[i].pName);
            CHECK(DirectGate_Proto_ClientAcceptsPlain(cases[i].eType, XTRUE) == cases[i].bPostAuth, cases[i].pName);
        }
    }

    /* ---- malformed wire: must be rejected, never crash ---- */

    /* Keep one valid packet around to mutate */
    xjson_obj_t *pHeader = DirectGate_Proto_BuildStatus("ready", 1);
    CHECK(pHeader != NULL, "mutation base header");
    XByteBuffer_Reset(&wire);
    CHECK(DirectGate_Proto_Build(&wire, pHeader, (const uint8_t*)"x", 1, XFALSE),
        "mutation base build");
    XJSON_FreeObject(pHeader);

    /* Truncations at every interesting boundary */
    CHECK(!DirectGate_Package_Parse(&pkg, wire.pData, 0), "empty wire");
    CHECK(!DirectGate_Package_Parse(&pkg, wire.pData, 1), "one byte wire");
    CHECK(!DirectGate_Package_Parse(&pkg, wire.pData, DIRECTGATE_PROTO_PREAMBLE_SIZE - 1),
        "truncated preamble");
    CHECK(!DirectGate_Package_Parse(&pkg, wire.pData, DIRECTGATE_PROTO_PREAMBLE_SIZE),
        "preamble only");
    CHECK(!DirectGate_Package_Parse(&pkg, wire.pData, DIRECTGATE_PROTO_PREAMBLE_SIZE + 5),
        "truncated header");

    /* Header length claiming more bytes than the buffer holds */
    {
        uint8_t sOversize[16];
        memset(sOversize, 0, sizeof(sOversize));
        sOversize[0] = 0xff;
        sOversize[1] = 0xff;
        sOversize[2] = 0xff;
        sOversize[3] = 0x7f;
        CHECK(!DirectGate_Package_Parse(&pkg, sOversize, sizeof(sOversize)),
            "oversized header length");
    }

    /* Valid length prefix but garbage instead of a JSON header */
    {
        uint8_t sGarbage[12];
        memset(sGarbage, 0, sizeof(sGarbage));
        sGarbage[0] = 8; /* nHdrLen = 8 */
        memcpy(&sGarbage[4], "notjson!", 8);
        CHECK(!DirectGate_Package_Parse(&pkg, sGarbage, sizeof(sGarbage)),
            "non-JSON header");
    }

    /* Valid JSON header with an unknown type string */
    {
        const char *pJson = "{\"type\":\"no-such-type\",\"version\":1,\"sessionId\":1}";
        size_t nJsonLen = strlen(pJson);

        xbyte_buffer_t bad;
        XByteBuffer_Init(&bad, XSTDNON, XFALSE);
        uint8_t sPre[4] = { (uint8_t)nJsonLen, 0, 0, 0 };
        CHECK(XByteBuffer_Add(&bad, sPre, 4) > 0, "unknown-type preamble");
        CHECK(XByteBuffer_Add(&bad, (const uint8_t*)pJson, nJsonLen) > 0,
            "unknown-type header");
        CHECK(!DirectGate_Package_Parse(&pkg, bad.pData, bad.nUsed),
            "unknown package type rejected");
        XByteBuffer_Clear(&bad);
    }

    /* Zero-length header */
    {
        uint8_t sZero[8];
        memset(sZero, 0, sizeof(sZero));
        CHECK(!DirectGate_Package_Parse(&pkg, sZero, sizeof(sZero)),
            "zero header length");
    }

    /* Header lengths that make (PREAMBLE + nHdrLen) wrap where size_t is 32
     * bits wide. The bound has to be computed by subtracting from the bytes
     * that are actually present; adding to them let a four-byte packet claim a
     * 4 GB header on ARMHF and walk the JSON parser off the allocation. These
     * are rejected on any word size, but only a 32-bit build regresses. */
    {
        static const uint32_t sWrapping[] = {
            0xFFFFFFFFu, /* + 4 wraps to 3  */
            0xFFFFFFFEu, /* + 4 wraps to 2  */
            0xFFFFFFFDu, /* + 4 wraps to 1  */
            0xFFFFFFFCu  /* + 4 wraps to 0  */
        };

        for (size_t i = 0; i < sizeof(sWrapping) / sizeof(sWrapping[0]); i++)
        {
            uint8_t sWrap[16];
            memset(sWrap, 0, sizeof(sWrap));

            sWrap[0] = (uint8_t)(sWrapping[i] & 0xff);
            sWrap[1] = (uint8_t)((sWrapping[i] >> 8) & 0xff);
            sWrap[2] = (uint8_t)((sWrapping[i] >> 16) & 0xff);
            sWrap[3] = (uint8_t)((sWrapping[i] >> 24) & 0xff);

            /* Every prefix length, including the smallest packet that carries a
             * preamble at all - which is the one the wrap made pass. */
            CHECK(!DirectGate_Package_Parse(&pkg, sWrap, DIRECTGATE_PROTO_PREAMBLE_SIZE),
                "wrapping header length, preamble-sized packet");
            CHECK(!DirectGate_Package_Parse(&pkg, sWrap, sizeof(sWrap)),
                "wrapping header length");
        }
    }

    /* payloadSize near UINT32_MAX wraps (offset + payload) the same way, which
     * handed the caller a live pointer with a 4 GB length attached. */
    {
        const char *pJson =
            "{\"type\":\"data\",\"version\":1,\"sessionId\":1,\"payloadSize\":4294967280}";
        size_t nJsonLen = strlen(pJson);

        xbyte_buffer_t bad;
        XByteBuffer_Init(&bad, XSTDNON, XFALSE);
        uint8_t sPre[4] = { (uint8_t)nJsonLen, 0, 0, 0 };
        CHECK(XByteBuffer_Add(&bad, sPre, 4) > 0, "wrapping payload preamble");
        CHECK(XByteBuffer_Add(&bad, (const uint8_t*)pJson, nJsonLen) > 0,
            "wrapping payload header");
        CHECK(XByteBuffer_Add(&bad, (const uint8_t*)"payload", 7) > 0,
            "wrapping payload body");
        CHECK(!DirectGate_Package_Parse(&pkg, bad.pData, bad.nUsed),
            "wrapping payload size rejected");
        XByteBuffer_Clear(&bad);
    }

    /* The other half of the same bound: a header that exactly fills the packet
     * is legal and must still parse, so a future tightening cannot go one byte
     * too far and reject every payload-less message. */
    {
        const char *pJson = "{\"type\":\"status\",\"version\":1,\"sessionId\":1,\"status\":\"ready\"}";
        size_t nJsonLen = strlen(pJson);

        xbyte_buffer_t exact;
        XByteBuffer_Init(&exact, XSTDNON, XFALSE);
        uint8_t sPre[4] = { (uint8_t)nJsonLen, 0, 0, 0 };
        CHECK(XByteBuffer_Add(&exact, sPre, 4) > 0, "exact-fit preamble");
        CHECK(XByteBuffer_Add(&exact, (const uint8_t*)pJson, nJsonLen) > 0,
            "exact-fit header");

        CHECK(DirectGate_Package_Parse(&pkg, exact.pData, exact.nUsed),
            "header exactly filling the packet accepted");
        DirectGate_Package_Clear(&pkg);

        /* One byte short of that is still a truncated header. */
        CHECK(!DirectGate_Package_Parse(&pkg, exact.pData, exact.nUsed - 1),
            "header one byte past the packet rejected");
        XByteBuffer_Clear(&exact);
    }

    XByteBuffer_Clear(&wire);

    puts("protocol_builders_smoke: OK");
    return 0;
}
