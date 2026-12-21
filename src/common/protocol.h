/*!
 * @file directgate-agent/src/common/protocol.h
 * @brief JSON protocol helpers for directgate transport.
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

#ifndef __DIRECTGATE_PROTOCOL_H__
#define __DIRECTGATE_PROTOCOL_H__

#include "includes.h"
#include "e2e.h"
#include <inttypes.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DIRECTGATE_PROTO_PREAMBLE_SIZE 4
#define DIRECTGATE_PROTOCOL_VERSION    1

typedef enum {
    DIRECTGATE_PKG_NONE = (int)0,
    DIRECTGATE_PKG_CMD,
    DIRECTGATE_PKG_AUTH,
    DIRECTGATE_PKG_ROLE,
    DIRECTGATE_PKG_ERROR,
    DIRECTGATE_PKG_STATUS,
    DIRECTGATE_PKG_DATA,
    DIRECTGATE_PKG_FILE,
    DIRECTGATE_PKG_ENCRYPTED,
    DIRECTGATE_PKG_KEEPALIVE,
    DIRECTGATE_PKG_MANAGER,
    DIRECTGATE_PKG_RESIZE,
    DIRECTGATE_PKG_VERIFY,
    DIRECTGATE_PKG_WEBRTC,
    DIRECTGATE_PKG_ADMIN,
    DIRECTGATE_PKG_EXEC,
    DIRECTGATE_PKG_FORWARD
} directgate_pkg_type_t;

typedef struct directgate_pkg_header_ {
    directgate_pkg_type_t eType;
    const char *pType;
    uint32_t nProtoVersion;
    uint32_t nSessionId;
    uint32_t nPacketId;
} directgate_pkg_header_t;

typedef struct directgate_pkg_auth_ {
    const char *pAction;
    const char *pMethod;         /* "srp" (default) or "key" */
    const char *pDeviceId;
    /* SRP-specific */
    const char *pA;
    const char *pB;
    const char *pM1;
    const char *pM2;
    const char *pSalt;
    uint32_t nSuite;
    /* Shared */
    const char *pNonce;
    const char *pStatus;
    const char *pReason;
    /* Key-auth specific (base64 for binary, hex for 32-byte scalars). */
    const char *pClientPub;      /* Ed25519 client identity pubkey, base64 */
    const char *pAgentPub;       /* Ed25519 agent identity pubkey, base64 */
    const char *pClientEph;      /* X25519 client ephemeral pubkey, base64 */
    const char *pAgentEph;       /* X25519 agent ephemeral pubkey, base64 */
    const char *pChallenge;      /* 32-byte challenge, hex */
    const char *pAgentSig;       /* Ed25519 signature from agent, base64 */
    const char *pClientSig;      /* Ed25519 signature from client, base64 */
    const char *pDesktopShareId; /* Ephemeral desktop-only SRP credential. */
    xbool_t bPreLogon;           /* Agent result: only "desktop" mode is available. */
    xbool_t bExec;               /* Agent result: the agent runs non-interactive commands (mode "exec"). */
    xbool_t bRemote;             /* Agent result: the agent keeps remote sessions (mode "remote"). */
    xbool_t bForward;            /* Agent result: the agent forwards connections (mode "forward"); a hint only */
} directgate_pkg_auth_t;

typedef struct directgate_pkg_verify_ {
    const char *pAction;
    const char *pAccessToken;
    const char *pRequestId;
    const char *pStatus;
    const char *pReason;
    uint64_t nExp;
} directgate_pkg_verify_t;

typedef struct directgate_pkg_data_ {
    const char *pPayloadType;
    const uint8_t *pPayload;
    size_t nPayloadLength;
    xbool_t bEncrypted;
} directgate_pkg_data_t;

typedef struct directgate_pkg_transfer_ {
    const char *pTransferId;
    const char *pFileName;
    uint64_t nFileSize;
    uint32_t nChunks;
    uint32_t nChunkSize;
    uint32_t nChunkIndex;
    const char *pSha256;
} directgate_pkg_transfer_t;

typedef struct directgate_pkg_file_ {
    directgate_pkg_transfer_t transfer;
    directgate_pkg_data_t data;
    const char *pAction;
} directgate_pkg_file_t;

typedef struct directgate_pkg_size_ {
    uint32_t nRows;
    uint32_t nCols;
    uint32_t nWidth;
    uint32_t nHeight;
} directgate_pkg_size_t;

typedef struct directgate_pkg_role_ {
    const char *pRole;
    const char *pDeviceId;
    const char *pAccessToken;
} directgate_pkg_role_t;

typedef struct directgate_pkg_manager_ {
    directgate_pkg_data_t data;     /* The JSON a list or search answer carries */
    const char *pAction;
    const char *pPath;
    const char *pFileName;
    const char *pText;
    const char *pTargetPath;
    const char *pPermissions;
    const char *pTypes;
    const char *pMinSize;
    const char *pMaxSize;
    const char *pFileSize;
    const char *pLinkCount;
    xbool_t bForce;
    xbool_t bCancel;
    xbool_t bRecursive;
    xbool_t bInsensitive;
    xbool_t bSearchLines;
    xbool_t bMatchOnly;
} directgate_pkg_manager_t;

typedef struct directgate_pkg_status_ {
    const char *pStatus;
    uint32_t nRateBytes;            /* "limit": what one client session may move through the relay per second, each way */
    uint32_t nBurstBytes;           /* "limit": ... and at once, after a pause */
} directgate_pkg_status_t;

typedef struct directgate_pkg_error_ {
    const char *pReason;
} directgate_pkg_error_t;

typedef struct directgate_pkg_keepalive_ {
    const char *pAction;
} directgate_pkg_keepalive_t;

typedef struct directgate_pkg_webrtc_ {
    const char *pAction;
} directgate_pkg_webrtc_t;

typedef struct directgate_pkg_cmd_ {
    const char *pAction;
    const char *pMode;
} directgate_pkg_cmd_t;

typedef struct directgate_pkg_admin_ {
    const char *pAction;
    const char *pClientPub;
    const char *pStatus;
    const char *pReason;
    const char *pShareId;
    const char *pSalt;
    const char *pVerifier;
    xjson_obj_t *pLabel;            /* add-key: the label as sent, NULL when left out; checked by the agent */
    xjson_obj_t *pScope;            /* add-key: the scope as sent, read with DirectGate_KeyScope_FromJson */
    uint32_t nTtlSeconds;
} directgate_pkg_admin_t;

/* A non-interactive command (session mode "exec"): its request, its streams and its exit, see docs/protocol.md */
typedef struct directgate_pkg_exec_ {
    directgate_pkg_data_t data;     /* output (host -> client) and input (client -> host) bytes */
    const char *pAction;            /* start, started, output, input, eof, signal, exit */
    const char *pCommand;
    const char *pCwd;
    const char *pStream;            /* stdout or stderr */
    const char *pSignal;            /* INT, TERM, KILL or HUP */
    const char *pStatus;
    const char *pReason;
    uint32_t nTimeoutMs;
    uint32_t nOutputMax;            /* start, with bHasOutputMax: bytes of each stream the client wants */
    int nExitCode;
    xbool_t bHasExitCode;
    xbool_t bHasOutputMax;
    xbool_t bBadOutputMax;          /* start: outputMax given, but not a whole number of bytes up to UINT32_MAX */
    xbool_t bStdin;
    xbool_t bTimedOut;
    xbool_t bTruncated;             /* exit: output past outputMax was dropped */
} directgate_pkg_exec_t;

/* Port forwarding (session mode "forward"): connections the device opens for the client and the bytes of each, see
   docs/protocol.md. A number field that is present but not a whole number in range is reported, never read as 0. */
typedef struct directgate_pkg_forward_ {
    directgate_pkg_data_t data;     /* data: the stream's bytes */
    const char *pAction;            /* ready, check, checked, open, opened, data, window, eof, close */
    const char *pHost;              /* check, open: the address to connect to, numeric or "localhost" */
    const char *pStatus;            /* checked, opened: ok or failed */
    const char *pReason;            /* checked and opened that failed, close: why */
    uint32_t nStream;               /* open .. close: the stream, chosen by the client */
    uint32_t nRef;                  /* check, checked: which request the answer is for */
    uint32_t nPort;                 /* check, open: 1 to 65535, 0 when missing or out of range */
    uint32_t nWindow;               /* open, opened: credit granted for the other side's first bytes */
    uint32_t nBytes;                /* window: credit added */
    uint32_t nStreams;              /* ready: streams one session may have open at once */
    xbool_t bBadNumber;
} directgate_pkg_forward_t;

typedef struct directgate_pkg_ {
    directgate_pkg_header_t header;
    xjson_t jsonHeader;
    void *pPackage;
} directgate_pkg_t;

void DirectGate_Package_Clear(directgate_pkg_t *pPkg);
xbool_t DirectGate_Package_Parse(directgate_pkg_t *pPkg, const uint8_t *pData, size_t nSize);

/* Fills only pPkg->header, without building the header's JSON tree, for the packets a relay forwards without
   looking inside: encrypted, webrtc, resize and status. XTRUE means DirectGate_Package_Parse accepts the packet
   and reports the same header for it. pPackage stays NULL, so a caller that needs a package's own fields, or gets
   XFALSE - any other type, invalid input, a header XJSON_ScanFlat declines - runs DirectGate_Package_Parse.
   DirectGate_Package_Clear releases either. */
xbool_t DirectGate_Package_ParseRoute(directgate_pkg_t *pPkg, const uint8_t *pData, size_t nSize);

xbool_t DirectGate_Proto_Build(xbyte_buffer_t *pOut, xjson_obj_t *pHeader,
                               const uint8_t *pPayload, size_t nPayload,
                               xbool_t bEncrypted);

xjson_obj_t* DirectGate_Proto_NewHeader(const char *pType, uint32_t nSessionId);
xjson_obj_t* DirectGate_Proto_BuildData(uint32_t nSessionId);
xjson_obj_t* DirectGate_Proto_BuildRole(const char *pRole, const char *pDeviceId);
xjson_obj_t* DirectGate_Proto_BuildError(const char *pReason, uint32_t nSessionId);
xjson_obj_t* DirectGate_Proto_BuildStatus(const char *pStatus, uint32_t nSessionId);
xjson_obj_t* DirectGate_Proto_BuildKeepalive(const char *pAction, uint32_t nSessionId);
xjson_obj_t* DirectGate_Proto_BuildWebRTC(const char *pAction, uint32_t nSessionId);

xjson_obj_t* DirectGate_Proto_BuildVerify(const char *pAction, const char *pAccessToken,
                                          const char *pRequestId, uint64_t nExp,
                                          const char *pStatus, const char *pReason);

xjson_obj_t* DirectGate_Proto_BuildAuthHello(const char *pDeviceId, const char *pA,
                                             const char *pNonce, uint32_t nSessionId);

xjson_obj_t* DirectGate_Proto_BuildAuthProof(const char *pM1, uint32_t nSessionId);

xjson_obj_t* DirectGate_Proto_BuildAuthChallenge(const char *pSalt, const char *pB,
                                                 const char *pNonce, uint32_t nSuite,
                                                 uint32_t nSessionId);

/* bPreLogon marks an agent that is only reachable because nobody is logged on
 * yet (Windows pre-logon; see desktop.preLogon). It is carried on the auth
 * result rather than discovered later so a client knows before it picks a mode
 * that only "desktop" will be accepted. Absent means false: older agents never
 * enter that state, so a missing field and a false one mean the same thing. */
xjson_obj_t* DirectGate_Proto_BuildAuthResult(const char *pStatus, const char *pM2,
                                              const char *pReason, uint32_t nSessionId,
                                              xbool_t bPreLogon);

/* ---- Public-key auth variants (method="key") ----
 *
 * The agent stays cryptographically excluded from the relay path: every
 * key-auth field is either the peer's public-half bytes or a signature, so
 * a compromised relay cannot learn anything that lets it impersonate either
 * endpoint or decrypt the resulting session. */

xjson_obj_t* DirectGate_Proto_BuildAuthKeyHello(const char *pDeviceId,
                                                const char *pClientPubKeyB64,
                                                const char *pClientEphB64,
                                                const char *pNonceHex,
                                                uint32_t nSessionId);

xjson_obj_t* DirectGate_Proto_BuildAuthKeyChallenge(const char *pAgentPubKeyB64,
                                                    const char *pAgentEphB64,
                                                    const char *pNonceHex,
                                                    const char *pChallengeHex,
                                                    const char *pAgentSigB64,
                                                    uint32_t nSessionId);

xjson_obj_t* DirectGate_Proto_BuildAuthKeyProof(const char *pClientSigB64,
                                                uint32_t nSessionId);

xjson_obj_t* DirectGate_Proto_BuildCmd(const char *pAction, const char *pStatus,
                                       const char *pReason, const char *pMode,
                                       uint32_t nSessionId);

xjson_obj_t* DirectGate_Proto_BuildResize(uint32_t nRows, uint32_t nCols, uint32_t nXPixel,
                                          uint32_t nYPixel, uint32_t nSessionId);

xjson_obj_t* DirectGate_Proto_BuildManager(const char *pAction, const char *pStatus,
                                           const char *pPath, const char *pReason,
                                           uint32_t nSessionId);

xjson_obj_t* DirectGate_Proto_BuildExec(const char *pAction, const char *pStatus,
                                        const char *pReason, uint32_t nSessionId);

/* A "forward" header with its action and, when not 0, its stream: the caller adds what the action carries */
xjson_obj_t* DirectGate_Proto_BuildForward(const char *pAction, uint32_t nStream, uint32_t nSessionId);

xjson_obj_t* DirectGate_Proto_BuildAdmin(const char *pAction, const char *pClientPub,
                                         const char *pStatus, const char *pReason,
                                         uint32_t nSessionId);

xjson_obj_t* DirectGate_Proto_BuildFileStart(const char *pTransferId, const char *pName,
                                             uint64_t nSize, uint32_t nChunks,
                                             uint32_t nChunkSize);

xjson_obj_t* DirectGate_Proto_BuildFileChunk(const char *pTransferId, uint32_t nIndex);
xjson_obj_t* DirectGate_Proto_BuildFileEnd(const char *pTransferId, const char *pSha256);
xjson_obj_t* DirectGate_Proto_BuildFileAck(const char *pTransferId, uint32_t nIndex);
xjson_obj_t* DirectGate_Proto_BuildFileCancel(const char *pTransferId, const char *pReason);

xbool_t DirectGate_Proto_EncryptPackage(xbyte_buffer_t *pPkg, directgate_e2e_t *pE2E, uint32_t nSessionId);
xbool_t DirectGate_Proto_DecryptPackage(xbyte_buffer_t *pOut, const directgate_pkg_t *pPkg, directgate_e2e_t *pE2E);
xbool_t DirectGate_Proto_AddCC(xjson_obj_t *pHeader, directgate_e2e_t *pE2E, uint32_t nSessionEpoch);
xbool_t DirectGate_Proto_CheckCC(xbyte_buffer_t *pOut, directgate_e2e_t *pE2E);
xbool_t DirectGate_Proto_BindInnerSessionId(uint32_t nOuterSessionId, directgate_pkg_t *pInnerPkg);

/* The header names nSessionId, replacing the id it was built with: a session a client resumed has a new one */
xbool_t DirectGate_Proto_SetSessionId(xjson_obj_t *pHeader, uint32_t nSessionId);

/*
    The relay accepts only 'role' and 'auth' from a client session that has
    not authenticated yet; anything else earns an immediate disconnect with
    reason "auth required". Clients call this before transmitting so a stray
    pre-auth message is dropped locally instead of killing the session.
*/
xbool_t DirectGate_Proto_IsClientPreAuthType(const char *pType);

/*
    What a client may take in the clear. Before authentication the relay is the only party that can speak, so it
    gets the handshake's own types and nothing else: a data, file, webrtc or admin message at that point would be
    the relay writing to the terminal, dropping a file into the working directory or forging the add-key verdict.
    After authentication every message from the peer is encrypted, and only the relay's own error and status
    notices stay in the clear - an unencrypted auth by then would let the relay restart the handshake.
*/
xbool_t DirectGate_Proto_ClientAcceptsPlain(directgate_pkg_type_t eType, xbool_t bAuthenticated);

#ifdef __cplusplus
}
#endif

#endif
