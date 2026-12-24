/*!
 * @file directgate-agent/src/common/common.h
 * @brief Common utility functions.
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

#ifndef __DIRECTGATE_COMMON_H__
#define __DIRECTGATE_COMMON_H__

#include "includes.h"

size_t DirectGate_GetQueryValue(const char *pUri, const char *pKey, char *pBuffer, size_t nSize);

void DirectGate_TrimStringRight(char *pStr);
const char* DirectGate_SkipToken(const char *pStr);
const char* DirectGate_JumpWiteSpace(const char *pStr);
int DirectGate_RemoveNewLine(char *pStr, size_t *pLen);

xbool_t DirectGate_FindCRLF(const uint8_t *pData, size_t nSize, size_t *pOffset);
xbool_t DirectGate_ParseI64(const uint8_t *pData, size_t nLength, int64_t *pValue);
xbool_t DirectGate_IsAPIEndpointAllowed(const char *pUrl);

/* Copies text that came from a peer or another account for display on a terminal, replacing every control
 * character - C0, DEL, C1 (raw or UTF-8 encoded) and stray bytes that are not part of a UTF-8 sequence - with '?'.
 * Such text must never reach the terminal as an escape sequence. Returns the length written. */
size_t DirectGate_CopyDisplaySafe(char *pOut, size_t nSize, const char *pIn);

/* Writes pIn as the inside of a JSON string, the way the JSON writer escapes it: a quote, a backslash and the control
 * characters escaped, the rest as it is. For a body put together with a format string on the stack, where the JSON
 * writer would leave copies of a secret in freed memory. Values parsed from JSON come decoded, so one carrying any of
 * those characters has to be escaped again before it goes back into JSON. Returns the length written, or 0 with an
 * empty pOut when it does not fit: a value cut short would say something else. */
size_t DirectGate_JsonEscape(char *pOut, size_t nSize, const char *pIn);

/* What XAPI_DescribeStatus() is to a callback, for a status the event loop returned: "Failed to call
 * poll()/epoll_wait() (Bad file descriptor)", or the status alone when no system call failed. The error is the
 * one pEvents saved when the call failed, so it is valid only right after the call that returned eStatus. */
size_t DirectGate_DescribeEvents(const xevents_t *pEvents, xevent_status_t eStatus, char *pDst, size_t nSize);

/* The relay counterpart: wss only in production, ws as well in debug builds. The relay socket carries the access
 * token in its first message, so the agent and dg refuse a plaintext relay through the same rule. */
xbool_t DirectGate_IsRelayEndpointAllowed(const char *pUrl);
xbool_t DirectGate_EnsurePrivateFileParent(const char *pPath);
xbool_t DirectGate_WritePrivateFile(const char *pPath, const uint8_t *pData, size_t nSize);

/*
 * Grant one extra account full access to every private file this process
 * writes from now on (Windows only, no-op elsewhere). Pass NULL or "" to clear.
 *
 * The private DACL is protected and names only SYSTEM, Administrators and the
 * file's owner, which is normally exactly right: the agent runs as shell.user,
 * so shell.user owns everything it writes. The Windows pre-logon agent breaks
 * that assumption - it runs as SYSTEM, so a config it rewrote would come back
 * owned by SYSTEM with shell.user locked out of their own agent.json, and the
 * device would stop working at the moment somebody finally logged on.
 *
 * This is the Windows counterpart of DirectGate_ChownToUser on POSIX, which
 * hands the config to shell.user for the same reason. It self-heals: once the
 * normal agent writes the file again it is owned by shell.user outright.
 */
void DirectGate_SetPrivateFileGrantee(const char *pAccount);

/*!
 * @brief Encrypt a secret that has to stay in memory for long, in place, or - bGuard XFALSE - decrypt it again.
 *
 * On Windows with a key the system keeps for this process alone, so what a crash dump, the page file or a memory image
 * has of it is of no use; nLength is a multiple of 16 there. Elsewhere the data stays as it is, and the process that
 * keeps it is closed to core files and to tracing instead. XFALSE when the system refuses: the data is not to be used.
 */
xbool_t DirectGate_GuardMemory(void *pData, size_t nLength, xbool_t bGuard);

/* Convert backslash separators to forward slashes in place (Windows
   only, no-op elsewhere). Every Windows API accepts forward slashes,
   while raw backslashes inside generated JSON configs are invalid
   escape sequences - so every path the agent produces must use '/'. */
void DirectGate_PathToSlash(char *pPath);

/* The file this process runs, for it to run itself again: from the system,
   or from argv[0] - NULL for none - when that names a path. */
xbool_t DirectGate_GetSelfPath(char *pOut, size_t nSize, const char *pArgv0);

/* Home directory and account name of the current user
   (POSIX: $HOME / passwd db, Windows: %USERPROFILE% / GetUserName) */
size_t DirectGate_GetHomeDir(char *pBuf, size_t nSize);
size_t DirectGate_GetUserName(char *pBuf, size_t nSize);

/* Points OpenSSL at the host's CA bundle when the location compiled into
 * libcrypto is not present on this machine, which is the normal case for a
 * statically linked build. Call once, before any TLS connection.
 *
 * A no-op on Windows, where the roots come from the system certificate store
 * rather than a path (see XSock_LoadWinRootCerts in libxutils). */
void DirectGate_InitTrustStore(void);

/* Nonblocking, non-inherited notification descriptors, or two invalid FDs
 * on failure. Windows uses a socket pair so WSAPoll can watch it. */
XSTATUS DirectGate_CreateNotifyPair(XSOCKET pFds[2]);

xbool_t DirectGate_PromptBool(const char *pLabel, xbool_t *pValue);
xbool_t DirectGate_PromptU16(const char *pLabel, uint16_t *pValue);
xbool_t DirectGate_PromptU32(const char *pLabel, uint32_t *pValue);
xbool_t DirectGate_PromptString(const char *pLabel, char *pOut, size_t nSize, const char *pDefault, xbool_t bRequired);

#endif
