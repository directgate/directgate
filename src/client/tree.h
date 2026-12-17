/*!
 * @file directgate-agent/src/client/tree.h
 * @brief cp -r and mv between this machine and a device: a tree copied one entry at a time.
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

#ifndef __DIRECTGATE_CLIENT_TREE_H__
#define __DIRECTGATE_CLIENT_TREE_H__

#include "remote.h"

#ifdef __cplusplus
extern "C" {
#endif

/* How deep a tree is walked. Deeper is refused, not followed: a device can list a tree that never ends. */
#define DIRECTGATE_TREE_DEPTH_MAX   128

/* cp -r, and every mv between this machine and a device - of a single file too: the walk is what verifies the whole
   copy before any of its source is removed */
xbool_t DirectGate_Tree_IsWanted(const directgate_remote_req_t *pReq);

/* Before a connection is worth opening: the local side looked at, and where the copy goes worked out as far as it
   can be here. XSTDOK, or XSTDERR after saying why. pRemote->pTree is set either way; DirectGate_Remote_Clear
   frees it. */
XSTATUS DirectGate_Tree_Prepare(directgate_remote_t *pRemote);

/* Sends the first request. XSTDOK, or XSTDERR when the operation ended already. */
XSTATUS DirectGate_Tree_Start(directgate_remote_t *pRemote);

/* A file manager or file transfer message on the session. XAPI_CONTINUE, or XAPI_DISCONNECT once it is over. */
int DirectGate_Tree_HandleMessage(directgate_remote_t *pRemote, const directgate_pkg_t *pMsg);

/* Ctrl-C or SIGTERM: the file on its way is cancelled with the host, and the operation ends there */
int DirectGate_Tree_Interrupt(directgate_remote_t *pRemote, xbool_t bTerminate);

/* Moves the upload of the file on its way on, as DirectGate_Remote_Pump does for a single file */
void DirectGate_Tree_Pump(directgate_remote_t *pRemote, size_t nQueued);
xbool_t DirectGate_Tree_IsSending(const directgate_remote_t *pRemote);

/* Nothing the walk asked of the device is still out, and no file of it was cut short */
xbool_t DirectGate_Tree_IsSettled(const directgate_remote_t *pRemote);

/* The operation failed as a whole - the session closed, the host refused, an interrupt: says what became of the
   source and of its copy */
void DirectGate_Tree_OnFail(directgate_remote_t *pRemote);

/* Frees the walk, and whatever the file on its way left behind */
void DirectGate_Tree_Clear(directgate_remote_t *pRemote);

#ifdef __cplusplus
}
#endif

#endif /* __DIRECTGATE_CLIENT_TREE_H__ */
