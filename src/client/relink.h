/*!
 * @file directgate-agent/src/client/relink.h
 * @brief What a new relay link needs, made off the event loop.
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

#ifndef __DIRECTGATE_CLIENT_RELINK_H__
#define __DIRECTGATE_CLIENT_RELINK_H__

#include "config.h"

#ifdef __cplusplus
extern "C" {
#endif

/* A relay access token this close to its end is not used for a new link: a fresh envelope is fetched instead */
#define DIRECTGATE_RELINK_TOKEN_SKEW_SEC    30U

typedef struct directgate_relink_job_ directgate_relink_job_t;

/*
 * Starts the job on a thread of its own: with bFetch, the account's access token renewed when it ran out and a new
 * relay envelope fetched, then the relay host looked up. NULL when no thread could start: the caller tries later.
 */
directgate_relink_job_t* DirectGate_Relink_Start(const directgate_cfg_t *pCfg, xbool_t bFetch);
xbool_t DirectGate_Relink_Done(directgate_relink_job_t *pJob);

/*
 * The answer of a job that is done: the envelope back into pCfg when one was fetched, and the relay's address, or an
 * empty string when the lookup failed and the connect looks the host up itself. XFALSE when the fetch failed.
 */
xbool_t DirectGate_Relink_Take(directgate_relink_job_t *pJob, directgate_cfg_t *pCfg, char *pAddr, size_t nSize);

/* Whether the relay access token is still good for a new link: its exp claim, read without its signature checked */
xbool_t DirectGate_Relink_TokenUsable(const char *pToken, uint64_t nNowSec);

/* Frees a job that is done, or leaves one still running to free itself */
void DirectGate_Relink_Release(directgate_relink_job_t *pJob);

#ifdef __cplusplus
}
#endif

#endif
