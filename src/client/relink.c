/*!
 * @file directgate-agent/src/client/relink.c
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

#include "includes.h"
#include "common.h"
#include "login.h"
#include "relay.h"
#include "relink.h"

/*
 * A session that lost its relay link keeps working on its data channel, and the loop that carries it must not stop
 * for the API or the resolver. The job holds a copy of what the fetch reads and writes, filled before the thread
 * starts and read back only once bDone is set; whoever sees the other side finished frees it (bOrphaned).
 */
struct directgate_relink_job_ {
    xsync_mutex_t lock;
    xthread_t thread;
    directgate_cfg_t cfg;
    char sAddr[XSOCK_ADDR_MAX];
    xbool_t bFetch;
    xbool_t bFetched;
    xbool_t bDone;
    xbool_t bOrphaned;
};

xbool_t DirectGate_Relink_TokenUsable(const char *pToken, uint64_t nNowSec)
{
    XCHECK_NL((xstrused(pToken)), XFALSE);

    xjwt_t jwt;
    if (XJWT_Parse(&jwt, pToken, strlen(pToken), NULL, 0) != XSTDOK)
    {
        XJWT_Destroy(&jwt);
        return XFALSE;
    }

    xjson_obj_t *pPayload = XJWT_GetPayloadObj(&jwt);
    uint64_t nExp = pPayload != NULL ? XJSON_GetU64(XJSON_GetObject(pPayload, "exp")) : 0;
    XJWT_Destroy(&jwt);

    /* The relay checks the signature and the expiry itself: this only spares it a token it would refuse */
    return (nExp > nNowSec + DIRECTGATE_RELINK_TOKEN_SKEW_SEC) ? XTRUE : XFALSE;
}

static void DirectGate_Relink_Free(directgate_relink_job_t *pJob)
{
    OPENSSL_cleanse(&pJob->cfg, sizeof(pJob->cfg));
    XSync_Destroy(&pJob->lock);
    free(pJob);
}

/* The account's access token, renewed when it ran out: the file first, since another dg may have renewed it already */
static void DirectGate_Relink_RenewToken(directgate_cfg_t *pCfg)
{
    XCHECK_VOID_NL((pCfg->bAccountToken && xstrused(pCfg->sAuthPath)));

    directgate_account_t account;
    DirectGate_Account_Init(&account);

    if (DirectGate_Account_Load(&account, pCfg->sAuthPath))
    {
        if (DirectGate_Account_IsExpired(&account, DIRECTGATE_LOGIN_EXPIRY_SKEW) && xstrused(account.sRefreshToken))
        {
            directgate_login_ctx_t login;
            memset(&login, 0, sizeof(login));
            login.pApiUrl = pCfg->sApiUrl;
            login.pWebUrl = pCfg->sWebUrl;
            login.bNoBrowser = XTRUE;

            if (DirectGate_Login_Refresh(&account, &login, NULL) && !DirectGate_Account_Save(&account, pCfg->sAuthPath))
                xlogw("Renewed the account session but failed to persist it: %s", pCfg->sAuthPath);
        }

        if (!DirectGate_Account_IsExpired(&account, 0))
            xstrncpy(pCfg->sApiToken, sizeof(pCfg->sApiToken), account.sAccessToken);
    }

    DirectGate_Account_Cleanse(&account);
}

static void* DirectGate_Relink_Worker(void *pArg)
{
    directgate_relink_job_t *pJob = (directgate_relink_job_t*)pArg;
    xbool_t bFetched = XTRUE;

    if (pJob->bFetch)
    {
        DirectGate_Relink_RenewToken(&pJob->cfg);
        bFetched = DirectGate_Relay_FetchEnvelope(&pJob->cfg);
    }

    /* The lookup XSock_SetupAddr() makes, so the address is the one the connect used to pick for itself */
    char sAddr[XSOCK_ADDR_MAX] = { 0 };
    xlink_t link;

    if (bFetched && XLink_Parse(&link, pJob->cfg.sSignalingUrl) >= 0 && xstrused(link.sAddr))
    {
        xsock_info_t addrInfo;
        if (XSock_GetAddrInfo(&addrInfo, link.sAddr) >= 0 && xstrused(addrInfo.sAddr))
            xstrncpy(sAddr, sizeof(sAddr), addrInfo.sAddr);
    }

    XSync_Lock(&pJob->lock);
    xstrncpy(pJob->sAddr, sizeof(pJob->sAddr), sAddr);
    pJob->bFetched = bFetched;
    pJob->bDone = XTRUE;
    xbool_t bOrphaned = pJob->bOrphaned;
    XSync_Unlock(&pJob->lock);

    /* Nothing of the job is touched after bDone unless it was left to this thread to free */
    if (bOrphaned) DirectGate_Relink_Free(pJob);
    return NULL;
}

directgate_relink_job_t* DirectGate_Relink_Start(const directgate_cfg_t *pCfg, xbool_t bFetch)
{
    XCHECK((pCfg != NULL), NULL);

    directgate_relink_job_t *pJob = (directgate_relink_job_t*)calloc(1, sizeof(directgate_relink_job_t));
    if (pJob == NULL)
    {
        xloge("Failed to allocate the relay link job: errno(%d)", errno);
        return NULL;
    }

    /* Only what the fetch and the lookup read: nothing the copy holds points back into the caller's */
    directgate_cfg_t *pCopy = &pJob->cfg;
    xstrncpy(pCopy->sSignalingUrl, sizeof(pCopy->sSignalingUrl), pCfg->sSignalingUrl);
    xstrncpy(pCopy->sApiUrl, sizeof(pCopy->sApiUrl), pCfg->sApiUrl);
    xstrncpy(pCopy->sApiToken, sizeof(pCopy->sApiToken), pCfg->sApiToken);
    xstrncpy(pCopy->sWebUrl, sizeof(pCopy->sWebUrl), pCfg->sWebUrl);
    xstrncpy(pCopy->sAuthPath, sizeof(pCopy->sAuthPath), pCfg->sAuthPath);
    xstrncpy(pCopy->sDeviceId, sizeof(pCopy->sDeviceId), pCfg->sDeviceId);
    memcpy(pCopy->sIceServers, pCfg->sIceServers, sizeof(pCopy->sIceServers));
    pCopy->nIceSrvCount = pCfg->nIceSrvCount;
    pCopy->bAccountToken = pCfg->bAccountToken;
    pCopy->remote.eOp = pCfg->remote.eOp;
    pJob->bFetch = bFetch;

    /* XSync_Init() exits the process when the mutex cannot be created, and this runs on the live event loop */
    if (XSync_InitAdv(&pJob->lock, XFALSE) != XSTDOK)
    {
        xloge("Failed to create the relay link job lock: errno(%d)", errno);
        OPENSSL_cleanse(pCopy, sizeof(*pCopy));
        free(pJob);
        return NULL;
    }

    /* Detached: nobody joins it, the lock hands the job over in either direction */
    if (XThread_Create(&pJob->thread, DirectGate_Relink_Worker, pJob, XTRUE) != XSTDOK)
    {
        xloge("Failed to start the relay link worker: errno(%d)", errno);
        DirectGate_Relink_Free(pJob);
        return NULL;
    }

    return pJob;
}

xbool_t DirectGate_Relink_Done(directgate_relink_job_t *pJob)
{
    XCHECK((pJob != NULL), XFALSE);
    XSync_Lock(&pJob->lock);
    xbool_t bDone = pJob->bDone;
    XSync_Unlock(&pJob->lock);
    return bDone;
}

xbool_t DirectGate_Relink_Take(directgate_relink_job_t *pJob, directgate_cfg_t *pCfg, char *pAddr, size_t nSize)
{
    XCHECK((pJob != NULL && pCfg != NULL && pAddr != NULL && nSize > 0), XFALSE);
    XCHECK((DirectGate_Relink_Done(pJob)), XFALSE);
    pAddr[0] = XSTR_NUL;

    if (!pJob->bFetched) return XFALSE;
    xstrncpy(pAddr, nSize, pJob->sAddr);
    if (!pJob->bFetch) return XTRUE;

    const directgate_cfg_t *pCopy = &pJob->cfg;
    xstrncpy(pCfg->sAccessToken, sizeof(pCfg->sAccessToken), pCopy->sAccessToken);
    xstrncpy(pCfg->sRoutingKey, sizeof(pCfg->sRoutingKey), pCopy->sRoutingKey);
    xstrncpy(pCfg->sSignalingUrl, sizeof(pCfg->sSignalingUrl), pCopy->sSignalingUrl);
    xstrncpy(pCfg->sApiToken, sizeof(pCfg->sApiToken), pCopy->sApiToken);
    memcpy(pCfg->sIceServers, pCopy->sIceServers, sizeof(pCfg->sIceServers));
    pCfg->nIceSrvCount = pCopy->nIceSrvCount;

    return XTRUE;
}

void DirectGate_Relink_Release(directgate_relink_job_t *pJob)
{
    XCHECK_VOID_NL((pJob != NULL));
    XSync_Lock(&pJob->lock);
    xbool_t bDone = pJob->bDone;
    if (!bDone) pJob->bOrphaned = XTRUE;
    XSync_Unlock(&pJob->lock);
    if (bDone) DirectGate_Relink_Free(pJob);
}
