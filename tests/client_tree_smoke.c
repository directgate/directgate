/*
 * cp -r and mv between this machine and a device, driven the way dg drives them: every request the operation sends
 * goes to a stand-in device that acts on a real directory - lists it, streams files out of it, takes uploads, makes
 * directories and links, removes entries - and every answer comes back through DirectGate_Remote_HandleMessage.
 *
 * What is held to: a tree arrives whole, modes and links included; cp -r goes on past an entry it cannot copy; mv
 * removes nothing until the whole copy is made AND looked at again, and then only what is still as it was copied.
 * A device's listing is the other side's word: names that would leave the destination, names listed twice and trees
 * that never end are refused, and nothing is ever written through a link.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <dirent.h>
#include <time.h>

#include "src/client/tree.h"

#define CHECK(cond, msg) \
    do { \
        if (!(cond)) { \
            fprintf(stderr, "client_tree_smoke: %s (line %d)\n", msg, __LINE__); \
            if (g_err.nUsed) fprintf(stderr, "--- dg said:\n%.*s---\n", (int)g_err.nUsed, (const char*)g_err.pData); \
            return 1; \
        } \
    } while (0)

#define STALLED     -100    /* run(): the operation neither ended nor had anything left to do */

/* ---- messages: each side's packets wait in a queue for the other ---- */

typedef struct {
    xbyte_buffer_t *pItems;
    xbyte_buffer_t held;                /* The packet popped last: its parsed payload points into these bytes */
    size_t nHead;
    size_t nCount;
    size_t nSize;
} queue_t;

static queue_t g_toHost;
static queue_t g_toClient;
static xbyte_buffer_t g_out;
static xbyte_buffer_t g_err;

static int queue_push(queue_t *pQueue, xjson_obj_t *pHeader, const uint8_t *pPayload, size_t nLength)
{
    if (pQueue->nCount == pQueue->nSize)
    {
        size_t nGrow = pQueue->nSize ? pQueue->nSize * 2 : 64;
        xbyte_buffer_t *pGrown = (xbyte_buffer_t*)realloc(pQueue->pItems, nGrow * sizeof(*pGrown));
        if (pGrown == NULL) return -1;

        pQueue->pItems = pGrown;
        pQueue->nSize = nGrow;
    }

    xbyte_buffer_t *pItem = &pQueue->pItems[pQueue->nCount];
    XByteBuffer_Init(pItem, XSTDNON, XFALSE);
    if (!DirectGate_Proto_Build(pItem, pHeader, pPayload, nLength, XFALSE))
    {
        XByteBuffer_Clear(pItem);
        return -1;
    }

    pQueue->nCount++;
    return 0;
}

/* A package's payload is not copied out of the packet it was parsed from: the packet's bytes are kept until the next
   pop, by when the package handed out before it is done with */
static xbool_t queue_pop(queue_t *pQueue, directgate_pkg_t *pPkg)
{
    XByteBuffer_Clear(&pQueue->held);
    if (pQueue->nHead == pQueue->nCount) return XFALSE;

    pQueue->held = pQueue->pItems[pQueue->nHead++];
    return DirectGate_Package_Parse(pPkg, pQueue->held.pData, pQueue->held.nUsed);
}

static void queue_reset(queue_t *pQueue)
{
    XByteBuffer_Clear(&pQueue->held);
    while (pQueue->nHead < pQueue->nCount) XByteBuffer_Clear(&pQueue->pItems[pQueue->nHead++]);
    pQueue->nHead = pQueue->nCount = 0;
}

static xbool_t queue_empty(const queue_t *pQueue)
{
    return pQueue->nHead == pQueue->nCount ? XTRUE : XFALSE;
}

/* ---- the stand-in device ---- */

static struct {
    directgate_transfer_t up;           /* An upload on its way in */
    char sSavePath[XPATH_MAX];
    char sSaveTemp[XPATH_MAX + 16];
    char sSavePerm[16];
    xbool_t bSaveForce;

    /* Faults: a path these name is answered as the fault says */
    const char *pFailOpen;
    const char *pFailSave;
    const char *pFailList;
    const char *pFailMkdir;
    const char *pFailDelete;
    const char *pCorrupt;               /* A download sent with one byte changed after it was hashed */
    const char *pSkipChunk;             /* A download that skips its second chunk */
    const char *pExtraIn;               /* A listing of this directory gains an entry ... */
    const char *pExtraName;             /* ... of this name ... */
    const char *pExtraType;             /* ... and type */
    xbool_t bDuplicate;                 /* Every listing names its first entry twice */
    xbool_t bTimeless;                  /* Listings give no times */

    /* Something the device does after a download or an upload of a path, while dg goes on */
    const char *pAfter;
    void (*pAfterFn)(void);
    int nAfterCount;                    /* After this many transfers, any path, when pAfter is NULL */
    int nTransfers;

    /* Interrupts and sends that fail */
    int nInterruptAt;                   /* run() interrupts once this many requests reached the device */
    int nCloseAt;                       /* ... or the session closes */
    int nErrorAt;                       /* ... or the device reports an error of its session, and goes on answering */
    xbool_t bCloseOnDelete;             /* ... the session closes as the first delete reaches the device */
    int nFailSendAt;                    /* dg's send number n fails */
    int nSends;
    int nRequests;

    char sLog[256 * 1024];              /* "action path" per request, one per line */
} g_host;

static char g_sRoot[] = "/tmp/directgate_client_tree.XXXXXX";
static char g_sDev[XPATH_MAX];
static char g_sLocal[XPATH_MAX];

static int host_send(xjson_obj_t *pHeader, const uint8_t *pPayload, size_t nLength, void *pCtx)
{
    (void)pCtx;
    return queue_push(&g_toClient, pHeader, pPayload, nLength);
}

static int host_answer(const char *pAction, const char *pStatus, const char *pReason, const char *pPath)
{
    xjson_obj_t *pHeader = DirectGate_Proto_BuildManager(pAction, pStatus, pPath, pReason, 1);
    int nStatus = host_send(pHeader, NULL, 0, NULL);
    XJSON_FreeObject(pHeader);
    return nStatus;
}

static xbool_t matches(const char *pFault, const char *pPath)
{
    return (pFault != NULL && pPath != NULL && strcmp(pFault, pPath) == 0) ? XTRUE : XFALSE;
}

static void host_after(const char *pPath)
{
    g_host.nTransfers++;
    if (g_host.pAfterFn == NULL) return;
    if (g_host.pAfter != NULL ? !matches(g_host.pAfter, pPath) : g_host.nTransfers != g_host.nAfterCount) return;

    void (*pFn)(void) = g_host.pAfterFn;
    g_host.pAfterFn = NULL;
    pFn();
}

static void add_entry(xjson_obj_t *pEntries, const char *pName, const char *pType, const char *pPerm, uint64_t nSize,
                      const char *pModified, const char *pTarget)
{
    xjson_obj_t *pEntry = XJSON_NewObject(NULL, NULL, XFALSE);
    if (pEntry == NULL) return;

    XJSON_AddString(pEntry, "name", pName);
    XJSON_AddString(pEntry, "type", pType);
    if (pPerm != NULL) XJSON_AddString(pEntry, "permissions", pPerm);
    XJSON_AddU64(pEntry, "sizeBytes", nSize);
    if (pModified != NULL) XJSON_AddString(pEntry, "modified", pModified);
    if (pTarget != NULL) XJSON_AddString(pEntry, "target", pTarget);
    if (XJSON_AddObject(pEntries, pEntry) != XJSON_ERR_NONE) XJSON_FreeObject(pEntry);
}

/* What the agent's listing says of a directory: one entry per name, as lstat sees it. In name order, so that
   which entries are copied before a fault fires does not depend on the filesystem. */
static int host_list(const char *pPath)
{
    if (matches(g_host.pFailList, pPath)) return host_answer("list", "failed", "failed to read directory", pPath);

    struct dirent **pNames = NULL;
    int nNames = scandir(pPath, &pNames, NULL, alphasort);
    if (nNames < 0) return host_answer("list", "failed", "failed to read directory", pPath);

    xjson_obj_t *pRoot = XJSON_NewObject(NULL, NULL, XFALSE);
    xjson_obj_t *pEntries = pRoot != NULL ? XJSON_GetOrCreateArray(pRoot, "entries", XFALSE) : NULL;
    char sFull[XPATH_MAX * 2], sFirst[XPATH_MAX] = { 0 };
    int nEntries = 0;

    for (int i = 0; pEntries != NULL && i < nNames; i++)
    {
        const char *sName = pNames[i]->d_name;
        if (!strcmp(sName, ".") || !strcmp(sName, "..")) continue;

        struct stat st;
        snprintf(sFull, sizeof(sFull), "%s/%s", pPath, sName);
        if (lstat(sFull, &st) != 0) continue;

        char sPerm[32], sBits[16], sTime[32], sTarget[XPATH_MAX];
        struct tm tmBuf;
        const char *pType = S_ISDIR(st.st_mode) ? "directory" : S_ISREG(st.st_mode) ? "file" :
            S_ISLNK(st.st_mode) ? "symlink" : "pipe";

        XPath_ModeToPerm(sBits, sizeof(sBits), st.st_mode);
        snprintf(sPerm, sizeof(sPerm), "%c%s", pType[0] == 'd' ? 'd' : pType[0] == 's' ? 'l' : '-', sBits);
        strftime(sTime, sizeof(sTime), "%Y-%m-%dT%H:%M:%S", localtime_r(&st.st_mtime, &tmBuf));

        ssize_t nTarget = S_ISLNK(st.st_mode) ? readlink(sFull, sTarget, sizeof(sTarget) - 1) : -1;
        if (nTarget >= 0) sTarget[nTarget] = '\0';

        add_entry(pEntries, sName, pType, sPerm, (uint64_t)st.st_size, g_host.bTimeless ? NULL : sTime,
            nTarget >= 0 ? sTarget : NULL);
        if (!nEntries++) xstrncpy(sFirst, sizeof(sFirst), sName);
    }

    for (int i = 0; i < nNames; i++) free(pNames[i]);
    free(pNames);

    if (pEntries != NULL && g_host.bDuplicate && nEntries)
        add_entry(pEntries, sFirst, "file", "-rw-r--r--", 1, "2026-01-01T00:00:00", NULL);
    if (pEntries != NULL && matches(g_host.pExtraIn, pPath))
        add_entry(pEntries, g_host.pExtraName, g_host.pExtraType, "-rw-r--r--", 4, "2026-01-01T00:00:00", NULL);

    size_t nLength = 0;
    char *pJson = pRoot != NULL ? XJSON_DumpObj(pRoot, 0, &nLength) : NULL;
    XJSON_FreeObject(pRoot);

    xjson_obj_t *pHeader = DirectGate_Proto_BuildManager("list", "ok", pPath, NULL, 1);
    if (pHeader != NULL) XJSON_AddString(pHeader, "payloadType", "json");
    int nStatus = host_send(pHeader, (const uint8_t*)pJson, pJson != NULL ? nLength : 0, NULL);

    XJSON_FreeObject(pHeader);
    free(pJson);
    return nStatus;
}

/* A download's packets, changed on their way as a fault asks */
static const char *g_pSending;
static int g_nChunk;

static int host_send_download(xjson_obj_t *pHeader, const uint8_t *pPayload, size_t nLength, void *pCtx)
{
    const char *pAction = XJSON_GetString(XJSON_GetObject(pHeader, "action"));
    if (pAction == NULL || strcmp(pAction, "chunk") != 0) return host_send(pHeader, pPayload, nLength, pCtx);

    int nChunk = g_nChunk++;
    if (matches(g_host.pSkipChunk, g_pSending) && nChunk == 1) return 0;
    if (!matches(g_host.pCorrupt, g_pSending) || nChunk != 0 || !nLength) return host_send(pHeader, pPayload, nLength, pCtx);

    uint8_t *pCopy = (uint8_t*)malloc(nLength);
    if (pCopy == NULL) return -1;
    memcpy(pCopy, pPayload, nLength);
    pCopy[0] ^= 0x5a;

    int nStatus = host_send(pHeader, pCopy, nLength, pCtx);
    free(pCopy);
    return nStatus;
}

static int host_open(const char *pPath)
{
    struct stat st;
    if (matches(g_host.pFailOpen, pPath) || stat(pPath, &st) != 0 || !S_ISREG(st.st_mode))
        return host_answer("open", "failed", "file not found or not a regular file", pPath);

    /* As the agent does: the transfer starts, the open is answered, the chunks and the end follow */
    directgate_transfer_t down;
    DirectGate_Transfer_Init(&down);
    g_pSending = pPath;
    g_nChunk = 0;

    int nStatus = DirectGate_Transfer_Send(&down, pPath, host_send_download, NULL) == XSTDOK ? 0 : -1;
    if (!nStatus) nStatus = host_answer("open", "ok", NULL, pPath);
    while (!nStatus && down.eState == XTRANSFER_STATE_SENDING)
        if (DirectGate_Transfer_SendNext(&down, host_send_download, NULL) < 0) nStatus = -1;

    DirectGate_Transfer_Destroy(&down);
    host_after(pPath);
    return nStatus;
}

/* The stand-in device acts on real paths: only on those in its own directory, whatever dg asks - a guard that failed
   must not reach the machine's real root */
static xbool_t g_bEscaped;

static xbool_t host_jailed(const char *pPath)
{
    size_t nDev = strlen(g_sDev), nPath = strlen(pPath);
    if (strncmp(pPath, g_sDev, nDev) != 0 || (pPath[nDev] != '\0' && pPath[nDev] != '/')) return XFALSE;
    if (strstr(pPath, "/../") != NULL) return XFALSE;
    return (nPath < 3 || strcmp(pPath + nPath - 3, "/..") != 0) ? XTRUE : XFALSE;
}

static void host_manager(const directgate_pkg_t *pPkg)
{
    const directgate_pkg_manager_t *pMgr = (const directgate_pkg_manager_t*)pPkg->pPackage;
    const char *pAction = pMgr->pAction != NULL ? pMgr->pAction : "";
    const char *pPath = pMgr->pPath != NULL ? pMgr->pPath : "";
    struct stat st;

    size_t nLog = strlen(g_host.sLog);
    snprintf(g_host.sLog + nLog, sizeof(g_host.sLog) - nLog, "%s %s%s%s%s%s\n", pAction, pPath,
        pMgr->bForce ? " force" : "", xstrused(pMgr->pTargetPath) ? " -> " : "",
        xstrused(pMgr->pTargetPath) ? pMgr->pTargetPath : "", xstrused(pMgr->pPermissions) ? " perm" : "");
    g_host.nRequests++;

    if (!host_jailed(pPath))
    {
        g_bEscaped = XTRUE;
        host_answer(pAction, "failed", "outside the stand-in device", pPath);
    }
    else if (strcmp(pAction, "list") == 0)
    {
        host_list(pPath);
    }
    else if (strcmp(pAction, "open") == 0)
    {
        host_open(pPath);
    }
    else if (strcmp(pAction, "save") == 0)
    {
        if (matches(g_host.pFailSave, pPath)) host_answer("save", "failed", "Permission denied", pPath);
        else if (!pMgr->bForce && lstat(pPath, &st) == 0) host_answer("save", "exists", "file already exists", pPath);
        else
        {
            xstrncpy(g_host.sSavePath, sizeof(g_host.sSavePath), pPath);
            snprintf(g_host.sSaveTemp, sizeof(g_host.sSaveTemp), "%s.hostpart", pPath);
            xstrncpy(g_host.sSavePerm, sizeof(g_host.sSavePerm), xstrused(pMgr->pPermissions) ? pMgr->pPermissions : "");
            g_host.bSaveForce = pMgr->bForce;
            host_answer("save", "ok", NULL, pPath);
        }
    }
    else if (strcmp(pAction, "mkdir") == 0)
    {
        if (matches(g_host.pFailMkdir, pPath)) host_answer("mkdir", "failed", "Permission denied", pPath);
        else if (lstat(pPath, &st) == 0) host_answer("mkdir", "failed", "File exists", pPath);
        else if (mkdir(pPath, 0755) != 0) host_answer("mkdir", "failed", strerror(errno), pPath);
        else
        {
            if (xstrused(pMgr->pPermissions)) XPath_SetPerm(pPath, pMgr->pPermissions);
            host_answer("mkdir", "ok", NULL, pPath);
        }
    }
    else if (strcmp(pAction, "symlink") == 0)
    {
        if (!xstrused(pMgr->pTargetPath)) host_answer("symlink", "failed", "missing target path", pPath);
        else if (lstat(pPath, &st) == 0) host_answer("symlink", "failed", "File exists", pPath);
        else if (symlink(pMgr->pTargetPath, pPath) != 0) host_answer("symlink", "failed", strerror(errno), pPath);
        else host_answer("symlink", "ok", NULL, pPath);
    }
    else if (strcmp(pAction, "delete") == 0)
    {
        if (g_host.bCloseOnDelete) g_host.nCloseAt = g_host.nRequests;

        /* Never forced by a tree: a directory goes only empty */
        if (pMgr->bForce) host_answer("delete", "failed", "a tree never forces a delete", pPath);
        else if (matches(g_host.pFailDelete, pPath)) host_answer("delete", "failed", "Permission denied", pPath);
        else if (lstat(pPath, &st) != 0) host_answer("delete", "failed", "No such file or directory", pPath);
        else if (remove(pPath) != 0) host_answer("delete", "failed", strerror(errno), pPath);
        else host_answer("delete", "ok", NULL, pPath);
    }
    else
    {
        host_answer(pAction, "failed", "unknown action", pPath);
    }
}

static void host_file(const directgate_pkg_t *pPkg)
{
    const directgate_pkg_file_t *pFile = (const directgate_pkg_file_t*)pPkg->pPackage;
    const char *pAction = pFile->pAction != NULL ? pFile->pAction : "";
    const char *pId = pFile->transfer.pTransferId;

    if (strcmp(pAction, "start") == 0)
    {
        DirectGate_Transfer_Destroy(&g_host.up);
        DirectGate_Transfer_Init(&g_host.up);
        if (DirectGate_Transfer_HandleStartPath(&g_host.up, pPkg, g_host.sSaveTemp) != XSTDOK)
        {
            xjson_obj_t *pCancel = DirectGate_Proto_BuildFileCancel(pId, "cannot write");
            host_send(pCancel, NULL, 0, NULL);
            XJSON_FreeObject(pCancel);
        }
    }
    else if (strcmp(pAction, "chunk") == 0)
    {
        DirectGate_Transfer_HandleChunk(&g_host.up, pPkg);
    }
    else if (strcmp(pAction, "end") == 0)
    {
        struct stat st;
        xbool_t bNew = lstat(g_host.sSavePath, &st) != 0;
        xjson_obj_t *pAnswer = NULL;

        if (DirectGate_Transfer_HandleEnd(&g_host.up, pPkg, NULL, NULL) != XSTDOK)
            pAnswer = DirectGate_Proto_BuildFileCancel(pId, "hash mismatch");
        else if (!bNew && !g_host.bSaveForce)
            pAnswer = DirectGate_Proto_BuildFileCancel(pId, "File exists");
        else if (rename(g_host.sSaveTemp, g_host.sSavePath) != 0)
            pAnswer = DirectGate_Proto_BuildFileCancel(pId, strerror(errno));
        else
        {
            /* As the agent does: a file replaced keeps its own mode, a new one takes the one sent */
            if (bNew && g_host.sSavePerm[0]) XPath_SetPerm(g_host.sSavePath, g_host.sSavePerm);
            else if (!bNew && S_ISREG(st.st_mode)) chmod(g_host.sSavePath, st.st_mode & 07777);
            pAnswer = DirectGate_Proto_BuildFileAck(pId, 0);
        }

        unlink(g_host.sSaveTemp);
        host_send(pAnswer, NULL, 0, NULL);
        XJSON_FreeObject(pAnswer);
        host_after(g_host.sSavePath);
    }
    else if (strcmp(pAction, "cancel") == 0)
    {
        DirectGate_Transfer_HandleCancel(&g_host.up);
    }
}

/* ---- dg's side ---- */

static int client_send(xjson_obj_t *pHeader, const uint8_t *pPayload, size_t nLength, void *pCtx)
{
    (void)pCtx;
    if (g_host.nFailSendAt && ++g_host.nSends == g_host.nFailSendAt) return -1;
    return queue_push(&g_toHost, pHeader, pPayload, nLength);
}

static void clear_faults(void)
{
    DirectGate_Transfer_Destroy(&g_host.up);
    memset(&g_host, 0, sizeof(g_host));
    DirectGate_Transfer_Init(&g_host.up);
}

/* Whether the last run() ended with the device's last word - what a connection kept open goes by to take the next
   operation - and how many ended so while the device was not done with them, or succeeded without it */
static xbool_t g_bSettled;
static int g_nMissettled;

static void check_settled(const directgate_remote_t *pRemote, int nCode)
{
    directgate_pkg_t pkg;
    g_bSettled = DirectGate_Remote_IsSettled(pRemote);
    xbool_t bWrong = (nCode == 0 && !g_bSettled) ? XTRUE : XFALSE;

    /* Whatever was still on its way to the device must be nothing it answers, or keeps waiting for more of */
    while (g_bSettled && queue_pop(&g_toHost, &pkg))
    {
        if (pkg.header.eType == DIRECTGATE_PKG_MANAGER) host_manager(&pkg);
        else if (pkg.header.eType == DIRECTGATE_PKG_FILE) host_file(&pkg);
        DirectGate_Package_Clear(&pkg);
    }

    if (g_bSettled && (!queue_empty(&g_toClient) || g_host.up.eState == XTRANSFER_STATE_RECEIVING)) bWrong = XTRUE;
    if (!bWrong) return;

    fprintf(stderr, "client_tree_smoke: code(%d), settled(%d), but the device is %s. dg said:\n%.*s\n", nCode, g_bSettled,
        g_bSettled ? "not done" : "done", (int)g_err.nUsed, g_err.pData != NULL ? (const char*)g_err.pData : "");
    g_nMissettled++;
}

static const char* said(void)
{
    static char sText[256 * 1024];
    size_t nLength = g_err.nUsed < sizeof(sText) - 1 ? g_err.nUsed : sizeof(sText) - 1;
    if (nLength) memcpy(sText, g_err.pData, nLength);
    sText[nLength] = '\0';
    return sText;
}

/* Runs one dg operation - "cp", "mv" - on its words, against the stand-in device. Its exit code, STALLED when it
   neither ended nor had anything left to wait for, or -1 when its words were refused. */
static int run(const char *pOp, const char *pOpt1, const char *pOpt2, const char *pFrom, const char *pTo)
{
    char *pArgv[8];
    int nArgc = 0;
    if (pOpt1 != NULL) pArgv[nArgc++] = (char*)pOpt1;
    if (pOpt2 != NULL) pArgv[nArgc++] = (char*)pOpt2;
    int nFirst = nArgc;
    pArgv[nArgc++] = (char*)pFrom;
    pArgv[nArgc++] = (char*)pTo;
    pArgv[nArgc] = NULL;

    directgate_remote_req_t req;
    memset(&req, 0, sizeof(req));
    for (int i = 0; i < nFirst; i++)
    {
        if (!strcmp(pArgv[i], "-f")) req.bForce = XTRUE;
        if (!strcmp(pArgv[i], "-r")) req.bRecursive = XTRUE;
    }

    directgate_remote_op_t eOp = DIRECTGATE_REMOTE_NONE;
    char sDevice[64] = { 0 };
    XByteBuffer_Clear(&g_out);
    XByteBuffer_Clear(&g_err);
    queue_reset(&g_toHost);
    queue_reset(&g_toClient);
    g_host.sLog[0] = '\0';

    if (!DirectGate_Remote_ParseOp(pOp, &eOp) ||
        DirectGate_Remote_ParseArgs(&req, eOp, nArgc, pArgv, nFirst, sDevice, sizeof(sDevice)) != XSTDOK) return -1;

    directgate_remote_t remote;
    DirectGate_Remote_Init(&remote, &req, client_send, NULL);
    remote.nSessionId = 1;
    remote.pOutCapture = &g_out;
    remote.pErrCapture = &g_err;
    remote.nCaptureMax = sizeof(g_host.sLog);

    int nCode = STALLED;
    if (DirectGate_Remote_Prepare(&remote) != XSTDOK) nCode = DirectGate_Remote_ExitCode(&remote);
    else if (DirectGate_Remote_Start(&remote) == XSTDOK || DirectGate_Remote_IsDone(&remote))
    {
        while (!DirectGate_Remote_IsDone(&remote))
        {
            directgate_pkg_t pkg;

            if (g_host.nInterruptAt && g_host.nRequests >= g_host.nInterruptAt)
            {
                g_host.nInterruptAt = 0;
                DirectGate_Remote_Interrupt(&remote, XFALSE);
                continue;
            }

            if (g_host.nCloseAt && g_host.nRequests >= g_host.nCloseAt)
            {
                g_host.nCloseAt = 0;
                DirectGate_Remote_HandleClosed(&remote);
                continue;
            }

            if (g_host.nErrorAt && g_host.nRequests >= g_host.nErrorAt)
            {
                g_host.nErrorAt = 0;
                xjson_obj_t *pError = DirectGate_Proto_BuildError("not understood", 1);
                host_send(pError, NULL, 0, NULL);
                XJSON_FreeObject(pError);
                continue;
            }

            if (queue_pop(&g_toHost, &pkg))
            {
                if (pkg.header.eType == DIRECTGATE_PKG_MANAGER) host_manager(&pkg);
                else if (pkg.header.eType == DIRECTGATE_PKG_FILE) host_file(&pkg);
                DirectGate_Package_Clear(&pkg);
                continue;
            }

            if (queue_pop(&g_toClient, &pkg))
            {
                DirectGate_Remote_HandleMessage(&remote, &pkg);
                DirectGate_Package_Clear(&pkg);
                continue;
            }

            /* An upload moves on as the link drains */
            DirectGate_Remote_IsSending(&remote);
            DirectGate_Remote_Pump(&remote, 0);
            if (queue_empty(&g_toHost) && queue_empty(&g_toClient)) break;
        }

        if (DirectGate_Remote_IsDone(&remote)) nCode = DirectGate_Remote_ExitCode(&remote);
    }
    else nCode = DirectGate_Remote_ExitCode(&remote);

    check_settled(&remote, nCode);
    DirectGate_Remote_Clear(&remote);
    DirectGate_Remote_ReqClear(&req);
    DirectGate_Transfer_Destroy(&g_host.up);
    DirectGate_Transfer_Init(&g_host.up);
    return nCode;
}

/* ---- files ---- */

static const char* dev(const char *pRel)
{
    static char sPaths[8][XPATH_MAX * 2];
    static int nNext;
    char *pOut = sPaths[nNext++ % 8];
    snprintf(pOut, XPATH_MAX * 2, "%s%s%s", g_sDev, *pRel ? "/" : "", pRel);
    return pOut;
}

static const char* spec(const char *pRel)
{
    static char sSpecs[4][XPATH_MAX * 2 + 8];
    static int nNext;
    char *pOut = sSpecs[nNext++ % 4];
    snprintf(pOut, XPATH_MAX * 2 + 8, "box:%s", dev(pRel));
    return pOut;
}

static const char* local(const char *pRel)
{
    static char sPaths[8][XPATH_MAX * 2];
    static int nNext;
    char *pOut = sPaths[nNext++ % 8];
    snprintf(pOut, XPATH_MAX * 2, "%s%s%s", g_sLocal, *pRel ? "/" : "", pRel);
    return pOut;
}

static int put_file(const char *pPath, const char *pText, mode_t nMode)
{
    int nFd = open(pPath, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (nFd < 0) return 0;
    size_t nLength = strlen(pText);
    int nOk = write(nFd, pText, nLength) == (ssize_t)nLength;
    if (close(nFd) != 0) nOk = 0;
    return nOk && chmod(pPath, nMode) == 0;
}

static int put_big(const char *pPath, size_t nSize)
{
    FILE *pFile = fopen(pPath, "wb");
    if (pFile == NULL) return 0;
    for (size_t i = 0; i < nSize; i++) fputc((int)((i * 131) & 0xff), pFile);
    return fclose(pFile) == 0;
}

static int same_file(const char *pA, const char *pB)
{
    FILE *pFa = fopen(pA, "rb"), *pFb = fopen(pB, "rb");
    int nSame = pFa != NULL && pFb != NULL;

    while (nSame)
    {
        int a = fgetc(pFa), b = fgetc(pFb);
        if (a != b) nSame = 0;
        if (a == EOF || b == EOF) break;
    }

    if (pFa != NULL) fclose(pFa);
    if (pFb != NULL) fclose(pFb);
    return nSame;
}

static int has_text(const char *pPath, const char *pText)
{
    char sBuf[256] = { 0 };
    FILE *pFile = fopen(pPath, "rb");
    if (pFile == NULL) return 0;
    size_t nRead = fread(sBuf, 1, sizeof(sBuf) - 1, pFile);
    fclose(pFile);
    return nRead == strlen(pText) && memcmp(sBuf, pText, nRead) == 0;
}

static int exists(const char *pPath)
{
    struct stat st;
    return lstat(pPath, &st) == 0;
}

static mode_t mode_of(const char *pPath)
{
    struct stat st;
    return lstat(pPath, &st) == 0 ? (st.st_mode & 07777) : (mode_t)-1;
}

static int is_link_to(const char *pPath, const char *pTarget)
{
    char sTarget[XPATH_MAX];
    ssize_t nLength = readlink(pPath, sTarget, sizeof(sTarget) - 1);
    if (nLength < 0) return 0;
    sTarget[nLength] = '\0';
    return strcmp(sTarget, pTarget) == 0;
}

/* Anything named *.dgpart-* anywhere under a directory: what a download writes before it is verified */
static int leftovers(const char *pDir)
{
    xdir_t dir;
    char sName[XPATH_MAX], sPath[XPATH_MAX * 2];
    int nFound = 0;
    if (XDir_Open(&dir, pDir) < 0) return 0;

    while (XDir_Read(&dir, sName, sizeof(sName)) > 0)
    {
        struct stat st;
        snprintf(sPath, sizeof(sPath), "%s/%s", pDir, sName);
        if (strstr(sName, ".dgpart-") != NULL || strstr(sName, ".hostpart") != NULL) nFound++;
        if (lstat(sPath, &st) == 0 && S_ISDIR(st.st_mode)) nFound += leftovers(sPath);
    }

    XDir_Close(&dir);
    return nFound;
}

static void wipe(const char *pPath)
{
    struct stat st;
    if (lstat(pPath, &st) != 0) return;
    if (S_ISDIR(st.st_mode)) chmod(pPath, 0700);
    XPath_Remove(pPath);
}

static void fresh(void)
{
    wipe(g_sDev);
    wipe(g_sLocal);
    mkdir(g_sDev, 0755);
    mkdir(g_sLocal, 0755);
    clear_faults();
}

/* A tree with what a tree has: nested directories, an empty one, modes, a link, a file past one chunk */
static int make_tree(const char *pRoot)
{
    char sPath[XPATH_MAX * 2];
    if (mkdir(pRoot, 0750) != 0) return 0;

    snprintf(sPath, sizeof(sPath), "%s/readme.txt", pRoot);
    if (!put_file(sPath, "read me\n", 0644)) return 0;
    snprintf(sPath, sizeof(sPath), "%s/run.sh", pRoot);
    if (!put_file(sPath, "#!/bin/sh\necho hi\n", 0755)) return 0;
    snprintf(sPath, sizeof(sPath), "%s/secret", pRoot);
    if (!put_file(sPath, "s3cret\n", 0600)) return 0;
    snprintf(sPath, sizeof(sPath), "%s/sub", pRoot);
    if (mkdir(sPath, 0755) != 0) return 0;
    snprintf(sPath, sizeof(sPath), "%s/sub/big.bin", pRoot);
    if (!put_big(sPath, 3 * 64 * 1024 + 123)) return 0;
    snprintf(sPath, sizeof(sPath), "%s/sub/deeper", pRoot);
    if (mkdir(sPath, 0700) != 0) return 0;
    snprintf(sPath, sizeof(sPath), "%s/sub/deeper/note.txt", pRoot);
    if (!put_file(sPath, "deep\n", 0640)) return 0;
    snprintf(sPath, sizeof(sPath), "%s/empty", pRoot);
    if (mkdir(sPath, 0755) != 0) return 0;
    snprintf(sPath, sizeof(sPath), "%s/link", pRoot);
    return symlink("sub/deeper/note.txt", sPath) == 0;
}

/* The copy at pB is what is at pA: the same files, bytes, links and - masked by the umask - modes */
static int same_tree(const char *pA, const char *pB, mode_t nMask)
{
    const char *pFiles[] = { "readme.txt", "run.sh", "secret", "sub/big.bin", "sub/deeper/note.txt" };
    const char *pDirs[] = { "", "sub", "sub/deeper", "empty" };
    char sA[XPATH_MAX * 2], sB[XPATH_MAX * 2];

    for (size_t i = 0; i < XARR_SIZE(pFiles); i++)
    {
        snprintf(sA, sizeof(sA), "%s/%s", pA, pFiles[i]);
        snprintf(sB, sizeof(sB), "%s/%s", pB, pFiles[i]);
        if (!same_file(sA, sB) || (mode_of(sB) & 0777) != (mode_of(sA) & 0777 & ~nMask)) return 0;
    }

    for (size_t i = 0; i < XARR_SIZE(pDirs); i++)
    {
        snprintf(sA, sizeof(sA), "%s%s%s", pA, *pDirs[i] ? "/" : "", pDirs[i]);
        snprintf(sB, sizeof(sB), "%s%s%s", pB, *pDirs[i] ? "/" : "", pDirs[i]);
        struct stat st;
        if (lstat(sB, &st) != 0 || !S_ISDIR(st.st_mode)) return 0;
    }

    snprintf(sB, sizeof(sB), "%s/link", pB);
    return is_link_to(sB, "sub/deeper/note.txt");
}

/* ---- device to here ---- */

static void touch_dev_big(void)
{
    FILE *pFile = fopen(dev("src/sub/big.bin"), "ab");
    if (pFile != NULL) { fputs("more", pFile); fclose(pFile); }
}

static void appear_in_dev_sub(void)
{
    put_file(dev("src/sub/late.txt"), "late\n", 0644);
}

static void appear_local_link(void)
{
    put_file(local("out/link"), "mine\n", 0644);
}

static void replace_local_readme(void)
{
    unlink(local("out/readme.txt"));
    put_file(local("out/readme.txt"), "read me\n", 0644);
}

static int test_get(void)
{
    mode_t nMask = umask(022);
    umask(nMask);

    /* A tree comes over whole: bytes, nesting, empty directories, a link as a link, modes less the umask */
    fresh();
    CHECK(make_tree(dev("src")), "make the device's tree");
    CHECK(run("cp", "-r", NULL, spec("src"), local("out")) == 0, "cp -r copies a tree from the device");
    CHECK(same_tree(dev("src"), local("out"), nMask), "the copy is the tree, modes and link included");
    CHECK(same_tree(dev("src"), dev("src"), 0) && exists(dev("src/readme.txt")), "and the source is left alone");
    CHECK(strstr(g_host.sLog, "delete") == NULL, "cp removes nothing");
    CHECK(leftovers(g_sLocal) == 0, "nothing half-written is left behind");
    CHECK(g_err.nUsed == 0, "and nothing is said");

    /* Into a directory that is there: under the source's own name, and only once without -f */
    CHECK(run("cp", "-r", NULL, spec("src"), local("out")) == 0 && same_tree(dev("src"), local("out/src"), nMask),
        "a destination that is there takes the copy under the source's name");
    CHECK(unlink(local("out/src/readme.txt")) == 0, "take a file out of that copy");
    CHECK(run("cp", "-r", NULL, spec("src"), local("out")) == 1 &&
          strstr(said(), "out/src: exists; give -f to copy into it") != NULL, "an existing copy is not copied into without -f");
    CHECK(!exists(local("out/src/readme.txt")), "and nothing went into it");
    CHECK(run("cp", "-r", NULL, spec("src"), local("into/")) == 1 && strstr(said(), "No such file") != NULL,
        "a destination ending in / is a directory that has to be there");

    wipe(local("out"));
    CHECK(mkdir(local("out"), 0755) == 0, "make a local directory");
    CHECK(run("cp", "-r", NULL, spec("src"), local("out")) == 0 && same_tree(dev("src"), local("out/src"), nMask),
        "a destination that is a directory takes the copy under the source's name");

    /* Again with -f: copied into, files replaced, the link replaced in one step */
    CHECK(put_file(local("out/src/readme.txt"), "stale\n", 0644), "a stale local file");
    CHECK(unlink(local("out/src/link")) == 0 && symlink("elsewhere", local("out/src/link")) == 0, "a stale local link");
    CHECK(put_file(local("out/src/mine.txt"), "mine\n", 0644), "a local file the device does not have");
    CHECK(run("cp", "-r", "-f", spec("src"), local("out")) == 0 && same_tree(dev("src"), local("out/src"), nMask),
        "cp -r -f copies into what is there, replacing what the device has too");
    CHECK(has_text(local("out/src/mine.txt"), "mine\n"), "and leaves what it does not have");

    /* -f never goes through a link: one where a directory belongs is not a directory */
    wipe(local("out"));
    CHECK(mkdir(local("out"), 0755) == 0 && mkdir(local("elsewhere"), 0755) == 0, "make local directories");
    CHECK(mkdir(local("out/src"), 0755) == 0 && symlink(local("elsewhere"), local("out/src/sub")) == 0,
        "a local link where the device has a directory");
    CHECK(run("cp", "-r", "-f", spec("src"), local("out")) == 1 &&
          strstr(said(), "out/src/sub: exists, and is not a directory") != NULL, "is refused, not followed");
    CHECK(!exists(local("elsewhere/big.bin")), "and nothing reached where it points");
    CHECK(exists(local("out/src/readme.txt")), "while the rest of the tree is copied");

    /* A link's place taken by a directory is not replaced either */
    wipe(local("out"));
    CHECK(mkdir(local("out"), 0755) == 0 && mkdir(local("out/src"), 0755) == 0 && mkdir(local("out/src/link"), 0755) == 0,
        "a local directory where the device has a link");
    CHECK(run("cp", "-r", "-f", spec("src"), local("out")) == 1 && strstr(said(), "link: exists, and is a directory") != NULL,
        "a link does not replace a directory");
    /* Without -f nothing is replaced at all, not even what appeared while the copy ran */
    wipe(local("out"));
    g_host.pAfter = dev("src/sub/big.bin");
    g_host.pAfterFn = appear_local_link;
    CHECK(run("cp", "-r", NULL, spec("src"), local("out")) == 1 &&
          strstr(said(), "out/link: exists; give -f to replace it") != NULL,
        "a link's place taken meanwhile is not replaced without -f");
    CHECK(has_text(local("out/link"), "mine\n"), "and what took it stays");

    /* A file that fails: cp says which, and goes on */
    fresh();
    CHECK(make_tree(dev("src")), "make the device's tree");
    g_host.pFailOpen = dev("src/run.sh");
    CHECK(run("cp", "-r", NULL, spec("src"), local("out")) == 1, "a file that cannot be read fails the copy");
    CHECK(strstr(said(), "src/run.sh: file not found") != NULL, "naming the file");
    CHECK(!exists(local("out/run.sh")) && same_file(dev("src/sub/big.bin"), local("out/sub/big.bin")),
        "while everything else arrives");

    /* A download that fails its check is never put in place, and nothing of it stays */
    fresh();
    CHECK(make_tree(dev("src")), "make the device's tree");
    g_host.pCorrupt = dev("src/sub/big.bin");
    CHECK(run("cp", "-r", NULL, spec("src"), local("out")) == 1 &&
          strstr(said(), "src/sub/big.bin: the download failed its integrity check") != NULL, "a corrupted file fails");
    CHECK(!exists(local("out/sub/big.bin")) && leftovers(g_sLocal) == 0, "and is not kept, not even in part");
    CHECK(has_text(local("out/sub/deeper/note.txt"), "deep\n"), "while what follows it arrives");

    /* A download cut short: its chunks still on the way when it failed belong to no other file */
    fresh();
    CHECK(make_tree(dev("src")), "make the device's tree");
    CHECK(put_file(dev("src/sub/big2.bin"), "after\n", 0644), "a file listed right after it");
    g_host.pSkipChunk = dev("src/sub/big.bin");
    CHECK(run("cp", "-r", NULL, spec("src"), local("out")) == 1 &&
          strstr(said(), "src/sub/big.bin: the download could not be written") != NULL, "a download that skips a chunk fails");
    CHECK(has_text(local("out/sub/big2.bin"), "after\n") && has_text(local("out/sub/deeper/note.txt"), "deep\n") &&
          leftovers(g_sLocal) == 0, "and its leftover chunks do not fail the file after it");

    /* What the device lists: names that would leave the destination, a name twice, no times, a fifo */
    fresh();
    CHECK(make_tree(dev("src")), "make the device's tree");
    g_host.pExtraIn = dev("src/sub");
    g_host.pExtraName = "../../escaped";
    g_host.pExtraType = "file";
    CHECK(run("cp", "-r", NULL, spec("src"), local("out")) == 1 &&
          strstr(said(), "not one a file can have here") != NULL, "a name with a separator is refused");
    CHECK(!exists(local("escaped")) && !exists(local("out/escaped")), "and nothing is written outside the copy");
    CHECK(same_file(dev("src/sub/big.bin"), local("out/sub/big.bin")), "the rest arrives");

    g_host.pExtraName = "..";
    CHECK(run("cp", "-r", "-f", spec("src"), local("out")) == 1 && strstr(said(), "not one a file can have here") != NULL,
        "and so is ..");
    g_host.pExtraName = "odd";
    g_host.pExtraType = "symlink";
    CHECK(run("cp", "-r", "-f", spec("src"), local("out")) == 1 && strstr(said(), "does not say the target") != NULL,
        "a link the device gives no target for is not made");
    g_host.pExtraType = "socket";
    CHECK(run("cp", "-r", "-f", spec("src"), local("out")) == 1 && strstr(said(), "not a file, directory or link") != NULL,
        "nor is anything but a file, a directory or a link");
    g_host.pExtraIn = NULL;

    wipe(local("out"));
    g_host.bDuplicate = XTRUE;
    CHECK(run("cp", "-r", NULL, spec("src"), local("out")) == 1 && strstr(said(), "listed a name twice") != NULL,
        "a listing naming an entry twice is not trusted at all");
    CHECK(!exists(local("out/readme.txt")), "and nothing of it is copied");
    g_host.bDuplicate = XFALSE;

    /* The source's own directory cannot be listed: the source answers for itself, of a mode no one said */
    wipe(local("out"));
    g_host.pFailList = g_sDev;
    CHECK(run("cp", "-r", NULL, spec("src"), local("out")) == 0 && same_file(dev("src/run.sh"), local("out/run.sh")),
        "a source whose directory cannot be listed is still copied");
    CHECK((mode_of(local("out")) & 0777) == (0777 & ~nMask), "its own mode is the umask's");
    CHECK(run("cp", "-r", NULL, spec("nothing"), local("none")) == 1 && strstr(said(), "file not found") != NULL &&
          !exists(local("none")), "a source that is not there is not copied");
    g_host.pFailList = NULL;

    /* A device listing nothing but errors */
    g_host.pFailList = dev("src/sub");
    wipe(local("out"));
    CHECK(run("cp", "-r", NULL, spec("src"), local("out")) == 1 && strstr(said(), "src/sub: failed to read directory") != NULL,
        "a directory that cannot be listed fails, naming it");
    CHECK(exists(local("out/readme.txt")) && exists(local("out/empty")), "and the rest of the tree arrives");
    g_host.pFailList = NULL;

    /* A tree that goes on: refused past its depth */
    fresh();
    char sDeep[XPATH_MAX];
    xstrncpy(sDeep, sizeof(sDeep), dev("deep"));
    for (int i = 0; i <= DIRECTGATE_TREE_DEPTH_MAX + 1; i++)
    {
        CHECK(mkdir(sDeep, 0755) == 0, "make a deep tree");
        size_t nDeep = strlen(sDeep);
        snprintf(sDeep + nDeep, sizeof(sDeep) - nDeep, "/d");
    }

    CHECK(run("cp", "-r", NULL, spec("deep"), local("deep")) == 1 && strstr(said(), "nested too deep") != NULL,
        "a tree deeper than dg walks is refused where it gets too deep");

    /* Single files, the root as a link, a source named by no name, a long destination */
    fresh();
    CHECK(put_file(dev("one.txt"), "one\n", 0755), "a device file");
    CHECK(run("cp", "-r", NULL, spec("one.txt"), local("")) == 0 && has_text(local("one.txt"), "one\n") &&
          (mode_of(local("one.txt")) & 0777) == (0755 & ~nMask), "cp -r of a file copies the file, with its mode");
    CHECK(symlink("one.txt", dev("alias")) == 0, "a device link");
    CHECK(run("cp", "-r", NULL, spec("alias"), local("")) == 0 && is_link_to(local("alias"), "one.txt"),
        "the named source is copied as a link when it is one, as cp -r does");
    CHECK(make_tree(dev("src")), "make the device's tree");
    char sDot[XPATH_MAX * 2 + 8];
    snprintf(sDot, sizeof(sDot), "%s/.", spec("src"));
    CHECK(run("cp", "-r", NULL, sDot, local("dot")) == 0 && same_tree(dev("src"), local("dot"), nMask),
        "a source with no name of its own is copied as the destination itself");

    /* Into a directory whose path leaves no room for the copy's own */
    char sLong[XPATH_MAX];
    int nLong = snprintf(sLong, sizeof(sLong), "%s/", g_sLocal);
    memset(sLong + nLong, 'n', (size_t)(XPATH_MAX - 20 - nLong));
    sLong[XPATH_MAX - 20] = '/';
    sLong[XPATH_MAX - 19] = '\0';
    CHECK(run("cp", "-r", NULL, spec("src"), sLong) == 1 && strstr(said(), "the destination path is too long") != NULL,
        "a destination with no room for the copy's name is refused");

    /* A device name with escapes reaches the terminal as text */
    fresh();
    CHECK(mkdir(dev("src"), 0755) == 0 && put_file(dev("src/evil\x1b]0;owned\x07.txt"), "x", 0644), "an evil name");
    g_host.pFailOpen = dev("src/evil\x1b]0;owned\x07.txt");
    CHECK(run("cp", "-r", NULL, spec("src"), local("out")) == 1 && strchr(said(), 0x1b) == NULL && strchr(said(), 0x07) == NULL,
        "a name the device chose never reaches the terminal raw");

    return 0;
}

static int test_move_get(void)
{
    mode_t nMask = umask(022);
    umask(nMask);

    /* Moved: copied whole, looked at again, then the source goes, every bit of it */
    fresh();
    CHECK(make_tree(dev("src")), "make the device's tree");
    CHECK(make_tree(local("expect")), "and the same tree to compare with");
    CHECK(run("mv", NULL, NULL, spec("src"), local("out")) == 0, "mv moves a tree from the device");
    CHECK(same_tree(local("expect"), local("out"), nMask), "the copy is whole");
    CHECK(!exists(dev("src")), "and the source is gone");
    CHECK(strstr(g_host.sLog, "delete") != NULL && strstr(g_host.sLog, "force") == NULL,
        "removed entry by entry, never with a recursive delete");
    CHECK(g_err.nUsed == 0, "nothing is said");

    /* The first failure stops it, and nothing at all is removed */
    fresh();
    CHECK(make_tree(dev("src")), "make the device's tree");
    g_host.pFailOpen = dev("src/sub/deeper/note.txt");
    CHECK(run("mv", NULL, NULL, spec("src"), local("out")) == 1, "a move with a file that cannot be read fails");
    CHECK(strstr(said(), "nothing was removed from") != NULL && strstr(said(), "holds an incomplete copy") != NULL,
        "saying the source is whole and the copy is not");
    CHECK(same_tree(dev("src"), dev("src"), 0) && exists(dev("src/sub/deeper/note.txt")) && exists(dev("src/readme.txt")),
        "and the source is untouched");
    CHECK(strstr(g_host.sLog, "delete") == NULL, "nothing was asked to be removed");

    /* A file that changes after it is copied stays, and so do the directories it is in */
    fresh();
    CHECK(make_tree(dev("src")), "make the device's tree");
    g_host.pAfter = dev("src/sub/big.bin");
    g_host.pAfterFn = touch_dev_big;
    CHECK(run("mv", NULL, NULL, spec("src"), local("out")) == 1, "a source that changed is not all moved");
    CHECK(exists(dev("src/sub/big.bin")) && exists(dev("src/sub")) && exists(dev("src")),
        "the changed file stays, with its directories");
    CHECK(!exists(dev("src/readme.txt")) && !exists(dev("src/sub/deeper")), "what did not change is gone");
    CHECK(strstr(said(), "big.bin: not removed: it changed while it was copied") != NULL &&
          strstr(said(), "of its entries stay where they were") != NULL, "and dg says which, and that some stay");

    /* An entry that appears in a source directory while it moves keeps the directory */
    fresh();
    CHECK(make_tree(dev("src")), "make the device's tree");
    g_host.pAfter = dev("src/sub/big.bin");
    g_host.pAfterFn = appear_in_dev_sub;
    CHECK(run("mv", NULL, NULL, spec("src"), local("out")) == 1 && has_text(dev("src/sub/late.txt"), "late\n"),
        "a file that appeared meanwhile is never removed");
    CHECK(!exists(dev("src/sub/big.bin")) && !exists(dev("src/readme.txt")), "while the moved ones are gone");

    /* The device listing no times: the size alone says whether a file is as it was */
    fresh();
    CHECK(make_tree(dev("src")), "make the device's tree");
    g_host.bTimeless = XTRUE;
    CHECK(run("mv", NULL, NULL, spec("src"), local("out")) == 0 && !exists(dev("src")), "a timeless listing still moves");

    /* A local copy replaced after it was made is not the copy: nothing is removed */
    fresh();
    CHECK(make_tree(dev("src")), "make the device's tree");
    g_host.pAfter = dev("src/sub/big.bin");
    g_host.pAfterFn = replace_local_readme;
    CHECK(run("mv", NULL, NULL, spec("src"), local("out")) == 1 &&
          strstr(said(), "out/readme.txt: changed since it was copied") != NULL, "a copy replaced meanwhile is noticed");
    CHECK(exists(dev("src/readme.txt")) && strstr(said(), "nothing was removed from") != NULL, "and the source stays whole");

    /* A source entry the device will not remove stays, and says so */
    fresh();
    CHECK(make_tree(dev("src")), "make the device's tree");
    g_host.pFailDelete = dev("src/secret");
    CHECK(run("mv", NULL, NULL, spec("src"), local("out")) == 1 &&
          strstr(said(), "secret: not removed: Permission denied") != NULL,
        "a source entry that cannot be removed is said");
    CHECK(exists(dev("src/secret")) && !exists(dev("src/readme.txt")), "and only it, and its directory, stay");

    /* The device cannot list a source directory again: its files are not removed unchecked */
    fresh();
    CHECK(make_tree(dev("src")), "make the device's tree");
    g_host.pAfter = dev("src/sub/big.bin");
    g_host.pAfterFn = NULL;
    CHECK(run("mv", NULL, NULL, spec("src/readme.txt"), local("")) == 0 && !exists(dev("src/readme.txt")) &&
          has_text(local("readme.txt"), "read me\n"), "a single file moves");
    CHECK(symlink("run.sh", dev("src/alias")) == 0, "a device link");
    CHECK(run("mv", NULL, NULL, spec("src/alias"), local("")) == 0 && is_link_to(local("alias"), "run.sh") &&
          !exists(dev("src/alias")) && exists(dev("src/run.sh")), "a link moves as the link, never what it points at");

    /* Names that cannot be moved, and a destination that is in the way */
    CHECK(run("mv", NULL, NULL, "box:/", local("x")) == 1 && strstr(said(), "cannot be moved") != NULL, "/ cannot be moved");
    char sDot[XPATH_MAX * 2 + 8];
    snprintf(sDot, sizeof(sDot), "%s/..", spec("src"));
    CHECK(run("mv", NULL, NULL, sDot, local("x")) == 1 && strstr(said(), "name it by its own name") != NULL, "nor can ..");
    CHECK(put_file(local("run.sh"), "mine\n", 0644), "a local file");
    CHECK(run("mv", NULL, NULL, spec("src/run.sh"), local("")) == 1 && strstr(said(), "exists; give -f") != NULL &&
          exists(dev("src/run.sh")) && has_text(local("run.sh"), "mine\n"), "mv does not replace without -f");
    CHECK(run("mv", "-f", NULL, spec("src/run.sh"), local("")) == 0 && !exists(dev("src/run.sh")) &&
          has_text(local("run.sh"), "#!/bin/sh\necho hi\n"), "and with -f it does");

    /* Its parent cannot be listed: a file moves without its time to compare */
    g_host.pFailList = dev("src");
    CHECK(run("mv", NULL, NULL, spec("src/secret"), local("")) == 0 && !exists(dev("src/secret")),
        "a file whose directory cannot be listed still moves, its copy verified");
    g_host.pFailList = NULL;

    /* A tree too deep: refused, nothing removed */
    fresh();
    char sDeep[XPATH_MAX];
    xstrncpy(sDeep, sizeof(sDeep), dev("deep"));
    for (int i = 0; i <= DIRECTGATE_TREE_DEPTH_MAX + 1; i++)
    {
        CHECK(mkdir(sDeep, 0755) == 0, "make a deep tree");
        size_t nDeep = strlen(sDeep);
        snprintf(sDeep + nDeep, sizeof(sDeep) - nDeep, "/d");
    }

    CHECK(run("mv", NULL, NULL, spec("deep"), local("deep")) == 1 && exists(dev("deep/d/d")) &&
          strstr(said(), "nothing was removed") != NULL, "a tree too deep is not moved at all");

    return 0;
}

/* ---- here to the device ---- */

static void touch_local_big(void)
{
    FILE *pFile = fopen(local("src/sub/big.bin"), "ab");
    if (pFile != NULL) { fputs("more", pFile); fclose(pFile); }
}

static void lose_dev_readme(void)
{
    unlink(dev("out/readme.txt"));
}

static void grow_dev_readme(void)
{
    FILE *pFile = fopen(dev("out/readme.txt"), "ab");
    if (pFile != NULL) { fputs("more", pFile); fclose(pFile); }
}

static int test_put(void)
{
    fresh();
    CHECK(make_tree(local("src")), "make the local tree");

    /* A tree goes over whole; the device made what did not exist, with the source's modes */
    CHECK(run("cp", "-r", NULL, local("src"), spec("out")) == 0, "cp -r copies a tree to the device");
    CHECK(same_tree(local("src"), dev("out"), 0), "the copy is the tree, modes and link included");
    CHECK((mode_of(dev("out")) & 0777) == 0750 && (mode_of(dev("out/sub/deeper")) & 0777) == 0700,
        "directories keep their modes, owner-writable as they are");
    CHECK(strstr(g_host.sLog, "list ") != NULL && strstr(g_host.sLog, "mkdir") != NULL, "made with mkdir, after one look");
    CHECK(leftovers(g_sDev) == 0 && g_err.nUsed == 0, "nothing half-written, nothing said");

    /* Into a directory: one named with a separator, or one that is there - under the source's own name */
    CHECK(run("cp", "-r", NULL, local("src"), dev("out")) == -1, "a local destination for a local source is refused");
    CHECK(run("cp", "-r", NULL, local("src"), spec("out/")) == 0 && same_tree(local("src"), dev("out/src"), 0),
        "into a directory named with a separator");

    /* That copy again: copied into only with -f, which replaces files and makes links again */
    CHECK(run("cp", "-r", NULL, local("src"), spec("out")) == 1 &&
          strstr(said(), "out/src: exists; give -f to copy into it") != NULL, "a copy already there is not copied into");
    CHECK(put_file(dev("out/src/readme.txt"), "stale\n", 0644), "a stale device file");
    CHECK(unlink(dev("out/src/link")) == 0 && symlink("elsewhere", dev("out/src/link")) == 0, "a stale device link");
    CHECK(run("cp", "-r", "-f", local("src/"), spec("out")) == 0 && same_tree(local("src"), dev("out/src"), 0),
        "with -f files are replaced and a link made again; a source named with a separator keeps its name");

    /* A link whose place is a directory with something in it is not replaced */
    CHECK(unlink(dev("out/src/link")) == 0 && mkdir(dev("out/src/link"), 0755) == 0 && put_file(dev("out/src/link/x"), "x", 0644),
        "a full device directory where a link goes");
    CHECK(run("cp", "-r", "-f", local("src"), spec("out")) == 1 && strstr(said(), "out/src/link: File exists") != NULL,
        "is refused, with the reason the device gave");
    CHECK(has_text(dev("out/src/link/x"), "x"), "and what is in it stays");

    /* -f never goes through a device link that stands where a directory goes */
    wipe(dev("out/src"));
    CHECK(mkdir(dev("out/src"), 0755) == 0 && mkdir(dev("elsewhere"), 0755) == 0 &&
          symlink(dev("elsewhere"), dev("out/src/sub")) == 0, "a device link where a directory goes");
    CHECK(run("cp", "-r", "-f", local("src"), spec("out")) == 1 &&
          strstr(said(), "out/src/sub: exists, and is not a directory") != NULL, "is refused, not gone through");
    CHECK(!exists(dev("elsewhere/big.bin")) && is_link_to(dev("out/src/sub"), dev("elsewhere")),
        "nothing reaches where it points, and the link stays");
    CHECK(has_text(dev("out/src/readme.txt"), "read me\n"), "while the rest of the tree is copied");

    /* A file the device refuses, a directory it will not make: cp says which and goes on */
    fresh();
    CHECK(make_tree(local("src")), "make the local tree");
    g_host.pFailSave = dev("out/sub/big.bin");
    g_host.pFailMkdir = dev("out/empty");
    CHECK(run("cp", "-r", NULL, local("src"), spec("out")) == 1, "a copy with refusals fails");
    CHECK(strstr(said(), "out/sub/big.bin: Permission denied") != NULL && strstr(said(), "out/empty: Permission denied") != NULL,
        "naming each refused path");
    CHECK(has_text(dev("out/sub/deeper/note.txt"), "deep\n"), "and copies the rest");

    /* Things that are not files, and a directory that cannot be read */
    fresh();
    CHECK(make_tree(local("src")), "make the local tree");
    CHECK(mkfifo(local("src/fifo"), 0644) == 0, "a fifo");
    CHECK(run("cp", "-r", NULL, local("src"), spec("out")) == 1 &&
          strstr(said(), "src/fifo: not a file, directory or link") != NULL,
        "a fifo is not copied");
    CHECK(same_tree(local("src"), dev("out"), 0), "everything else is");
    CHECK(run("cp", "-r", NULL, local("src/fifo"), spec("x")) == 1 && strstr(said(), "not a file, directory or link") != NULL,
        "a fifo as the source is refused before anything is sent");
    CHECK(run("cp", "-r", NULL, local("missing"), spec("x")) == 1 && strstr(said(), "No such file") != NULL,
        "a source that is not there is refused");

    if (geteuid() != 0)
    {
        wipe(dev("out"));
        CHECK(chmod(local("src/sub"), 0) == 0, "an unreadable local directory");
        CHECK(run("cp", "-r", NULL, local("src"), spec("out")) == 1 && strstr(said(), "src/sub: Permission denied") != NULL,
            "a directory that cannot be read fails, naming it");
        CHECK(chmod(local("src/sub"), 0755) == 0, "readable again");
        CHECK(has_text(dev("out/readme.txt"), "read me\n"), "the rest is copied");
    }

    /* A single file with -r: into the directory it names, if it is one */
    fresh();
    CHECK(put_file(local("one.txt"), "one\n", 0700), "a local file");
    CHECK(mkdir(dev("dir"), 0755) == 0, "a device directory");
    CHECK(run("cp", "-r", NULL, local("one.txt"), spec("dir")) == 0 && has_text(dev("dir/one.txt"), "one\n") &&
          (mode_of(dev("dir/one.txt")) & 0777) == 0700, "cp -r of a file into a directory");
    CHECK(run("cp", "-r", NULL, local("one.txt"), spec("dir/two.txt")) == 0 && has_text(dev("dir/two.txt"), "one\n"),
        "and to a new name");

    return 0;
}

static int test_move_put(void)
{
    /* Moved: copied whole, every entry of the copy listed again on the device, then the local source goes */
    fresh();
    CHECK(make_tree(local("src")) && make_tree(local("expect")), "make the local tree");
    CHECK(run("mv", NULL, NULL, local("src"), spec("out")) == 0, "mv moves a tree to the device");
    CHECK(same_tree(local("expect"), dev("out"), 0) && !exists(local("src")), "the copy is whole and the source gone");

    /* The first refusal stops it with nothing removed */
    fresh();
    CHECK(make_tree(local("src")), "make the local tree");
    g_host.pFailSave = dev("out/run.sh");
    CHECK(run("mv", NULL, NULL, local("src"), spec("out")) == 1 && strstr(said(), "nothing was removed from") != NULL,
        "a refused file stops the move");
    CHECK(exists(local("src/readme.txt")) && exists(local("src/run.sh")) && exists(local("src/sub/big.bin")),
        "and the source is whole");

    /* A local file that changes after it is sent stays; so do its directories */
    fresh();
    CHECK(make_tree(local("src")), "make the local tree");
    g_host.pAfter = dev("out/sub/big.bin");
    g_host.pAfterFn = touch_local_big;
    CHECK(run("mv", NULL, NULL, local("src"), spec("out")) == 1 && exists(local("src/sub/big.bin")) &&
          !exists(local("src/readme.txt")) && strstr(said(), "it changed while it was copied") != NULL,
        "a source that changed meanwhile stays, and the rest goes");

    /* A copy that is gone from the device by the time it is looked at again: nothing is removed */
    fresh();
    CHECK(make_tree(local("src")), "make the local tree");
    g_host.nAfterCount = 5;
    g_host.pAfterFn = lose_dev_readme;
    CHECK(run("mv", NULL, NULL, local("src"), spec("out")) == 1 &&
          strstr(said(), "out/readme.txt: is not there after it was copied") != NULL, "a copy lost meanwhile is noticed");
    CHECK(exists(local("src/readme.txt")) && exists(local("src/link")), "and the source stays whole");

    /* A copy that changed on the device by the time it is looked at again: nothing is removed */
    fresh();
    CHECK(make_tree(local("src")), "make the local tree");
    g_host.nAfterCount = 5;
    g_host.pAfterFn = grow_dev_readme;
    CHECK(run("mv", NULL, NULL, local("src"), spec("out")) == 1 &&
          strstr(said(), "out/readme.txt: is not what was copied there") != NULL, "a copy changed meanwhile is noticed");
    CHECK(exists(local("src/readme.txt")) && exists(local("src/sub/big.bin")), "and the source stays whole");

    /* The device cannot list the copy again: nothing is removed */
    fresh();
    CHECK(make_tree(local("src")), "make the local tree");
    g_host.pFailList = dev("out/sub");
    CHECK(run("mv", NULL, NULL, local("src"), spec("out")) == 1 && strstr(said(), "its directory cannot be listed") != NULL &&
          exists(local("src/sub/big.bin")), "a copy that cannot be looked at is not taken for done");

    /* A single file, and a link as the link */
    fresh();
    CHECK(put_file(local("one.txt"), "one\n", 0644), "a local file");
    CHECK(symlink("one.txt", local("alias")) == 0, "a local link");
    CHECK(run("mv", NULL, NULL, local("one.txt"), spec("")) == 0 && has_text(dev("one.txt"), "one\n") &&
          !exists(local("one.txt")),
        "a single file moves");
    CHECK(run("mv", NULL, NULL, local("alias"), spec("")) == 0 && is_link_to(dev("alias"), "one.txt") && !exists(local("alias")),
        "a link moves as the link");
    CHECK(run("mv", NULL, NULL, ".", spec("x")) == 1 && strstr(said(), "cannot be moved") != NULL, ". cannot be moved");

    return 0;
}

/* ---- what ends it early ---- */

static int test_interrupts(void)
{
    /* Ctrl-C mid-file: the file is cancelled with the device, nothing half-written stays, nothing is removed */
    fresh();
    CHECK(make_tree(dev("src")), "make the device's tree");
    g_host.nInterruptAt = 6;
    CHECK(run("mv", NULL, NULL, spec("src"), local("out")) == 1 && strstr(said(), "interrupted") != NULL &&
          strstr(said(), "nothing was removed") != NULL, "an interrupted move says the source is whole");
    CHECK(!g_bSettled, "the device may still be at it: its connection takes nothing after that");
    CHECK(same_tree(dev("src"), dev("src"), 0) && exists(dev("src/readme.txt")) && leftovers(g_sLocal) == 0,
        "and it is, with nothing half-written left");

    /* Interrupted between requests */
    fresh();
    CHECK(make_tree(local("src")), "make the local tree");
    g_host.nInterruptAt = 1;
    CHECK(run("cp", "-r", NULL, local("src"), spec("out")) == 1 && strstr(said(), "interrupted") != NULL,
        "an interrupted copy fails");
    CHECK(!g_bSettled, "with a request of it still out");

    /* An error of the session, with the answer to a request behind it */
    fresh();
    CHECK(make_tree(local("src")), "make the local tree");
    g_host.nErrorAt = 1;
    CHECK(run("cp", "-r", NULL, local("src"), spec("out")) == 1 && strstr(said(), "not understood") != NULL,
        "a copy whose session has an error fails");
    CHECK(!g_bSettled, "and leaves an answer on its way");

    /* Interrupted mid-upload */
    fresh();
    CHECK(make_tree(local("src")), "make the local tree");
    g_host.nInterruptAt = 4;
    CHECK(run("cp", "-r", NULL, local("src"), spec("out")) == 1 && strstr(said(), "holds an incomplete copy") != NULL,
        "and says the copy is incomplete");
    CHECK(!g_bSettled, "half an upload is not the end of one");

    /* The session ends while the source is being removed */
    fresh();
    CHECK(make_tree(dev("src")), "make the device's tree");
    g_host.bCloseOnDelete = XTRUE;
    CHECK(run("mv", NULL, NULL, spec("src"), local("out")) == 1 && strstr(said(), "part of it was not removed") != NULL,
        "a session lost while the source goes says the copy is whole");

    /* A request that cannot be sent ends it, however far it got */
    for (int nAt = 1; nAt <= 30; nAt++)
    {
        fresh();
        CHECK(make_tree(dev("src")), "make the device's tree");
        g_host.nFailSendAt = nAt;
        int nCode = run("mv", NULL, NULL, spec("src"), local("out"));
        CHECK(nCode == 1 || nCode == 0, "a send that fails ends the move, never leaving it stalled");
        CHECK(nCode == 0 || exists(dev("src")) || strstr(said(), "not removed") != NULL ||
              strstr(said(), "part of it was not removed") != NULL, "and never with the source gone unsaid");
    }

    for (int nAt = 1; nAt <= 20; nAt++)
    {
        fresh();
        CHECK(make_tree(local("src")), "make the local tree");
        g_host.nFailSendAt = nAt;
        int nCode = run("mv", "-f", NULL, local("src"), spec("out"));
        CHECK(nCode == 1 || nCode == 0, "a send that fails ends the upload, never leaving it stalled");
        CHECK(nCode == 0 || exists(local("src")), "and the source stays until its copy is done");
    }

    return 0;
}

static int test_guards(void)
{
    directgate_remote_req_t req;
    memset(&req, 0, sizeof(req));

    CHECK(!DirectGate_Tree_IsWanted(NULL) && !DirectGate_Tree_IsWanted(&req), "no request, no tree");
    req.eOp = DIRECTGATE_REMOTE_GET;
    CHECK(!DirectGate_Tree_IsWanted(&req), "a plain cp walks no tree");
    req.bRecursive = XTRUE;
    CHECK(DirectGate_Tree_IsWanted(&req), "cp -r does");
    req.bRecursive = XFALSE;
    req.bMove = XTRUE;
    CHECK(DirectGate_Tree_IsWanted(&req), "and so does every move between the two sides");
    req.eOp = DIRECTGATE_REMOTE_MOVE;
    CHECK(!DirectGate_Tree_IsWanted(&req), "a rename on the device does not");

    directgate_remote_t bare;
    memset(&bare, 0, sizeof(bare));
    CHECK(DirectGate_Tree_Prepare(NULL) == XSTDINV && DirectGate_Tree_Start(NULL) == XSTDINV &&
          DirectGate_Tree_Start(&bare) == XSTDINV, "nothing to prepare or start");
    CHECK(DirectGate_Tree_HandleMessage(NULL, NULL) == XAPI_DISCONNECT &&
          DirectGate_Tree_HandleMessage(&bare, NULL) == XAPI_DISCONNECT, "no tree takes no message");
    CHECK(DirectGate_Tree_Interrupt(NULL, XFALSE) == XAPI_DISCONNECT && !DirectGate_Tree_IsSending(NULL) &&
          !DirectGate_Tree_IsSending(&bare), "no tree, nothing to interrupt or send");
    DirectGate_Tree_Pump(NULL, 0);
    DirectGate_Tree_Pump(&bare, 0);
    DirectGate_Tree_OnFail(NULL);
    DirectGate_Tree_OnFail(&bare);
    DirectGate_Tree_Clear(NULL);
    DirectGate_Tree_Clear(&bare);
    CHECK(!DirectGate_Remote_IsSending(NULL), "no operation is sending");
    CHECK(!DirectGate_Remote_IsSettled(NULL) && !DirectGate_Remote_IsSettled(&bare) && !DirectGate_Tree_IsSettled(NULL) &&
        !DirectGate_Tree_IsSettled(&bare), "nothing has ended, so nothing has ended well");
    return 0;
}

int main(void)
{
    if (mkdtemp(g_sRoot) == NULL)
    {
        fprintf(stderr, "client_tree_smoke: cannot make a scratch directory\n");
        return 1;
    }

    snprintf(g_sDev, sizeof(g_sDev), "%s/dev", g_sRoot);
    snprintf(g_sLocal, sizeof(g_sLocal), "%s/local", g_sRoot);

    XByteBuffer_Init(&g_out, XSTDNON, XFALSE);
    XByteBuffer_Init(&g_err, XSTDNON, XFALSE);
    DirectGate_Transfer_Init(&g_host.up);

    int nStatus = test_guards();
    if (!nStatus) nStatus = test_get();
    if (!nStatus) nStatus = test_move_get();
    if (!nStatus) nStatus = test_put();
    if (!nStatus) nStatus = test_move_put();
    if (!nStatus) nStatus = test_interrupts();
    if (!nStatus && g_nMissettled) nStatus = 1;
    if (!nStatus && g_bEscaped)
    {
        fprintf(stderr, "client_tree_smoke: dg asked the device for a path outside the one it was given\n");
        nStatus = 1;
    }

    queue_reset(&g_toHost);
    queue_reset(&g_toClient);
    free(g_toHost.pItems);
    free(g_toClient.pItems);
    XByteBuffer_Clear(&g_out);
    XByteBuffer_Clear(&g_err);
    DirectGate_Transfer_Destroy(&g_host.up);
    wipe(g_sRoot);

    if (nStatus) return nStatus;
    puts("client_tree_smoke: OK");
    return 0;
}
