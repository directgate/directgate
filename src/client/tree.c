/*!
 * @file directgate-agent/src/client/tree.c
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

/*
    The protocol moves one file at a time, so a tree is walked here and every entry becomes a request of its own:
    a directory is listed (on the device) or read (here), a directory is made, a file goes as an operation of its
    own (the same download or upload a single cp is, verified by its SHA-256), a link is made holding what the
    source link holds - never followed, the named source included, as cp -r does.

    cp -r goes on past an entry it cannot copy and exits 1 at the end. mv stops at the first one, and its source
    goes only once all of it is copied AND the copy is looked at again as a whole: every entry the copy made is
    still there, the kind and size it was made as (a local copy: the very file it made). Then the source goes
    entry by entry, children first, each only as it was when it was copied: a file that changed meanwhile stays,
    and a directory goes only empty, so whatever appeared in it meanwhile keeps it.

    A device's listing is the other side's word. A name that is not one a file can have here ("..", a separator)
    is not copied, a listing that names an entry twice is refused, a directory nested too deep is refused, and a
    local directory is entered only when it is one - never a link to one - so a link the copy itself made, or one
    already there, never carries what follows somewhere else. Links are made after everything else in their
    directory for the same reason.
*/

#include "tree.h"
#include "common.h"

/* Room a downloaded file needs past its own path: the ".dgpart-<16 hex>" it is written under first */
#define DIRECTGATE_TREE_PATH_SPARE  32

typedef enum directgate_tree_kind_ {
    DIRECTGATE_TREE_FILE = 0,
    DIRECTGATE_TREE_DIR,
    DIRECTGATE_TREE_LINK,
    DIRECTGATE_TREE_OTHER                   /* Not copied: the entry's pWhy says why */
} directgate_tree_kind_t;

typedef enum directgate_tree_phase_ {
    DIRECTGATE_TREE_FIND = 0,               /* What the source is, and where its copy goes */
    DIRECTGATE_TREE_COPY,
    DIRECTGATE_TREE_VERIFY,                 /* mv: the whole copy looked at again before anything is removed */
    DIRECTGATE_TREE_REMOVE,                 /* mv: the source, children first */
    DIRECTGATE_TREE_OVER
} directgate_tree_phase_t;

typedef enum directgate_tree_wait_ {
    DIRECTGATE_TREE_IDLE = 0,
    DIRECTGATE_TREE_WAIT_FIND,              /* get: the source's directory listed, to see what the source is */
    DIRECTGATE_TREE_WAIT_FIND_DIR,          /* get: the source listed itself, when its directory could not say */
    DIRECTGATE_TREE_WAIT_DEST,              /* put: the destination listed, to see whether the copy goes into it */
    DIRECTGATE_TREE_WAIT_LIST,              /* get: a source directory's entries */
    DIRECTGATE_TREE_WAIT_MKDIR,             /* put: a directory made */
    DIRECTGATE_TREE_WAIT_PROBE,             /* put: the directory of what mkdir refused listed, to see what that is */
    DIRECTGATE_TREE_WAIT_LINK,              /* put: a link made */
    DIRECTGATE_TREE_WAIT_UNLINK,            /* put -f: what holds a link's place removed, for the link to go there */
    DIRECTGATE_TREE_WAIT_STEP,              /* A file on its way, as an operation of its own */
    DIRECTGATE_TREE_WAIT_LOOKUP,            /* A directory listed, for an entry of it to be looked at */
    DIRECTGATE_TREE_WAIT_REMOVE             /* get mv: one source entry removed */
} directgate_tree_wait_t;

/* What an entry was, to tell later whether it still is: the size and time a device's listing gives, or a local
   entry's identity and time */
typedef struct directgate_tree_stamp_ {
    char sModified[32];
    uint64_t nSize;
    uint64_t nDev;
    uint64_t nIno;
    int64_t nMtime;
    long nMtimeNs;
    xbool_t bSet;
} directgate_tree_stamp_t;

typedef struct directgate_tree_entry_ {
    char *pName;                            /* Owned */
    char *pTarget;                          /* A link: what it holds. Owned. */
    const char *pWhy;                       /* DIRECTGATE_TREE_OTHER: why it is not copied */
    directgate_tree_kind_t eKind;
    uint32_t nMode;                         /* Permission bits, 0777 at most */
    directgate_tree_stamp_t stamp;
} directgate_tree_entry_t;

/* A directory's entries: a device's listing, or a local directory read */
typedef struct directgate_tree_list_ {
    directgate_tree_entry_t *pEntries;
    size_t nCount;
    xmap_t index;                           /* A listing's: name -> entry */
    xbool_t bIndexed;
} directgate_tree_list_t;

/* A directory being copied */
typedef struct directgate_tree_frame_ {
    directgate_tree_list_t list;
    char sSource[XPATH_MAX];
    char sDest[XPATH_MAX];
    size_t nNext;
    int nPass;                              /* 0: everything but links, 1: the links, made last */
    uint32_t nMode;                         /* get: the source's mode, given once its entries are in */
    xbool_t bCreated;                       /* get: made by this copy, so the mode is its to take */
} directgate_tree_frame_t;

/* mv: an entry copied, as it was and as its copy is */
typedef struct directgate_tree_record_ {
    char *pSource;                          /* Owned */
    char *pDest;                            /* Owned */
    char *pTarget;                          /* A link's. Owned. */
    directgate_tree_kind_t eKind;
    directgate_tree_stamp_t source;
    directgate_tree_stamp_t dest;           /* get: the local copy, once it was made */
} directgate_tree_record_t;

struct directgate_tree_ {
    directgate_tree_phase_t ePhase;
    directgate_tree_wait_t eWait;
    const char *pOp;                        /* "cp" or "mv" */
    xbool_t bGet;                           /* From the device, or else to it */
    xbool_t bMove;
    xbool_t bForce;
    xbool_t bProbeDest;                     /* put: the destination may be a directory to copy into */
    uint32_t nUmask;

    char sSource[XPATH_MAX];                /* As given, without a trailing separator */
    char sDest[XPATH_MAX];                  /* Where its copy goes, once known */
    char sGiven[XPATH_MAX];                 /* put: the destination as given */
    directgate_tree_entry_t root;           /* The source itself */

    directgate_tree_frame_t *pFrames;
    size_t nDepth;
    size_t nFrames;

    /* The entry being copied, while a request about it is out */
    const directgate_tree_entry_t *pItem;
    char sItemSource[XPATH_MAX];
    char sItemDest[XPATH_MAX];
    char sReason[XSTR_MIN];                 /* put: why mkdir or symlink failed, while it is looked into */
    xbool_t bItemCreated;
    xbool_t bRetried;

    /* The request out, and what its answer says it is about */
    const char *pWaitAction;
    char sWaitPath[XPATH_MAX];

    /* The file being copied, as an operation of its own */
    directgate_remote_req_t stepReq;
    directgate_remote_t step;
    xbool_t bStep;
    xbool_t bUnsettled;                     /* One of them ended with the device still at it */

    /* mv */
    directgate_tree_record_t *pRecords;
    size_t nRecords;
    size_t nRecordsSize;
    size_t nCursor;                         /* verify: the next record; remove: how many are left */

    /* The device directory last listed for a lookup */
    directgate_tree_list_t cache;
    char sCacheDir[XPATH_MAX];
    char sCacheError[XSTR_MIN];
    xbool_t bCached;

    size_t nErrors;
    size_t nOnWorker;
    xbool_t bMade;                          /* Something of the copy exists */
};

xbool_t DirectGate_Tree_IsWanted(const directgate_remote_req_t *pReq)
{
    XCHECK_NL((pReq != NULL), XFALSE);
    if (pReq->eOp != DIRECTGATE_REMOTE_GET && pReq->eOp != DIRECTGATE_REMOTE_PUT) return XFALSE;
    return (pReq->bRecursive || pReq->bMove) ? XTRUE : XFALSE;
}

static void DirectGate_Tree_FreeEntry(directgate_tree_entry_t *pEntry)
{
    free(pEntry->pName);
    free(pEntry->pTarget);
    memset(pEntry, 0, sizeof(*pEntry));
}

static void DirectGate_Tree_FreeList(directgate_tree_list_t *pList)
{
    for (size_t i = 0; i < pList->nCount; i++) DirectGate_Tree_FreeEntry(&pList->pEntries[i]);
    if (pList->bIndexed) XMap_Destroy(&pList->index);

    free(pList->pEntries);
    memset(pList, 0, sizeof(*pList));
}

static void DirectGate_Tree_ForgetCache(directgate_tree_t *pTree)
{
    DirectGate_Tree_FreeList(&pTree->cache);
    pTree->sCacheDir[0] = XSTR_NUL;
    pTree->sCacheError[0] = XSTR_NUL;
    pTree->bCached = XFALSE;
}

/* Trailing separators off, short of a root: "/", "C:/" */
static void DirectGate_Tree_Strip(char *pPath)
{
    size_t nLength = strlen(pPath);

    while (nLength > 1 && (pPath[nLength - 1] == '/' || pPath[nLength - 1] == '\\'))
    {
        if (nLength == 3 && pPath[1] == ':') break;
        pPath[--nLength] = XSTR_NUL;
    }
}

/* A directory's entry: with room left for the name a download is written under first */
static XSTATUS DirectGate_Tree_Join(char *pOut, size_t nSize, const char *pDir, const char *pName)
{
    const char *pSep = DirectGate_Remote_EndsWithSeparator(pDir) ? "" : "/";
    int nLength = snprintf(pOut, nSize, "%s%s%s", pDir, pSep, pName);
    return (nLength > 0 && (size_t)nLength + DIRECTGATE_TREE_PATH_SPARE < nSize) ? XSTDOK : XSTDERR;
}

/* The directory a path is in: "/srv" for "/srv/www", "/" for "/srv", "C:/" for "C:/srv". XFALSE for none. */
static xbool_t DirectGate_Tree_Parent(char *pOut, size_t nSize, const char *pPath)
{
    const char *pBase = DirectGate_Remote_BaseName(pPath);
    if (pBase == pPath || *pBase == XSTR_NUL) return XFALSE;

    size_t nLength = (size_t)(pBase - pPath) - 1;
    if (!nLength) nLength = 1;
    else if (nLength == 2 && pPath[1] == ':') nLength = 3;
    if (nLength >= nSize) return XFALSE;

    memcpy(pOut, pPath, nLength);
    pOut[nLength] = XSTR_NUL;
    return XTRUE;
}

#ifndef _WIN32
/* "rwxr-xr-x" for the host to give what it makes. Not from Windows, whose modes say nothing of group and others. */
static void DirectGate_Tree_Permissions(char *pOut, size_t nSize, uint32_t nMode)
{
    static const char sBits[] = "rwxrwxrwx";
    if (nSize < XPERM_LEN + 1)
    {
        if (nSize) pOut[0] = XSTR_NUL;
        return;
    }

    for (int i = 0; i < XPERM_LEN; i++) pOut[i] = (nMode & (1U << (8 - i))) ? sBits[i] : '-';
    pOut[XPERM_LEN] = XSTR_NUL;
}
#endif

/* A listing's "drwxr-xr-x" (or "rwxr-xr-x"): the permission bits, or nDefault when there are none to read. The
   set-id and sticky letters count as x and are never carried over. */
static uint32_t DirectGate_Tree_ParseMode(const char *pPerm, uint32_t nDefault)
{
    static const char sBits[] = "rwxrwxrwx";
    size_t nLength = xstrused(pPerm) ? strlen(pPerm) : 0;

    if (nLength == XPERM_LEN + 1) pPerm++;
    else if (nLength != XPERM_LEN) return nDefault;

    uint32_t nMode = 0;
    for (int i = 0; i < XPERM_LEN; i++)
    {
        char cBit = pPerm[i];
        xbool_t bExec = sBits[i] == 'x' ? XTRUE : XFALSE;

        if (cBit == sBits[i] || (bExec && (cBit == 's' || cBit == 't'))) nMode |= 1U << (8 - i);
        else if (cBit != '-' && !(bExec && (cBit == 'S' || cBit == 'T'))) return nDefault;
    }

    return nMode;
}

static directgate_tree_kind_t DirectGate_Tree_KindOf(const xstat_t *pStat)
{
    if (S_ISDIR(pStat->st_mode)) return DIRECTGATE_TREE_DIR;
    if (S_ISREG(pStat->st_mode)) return DIRECTGATE_TREE_FILE;
#ifndef _WIN32
    if (S_ISLNK(pStat->st_mode)) return DIRECTGATE_TREE_LINK;
#endif
    return DIRECTGATE_TREE_OTHER;
}

static void DirectGate_Tree_LocalStamp(directgate_tree_stamp_t *pStamp, const xstat_t *pStat)
{
    memset(pStamp, 0, sizeof(*pStamp));
    pStamp->nSize = (uint64_t)pStat->st_size;
    pStamp->nDev = (uint64_t)pStat->st_dev;
    pStamp->nIno = (uint64_t)pStat->st_ino;
    pStamp->nMtime = (int64_t)pStat->st_mtime;
#if defined(__APPLE__)
    pStamp->nMtimeNs = (long)pStat->st_mtimespec.tv_nsec;
#elif !defined(_WIN32)
    pStamp->nMtimeNs = (long)pStat->st_mtim.tv_nsec;
#endif
    pStamp->bSet = XTRUE;
}

/* The same local entry: the same identity, and for anything but a directory the same size and time too (a
   directory's time moves as entries go in) */
static xbool_t DirectGate_Tree_SameLocal(const directgate_tree_stamp_t *pNow,
                                         const directgate_tree_stamp_t *pThen,
                                         directgate_tree_kind_t eKind)
{
    if (!pThen->bSet || pNow->nDev != pThen->nDev || pNow->nIno != pThen->nIno) return XFALSE;
    if (eKind == DIRECTGATE_TREE_DIR) return XTRUE;
    return (pNow->nSize == pThen->nSize && pNow->nMtime == pThen->nMtime && pNow->nMtimeNs == pThen->nMtimeNs);
}

/* A local entry, as lstat sees it: a link is a link. 0, or the errno that kept it from being looked at. */
static int DirectGate_Tree_StatLocal(directgate_tree_entry_t *pEntry, const char *pPath)
{
    xstat_t st;
    if (xstat(pPath, &st) != XSTDOK) return errno ? errno : EIO;

    pEntry->eKind = DirectGate_Tree_KindOf(&st);
    pEntry->nMode = (uint32_t)st.st_mode & 0777;
    DirectGate_Tree_LocalStamp(&pEntry->stamp, &st);
    if (pEntry->eKind == DIRECTGATE_TREE_OTHER) pEntry->pWhy = "not a file, directory or link";

#ifndef _WIN32
    if (pEntry->eKind == DIRECTGATE_TREE_LINK)
    {
        char sTarget[XPATH_MAX];
        ssize_t nLength = readlink(pPath, sTarget, sizeof(sTarget) - 1);
        if (nLength <= 0) return errno ? errno : EIO;

        sTarget[nLength] = XSTR_NUL;
        pEntry->pTarget = strdup(sTarget);
        if (pEntry->pTarget == NULL) return ENOMEM;
    }
#endif

    return 0;
}

/* A local directory's entries. XSTDOK, or XSTDERR with the errno in *pError: a directory read in part is never
   taken for the whole of it. */
static XSTATUS DirectGate_Tree_ReadLocal(directgate_tree_list_t *pList, const char *pDir, int *pError)
{
    memset(pList, 0, sizeof(*pList));
    *pError = 0;

    xdir_t dir;
    if (XDir_Open(&dir, pDir) < 0)
    {
        *pError = errno ? errno : EIO;
        return XSTDERR;
    }

    size_t nSize = 0;
    char sName[XPATH_MAX];

    for (;;)
    {
        /* The end of a directory and a failure to read it both come back as no entry: errno tells them apart */
        errno = 0;
        int nRead = XDir_Read(&dir, sName, sizeof(sName));
        if (nRead <= 0)
        {
            if (nRead < 0 || errno) *pError = errno ? errno : EIO;
            break;
        }

        if (pList->nCount == nSize)
        {
            size_t nGrow = nSize ? nSize * 2 : 32;
            directgate_tree_entry_t *pGrown = (directgate_tree_entry_t*)realloc(pList->pEntries, nGrow * sizeof(*pGrown));
            if (pGrown == NULL)
            {
                *pError = ENOMEM;
                break;
            }

            pList->pEntries = pGrown;
            nSize = nGrow;
        }

        directgate_tree_entry_t *pEntry = &pList->pEntries[pList->nCount];
        memset(pEntry, 0, sizeof(*pEntry));

        pEntry->pName = strdup(sName);
        if (pEntry->pName == NULL)
        {
            *pError = ENOMEM;
            break;
        }

        pList->nCount++;
        char sPath[XPATH_MAX];

        /* What cannot be looked at is copied by no one: it is said when its turn comes, as any entry's failure */
        if (DirectGate_Tree_Join(sPath, sizeof(sPath), pDir, sName) != XSTDOK)
        {
            pEntry->eKind = DIRECTGATE_TREE_OTHER;
            pEntry->pWhy = "its path is too long";
            continue;
        }

        int nError = DirectGate_Tree_StatLocal(pEntry, sPath);
        if (nError == ENOMEM)
        {
            *pError = ENOMEM;
            break;
        }

        if (nError)
        {
            pEntry->eKind = DIRECTGATE_TREE_OTHER;
            pEntry->pWhy = "cannot be looked at: it vanished, or is not readable";
        }
    }

    XDir_Close(&dir);
    if (!*pError) return XSTDOK;

    DirectGate_Tree_FreeList(pList);
    return XSTDERR;
}

/* One entry of a device's listing. XSTDERR only for what makes the whole listing untrustworthy, or memory. */
static XSTATUS DirectGate_Tree_ParseEntry(directgate_tree_entry_t *pEntry, xjson_obj_t *pObj, const char **ppWhy)
{
    const char *pName = XJSON_GetString(XJSON_GetObject(pObj, "name"));
    const char *pType = XJSON_GetString(XJSON_GetObject(pObj, "type"));
    const char *pTarget = XJSON_GetString(XJSON_GetObject(pObj, "target"));
    const char *pPerm = XJSON_GetString(XJSON_GetObject(pObj, "permissions"));
    const char *pModified = XJSON_GetString(XJSON_GetObject(pObj, "modified"));

    if (!xstrused(pName))
    {
        *ppWhy = "the device listed an entry with no name";
        return XSTDERR;
    }

    pEntry->pName = strdup(pName);
    if (pEntry->pName == NULL)
    {
        *ppWhy = "out of memory";
        return XSTDERR;
    }

    /* A listing without times still gives sizes */
    pEntry->stamp.nSize = XJSON_GetU64(XJSON_GetObject(pObj, "sizeBytes"));
    pEntry->stamp.bSet = XTRUE;
    if (xstrused(pModified)) xstrncpy(pEntry->stamp.sModified, sizeof(pEntry->stamp.sModified), pModified);

    /* Joined to a directory, a name with a separator in it, "." or ".." names something else entirely */
    if (!DirectGate_Remote_IsUsableName(pName) || strpbrk(pName, "/\\") != NULL)
    {
        pEntry->eKind = DIRECTGATE_TREE_OTHER;
        pEntry->pWhy = "the device listed a name that is not one a file can have here";
    }
    else if (xstrcmp(pType, "directory"))
    {
        pEntry->eKind = DIRECTGATE_TREE_DIR;
        pEntry->nMode = DirectGate_Tree_ParseMode(pPerm, 0755);
    }
    else if (xstrcmp(pType, "file"))
    {
        pEntry->eKind = DIRECTGATE_TREE_FILE;
        pEntry->nMode = DirectGate_Tree_ParseMode(pPerm, 0644);
    }
    else if (xstrcmp(pType, "symlink") && xstrused(pTarget) && strlen(pTarget) < XPATH_MAX)
    {
        pEntry->pTarget = strdup(pTarget);
        if (pEntry->pTarget == NULL)
        {
            *ppWhy = "out of memory";
            return XSTDERR;
        }

        pEntry->eKind = DIRECTGATE_TREE_LINK;
    }
    else
    {
        pEntry->eKind = DIRECTGATE_TREE_OTHER;
        pEntry->pWhy = xstrcmp(pType, "symlink") ? "a link the device does not say the target of" :
            "not a file, directory or link";
    }

    return XSTDOK;
}

/* A device's listing, every name in it once. XSTDOK, or XSTDERR with why in *ppWhy. */
static XSTATUS DirectGate_Tree_ParseListing(directgate_tree_list_t *pList, const uint8_t *pData, size_t nLength,
                                            const char **ppWhy)
{
    memset(pList, 0, sizeof(*pList));
    if (pData == NULL || !nLength)
    {
        *ppWhy = "the device sent an empty listing";
        return XSTDERR;
    }

    xjson_t json;
    if (!XJSON_Parse(&json, NULL, (const char*)pData, nLength))
    {
        *ppWhy = "the device sent a listing that is not JSON";
        return XSTDERR;
    }

    XSTATUS nStatus = XSTDERR;

    do
    {
        xjson_obj_t *pEntries = XJSON_GetObject(json.pRootObj, "entries");
        if (pEntries == NULL || pEntries->nType != XJSON_TYPE_ARRAY)
        {
            *ppWhy = "the device sent a listing with no entries";
            break;
        }

        *ppWhy = "out of memory";
        if (XMap_Init(&pList->index, NULL, XMAP_INITIAL_SIZE) < 0) break;

        pList->index.bAllowUpdate = XFALSE;
        pList->bIndexed = XTRUE;

        size_t nCount = XJSON_GetArrayLength(pEntries);
        if (nCount && (pList->pEntries = (directgate_tree_entry_t*)calloc(nCount, sizeof(*pList->pEntries))) == NULL) break;

        size_t i = 0;
        for (; i < nCount; i++)
        {
            directgate_tree_entry_t *pEntry = &pList->pEntries[i];
            if (DirectGate_Tree_ParseEntry(pEntry, XJSON_GetArrayItem(pEntries, i), ppWhy) != XSTDOK)
            {
                /* What the entry took is freed with the list */
                if (pEntry->pName != NULL) pList->nCount++;
                break;
            }

            pList->nCount++;
            int nPut = XMap_Put(&pList->index, pEntry->pName, pEntry);
            if (nPut == XMAP_EEXIST) *ppWhy = "the device listed a name twice";
            if (nPut < 0) break;
        }

        if (i == nCount) nStatus = XSTDOK;
    }
    while (0);

    XJSON_Destroy(&json);
    if (nStatus != XSTDOK) DirectGate_Tree_FreeList(pList);
    return nStatus;
}

/* dg's word on one path: device text, and local names a device chose, reach the terminal display-safe */
static void DirectGate_Tree_Say(directgate_remote_t *pRemote, const char *pPath, const char *pReason)
{
    char sPath[XPATH_MAX], sReason[XSTR_MIN];
    DirectGate_CopyDisplaySafe(sPath, sizeof(sPath), xstrused(pPath) ? pPath : "?");
    DirectGate_CopyDisplaySafe(sReason, sizeof(sReason), xstrused(pReason) ? pReason : "failed");
    DirectGate_Remote_Tell(pRemote, "dg: %s: %s: %s\n", pRemote->pTree->pOp, sPath, sReason);
}

/* What became of the source and of its copy, when the operation ends short */
static void DirectGate_Tree_Report(directgate_remote_t *pRemote)
{
    directgate_tree_t *pTree = pRemote->pTree;
    char sSource[XPATH_MAX], sDest[XPATH_MAX];

    DirectGate_CopyDisplaySafe(sSource, sizeof(sSource), pTree->sSource);
    DirectGate_CopyDisplaySafe(sDest, sizeof(sDest), pTree->sDest);

    if (pTree->ePhase == DIRECTGATE_TREE_REMOVE)
        DirectGate_Remote_Tell(pRemote, "dg: mv: %s is copied to %s in full; part of it was not removed\n", sSource, sDest);
    else if (pTree->bMove && pTree->bMade && pTree->ePhase == DIRECTGATE_TREE_COPY)
        DirectGate_Remote_Tell(pRemote, "dg: mv: nothing was removed from %s; %s holds an incomplete copy\n", sSource, sDest);
    else if (pTree->bMove)
        DirectGate_Remote_Tell(pRemote, "dg: mv: nothing was removed from %s\n", sSource);
    else if (pTree->bMade && pTree->ePhase == DIRECTGATE_TREE_COPY)
        DirectGate_Remote_Tell(pRemote, "dg: cp: %s holds an incomplete copy\n", sDest);
}

static void DirectGate_Tree_EndStep(directgate_tree_t *pTree)
{
    if (!pTree->bStep) return;
    if (pTree->step.bStarted && !pTree->step.bSettled) pTree->bUnsettled = XTRUE;
    DirectGate_Remote_Clear(&pTree->step);
    pTree->bStep = XFALSE;
}

/* Ends the whole operation as failed: whatever said why already did */
static void DirectGate_Tree_Stop(directgate_remote_t *pRemote)
{
    directgate_tree_t *pTree = pRemote->pTree;
    DirectGate_Tree_EndStep(pTree);
    DirectGate_Tree_Report(pRemote);

    pTree->ePhase = DIRECTGATE_TREE_OVER;
    pTree->eWait = DIRECTGATE_TREE_IDLE;
    DirectGate_Remote_Finish(pRemote, DIRECTGATE_REMOTE_EXIT_ERROR);
}

/* An entry that could not be copied, said already: cp goes on with the rest, mv stops with nothing removed */
static void DirectGate_Tree_Failed(directgate_remote_t *pRemote)
{
    directgate_tree_t *pTree = pRemote->pTree;
    pTree->eWait = DIRECTGATE_TREE_IDLE;
    pTree->nErrors++;
    if (pTree->bMove) DirectGate_Tree_Stop(pRemote);
}

static void DirectGate_Tree_ItemError(directgate_remote_t *pRemote, const char *pPath, const char *pReason)
{
    DirectGate_Tree_Say(pRemote, pPath, pReason);
    DirectGate_Tree_Failed(pRemote);
}

/* Sends a file manager request of the tree's own, and waits for its answer */
static XSTATUS DirectGate_Tree_Request(directgate_remote_t *pRemote, directgate_tree_wait_t eWait, const char *pAction,
                                       const char *pPath, const char *pTarget, const char *pPermissions)
{
    directgate_tree_t *pTree = pRemote->pTree;
    xjson_obj_t *pHeader = DirectGate_Proto_BuildManager(pAction, NULL, pPath, NULL, pRemote->nSessionId);

    if (pHeader != NULL && xstrused(pTarget)) XJSON_AddString(pHeader, "targetPath", pTarget);
    if (pHeader != NULL && xstrused(pPermissions)) XJSON_AddString(pHeader, "permissions", pPermissions);

    int nStatus = pHeader != NULL ? pRemote->sendFn(pHeader, NULL, 0, pRemote->pSendCtx) : XSTDERR;
    XJSON_FreeObject(pHeader);

    if (nStatus < 0)
    {
        pTree->eWait = DIRECTGATE_TREE_IDLE;
        DirectGate_Remote_Abort(pRemote, "cannot send the request");
        return XSTDERR;
    }

    pTree->eWait = eWait;
    pTree->pWaitAction = pAction;
    xstrncpy(pTree->sWaitPath, sizeof(pTree->sWaitPath), pPath);
    return XSTDOK;
}

/* get: a local directory or file takes the source's mode, less the umask - as cp and scp do - never set-id bits */
static void DirectGate_Tree_SetMode(const directgate_tree_t *pTree, const char *pPath, uint32_t nMode)
{
#ifdef _WIN32
    (void)pTree;
    (void)pPath;
    (void)nMode;
#else
    /* Best effort: the bytes are in place, and a mode that would not set does not undo them */
    chmod(pPath, (mode_t)(nMode & 0777 & ~pTree->nUmask));
#endif
}

/* mv: the entry just copied, to verify the copy by and to remove the source by */
static void DirectGate_Tree_Record(directgate_remote_t *pRemote)
{
    directgate_tree_t *pTree = pRemote->pTree;
    const directgate_tree_entry_t *pItem = pTree->pItem;
    if (!pTree->bMove) return;

    if (pTree->nRecords == pTree->nRecordsSize)
    {
        size_t nGrow = pTree->nRecordsSize ? pTree->nRecordsSize * 2 : 64;
        directgate_tree_record_t *pGrown = (directgate_tree_record_t*)realloc(pTree->pRecords, nGrow * sizeof(*pGrown));
        if (pGrown == NULL)
        {
            DirectGate_Remote_Abort(pRemote, "out of memory");
            return;
        }

        pTree->pRecords = pGrown;
        pTree->nRecordsSize = nGrow;
    }

    directgate_tree_record_t *pRecord = &pTree->pRecords[pTree->nRecords];
    memset(pRecord, 0, sizeof(*pRecord));

    pRecord->pSource = strdup(pTree->sItemSource);
    pRecord->pDest = strdup(pTree->sItemDest);
    pRecord->pTarget = pItem->pTarget != NULL ? strdup(pItem->pTarget) : NULL;
    pRecord->eKind = pItem->eKind;
    pRecord->source = pItem->stamp;
    pTree->nRecords++;

    if (pRecord->pSource == NULL || pRecord->pDest == NULL || (pItem->pTarget != NULL && pRecord->pTarget == NULL))
    {
        DirectGate_Remote_Abort(pRemote, "out of memory");
        return;
    }

    /* A local copy is the very entry this copy made: anything put in its place later is not it */
    xstat_t st;
    if (pTree->bGet && xstat(pRecord->pDest, &st) == XSTDOK) DirectGate_Tree_LocalStamp(&pRecord->dest, &st);
}

/* A directory is ready to take its entries: they are walked next */
static void DirectGate_Tree_Push(directgate_remote_t *pRemote, directgate_tree_list_t *pList, xbool_t bCreated)
{
    directgate_tree_t *pTree = pRemote->pTree;

    if (pTree->nDepth == pTree->nFrames)
    {
        size_t nGrow = pTree->nFrames ? pTree->nFrames * 2 : 8;
        directgate_tree_frame_t *pGrown = (directgate_tree_frame_t*)realloc(pTree->pFrames, nGrow * sizeof(*pGrown));
        if (pGrown == NULL)
        {
            DirectGate_Tree_FreeList(pList);
            DirectGate_Remote_Abort(pRemote, "out of memory");
            return;
        }

        pTree->pFrames = pGrown;
        pTree->nFrames = nGrow;
    }

    directgate_tree_frame_t *pFrame = &pTree->pFrames[pTree->nDepth++];
    memset(pFrame, 0, sizeof(*pFrame));

    pFrame->list = *pList;
    pFrame->nMode = pTree->pItem->nMode;
    pFrame->bCreated = bCreated;
    xstrncpy(pFrame->sSource, sizeof(pFrame->sSource), pTree->sItemSource);
    xstrncpy(pFrame->sDest, sizeof(pFrame->sDest), pTree->sItemDest);

    DirectGate_Tree_Record(pRemote);
}

static void DirectGate_Tree_PopFrame(directgate_tree_t *pTree)
{
    directgate_tree_frame_t *pFrame = &pTree->pFrames[--pTree->nDepth];

    /* Its entries are in: owner-only until now, the directory takes the source's mode */
    if (pTree->bGet && pFrame->bCreated) DirectGate_Tree_SetMode(pTree, pFrame->sDest, pFrame->nMode);
    DirectGate_Tree_FreeList(&pFrame->list);
}

static const directgate_tree_entry_t* DirectGate_Tree_NextEntry(directgate_tree_frame_t *pFrame)
{
    while (pFrame->nPass < 2)
    {
        while (pFrame->nNext < pFrame->list.nCount)
        {
            const directgate_tree_entry_t *pEntry = &pFrame->list.pEntries[pFrame->nNext++];
            xbool_t bLink = pEntry->eKind == DIRECTGATE_TREE_LINK ? XTRUE : XFALSE;
            if (bLink == (pFrame->nPass == 1 ? XTRUE : XFALSE)) return pEntry;
        }

        pFrame->nPass++;
        pFrame->nNext = 0;
    }

    return NULL;
}

/* A file goes as an operation of its own: the same download or upload, and verification, a single cp has */
static void DirectGate_Tree_StepDone(directgate_remote_t *pRemote);

static void DirectGate_Tree_StartStep(directgate_remote_t *pRemote)
{
    directgate_tree_t *pTree = pRemote->pTree;
    directgate_remote_req_t *pReq = &pTree->stepReq;
    directgate_remote_t *pStep = &pTree->step;

    memset(pReq, 0, sizeof(*pReq));
    pReq->eOp = pTree->bGet ? DIRECTGATE_REMOTE_GET : DIRECTGATE_REMOTE_PUT;
    pReq->bForce = pTree->bForce;
    xstrncpy(pReq->sPath, sizeof(pReq->sPath), pTree->bGet ? pTree->sItemSource : pTree->sItemDest);
    xstrncpy(pReq->sLocal, sizeof(pReq->sLocal), pTree->bGet ? pTree->sItemDest : pTree->sItemSource);

#ifndef _WIN32
    /* A Windows mode says nothing of group and others: the host's own default is better than one made up */
    if (!pTree->bGet) DirectGate_Tree_Permissions(pReq->sPermissions, sizeof(pReq->sPermissions), pTree->pItem->nMode);
#endif

    DirectGate_Remote_Init(pStep, pReq, pRemote->sendFn, pRemote->pSendCtx);
    pStep->nSessionId = pRemote->nSessionId;
    pStep->pName = pTree->pOp;
    pStep->nOutFd = pRemote->nOutFd;
    pStep->nErrFd = pRemote->nErrFd;
    pStep->pOutCapture = pRemote->pOutCapture;
    pStep->pErrCapture = pRemote->pErrCapture;
    pStep->nCaptureMax = pRemote->nCaptureMax;

    pTree->bStep = XTRUE;
    pTree->eWait = DIRECTGATE_TREE_WAIT_STEP;

    /* Prepare says why it refuses a file, and the file is one more that could not be copied */
    if (DirectGate_Remote_Prepare(pStep) != XSTDOK)
    {
        DirectGate_Tree_StepDone(pRemote);
        return;
    }

    /* Not sent: the session is gone, and the step said so */
    if (DirectGate_Remote_Start(pStep) != XSTDOK)
    {
        pTree->bUnsettled = XTRUE;
        DirectGate_Tree_Stop(pRemote);
    }
}

static void DirectGate_Tree_StepDone(directgate_remote_t *pRemote)
{
    directgate_tree_t *pTree = pRemote->pTree;
    int nCode = pTree->step.nExitCode;

    if (pTree->step.bTruncated) pRemote->bTruncated = XTRUE;
    DirectGate_Tree_EndStep(pTree);
    pTree->eWait = DIRECTGATE_TREE_IDLE;

    /* The step said why */
    if (nCode != 0)
    {
        DirectGate_Tree_Failed(pRemote);
        return;
    }

    pTree->bMade = XTRUE;
    if (pTree->bGet) DirectGate_Tree_SetMode(pTree, pTree->sItemDest, pTree->pItem->nMode);
    DirectGate_Tree_Record(pRemote);
}

/* get: a local directory for a source directory's entries. Made owner-only, given the source's mode once they are
   in. One already there is copied into only with -f, and only when it is a directory - never through a link. */
static XSTATUS DirectGate_Tree_MakeLocalDir(directgate_remote_t *pRemote)
{
    directgate_tree_t *pTree = pRemote->pTree;
    const char *pDest = pTree->sItemDest;
    pTree->bItemCreated = XFALSE;

    if (xmkdir(pDest, 0700) == 0)
    {
        pTree->bItemCreated = XTRUE;
        pTree->bMade = XTRUE;
        return XSTDOK;
    }

    int nError = errno;
    xstat_t st;

    if (nError == EEXIST && xstat(pDest, &st) == XSTDOK && S_ISDIR(st.st_mode))
    {
        if (pTree->bForce) return XSTDOK;
        DirectGate_Tree_ItemError(pRemote, pDest, "exists; give -f to copy into it");
        return XSTDERR;
    }

    DirectGate_Tree_ItemError(pRemote, pDest, nError == EEXIST ? "exists, and is not a directory" : strerror(nError));
    return XSTDERR;
}

/* get: a link, holding what the source link holds. -f replaces what is in its place, short of a directory. */
static void DirectGate_Tree_MakeLocalLink(directgate_remote_t *pRemote)
{
    directgate_tree_t *pTree = pRemote->pTree;
#ifdef _WIN32
    DirectGate_Tree_ItemError(pRemote, pTree->sItemSource, "a link; dg does not make links on Windows");
#else
    const char *pDest = pTree->sItemDest;
    const char *pTarget = pTree->pItem->pTarget;

    if (symlink(pTarget, pDest) == 0)
    {
        pTree->bMade = XTRUE;
        DirectGate_Tree_Record(pRemote);
        return;
    }

    int nError = errno;
    struct stat st;

    if (nError != EEXIST)
    {
        DirectGate_Tree_ItemError(pRemote, pDest, strerror(nError));
        return;
    }

    if (!pTree->bForce)
    {
        DirectGate_Tree_ItemError(pRemote, pDest, "exists; give -f to replace it");
        return;
    }

    if (lstat(pDest, &st) == 0 && S_ISDIR(st.st_mode))
    {
        DirectGate_Tree_ItemError(pRemote, pDest, "exists, and is a directory");
        return;
    }

    /* Replaced in one step: the new link is made beside the old entry and renamed over it */
    char sTemp[XPATH_MAX], sRandom[32];
    DirectGate_Remote_RandomHex(sRandom, sizeof(sRandom));
    xstrncpyf(sTemp, sizeof(sTemp), "%s.dgpart-%s", pDest, sRandom);

    if (symlink(pTarget, sTemp) != 0)
    {
        DirectGate_Tree_ItemError(pRemote, pDest, strerror(errno));
        return;
    }

    if (rename(sTemp, pDest) != 0)
    {
        nError = errno;
        unlink(sTemp);
        DirectGate_Tree_ItemError(pRemote, pDest, strerror(nError));
        return;
    }

    pTree->bMade = XTRUE;
    DirectGate_Tree_Record(pRemote);
#endif
}

/* put: the device has a directory for a local one's entries; they are read now */
static void DirectGate_Tree_EnterLocal(directgate_remote_t *pRemote, xbool_t bCreated)
{
    directgate_tree_t *pTree = pRemote->pTree;
    directgate_tree_list_t list;
    int nError = 0;

    if (DirectGate_Tree_ReadLocal(&list, pTree->sItemSource, &nError) != XSTDOK)
    {
        DirectGate_Tree_ItemError(pRemote, pTree->sItemSource, strerror(nError));
        return;
    }

    DirectGate_Tree_Push(pRemote, &list, bCreated);
}

/* One entry, its paths complete: the source's own, and where its copy goes */
static void DirectGate_Tree_Item(directgate_remote_t *pRemote, const directgate_tree_entry_t *pEntry,
                                 const char *pSource, const char *pDest)
{
    directgate_tree_t *pTree = pRemote->pTree;
    pTree->pItem = pEntry;
    pTree->bRetried = XFALSE;
    xstrncpy(pTree->sItemSource, sizeof(pTree->sItemSource), pSource);
    xstrncpy(pTree->sItemDest, sizeof(pTree->sItemDest), pDest);

    if (pEntry->eKind == DIRECTGATE_TREE_FILE)
    {
        DirectGate_Tree_StartStep(pRemote);
    }
    else if (pEntry->eKind == DIRECTGATE_TREE_DIR)
    {
        if (pTree->nDepth >= DIRECTGATE_TREE_DEPTH_MAX)
        {
            DirectGate_Tree_ItemError(pRemote, pSource, "nested too deep; copy it on its own");
            return;
        }

        if (pTree->bGet)
        {
            if (DirectGate_Tree_MakeLocalDir(pRemote) == XSTDOK)
                DirectGate_Tree_Request(pRemote, DIRECTGATE_TREE_WAIT_LIST, "list", pSource, NULL, NULL);
            return;
        }

        /* Owner-writable whatever the source's mode, or what goes in it could not: there is no mode to set later */
        char sPerm[16] = { 0 };
#ifndef _WIN32
        DirectGate_Tree_Permissions(sPerm, sizeof(sPerm), pEntry->nMode | 0700);
#endif
        DirectGate_Tree_Request(pRemote, DIRECTGATE_TREE_WAIT_MKDIR, "mkdir", pDest, NULL, sPerm);
    }
    else if (pEntry->eKind == DIRECTGATE_TREE_LINK)
    {
        if (pTree->bGet) DirectGate_Tree_MakeLocalLink(pRemote);
        else DirectGate_Tree_Request(pRemote, DIRECTGATE_TREE_WAIT_LINK, "symlink", pDest, pEntry->pTarget, NULL);
    }
    else
    {
        DirectGate_Tree_ItemError(pRemote, pSource, pEntry->pWhy);
    }
}

static void DirectGate_Tree_Begin(directgate_remote_t *pRemote)
{
    directgate_tree_t *pTree = pRemote->pTree;
    pTree->ePhase = DIRECTGATE_TREE_COPY;
    DirectGate_Tree_Item(pRemote, &pTree->root, pTree->sSource, pTree->sDest);
}

static void DirectGate_Tree_CopyDone(directgate_remote_t *pRemote)
{
    directgate_tree_t *pTree = pRemote->pTree;

    if (!pTree->bMove || pTree->nErrors)
    {
        pTree->ePhase = DIRECTGATE_TREE_OVER;
        DirectGate_Remote_Finish(pRemote, pTree->nErrors ? DIRECTGATE_REMOTE_EXIT_ERROR : 0);
        return;
    }

    pTree->ePhase = DIRECTGATE_TREE_VERIFY;
    pTree->nCursor = 0;
    DirectGate_Tree_ForgetCache(pTree);
}

static void DirectGate_Tree_CopyNext(directgate_remote_t *pRemote)
{
    directgate_tree_t *pTree = pRemote->pTree;
    if (!pTree->nDepth)
    {
        DirectGate_Tree_CopyDone(pRemote);
        return;
    }

    directgate_tree_frame_t *pFrame = &pTree->pFrames[pTree->nDepth - 1];
    const directgate_tree_entry_t *pEntry = DirectGate_Tree_NextEntry(pFrame);
    if (pEntry == NULL)
    {
        DirectGate_Tree_PopFrame(pTree);
        return;
    }

    char sSource[XPATH_MAX], sDest[XPATH_MAX];
    if (DirectGate_Tree_Join(sSource, sizeof(sSource), pFrame->sSource, pEntry->pName) != XSTDOK ||
        DirectGate_Tree_Join(sDest, sizeof(sDest), pFrame->sDest, pEntry->pName) != XSTDOK)
    {
        DirectGate_Tree_ItemError(pRemote, pFrame->sSource, "an entry's path in it is too long");
        return;
    }

    DirectGate_Tree_Item(pRemote, pEntry, sSource, sDest);
}

/* An entry of a device directory, from that directory's listing - kept, so its siblings need no other. XSTDOK with
   *ppEntry (NULL when it is not listed), XSTDNON while the listing is on its way, XSTDERR when the directory could
   not be listed (*ppWhy). */
static XSTATUS DirectGate_Tree_Lookup(directgate_remote_t *pRemote, const char *pPath,
                                      const directgate_tree_entry_t **ppEntry, const char **ppWhy)
{
    directgate_tree_t *pTree = pRemote->pTree;
    char sParent[XPATH_MAX];
    *ppEntry = NULL;

    if (!DirectGate_Tree_Parent(sParent, sizeof(sParent), pPath))
    {
        *ppWhy = "it is in no directory that can be listed";
        return XSTDERR;
    }

    if (!pTree->bCached || strcmp(pTree->sCacheDir, sParent))
    {
        DirectGate_Tree_ForgetCache(pTree);
        xstrncpy(pTree->sCacheDir, sizeof(pTree->sCacheDir), sParent);
        DirectGate_Tree_Request(pRemote, DIRECTGATE_TREE_WAIT_LOOKUP, "list", sParent, NULL, NULL);
        return XSTDNON;
    }

    if (xstrused(pTree->sCacheError))
    {
        *ppWhy = pTree->sCacheError;
        return XSTDERR;
    }

    *ppEntry = (const directgate_tree_entry_t*)XMap_Get(&pTree->cache.index, DirectGate_Remote_BaseName(pPath));
    return XSTDOK;
}

static void DirectGate_Tree_Cached(directgate_tree_t *pTree, xbool_t bOk, const char *pWhy, const uint8_t *pData,
                                   size_t nLength)
{
    const char *pBad = NULL;
    pTree->bCached = XTRUE;

    if (!bOk) xstrncpyf(pTree->sCacheError, sizeof(pTree->sCacheError), "its directory cannot be listed: %s", pWhy);
    else if (DirectGate_Tree_ParseListing(&pTree->cache, pData, nLength, &pBad) != XSTDOK)
        xstrncpyf(pTree->sCacheError, sizeof(pTree->sCacheError), "its directory cannot be listed: %s", pBad);
}

/* A device entry as a record says it is: the kind, a link's target, a file's size - and with bTime, the time the
   source's listing gave it, when it gave one */
static xbool_t DirectGate_Tree_SameRemote(const directgate_tree_entry_t *pEntry, const directgate_tree_record_t *pRecord,
                                          xbool_t bTime)
{
    if (pEntry->eKind != pRecord->eKind) return XFALSE;
    if (pRecord->eKind == DIRECTGATE_TREE_LINK) return xstrcmp(pEntry->pTarget, pRecord->pTarget);
    if (pRecord->eKind != DIRECTGATE_TREE_FILE) return XTRUE;
    if (pEntry->stamp.nSize != pRecord->source.nSize) return XFALSE;
    if (!bTime || !xstrused(pRecord->source.sModified)) return XTRUE;
    return xstrcmp(pEntry->stamp.sModified, pRecord->source.sModified);
}

static void DirectGate_Tree_VerifyFailed(directgate_remote_t *pRemote, const char *pPath, const char *pWhy)
{
    DirectGate_Tree_Say(pRemote, pPath, pWhy);
    pRemote->pTree->nErrors++;
    DirectGate_Tree_Stop(pRemote);
}

/* mv: every entry of the copy is looked at again, after all of it is made and before any of the source goes */
static void DirectGate_Tree_VerifyNext(directgate_remote_t *pRemote)
{
    directgate_tree_t *pTree = pRemote->pTree;
    if (pTree->nCursor >= pTree->nRecords)
    {
        pTree->ePhase = DIRECTGATE_TREE_REMOVE;
        pTree->nCursor = pTree->nRecords;
        DirectGate_Tree_ForgetCache(pTree);
        return;
    }

    const directgate_tree_record_t *pRecord = &pTree->pRecords[pTree->nCursor];

    if (pTree->bGet)
    {
        /* A local copy is still the very entry the copy made: not replaced, not changed since */
        directgate_tree_stamp_t now;
        xstat_t st;

        if (xstat(pRecord->pDest, &st) != XSTDOK)
        {
            DirectGate_Tree_VerifyFailed(pRemote, pRecord->pDest, "is gone since it was copied");
            return;
        }

        DirectGate_Tree_LocalStamp(&now, &st);
        if (DirectGate_Tree_KindOf(&st) != pRecord->eKind || !DirectGate_Tree_SameLocal(&now, &pRecord->dest, pRecord->eKind))
        {
            DirectGate_Tree_VerifyFailed(pRemote, pRecord->pDest, "changed since it was copied");
            return;
        }

        pTree->nCursor++;
        return;
    }

    /* A copy on the device is listed where it was made, under its exact name, as the kind and size it was sent as */
    const directgate_tree_entry_t *pEntry = NULL;
    const char *pWhy = NULL;
    XSTATUS nFound = DirectGate_Tree_Lookup(pRemote, pRecord->pDest, &pEntry, &pWhy);

    if (nFound == XSTDNON) return;
    if (nFound != XSTDOK) DirectGate_Tree_VerifyFailed(pRemote, pRecord->pDest, pWhy);
    else if (pEntry == NULL) DirectGate_Tree_VerifyFailed(pRemote, pRecord->pDest, "is not there after it was copied");
    else if (!DirectGate_Tree_SameRemote(pEntry, pRecord, XFALSE))
        DirectGate_Tree_VerifyFailed(pRemote, pRecord->pDest, "is not what was copied there");
    else pTree->nCursor++;
}

static void DirectGate_Tree_Kept(directgate_remote_t *pRemote, const char *pPath, const char *pWhy)
{
    char sReason[XSTR_MIN];
    xstrncpyf(sReason, sizeof(sReason), "not removed: %s", xstrused(pWhy) ? pWhy : "failed");
    DirectGate_Tree_Say(pRemote, pPath, sReason);
    pRemote->pTree->nOnWorker++;
}

/* put mv: a local source entry goes only as it was when it was copied */
static void DirectGate_Tree_RemoveLocal(directgate_remote_t *pRemote, const directgate_tree_record_t *pRecord)
{
    directgate_tree_stamp_t now;
    xstat_t st;

    /* Empty only: an entry that appeared in it meanwhile, or one kept, keeps it */
    if (pRecord->eKind == DIRECTGATE_TREE_DIR)
    {
        if (xrmdir(pRecord->pSource) != 0 && errno != ENOENT) DirectGate_Tree_Kept(pRemote, pRecord->pSource, strerror(errno));
        return;
    }

    /* Gone already is as good as removed: its copy is verified */
    if (xstat(pRecord->pSource, &st) != XSTDOK)
    {
        if (errno != ENOENT) DirectGate_Tree_Kept(pRemote, pRecord->pSource, strerror(errno));
        return;
    }

    DirectGate_Tree_LocalStamp(&now, &st);
    if (DirectGate_Tree_KindOf(&st) != pRecord->eKind || !DirectGate_Tree_SameLocal(&now, &pRecord->source, pRecord->eKind))
    {
        DirectGate_Tree_Kept(pRemote, pRecord->pSource, "it changed while it was copied");
        return;
    }

    if (xunlink(pRecord->pSource) != 0 && errno != ENOENT) DirectGate_Tree_Kept(pRemote, pRecord->pSource, strerror(errno));
}

static void DirectGate_Tree_RemoveDone(directgate_remote_t *pRemote)
{
    directgate_tree_t *pTree = pRemote->pTree;
    pTree->ePhase = DIRECTGATE_TREE_OVER;

    if (!pTree->nOnWorker)
    {
        DirectGate_Remote_Finish(pRemote, 0);
        return;
    }

    char sSource[XPATH_MAX], sDest[XPATH_MAX];
    DirectGate_CopyDisplaySafe(sSource, sizeof(sSource), pTree->sSource);
    DirectGate_CopyDisplaySafe(sDest, sizeof(sDest), pTree->sDest);

    DirectGate_Remote_Tell(pRemote, "dg: mv: %s is copied to %s in full; %zu of its entries stay where they were\n",
        sSource, sDest, pTree->nOnWorker);

    DirectGate_Remote_Finish(pRemote, DIRECTGATE_REMOTE_EXIT_ERROR);
}

/* mv: the source goes, children first: one entry at a time, each only as it was when it was copied */
static void DirectGate_Tree_RemoveNext(directgate_remote_t *pRemote)
{
    directgate_tree_t *pTree = pRemote->pTree;
    if (!pTree->nCursor)
    {
        DirectGate_Tree_RemoveDone(pRemote);
        return;
    }

    const directgate_tree_record_t *pRecord = &pTree->pRecords[pTree->nCursor - 1];

    if (!pTree->bGet)
    {
        DirectGate_Tree_RemoveLocal(pRemote, pRecord);
        pTree->nCursor--;
        return;
    }

    /* A directory goes only empty, which the host's plain delete sees to. A file or link is looked at first - unless
       nothing could be learned of it before it was copied (its directory would not list), and its copy verified is
       all there is to go by. */
    if (pRecord->eKind != DIRECTGATE_TREE_DIR && pRecord->source.bSet)
    {
        const directgate_tree_entry_t *pEntry = NULL;
        const char *pWhy = NULL;
        XSTATUS nFound = DirectGate_Tree_Lookup(pRemote, pRecord->pSource, &pEntry, &pWhy);

        if (nFound == XSTDNON) return;
        if (nFound != XSTDOK || (pEntry != NULL && !DirectGate_Tree_SameRemote(pEntry, pRecord, XTRUE)))
        {
            DirectGate_Tree_Kept(pRemote, pRecord->pSource, nFound != XSTDOK ? pWhy : "it changed while it was copied");
            pTree->nCursor--;
            return;
        }

        /* Gone already is as good as removed: its copy is verified */
        if (pEntry == NULL)
        {
            pTree->nCursor--;
            return;
        }
    }

    DirectGate_Tree_Request(pRemote, DIRECTGATE_TREE_WAIT_REMOVE, "delete", pRecord->pSource, NULL, NULL);
}

/* get: what the source is, from its directory's listing. One that could not say is asked of the source itself. */
static void DirectGate_Tree_Found(directgate_remote_t *pRemote, xbool_t bOk, const uint8_t *pData, size_t nLength)
{
    directgate_tree_t *pTree = pRemote->pTree;
    directgate_tree_list_t list;
    const char *pBad = NULL;
    xbool_t bFound = XFALSE;

    if (bOk && DirectGate_Tree_ParseListing(&list, pData, nLength, &pBad) == XSTDOK)
    {
        const directgate_tree_entry_t *pEntry = (const directgate_tree_entry_t*)XMap_Get(&list.index,
            DirectGate_Remote_BaseName(pTree->sSource));

        if (pEntry != NULL)
        {
            directgate_tree_entry_t *pRoot = &pTree->root;
            pRoot->eKind = pEntry->eKind;
            pRoot->nMode = pEntry->nMode;
            pRoot->pWhy = pEntry->pWhy;
            pRoot->stamp = pEntry->stamp;
            pRoot->pTarget = pEntry->pTarget != NULL ? strdup(pEntry->pTarget) : NULL;
            bFound = XTRUE;

            if (pEntry->pTarget != NULL && pRoot->pTarget == NULL)
            {
                DirectGate_Tree_FreeList(&list);
                DirectGate_Remote_Abort(pRemote, "out of memory");
                return;
            }
        }

        DirectGate_Tree_FreeList(&list);
    }

    if (bFound) DirectGate_Tree_Begin(pRemote);
    else DirectGate_Tree_Request(pRemote, DIRECTGATE_TREE_WAIT_FIND_DIR, "list", pTree->sSource, NULL, NULL);
}

/* put: mkdir refused, and the directory it was refused in is listed. What holds the place is copied into only when it is
   a directory, and only with -f - its directory's listing says so, where a listing of its own would go through a link
   that stands where the directory goes. */
static void DirectGate_Tree_Probed(directgate_remote_t *pRemote, xbool_t bOk, const uint8_t *pData, size_t nLength)
{
    directgate_tree_t *pTree = pRemote->pTree;
    directgate_tree_kind_t eKind = DIRECTGATE_TREE_OTHER;
    xbool_t bFound = XFALSE;
    directgate_tree_list_t list;
    const char *pBad = NULL;

    if (bOk && DirectGate_Tree_ParseListing(&list, pData, nLength, &pBad) == XSTDOK)
    {
        const directgate_tree_entry_t *pEntry = (const directgate_tree_entry_t*)XMap_Get(&list.index,
            DirectGate_Remote_BaseName(pTree->sItemDest));

        bFound = pEntry != NULL;
        if (bFound) eKind = pEntry->eKind;
        DirectGate_Tree_FreeList(&list);
    }

    if (!bFound) DirectGate_Tree_ItemError(pRemote, pTree->sItemDest, pTree->sReason);
    else if (eKind != DIRECTGATE_TREE_DIR) DirectGate_Tree_ItemError(pRemote, pTree->sItemDest, "exists, and is not a directory");
    else if (!pTree->bForce) DirectGate_Tree_ItemError(pRemote, pTree->sItemDest, "exists; give -f to copy into it");
    else DirectGate_Tree_EnterLocal(pRemote, XFALSE);
}

/* The answer to a request of the tree's own */
static void DirectGate_Tree_Answer(directgate_remote_t *pRemote, directgate_tree_wait_t eWait, xbool_t bOk,
                                   const char *pReason, const uint8_t *pData, size_t nLength)
{
    directgate_tree_t *pTree = pRemote->pTree;
    const char *pWhy = xstrused(pReason) ? pReason : "failed";
    const char *pBad = NULL;
    directgate_tree_list_t list;
    char sParent[XPATH_MAX];

    switch (eWait)
    {
        case DIRECTGATE_TREE_WAIT_FIND:
            DirectGate_Tree_Found(pRemote, bOk, pData, nLength);
            break;
        case DIRECTGATE_TREE_WAIT_FIND_DIR:
            /* It lists: a directory, of a mode no one said. It does not: a file, or nothing - the download says. */
            pTree->root.eKind = bOk ? DIRECTGATE_TREE_DIR : DIRECTGATE_TREE_FILE;
            pTree->root.nMode = bOk ? 0777 : 0666;
            DirectGate_Tree_Begin(pRemote);
            break;
        case DIRECTGATE_TREE_WAIT_DEST:
            /* A directory: the copy goes into it, under the source's own name */
            if (bOk && DirectGate_Tree_Join(pTree->sDest, sizeof(pTree->sDest), pTree->sGiven,
                DirectGate_Remote_BaseName(pTree->sSource)) != XSTDOK)
            {
                /* Nothing is walked: the copy ends here, failed */
                pTree->ePhase = DIRECTGATE_TREE_COPY;
                DirectGate_Tree_ItemError(pRemote, pTree->sGiven, "the path is too long");
                break;
            }

            DirectGate_Tree_Begin(pRemote);
            break;
        case DIRECTGATE_TREE_WAIT_LIST:
            if (!bOk) DirectGate_Tree_ItemError(pRemote, pTree->sItemSource, pWhy);
            else if (DirectGate_Tree_ParseListing(&list, pData, nLength, &pBad) != XSTDOK)
                DirectGate_Tree_ItemError(pRemote, pTree->sItemSource, pBad);
            else DirectGate_Tree_Push(pRemote, &list, pTree->bItemCreated);
            break;
        case DIRECTGATE_TREE_WAIT_MKDIR:
            if (bOk)
            {
                pTree->bMade = XTRUE;
                DirectGate_Tree_EnterLocal(pRemote, XTRUE);
                break;
            }

            /* Refused: one that is a directory already is copied into with -f */
            xstrncpy(pTree->sReason, sizeof(pTree->sReason), pWhy);
            if (!DirectGate_Tree_Parent(sParent, sizeof(sParent), pTree->sItemDest))
                DirectGate_Tree_ItemError(pRemote, pTree->sItemDest, pWhy);
            else DirectGate_Tree_Request(pRemote, DIRECTGATE_TREE_WAIT_PROBE, "list", sParent, NULL, NULL);
            break;
        case DIRECTGATE_TREE_WAIT_PROBE:
            DirectGate_Tree_Probed(pRemote, bOk, pData, nLength);
            break;
        case DIRECTGATE_TREE_WAIT_LINK:
            if (bOk)
            {
                pTree->bMade = XTRUE;
                DirectGate_Tree_Record(pRemote);
                break;
            }

            /* -f: what holds its place goes - a file, a link, an empty directory - and the link is made again */
            if (!pTree->bForce || pTree->bRetried)
            {
                DirectGate_Tree_ItemError(pRemote, pTree->sItemDest, pTree->bRetried ? pTree->sReason : pWhy);
                break;
            }

            pTree->bRetried = XTRUE;
            xstrncpy(pTree->sReason, sizeof(pTree->sReason), pWhy);
            DirectGate_Tree_Request(pRemote, DIRECTGATE_TREE_WAIT_UNLINK, "delete", pTree->sItemDest, NULL, NULL);
            break;
        case DIRECTGATE_TREE_WAIT_UNLINK:
            if (!bOk) DirectGate_Tree_ItemError(pRemote, pTree->sItemDest, pTree->sReason);
            else DirectGate_Tree_Request(pRemote, DIRECTGATE_TREE_WAIT_LINK, "symlink", pTree->sItemDest,
                pTree->pItem->pTarget, NULL);
            break;
        case DIRECTGATE_TREE_WAIT_LOOKUP:
            DirectGate_Tree_Cached(pTree, bOk, pWhy, pData, nLength);
            break;
        case DIRECTGATE_TREE_WAIT_REMOVE:
            if (!bOk) DirectGate_Tree_Kept(pRemote, pTree->sWaitPath, pWhy);
            pTree->nCursor--;
            break;
        default:
            break;
    }
}

/* Runs the walk on until it waits for the device, or ends */
static int DirectGate_Tree_Advance(directgate_remote_t *pRemote)
{
    directgate_tree_t *pTree = pRemote->pTree;

    while (!pRemote->bDone && pTree->eWait == DIRECTGATE_TREE_IDLE)
    {
        if (pTree->ePhase == DIRECTGATE_TREE_COPY) DirectGate_Tree_CopyNext(pRemote);
        else if (pTree->ePhase == DIRECTGATE_TREE_VERIFY) DirectGate_Tree_VerifyNext(pRemote);
        else if (pTree->ePhase == DIRECTGATE_TREE_REMOVE) DirectGate_Tree_RemoveNext(pRemote);
        else break;
    }

    return pRemote->bDone ? XAPI_DISCONNECT : XAPI_CONTINUE;
}

XSTATUS DirectGate_Tree_Prepare(directgate_remote_t *pRemote)
{
    XCHECK_NL((pRemote != NULL && pRemote->pReq != NULL), XSTDINV);
    const directgate_remote_req_t *pReq = pRemote->pReq;
    const char *pOp = DirectGate_Remote_ReqName(pReq);

    directgate_tree_t *pTree = (directgate_tree_t*)calloc(1, sizeof(*pTree));
    if (pTree == NULL)
    {
        DirectGate_Remote_Tell(pRemote, "dg: %s: out of memory\n", pOp);
        return XSTDERR;
    }

    pRemote->pTree = pTree;
    pTree->pOp = pOp;
    pTree->bGet = pReq->eOp == DIRECTGATE_REMOTE_GET ? XTRUE : XFALSE;
    pTree->bMove = pReq->bMove;
    pTree->bForce = pReq->bForce;

#ifndef _WIN32
    mode_t nMask = umask(0);
    umask(nMask);
    pTree->nUmask = (uint32_t)nMask & 0777;
#endif

    const char *pDest = pTree->bGet ? pReq->sLocal : pReq->sPath;
    xstrncpy(pTree->sSource, sizeof(pTree->sSource), pTree->bGet ? pReq->sPath : pReq->sLocal);
    DirectGate_Tree_Strip(pTree->sSource);

    char sSource[XPATH_MAX];
    DirectGate_CopyDisplaySafe(sSource, sizeof(sSource), pTree->sSource);

    /* "/", "." and ".." have no name for a copy to take: their copy is the destination itself. Nor can they go. */
    const char *pName = DirectGate_Remote_BaseName(pTree->sSource);
    xbool_t bNamed = DirectGate_Remote_IsUsableName(pName);

    if (pTree->bMove && !bNamed)
    {
        DirectGate_Remote_Tell(pRemote, "dg: mv: %s cannot be moved; name it by its own name\n", sSource);
        return XSTDERR;
    }

    if (!pTree->bGet)
    {
        int nError = DirectGate_Tree_StatLocal(&pTree->root, pTree->sSource);
        if (nError || pTree->root.eKind == DIRECTGATE_TREE_OTHER)
        {
            DirectGate_Remote_Tell(pRemote, "dg: %s: %s: %s\n", pOp, sSource, nError ? strerror(nError) : pTree->root.pWhy);
            return XSTDERR;
        }
    }

    /* Into a directory named as the destination - one that ends with a separator, or is one - under the source's own
       name; anything else is the copy's own path. Whether a device's path is a directory, only the device can say. */
    xstrncpy(pTree->sGiven, sizeof(pTree->sGiven), pDest);
    xstrncpy(pTree->sDest, sizeof(pTree->sDest), pDest);

    struct stat st;
    xbool_t bInto = DirectGate_Remote_EndsWithSeparator(pDest);
    if (pTree->bGet && !bInto && stat(pDest, &st) == 0 && S_ISDIR(st.st_mode)) bInto = XTRUE;

    if (!bNamed || (!bInto && pTree->bGet)) DirectGate_Tree_Strip(pTree->sDest);
    else if (!bInto) pTree->bProbeDest = XTRUE;
    else if (DirectGate_Tree_Join(pTree->sDest, sizeof(pTree->sDest), pDest, pName) != XSTDOK)
    {
        DirectGate_Remote_Tell(pRemote, "dg: %s: the destination path is too long\n", pOp);
        return XSTDERR;
    }

    return XSTDOK;
}

XSTATUS DirectGate_Tree_Start(directgate_remote_t *pRemote)
{
    XCHECK_NL((pRemote != NULL && pRemote->pTree != NULL), XSTDINV);
    directgate_tree_t *pTree = pRemote->pTree;
    char sParent[XPATH_MAX];

    if (pTree->bGet && DirectGate_Remote_IsUsableName(DirectGate_Remote_BaseName(pTree->sSource)) &&
        DirectGate_Tree_Parent(sParent, sizeof(sParent), pTree->sSource))
        DirectGate_Tree_Request(pRemote, DIRECTGATE_TREE_WAIT_FIND, "list", sParent, NULL, NULL);
    else if (pTree->bGet) DirectGate_Tree_Request(pRemote, DIRECTGATE_TREE_WAIT_FIND_DIR, "list", pTree->sSource, NULL, NULL);
    else if (pTree->bProbeDest) DirectGate_Tree_Request(pRemote, DIRECTGATE_TREE_WAIT_DEST, "list", pTree->sGiven, NULL, NULL);
    else DirectGate_Tree_Begin(pRemote);

    DirectGate_Tree_Advance(pRemote);
    return pRemote->bDone ? XSTDERR : XSTDOK;
}

/* What of a message is the file on its way's: its own transfer, and the answer to its own request. Anything else
   is left over from one before it - a download's chunks still on their way when it was cancelled - and dropped. */
static xbool_t DirectGate_Tree_IsStepMessage(const directgate_tree_t *pTree, const directgate_pkg_t *pMsg)
{
    if (pMsg->header.eType == DIRECTGATE_PKG_MANAGER)
    {
        const directgate_pkg_manager_t *pMgr = (const directgate_pkg_manager_t*)pMsg->pPackage;
        return xstrcmp(pMgr->pAction, pTree->stepReq.eOp == DIRECTGATE_REMOTE_GET ? "open" : "save");
    }

    const directgate_pkg_file_t *pFile = (const directgate_pkg_file_t*)pMsg->pPackage;
    const char *pId = pTree->step.transfer.sId;

    /* A download is told its id by its start; an upload made its own */
    if (xstrcmp(pFile->pAction, "start")) return (pTree->stepReq.eOp == DIRECTGATE_REMOTE_GET && !xstrused(pId));
    return (xstrused(pId) && xstrcmp(pFile->transfer.pTransferId, pId)) ? XTRUE : XFALSE;
}

int DirectGate_Tree_HandleMessage(directgate_remote_t *pRemote, const directgate_pkg_t *pMsg)
{
    XCHECK_NL((pRemote != NULL && pRemote->pTree != NULL), XAPI_DISCONNECT);
    XCHECK_NL((pMsg != NULL && pMsg->pPackage != NULL), XAPI_CONTINUE);
    directgate_tree_t *pTree = pRemote->pTree;
    if (pRemote->bDone) return XAPI_DISCONNECT;

    if (pTree->bStep)
    {
        if (!DirectGate_Tree_IsStepMessage(pTree, pMsg)) return XAPI_CONTINUE;
        DirectGate_Remote_HandleMessage(&pTree->step, pMsg);
        if (!pTree->step.bDone) return XAPI_CONTINUE;

        DirectGate_Tree_StepDone(pRemote);
        return DirectGate_Tree_Advance(pRemote);
    }

    if (pMsg->header.eType != DIRECTGATE_PKG_MANAGER || pTree->eWait == DIRECTGATE_TREE_IDLE) return XAPI_CONTINUE;
    const directgate_pkg_manager_t *pMgr = (const directgate_pkg_manager_t*)pMsg->pPackage;

    /* An answer is to the request out only when it names its action and its path */
    if (!xstrcmp(pMgr->pAction, pTree->pWaitAction) || !xstrcmp(pMgr->pPath, pTree->sWaitPath)) return XAPI_CONTINUE;

    xjson_obj_t *pRoot = pMsg->jsonHeader.pRootObj;
    const char *pStatus = XJSON_GetString(XJSON_GetObject(pRoot, "status"));
    const char *pReason = XJSON_GetString(XJSON_GetObject(pRoot, "reason"));

    directgate_tree_wait_t eWait = pTree->eWait;
    pTree->eWait = DIRECTGATE_TREE_IDLE;

    DirectGate_Tree_Answer(pRemote, eWait, xstrcmp(pStatus, "ok"), pReason, pMgr->data.pPayload, pMgr->data.nPayloadLength);
    return DirectGate_Tree_Advance(pRemote);
}

int DirectGate_Tree_Interrupt(directgate_remote_t *pRemote, xbool_t bTerminate)
{
    XCHECK_NL((pRemote != NULL && pRemote->pTree != NULL), XAPI_DISCONNECT);
    directgate_tree_t *pTree = pRemote->pTree;
    if (pRemote->bDone) return XAPI_DISCONNECT;

    /* The file on its way cancels its own transfer with the host, and says it was interrupted */
    if (pTree->bStep && !pTree->step.bDone)
    {
        DirectGate_Remote_Interrupt(&pTree->step, bTerminate);
        DirectGate_Tree_Stop(pRemote);
        return XAPI_DISCONNECT;
    }

    DirectGate_Remote_Abort(pRemote, "interrupted");
    return XAPI_DISCONNECT;
}

void DirectGate_Tree_Pump(directgate_remote_t *pRemote, size_t nQueued)
{
    XCHECK_VOID_NL((pRemote != NULL && pRemote->pTree != NULL && !pRemote->bDone));
    directgate_tree_t *pTree = pRemote->pTree;
    if (!pTree->bStep || pTree->step.bDone) return;

    DirectGate_Remote_Pump(&pTree->step, nQueued);
    if (!pTree->step.bDone) return;

    DirectGate_Tree_StepDone(pRemote);
    DirectGate_Tree_Advance(pRemote);
}

xbool_t DirectGate_Tree_IsSending(const directgate_remote_t *pRemote)
{
    XCHECK_NL((pRemote != NULL && pRemote->pTree != NULL), XFALSE);
    const directgate_tree_t *pTree = pRemote->pTree;
    return (pTree->bStep && pTree->step.transfer.eState == XTRANSFER_STATE_SENDING) ? XTRUE : XFALSE;
}

xbool_t DirectGate_Tree_IsSettled(const directgate_remote_t *pRemote)
{
    XCHECK_NL((pRemote != NULL && pRemote->pTree != NULL), XFALSE);
    const directgate_tree_t *pTree = pRemote->pTree;
    return (!pTree->bUnsettled && !pTree->bStep && pTree->eWait == DIRECTGATE_TREE_IDLE) ? XTRUE : XFALSE;
}

void DirectGate_Tree_OnFail(directgate_remote_t *pRemote)
{
    XCHECK_VOID_NL((pRemote != NULL && pRemote->pTree != NULL));
    directgate_tree_t *pTree = pRemote->pTree;
    if (pTree->ePhase == DIRECTGATE_TREE_OVER) return;

    DirectGate_Tree_Report(pRemote);
    pTree->ePhase = DIRECTGATE_TREE_OVER;
}

void DirectGate_Tree_Clear(directgate_remote_t *pRemote)
{
    XCHECK_VOID_NL((pRemote != NULL && pRemote->pTree != NULL));
    directgate_tree_t *pTree = pRemote->pTree;

    DirectGate_Tree_EndStep(pTree);
    while (pTree->nDepth) DirectGate_Tree_FreeList(&pTree->pFrames[--pTree->nDepth].list);
    free(pTree->pFrames);

    for (size_t i = 0; i < pTree->nRecords; i++)
    {
        free(pTree->pRecords[i].pSource);
        free(pTree->pRecords[i].pDest);
        free(pTree->pRecords[i].pTarget);
    }

    free(pTree->pRecords);
    DirectGate_Tree_FreeList(&pTree->cache);
    DirectGate_Tree_FreeEntry(&pTree->root);

    free(pTree);
    pRemote->pTree = NULL;
}
