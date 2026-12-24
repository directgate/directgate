/*!
 * @file directgate-agent/src/client/worker.c
 * @brief Workers: processes that keep device connections open between commands.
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

/* For struct ucred: who is at the other end of a socket */
#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#include "worker.h"
#include "common.h"
#include "version.h"

#ifndef _WIN32
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/file.h>
#include <sys/un.h>
#endif

#ifdef __linux__
#include <sys/prctl.h>
#endif

#ifdef _WIN32
#include <werapi.h>
#endif

#define DIRECTGATE_WORKER_MAGIC     0x44474b50U
#define DIRECTGATE_WORKER_DIR       ".config/directgate/run"
#define DIRECTGATE_WORKER_SUFFIX    ".sock"
#define DIRECTGATE_WORKER_BACKLOG   16

/* A socket is named by this machine - a home directory may be shared by several - by what its
   connection is for, and by its slot: one digit, as there are DIRECTGATE_WORKERS_MAX of them */
#define DIRECTGATE_WORKER_HOST_HEX  6
#define DIRECTGATE_WORKER_ID_HEX    20
#define DIRECTGATE_WORKER_SLOT_HEX  1

XSTATUS DirectGate_Worker_AddFrame(xbyte_buffer_t *pBuffer, directgate_worker_kind_t eKind, const uint8_t *pData, size_t nLength)
{
    XCHECK_NL((pBuffer != NULL && nLength <= DIRECTGATE_WORKER_FRAME_MAX && (pData != NULL || !nLength)), XSTDERR);

    const uint8_t header[DIRECTGATE_WORKER_FRAME_HEADER] = {
        (uint8_t)eKind,
        (uint8_t)(nLength >> 24),
        (uint8_t)(nLength >> 16),
        (uint8_t)(nLength >> 8),
        (uint8_t)nLength
    };

    /* Both parts or neither: half a frame would make the rest of the stream unreadable */
    size_t nUsed = pBuffer->nUsed;
    if (XByteBuffer_Add(pBuffer, header, sizeof(header)) <= 0) return XSTDERR;
    if (!nLength || XByteBuffer_Add(pBuffer, pData, nLength) > 0) return XSTDOK;

    pBuffer->nUsed = nUsed;
    return XSTDERR;
}

XSTATUS DirectGate_Worker_NextFrame(directgate_worker_frame_t *pFrame, const uint8_t *pData, size_t nLength, size_t nMax)
{
    XCHECK_NL((pFrame != NULL && (pData != NULL || !nLength)), XSTDERR);
    XCHECK_NL((nLength > 0), XSTDNON);

    switch (pData[0])
    {
        case DIRECTGATE_WORKER_HELLO:
        case DIRECTGATE_WORKER_REPLY:
        case DIRECTGATE_WORKER_PACKAGE:
        case DIRECTGATE_WORKER_DONE:
        case DIRECTGATE_WORKER_LOST: break;
        default: return XSTDERR;
    }

    XCHECK_NL((nLength >= DIRECTGATE_WORKER_FRAME_HEADER), XSTDNON);
    size_t nBody = ((size_t)pData[1] << 24) | ((size_t)pData[2] << 16) | ((size_t)pData[3] << 8) | (size_t)pData[4];

    XCHECK_NL((nBody <= nMax), XSTDERR);
    XCHECK_NL((nLength - DIRECTGATE_WORKER_FRAME_HEADER >= nBody), XSTDNON);

    pFrame->eKind = (directgate_worker_kind_t)pData[0];
    pFrame->pData = pData + DIRECTGATE_WORKER_FRAME_HEADER;
    pFrame->nLength = nBody;
    pFrame->nTotal = DIRECTGATE_WORKER_FRAME_HEADER + nBody;
    return XSTDOK;
}

void DirectGate_Worker_InitSetup(directgate_worker_setup_t *pSetup)
{
    XCHECK_VOID_NL((pSetup != NULL));
    memset(pSetup, 0, sizeof(*pSetup));
    pSetup->nMagic = DIRECTGATE_WORKER_MAGIC;
    pSetup->nSize = (uint32_t)sizeof(*pSetup);
}

void DirectGate_Worker_CleanseSetup(directgate_worker_setup_t *pSetup)
{
    XCHECK_VOID_NL((pSetup != NULL));
    OPENSSL_cleanse(pSetup, sizeof(*pSetup));
}

#ifndef _WIN32

static const char *g_workerVerdicts[] = {
    [DIRECTGATE_WORKER_FAILED] = "failed",
    [DIRECTGATE_WORKER_READY] = "ready",
    [DIRECTGATE_WORKER_NO_PLACE] = "no-place",
    [DIRECTGATE_WORKER_UNSUPPORTED] = "unsupported",
    [DIRECTGATE_WORKER_KEY_REFUSED] = "key-refused",
    [DIRECTGATE_WORKER_CLOSED] = "closed"
};

/* Awake or asleep, time passes for the device: a laptop that slept an hour comes back to a connection an hour idle */
static uint64_t DirectGate_Worker_ClockMs(void)
{
    struct timespec now;
#ifdef CLOCK_BOOTTIME
    if (clock_gettime(CLOCK_BOOTTIME, &now) != 0)
#else
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0)
#endif
        return XTime_GetMonoMs();

    return (uint64_t)now.tv_sec * 1000ULL + (uint64_t)now.tv_nsec / 1000000ULL;
}

static xbool_t DirectGate_Worker_Prepare(int nFd)
{
    int nFlags = fcntl(nFd, F_GETFL, 0);
    if (nFlags < 0 || fcntl(nFd, F_SETFL, nFlags | O_NONBLOCK) < 0) return XFALSE;
    return fcntl(nFd, F_SETFD, FD_CLOEXEC) == 0 ? XTRUE : XFALSE;
}

/* Who is at the other end, as the system says it. The directory already
   keeps others out; this holds even for a socket reached some other way. */
static xbool_t DirectGate_Worker_IsOwnPeer(int nFd)
{
#if defined(SO_PEERCRED)
    struct ucred peer;
    socklen_t nSize = sizeof(peer);
    if (getsockopt(nFd, SOL_SOCKET, SO_PEERCRED, &peer, &nSize) != 0) return XFALSE;
    return peer.uid == geteuid() ? XTRUE : XFALSE;
#else
    uid_t nUid;
    gid_t nGid;
    return (getpeereid(nFd, &nUid, &nGid) == 0 && nUid == geteuid()) ? XTRUE : XFALSE;
#endif
}

/* The first nHex digits of a SHA-256. XSHA256 needs no allocation that could leave the digest half made. */
static XSTATUS DirectGate_Worker_Digest(char *pOut, size_t nHex, const uint8_t *pData, size_t nLength)
{
    char sDigest[XSHA256_LENGTH + 1];
    if (XSHA256_ComputeSum(sDigest, sizeof(sDigest), pData, nLength) <= 0) return XSTDERR;

    xstrncpy(pOut, nHex + 1, sDigest);
    return strlen(pOut) == nHex ? XSTDOK : XSTDERR;
}

static XSTATUS DirectGate_Worker_HostTag(char *pOut, size_t nSize)
{
    char sHost[XSTR_TINY] = "";
    XCHECK_NL((nSize > DIRECTGATE_WORKER_HOST_HEX), XSTDERR);
    if (gethostname(sHost, sizeof(sHost) - 1) != 0) sHost[0] = XSTR_NUL;
    return DirectGate_Worker_Digest(pOut, DIRECTGATE_WORKER_HOST_HEX, (const uint8_t*)sHost, strlen(sHost));
}

/* Where the sockets are: a directory nobody else can look into, so that nobody else can even try one.
   XSTDNON when it is not there and bCreate does not ask for it, XSTDERR when it cannot be used. */
static XSTATUS DirectGate_Worker_GetDir(char *pDir, size_t nSize, xbool_t bCreate)
{
    char sHome[XPATH_MAX] = "";
    char sProbe[XPATH_MAX];
    DirectGate_GetHomeDir(sHome, sizeof(sHome));
    XCHECK_NL((sHome[0] == '/'), XSTDERR);

    int nLength = snprintf(pDir, nSize, "%s/%s", sHome, DIRECTGATE_WORKER_DIR);
    XCHECK_NL((nLength > 0 && (size_t)nLength < nSize), XSTDERR);

    if (bCreate)
    {
        nLength = snprintf(sProbe, sizeof(sProbe), "%s/socket", pDir);
        if (nLength <= 0 || (size_t)nLength >= sizeof(sProbe) ||
            !DirectGate_EnsurePrivateFileParent(sProbe)) return XSTDERR;
    }

    struct stat st;
    if (lstat(pDir, &st) != 0) return errno == ENOENT ? XSTDNON : XSTDERR;
    if (S_ISDIR(st.st_mode) && st.st_uid == geteuid() && !(st.st_mode & 0077)) return XSTDOK;

    xlogw("Connections are not kept open: %s is not a directory private to this user", pDir);
    return XSTDERR;
}

XSTATUS DirectGate_Worker_GetPath(char *pPath, size_t nSize, const char *pBase, uint32_t nSlot)
{
    XCHECK_NL((pPath != NULL && nSize > 0 && xstrused(pBase) && nSlot < DIRECTGATE_WORKERS_MAX), XSTDINV);
    int nLength = snprintf(pPath, nSize, "%s-%x%s", pBase, nSlot, DIRECTGATE_WORKER_SUFFIX);
    if (nLength > 0 && (size_t)nLength < nSize && nLength < DIRECTGATE_WORKER_PATH_MAX) return XSTDOK;

    pPath[0] = XSTR_NUL;
    errno = ENAMETOOLONG;
    return XSTDERR;
}

XSTATUS DirectGate_Worker_GetBase(char *pBase, size_t nSize, const directgate_worker_id_t *pId)
{
    XCHECK_NL((pBase != NULL && nSize > 0 && pId != NULL), XSTDINV);
    pBase[0] = XSTR_NUL;

    /* Without knowing whose connection it is, it cannot be told apart from another's */
    XCHECK_NL((xstrused(pId->pAccount) && xstrused(pId->pDevice)), XSTDERR);

    char sDir[XPATH_MAX];
    if (DirectGate_Worker_GetDir(sDir, sizeof(sDir), XTRUE) != XSTDOK) return XSTDERR;

    /* Each part with its length, so that no two sets of parts read the same.
       The version is one of them: the worker and the dg that talks to it are always the same build. */
    const char *parts[] = {
        DirectGate_GetVersionLong(),
        pId->pApiUrl,
        pId->pRelayUrl,
        pId->pAccount,
        pId->pDevice,
        pId->bPassword ? "password" : "key",
        pId->pKey
    };

    xbyte_buffer_t identity;
    XByteBuffer_Init(&identity, XSTDNON, XFALSE);
    xbool_t bOk = XTRUE;

    for (size_t i = 0; i < XARR_SIZE(parts) && bOk; i++)
    {
        const char *pPart = parts[i] != NULL ? parts[i] : "";
        bOk = XByteBuffer_AddFmt(&identity, "%zu:%s;", strlen(pPart), pPart) > 0 ? XTRUE : XFALSE;
    }

    char sHost[DIRECTGATE_WORKER_HOST_HEX + 1];
    char sId[DIRECTGATE_WORKER_ID_HEX + 1];

    if (bOk) bOk = DirectGate_Worker_HostTag(sHost, sizeof(sHost)) == XSTDOK;
    if (bOk) bOk = DirectGate_Worker_Digest(sId, DIRECTGATE_WORKER_ID_HEX, identity.pData, identity.nUsed) == XSTDOK;

    /* An API token may be in it */
    if (identity.pData != NULL) OPENSSL_cleanse(identity.pData, identity.nUsed);
    XByteBuffer_Clear(&identity);
    XCHECK_NL((bOk), XSTDERR);

    /* With a slot after it, it still has to be a path a socket can have */
    char sPath[DIRECTGATE_WORKER_PATH_MAX];
    int nLength = snprintf(pBase, nSize, "%s/%s-%s", sDir, sHost, sId);
    xbool_t bFits = (nLength > 0 && (size_t)nLength < nSize) ? XTRUE : XFALSE;
    if (bFits && DirectGate_Worker_GetPath(sPath, sizeof(sPath), pBase, 0) == XSTDOK) return XSTDOK;

    xlogw("Connections are not kept open: the path %s is too long for a socket", sDir);
    pBase[0] = XSTR_NUL;
    return XSTDERR;
}

static XSTATUS DirectGate_Worker_SetAddr(struct sockaddr_un *pAddr, const char *pPath)
{
    memset(pAddr, 0, sizeof(*pAddr));
    pAddr->sun_family = AF_UNIX;
    XCHECK_NL((xstrused(pPath) && strlen(pPath) < sizeof(pAddr->sun_path)), XSTDERR);
    xstrncpy(pAddr->sun_path, sizeof(pAddr->sun_path), pPath);
    return XSTDOK;
}

/* A descriptor - which does not block - or XSTDERR with errno: ENOENT and ECONNREFUSED
   say nobody is there, EAGAIN that somebody is, with more at the door than it has room for */
static int DirectGate_Worker_Connect(const char *pPath)
{
    struct sockaddr_un addr;
    if (DirectGate_Worker_SetAddr(&addr, pPath) != XSTDOK)
    {
        errno = ENOENT;
        return XSTDERR;
    }

    int nFd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (nFd < 0) return XSTDERR;

    int nError = 0;
    if (!DirectGate_Worker_Prepare(nFd)) nError = errno;
    else if (connect(nFd, (const struct sockaddr*)&addr, sizeof(addr)) != 0) nError = errno;
    else if (!DirectGate_Worker_IsOwnPeer(nFd)) nError = EACCES;
    if (!nError) return nFd;

    close(nFd);
    errno = nError;
    return XSTDERR;
}

/* Somebody listens there, with room at the door or without. When nobody does, errno says why. */
static xbool_t DirectGate_Worker_IsLive(const char *pPath)
{
    int nFd = DirectGate_Worker_Connect(pPath);
    if (nFd < 0) return (errno == EAGAIN || errno == EWOULDBLOCK) ? XTRUE : XFALSE;

    close(nFd);
    return XTRUE;
}

/* XSTDOK once the descriptor is ready, XSTDNON when the deadline passed or a signal came */
static XSTATUS DirectGate_Worker_WaitFor(int nFd, short nEvents, uint64_t nDeadlineMs)
{
    uint64_t nNowMs = XTime_GetMonoMs();
    XCHECK_NL((nNowMs < nDeadlineMs), XSTDNON);

    struct pollfd pfd = { .fd = nFd, .events = nEvents, .revents = 0 };
    return poll(&pfd, 1, (int)(nDeadlineMs - nNowMs)) > 0 ? XSTDOK : XSTDNON;
}

/* Adds a JSON object as a frame, and frees it */
static XSTATUS DirectGate_Worker_AddJson(xbyte_buffer_t *pBuffer, directgate_worker_kind_t eKind, xjson_obj_t *pRoot)
{
    XCHECK_NL((pRoot != NULL), XSTDERR);
    XJSON_SetStrict(pRoot, XTRUE);

    size_t nLength = 0;
    char *pDump = XJSON_DumpObj(pRoot, 0, &nLength);
    XJSON_FreeObject(pRoot);
    XCHECK_NL((pDump != NULL), XSTDERR);

    XSTATUS nStatus = DirectGate_Worker_AddFrame(pBuffer, eKind, (const uint8_t*)pDump, nLength);
    free(pDump);
    return nStatus;
}

/* What is asked of a worker: "attach", where pName may come with it, "state", "yield", or "close", for pDevice or any */
typedef struct directgate_worker_ask_ {
    const char *pOp;
    const char *pDevice;
    const directgate_worker_name_t *pName;
} directgate_worker_ask_t;

static XSTATUS DirectGate_Worker_SendHello(int nFd, const directgate_worker_ask_t *pAsk, uint64_t nDeadlineMs)
{
    xbyte_buffer_t hello;
    XByteBuffer_Init(&hello, XSTDNON, XFALSE);

    xjson_obj_t *pRoot = XJSON_NewObject(NULL, NULL, 0);
    if (pRoot != NULL) XJSON_AddString(pRoot, "op", pAsk->pOp);
    if (pRoot != NULL && xstrused(pAsk->pDevice)) XJSON_AddString(pRoot, "device", pAsk->pDevice);
    if (pRoot != NULL && pAsk->pName != NULL)
    {
        XJSON_AddString(pRoot, "name", pAsk->pName->sName);
        XJSON_AddString(pRoot, "base", pAsk->pName->sBase);
    }

    XSTATUS nStatus = DirectGate_Worker_AddJson(&hello, DIRECTGATE_WORKER_HELLO, pRoot);
    size_t nSent = 0;

    while (nStatus == XSTDOK && nSent < hello.nUsed)
    {
        ssize_t nWritten = send(nFd, hello.pData + nSent, hello.nUsed - nSent, XMSG_NOSIGNAL);
        if (nWritten > 0) nSent += (size_t)nWritten;
        else if (nWritten < 0 && errno == EINTR) continue;
        else if (nWritten < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
            nStatus = DirectGate_Worker_WaitFor(nFd, POLLOUT, nDeadlineMs);
        else nStatus = XSTDERR;
    }

    XByteBuffer_Clear(&hello);
    return nStatus;
}

/* Says hello and reads the answer. XSTDOK and pReply, which the caller destroys;
   XSTDNON when none came in time; XSTDERR when the worker hung up, or is none. */
static XSTATUS DirectGate_Worker_Ask(int nFd, const directgate_worker_ask_t *pAsk, xjson_t *pReply)
{
    uint64_t nDeadlineMs = XTime_GetMonoMs() + DIRECTGATE_WORKER_REPLY_MS;
    XSTATUS nStatus = DirectGate_Worker_SendHello(nFd, pAsk, nDeadlineMs);
    XCHECK_NL((nStatus == XSTDOK), nStatus);

    /* The worker says nothing past its answer until it is asked more, so a read takes only what is the answer's */
    uint8_t sReply[DIRECTGATE_WORKER_FRAME_HEADER + DIRECTGATE_WORKER_HELLO_MAX];
    directgate_worker_frame_t frame;
    size_t nUsed = 0;

    for (;;)
    {
        nStatus = DirectGate_Worker_NextFrame(&frame, sReply, nUsed, DIRECTGATE_WORKER_HELLO_MAX);
        if (nStatus == XSTDERR) return XSTDERR;
        if (nStatus == XSTDOK) break;

        nStatus = DirectGate_Worker_WaitFor(nFd, POLLIN, nDeadlineMs);
        if (nStatus != XSTDOK) return nStatus;

        ssize_t nRead = read(nFd, sReply + nUsed, sizeof(sReply) - nUsed);
        if (nRead < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) continue;
        if (nRead <= 0) return XSTDERR;
        nUsed += (size_t)nRead;
    }

    XCHECK_NL((frame.eKind == DIRECTGATE_WORKER_REPLY && frame.nTotal == nUsed), XSTDERR);
    if (XJSON_Parse(pReply, NULL, (const char*)frame.pData, frame.nLength)) return XSTDOK;

    XJSON_Destroy(pReply);
    return XSTDERR;
}

static xbool_t DirectGate_Worker_IsSilent(const directgate_worker_silent_t *pSilent, const char *pPath)
{
    struct stat st;
    if (pSilent == NULL || !pSilent->nCount || stat(pPath, &st) != 0) return XFALSE;

    for (uint32_t i = 0; i < pSilent->nCount; i++)
    {
        if (pSilent->sockets[i].nDevice == (uint64_t)st.st_dev &&
            pSilent->sockets[i].nInode == (uint64_t)st.st_ino) return XTRUE;
    }

    return XFALSE;
}

static void DirectGate_Worker_AddSilent(directgate_worker_silent_t *pSilent, const char *pPath)
{
    struct stat st;
    if (pSilent == NULL || pSilent->nCount == DIRECTGATE_WORKERS_MAX || stat(pPath, &st) != 0) return;

    pSilent->sockets[pSilent->nCount].nDevice = (uint64_t)st.st_dev;
    pSilent->sockets[pSilent->nCount++].nInode = (uint64_t)st.st_ino;
}

static directgate_worker_attach_t DirectGate_Worker_AttachTo(const char *pPath, const directgate_worker_name_t *pName,
                                                             directgate_worker_silent_t *pSilent, XSOCKET *pFd,
                                                             uint32_t *pSessionId)
{
    if (DirectGate_Worker_IsSilent(pSilent, pPath)) return DIRECTGATE_WORKER_BUSY;
    int nFd = DirectGate_Worker_Connect(pPath);
    if (nFd < 0) return (errno == EAGAIN || errno == EWOULDBLOCK) ? DIRECTGATE_WORKER_BUSY : DIRECTGATE_WORKER_NONE;

    xjson_t reply;
    const directgate_worker_ask_t ask = { .pOp = "attach", .pName = pName };
    XSTATUS nStatus = DirectGate_Worker_Ask(nFd, &ask, &reply);
    directgate_worker_attach_t eAttach = nStatus == XSTDNON ? DIRECTGATE_WORKER_BUSY : DIRECTGATE_WORKER_NONE;
    if (nStatus == XSTDNON) DirectGate_Worker_AddSilent(pSilent, pPath);

    if (nStatus == XSTDOK)
    {
        const char *pStatus = XJSON_GetString(XJSON_GetObject(reply.pRootObj, "status"));
        *pSessionId = XJSON_GetU32(XJSON_GetObject(reply.pRootObj, "sessionId"));

        if (xstrcmp(pStatus, "ok") && *pSessionId) eAttach = DIRECTGATE_WORKER_ATTACHED;
        else if (xstrcmp(pStatus, "busy")) eAttach = DIRECTGATE_WORKER_BUSY;
        XJSON_Destroy(&reply);
    }

    if (eAttach == DIRECTGATE_WORKER_ATTACHED) *pFd = nFd;
    else close(nFd);
    return eAttach;
}

directgate_worker_attach_t DirectGate_Worker_Attach(const char *pBase,
                                                    const directgate_worker_name_t *pName,
                                                    directgate_worker_silent_t *pSilent,
                                                    XSOCKET *pFd, uint32_t *pSessionId)
{
    XCHECK_NL((xstrused(pBase) && pFd != NULL && pSessionId != NULL), DIRECTGATE_WORKER_NONE);
    *pFd = XSOCK_INVALID;

    directgate_worker_attach_t eAttach = DIRECTGATE_WORKER_NONE;
    uint64_t nGiveUpMs = XTime_GetMonoMs() + DIRECTGATE_WORKER_PONG_MS;
    char sPath[DIRECTGATE_WORKER_PATH_MAX];

    /* From the first slot up, so that those past it are left idle, and end, once fewer are enough */
    for (uint32_t nSlot = 0; nSlot < DIRECTGATE_WORKERS_MAX; nSlot++)
    {
        if (DirectGate_Worker_GetPath(sPath, sizeof(sPath), pBase, nSlot) != XSTDOK) break;
        directgate_worker_attach_t eSlot = DirectGate_Worker_AttachTo(sPath, pName, pSilent, pFd, pSessionId);

        if (eSlot == DIRECTGATE_WORKER_ATTACHED) return eSlot;
        if (eSlot == DIRECTGATE_WORKER_BUSY) eAttach = eSlot;

        /* The device was asked on one of them and waited for in vain: what took that connection away most
           likely took the others too, and a new one is there sooner than each of them has been waited for */
        if (XTime_GetMonoMs() >= nGiveUpMs) break;
    }

    return eAttach;
}

/* A socket's name, and not something else in the directory, or one of another machine that shares the home */
static xbool_t DirectGate_Worker_IsSocketName(const char *pName, const char *pHost)
{
    size_t nLength = strlen(pName);
    size_t nSuffix = strlen(DIRECTGATE_WORKER_SUFFIX);
    size_t nStem = DIRECTGATE_WORKER_HOST_HEX + 1 + DIRECTGATE_WORKER_ID_HEX + 1 + DIRECTGATE_WORKER_SLOT_HEX;

    return (nLength == nStem + nSuffix &&
            !strncmp(pName, pHost, DIRECTGATE_WORKER_HOST_HEX) &&
            pName[DIRECTGATE_WORKER_HOST_HEX] == '-' &&
            !strcmp(pName + nStem, DIRECTGATE_WORKER_SUFFIX)) ? XTRUE : XFALSE;
}

static xbool_t DirectGate_Worker_IsLink(const char *pPath)
{
    struct stat st;
    return (lstat(pPath, &st) == 0 && S_ISLNK(st.st_mode)) ? XTRUE : XFALSE;
}

typedef void (*directgate_worker_visit_fn)(const char *pPath, void *pCtx);

/* Every socket this machine has in the directory, whatever it is for, whether or not
   somebody still listens there - or, with bLinks, every other name one of them has */
static void DirectGate_Worker_ForEach(const char *pDirPath, xbool_t bLinks, directgate_worker_visit_fn visitFn, void *pCtx)
{
    char sPath[XPATH_MAX], sHost[DIRECTGATE_WORKER_HOST_HEX + 1];
    XCHECK_VOID_NL((DirectGate_Worker_HostTag(sHost, sizeof(sHost)) == XSTDOK));

    DIR *pDir = opendir(pDirPath);
    XCHECK_VOID_NL((pDir != NULL));
    struct dirent *pEntry;

    while ((pEntry = readdir(pDir)) != NULL)
    {
        if (!DirectGate_Worker_IsSocketName(pEntry->d_name, sHost)) continue;
        int nLength = snprintf(sPath, sizeof(sPath), "%s/%s", pDirPath, pEntry->d_name);
        if (nLength <= 0 || (size_t)nLength >= sizeof(sPath)) continue;
        if (DirectGate_Worker_IsLink(sPath) == bLinks) visitFn(sPath, pCtx);
    }

    closedir(pDir);
}

/* Asks one thing of the worker at pPath. XTRUE and the reply, which the caller destroys, when its answer is "ok". */
static xbool_t DirectGate_Worker_Request(const char *pPath, const char *pOp, const char *pDevice,
                                         directgate_worker_silent_t *pSilent, xjson_t *pReply)
{
    if (DirectGate_Worker_IsSilent(pSilent, pPath)) return XFALSE;
    int nFd = DirectGate_Worker_Connect(pPath);
    XCHECK_NL((nFd >= 0), XFALSE);

    const directgate_worker_ask_t ask = { .pOp = pOp, .pDevice = pDevice };
    XSTATUS nStatus = DirectGate_Worker_Ask(nFd, &ask, pReply);
    close(nFd);

    if (nStatus == XSTDNON) DirectGate_Worker_AddSilent(pSilent, pPath);
    XCHECK_NL((nStatus == XSTDOK), XFALSE);

    if (xstrcmp(XJSON_GetString(XJSON_GetObject(pReply->pRootObj, "status")), "ok")) return XTRUE;
    XJSON_Destroy(pReply);
    return XFALSE;
}

static void DirectGate_Worker_CountLive(const char *pPath, void *pCtx)
{
    XCHECK_VOID((pCtx != NULL));
    if (DirectGate_Worker_IsLive(pPath)) (*(uint32_t*)pCtx)++;
}

typedef struct directgate_worker_rest_ {
    uint64_t nIdleMs;
    char sPath[DIRECTGATE_WORKER_PATH_MAX];
    directgate_worker_silent_t *pSilent;
} directgate_worker_rest_t;

static void DirectGate_Worker_FindLongestIdle(const char *pPath, void *pCtx)
{
    directgate_worker_rest_t *pRest = (directgate_worker_rest_t*)pCtx;
    xjson_t reply;
    if (!DirectGate_Worker_Request(pPath, "state", NULL, pRest->pSilent, &reply)) return;

    uint64_t nIdleMs = XJSON_GetU64(XJSON_GetObject(reply.pRootObj, "idleMs"));
    xbool_t bRunning = XJSON_GetBool(XJSON_GetObject(reply.pRootObj, "running")) ? XTRUE : XFALSE;
    XJSON_Destroy(&reply);

    if (bRunning || (xstrused(pRest->sPath) && nIdleMs <= pRest->nIdleMs)) return;
    xstrncpy(pRest->sPath, sizeof(pRest->sPath), pPath);
    pRest->nIdleMs = nIdleMs;
}

XSTATUS DirectGate_Worker_MakeRoom(uint32_t nCount, directgate_worker_silent_t *pSilent)
{
    char sDir[XPATH_MAX];
    XCHECK_NL((DirectGate_Worker_GetDir(sDir, sizeof(sDir), XFALSE) == XSTDOK), XSTDOK);

    /* Each pass ends one, or finds that the one it chose got an operation meanwhile.
       More than one may have to go: those there may have been started under a config that allowed more. */
    for (uint32_t i = 0; i < 2 * DIRECTGATE_WORKERS_MAX; i++)
    {
        uint32_t nLive = 0;
        DirectGate_Worker_ForEach(sDir, XFALSE, DirectGate_Worker_CountLive, &nLive);
        if (nLive < nCount) return XSTDOK;

        directgate_worker_rest_t rest = { .pSilent = pSilent };
        DirectGate_Worker_ForEach(sDir, XFALSE, DirectGate_Worker_FindLongestIdle, &rest);
        if (!xstrused(rest.sPath)) return XSTDNON;

        xjson_t reply;
        if (DirectGate_Worker_Request(rest.sPath, "yield", NULL, pSilent, &reply)) XJSON_Destroy(&reply);
    }

    return XSTDNON;
}

/* What workers answered, by device: one may have several */
typedef struct directgate_worker_tally_ {
    const char *pDevice;                    /* Asked about; NULL for all */
    struct {
        char sName[XSTR_MIN];
        uint32_t nIdle;
        uint32_t nRunning;
    } devices[DIRECTGATE_WORKERS_MAX];
    size_t nDevices;
    int nTotal;
} directgate_worker_tally_t;

static void DirectGate_Worker_Tally(directgate_worker_tally_t *pTally, xjson_t *pReply)
{
    char sName[XSTR_MIN];
    const char *pName = XJSON_GetString(XJSON_GetObject(pReply->pRootObj, "device"));
    xbool_t bRunning = XJSON_GetBool(XJSON_GetObject(pReply->pRootObj, "running")) ? XTRUE : XFALSE;

    DirectGate_CopyDisplaySafe(sName, sizeof(sName), xstrused(pName) ? pName : "the device");
    XJSON_Destroy(pReply);
    pTally->nTotal++;

    size_t i = 0;
    while (i < pTally->nDevices && strcmp(pTally->devices[i].sName, sName)) i++;
    if (i == XARR_SIZE(pTally->devices)) return;

    if (i == pTally->nDevices)
    {
        xstrncpy(pTally->devices[i].sName, sizeof(pTally->devices[i].sName), sName);
        pTally->nDevices++;
    }

    if (bRunning) pTally->devices[i].nRunning++;
    else pTally->devices[i].nIdle++;
}

static void DirectGate_Worker_CloseOne(const char *pPath, void *pCtx)
{
    xjson_t reply;
    directgate_worker_tally_t *pTally = (directgate_worker_tally_t*)pCtx;
    if (DirectGate_Worker_Request(pPath, "close", pTally->pDevice, NULL, &reply))
        DirectGate_Worker_Tally(pTally, &reply);
}

static void DirectGate_Worker_SeeOne(const char *pPath, void *pCtx)
{
    xjson_t reply;
    directgate_worker_tally_t *pTally = (directgate_worker_tally_t*)pCtx;
    if (DirectGate_Worker_Request(pPath, "state", NULL, NULL, &reply))
        DirectGate_Worker_Tally(pTally, &reply);
}

int DirectGate_Worker_Disconnect(const char *pDevice, xbool_t bQuiet)
{
    char sDir[XPATH_MAX];
    XCHECK_NL((DirectGate_Worker_GetDir(sDir, sizeof(sDir), XFALSE) == XSTDOK), 0);

    directgate_worker_tally_t tally;
    memset(&tally, 0, sizeof(tally));
    tally.pDevice = pDevice;
    DirectGate_Worker_ForEach(sDir, XFALSE, DirectGate_Worker_CloseOne, &tally);

    for (size_t i = 0; i < tally.nDevices && !bQuiet; i++)
    {
        const char *pName = tally.devices[i].sName;
        uint32_t nIdle = tally.devices[i].nIdle;
        uint32_t nRunning = tally.devices[i].nRunning;

        if (nIdle == 1) printf("  Disconnected from %s.\n", pName);
        else if (nIdle) printf("  Disconnected from %s: %u connections.\n", pName, nIdle);

        if (nRunning == 1) printf("  An operation is running on %s: the connection closes when it ends.\n", pName);
        else if (nRunning) printf("  %u operations are running on %s: their connections close when they end.\n", nRunning, pName);
    }

    return tally.nTotal;
}

void DirectGate_Worker_PrintOpen(void)
{
    char sDir[XPATH_MAX];
    XCHECK_VOID_NL((DirectGate_Worker_GetDir(sDir, sizeof(sDir), XFALSE) == XSTDOK));

    directgate_worker_tally_t tally;
    memset(&tally, 0, sizeof(tally));
    DirectGate_Worker_ForEach(sDir, XFALSE, DirectGate_Worker_SeeOne, &tally);

    for (size_t i = 0; i < tally.nDevices; i++) printf("%s%s", i ? ", " : "  Kept open: ", tally.devices[i].sName);
    if (tally.nDevices) printf(". 'dg disconnect' alone ends them all.\n");
}

XSTATUS DirectGate_Worker_WriteSetup(int nFd, const directgate_worker_setup_t *pSetup)
{
    XCHECK_NL((pSetup != NULL), XSTDINV);
    const uint8_t *pData = (const uint8_t*)pSetup;
    size_t nLeft = sizeof(*pSetup);

    while (nLeft > 0)
    {
        ssize_t nWritten = write(nFd, pData, nLeft);
        if (nWritten < 0 && errno == EINTR) continue;
        if (nWritten <= 0) return XSTDERR;

        pData += nWritten;
        nLeft -= (size_t)nWritten;
    }

    return XSTDOK;
}

/* A text field that is not one - no end to it - would be read past the struct */
static xbool_t DirectGate_Worker_IsText(const char *pField, size_t nSize)
{
    return memchr(pField, XSTR_NUL, nSize) != NULL ? XTRUE : XFALSE;
}

XSTATUS DirectGate_Worker_ReadSetup(int nFd, directgate_worker_setup_t *pSetup)
{
    XCHECK_NL((pSetup != NULL), XSTDINV);
    uint8_t *pData = (uint8_t*)pSetup;
    size_t nUsed = 0;
    memset(pSetup, 0, sizeof(*pSetup));

    while (nUsed < sizeof(*pSetup))
    {
        ssize_t nRead = read(nFd, pData + nUsed, sizeof(*pSetup) - nUsed);
        if (nRead < 0 && errno == EINTR) continue;
        if (nRead <= 0) break;
        nUsed += (size_t)nRead;
    }

    xbool_t bOk = (nUsed == sizeof(*pSetup) && pSetup->nMagic == DIRECTGATE_WORKER_MAGIC &&
                   pSetup->nSize == sizeof(*pSetup) && pSetup->nIceSrvCount <= DIRECTGATE_MAX_ICE_SERVERS) ? XTRUE : XFALSE;

    const struct { const char *pField; size_t nSize; } fields[] = {
        { pSetup->sBase, sizeof(pSetup->sBase) },
        { pSetup->name.sName, sizeof(pSetup->name.sName) },
        { pSetup->name.sBase, sizeof(pSetup->name.sBase) },
        { pSetup->sDeviceId, sizeof(pSetup->sDeviceId) },
        { pSetup->sDeviceName, sizeof(pSetup->sDeviceName) },
        { pSetup->sRelayUrl, sizeof(pSetup->sRelayUrl) },
        { pSetup->sAccessToken, sizeof(pSetup->sAccessToken) },
        { pSetup->sRoutingKey, sizeof(pSetup->sRoutingKey) },
        { pSetup->sAgentPub, sizeof(pSetup->sAgentPub) },
        { pSetup->sSecret, sizeof(pSetup->sSecret) }
    };

    for (size_t i = 0; i < XARR_SIZE(fields) && bOk; i++)
        bOk = DirectGate_Worker_IsText(fields[i].pField, fields[i].nSize);

    if (bOk) return XSTDOK;
    DirectGate_Worker_CleanseSetup(pSetup);

    return XSTDERR;
}

/* "<verdict>[ <reason>]" and the end of the line: one that is cut short is no verdict */
static directgate_worker_verdict_t DirectGate_Worker_ParseVerdict(char *pLine, char *pReason, size_t nReason)
{
    char *pEnd = strchr(pLine, '\n');
    XCHECK_NL((pEnd != NULL), DIRECTGATE_WORKER_FAILED);
    *pEnd = XSTR_NUL;

    char *pSpace = strchr(pLine, ' ');
    if (pSpace != NULL) *pSpace++ = XSTR_NUL;
    if (pSpace != NULL && pReason != NULL) xstrncpy(pReason, nReason, pSpace);

    for (size_t i = 0; i < XARR_SIZE(g_workerVerdicts); i++)
    {
        if (!strcmp(pLine, g_workerVerdicts[i]))
            return (directgate_worker_verdict_t)i;
    }

    return DIRECTGATE_WORKER_FAILED;
}

/* One read of a pipe that has something: XFALSE once it has ended */
static xbool_t DirectGate_Worker_ReadPipe(int nFd, char *pLine, size_t nSize)
{
    char sChunk[XSTR_MID];
    ssize_t nRead = read(nFd, sChunk, sizeof(sChunk));
    if (nRead < 0 && errno == EINTR) return XTRUE;
    if (nRead <= 0) return XFALSE;

    /* The worker's own words go where this dg's go */
    if (pLine == NULL)
    {
        size_t nDone = 0;
        while (nDone < (size_t)nRead)
        {
            ssize_t nWritten = write(STDERR_FILENO, sChunk + nDone, (size_t)nRead - nDone);
            if (nWritten < 0 && errno == EINTR) continue;
            if (nWritten <= 0) break;
            nDone += (size_t)nWritten;
        }

        return XTRUE;
    }

    size_t nUsed = strlen(pLine);
    size_t nRoom = nSize - 1 - nUsed;
    size_t nTake = (size_t)nRead < nRoom ? (size_t)nRead : nRoom;

    memcpy(pLine + nUsed, sChunk, nTake);
    pLine[nUsed + nTake] = XSTR_NUL;

    return XTRUE;
}

directgate_worker_verdict_t DirectGate_Worker_Start(const char *pSelf, const directgate_worker_setup_t *pSetup,
                                                    directgate_worker_stop_fn stopFn, char *pReason, size_t nReason)
{
    XCHECK_NL((xstrused(pSelf) && pSetup != NULL), DIRECTGATE_WORKER_FAILED);
    if (pReason != NULL && nReason) pReason[0] = XSTR_NUL;

    char *const pArgv[] = { (char*)pSelf, (char*)DIRECTGATE_WORKER_OPTION, NULL };
    xexec_opts_t opts;
    memset(&opts, 0, sizeof(opts));
    opts.pPath = pSelf;
    opts.ppArgv = pArgv;
    opts.nFlags = XEXEC_STDIN | XEXEC_STDOUT | XEXEC_STDERR | XEXEC_GROUP;

    /* A session of its own, none of this dg's descriptors, and no terminal:
       what started it can end, and be waited for, without it */
    xexec_t worker;
    XExec_Init(&worker);
    if (XExec_Spawn(&worker, &opts) != XSTDOK)
    {
        xloge("Failed to start a worker to keep the connection open: %s", strerror(errno));
        return DIRECTGATE_WORKER_FAILED;
    }

    char sLine[XSTR_MIN + XSTR_MICRO] = "";
    struct pollfd fds[2] = {
        { .fd = worker.nStdOut, .events = POLLIN, .revents = 0 },
        { .fd = worker.nStdErr, .events = POLLIN, .revents = 0 }
    };

    xbool_t bStopped = DirectGate_Worker_WriteSetup(worker.nStdIn, pSetup) == XSTDOK ? XFALSE : XTRUE;

    /* Until both streams end: the worker lets go of them as soon as it is ready,
       and a failed one by exiting - after the last thing it has to say */
    while (!bStopped && (fds[0].fd >= 0 || fds[1].fd >= 0))
    {
        int nReady = poll(fds, 2, 200);
        if (stopFn != NULL && stopFn()) bStopped = XTRUE;
        if (nReady <= 0 || bStopped) continue;

        if (fds[0].revents && !DirectGate_Worker_ReadPipe(fds[0].fd, sLine, sizeof(sLine))) fds[0].fd = -1;
        if (fds[1].revents && !DirectGate_Worker_ReadPipe(fds[1].fd, NULL, 0)) fds[1].fd = -1;
    }

    /* The worker, if it is still starting, sees its stdin end and ends too */
    XExec_Close(&worker);
    return bStopped ? DIRECTGATE_WORKER_FAILED : DirectGate_Worker_ParseVerdict(sLine, pReason, nReason);
}

void DirectGate_Worker_Init(directgate_worker_t *pWorker,
                            const directgate_worker_setup_t *pSetup,
                            const directgate_worker_route_t *pRoute)
{
    XCHECK_VOID_NL((pWorker != NULL && pSetup != NULL && pRoute != NULL));
    memset(pWorker, 0, sizeof(*pWorker));

    pWorker->route = *pRoute;
    pWorker->clockFn = DirectGate_Worker_ClockMs;
    pWorker->nListenFd = XSOCK_INVALID;
    pWorker->nCount = pSetup->workers.nCount;
    pWorker->nIdleLimitMs = (uint64_t)pSetup->workers.nIdleSec * 1000ULL;
    pWorker->nLifetimeMs = (uint64_t)pSetup->workers.nMaxSec * 1000ULL;

    xstrncpy(pWorker->sBase, sizeof(pWorker->sBase), pSetup->sBase);
    xstrncpy(pWorker->sDeviceId, sizeof(pWorker->sDeviceId), pSetup->sDeviceId);
    xstrncpy(pWorker->sDeviceName, sizeof(pWorker->sDeviceName), pSetup->sDeviceName);
    if (xstrused(pSetup->name.sName)) pWorker->names[pWorker->nNames++] = pSetup->name;
}

/* Counts the live ones, and clears away the sockets of those that were killed.
   The lock is held: one being made right now is not taken for dead. */
static void DirectGate_Worker_Sweep(const char *pPath, void *pCtx)
{
    if (DirectGate_Worker_IsLive(pPath)) (*(uint32_t*)pCtx)++;
    else if (errno == ECONNREFUSED) unlink(pPath);
}

/* The socket at sPath, unless a live worker has it: XSTDNON then. A dead one's was cleared away. */
static XSTATUS DirectGate_Worker_Bind(directgate_worker_t *pWorker)
{
    XCHECK_NL((!DirectGate_Worker_IsLive(pWorker->sPath)), XSTDNON);

    struct sockaddr_un addr;
    if (DirectGate_Worker_SetAddr(&addr, pWorker->sPath) != XSTDOK) return XSTDERR;

    int nFd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (nFd < 0) return XSTDERR;

    mode_t nMask = umask(0177);
    int nStatus = bind(nFd, (const struct sockaddr*)&addr, sizeof(addr));
    int nError = errno;
    umask(nMask);

    if (nStatus == 0 && (!DirectGate_Worker_Prepare(nFd) || listen(nFd, DIRECTGATE_WORKER_BACKLOG) != 0))
    {
        nError = errno;
        nStatus = XSTDERR;
        unlink(pWorker->sPath);
    }

    if (nStatus != 0)
    {
        close(nFd);
        errno = nError;
        return XSTDERR;
    }

    pWorker->nListenFd = nFd;
    pWorker->bBound = XTRUE;
    return XSTDOK;
}

/* The first slot nobody has. With fewer live ones than there are slots, there is one. */
static XSTATUS DirectGate_Worker_TakeSlot(directgate_worker_t *pWorker)
{
    XSTATUS nStatus = XSTDNON;
    for (uint32_t nSlot = 0; nSlot < DIRECTGATE_WORKERS_MAX && nStatus == XSTDNON; nSlot++)
    {
        if (DirectGate_Worker_GetPath(pWorker->sPath, sizeof(pWorker->sPath), pWorker->sBase, nSlot) != XSTDOK)
            return XSTDERR;

        nStatus = DirectGate_Worker_Bind(pWorker);
        if (nStatus == XSTDOK) pWorker->nSlot = nSlot;
    }

    return nStatus;
}

/* Another name for a socket in the same directory, as DirectGate_Worker_GetBase makes them, and no other path */
static xbool_t DirectGate_Worker_IsSibling(const char *pBase, const char *pOther)
{
    size_t nLength = strlen(pBase);
    XCHECK_NL((xstrused(pOther) && nLength > DIRECTGATE_WORKER_ID_HEX && strlen(pOther) == nLength), XFALSE);

    size_t nStem = nLength - DIRECTGATE_WORKER_ID_HEX;
    return (!strncmp(pBase, pOther, nStem) &&
            strspn(pOther + nStem, "0123456789abcdef") == DIRECTGATE_WORKER_ID_HEX) ? XTRUE : XFALSE;
}

/* Links lead from one name in the directory to another, so what they hold is no path */
static const char* DirectGate_Worker_GetFileName(const char *pPath)
{
    const char *pSlash = strrchr(pPath, '/');
    return pSlash != NULL ? pSlash + 1 : pPath;
}

static xbool_t DirectGate_Worker_ReadLink(const char *pLink, char *pTarget, size_t nSize)
{
    ssize_t nLength = readlink(pLink, pTarget, nSize - 1);
    pTarget[nLength > 0 ? nLength : 0] = XSTR_NUL;
    return nLength > 0 ? XTRUE : XFALSE;
}

static xbool_t DirectGate_Worker_IsLinkTo(const char *pLink, const char *pPath)
{
    char sTarget[DIRECTGATE_WORKER_PATH_MAX];
    return (DirectGate_Worker_ReadLink(pLink, sTarget, sizeof(sTarget)) &&
            !strcmp(sTarget, DirectGate_Worker_GetFileName(pPath))) ? XTRUE : XFALSE;
}

/* After the sockets: a name whose socket is gone. Left there, it would lead to whichever worker has that slot next, and
   say of the device what was true of it once. The socket is what is looked for, not where the name leads: they are only
   made under the lock, which is held, so one that is gone stays so until the name is too. */
static void DirectGate_Worker_SweepLink(const char *pPath, void *pCtx)
{
    (void)pCtx;
    char sTarget[DIRECTGATE_WORKER_PATH_MAX], sSocket[XPATH_MAX + DIRECTGATE_WORKER_PATH_MAX];
    if (!DirectGate_Worker_ReadLink(pPath, sTarget, sizeof(sTarget))) return;

    int nDirLength = (int)(DirectGate_Worker_GetFileName(pPath) - pPath);
    snprintf(sSocket, sizeof(sSocket), "%.*s%s", nDirLength, pPath, sTarget);
    if (access(sSocket, F_OK) != 0 && errno == ENOENT) unlink(pPath);
}

/* The socket under another name, in the same slot: an operation that was given that name finds it as it is */
static void DirectGate_Worker_Link(const directgate_worker_t *pWorker, const directgate_worker_name_t *pName)
{
    char sLink[DIRECTGATE_WORKER_PATH_MAX];
    if (!strcmp(pName->sBase, pWorker->sBase)) return;
    if (DirectGate_Worker_GetPath(sLink, sizeof(sLink), pName->sBase, pWorker->nSlot) != XSTDOK) return;
    if (DirectGate_Worker_IsLinkTo(sLink, pWorker->sPath)) return;

    /* It leads to another device, which had the name before: the API was asked just now, and it is this one's */
    if (DirectGate_Worker_IsLink(sLink)) unlink(sLink);

    /* Without it nothing is lost but time: the name is looked up again */
    if (symlink(DirectGate_Worker_GetFileName(pWorker->sPath), sLink) != 0)
        xlogd("Cannot give a worker another name: path(%s), errno(%d)", sLink, errno);
}

/* The device was found by this name: from now on it is found without the API */
static void DirectGate_Worker_AddName(directgate_worker_t *pWorker, const char *pName, const char *pBase)
{
    if (!pWorker->bBound || !xstrused(pName) || !DirectGate_Worker_IsSibling(pWorker->sBase, pBase)) return;

    uint32_t nKnown = 0;
    while (nKnown < pWorker->nNames && strcmp(pWorker->names[nKnown].sBase, pBase)) nKnown++;
    if (nKnown == DIRECTGATE_WORKER_NAMES_MAX) return;

    directgate_worker_name_t *pKnown = &pWorker->names[nKnown];
    if (nKnown == pWorker->nNames)
    {
        xstrncpy(pKnown->sName, sizeof(pKnown->sName), pName);
        xstrncpy(pKnown->sBase, sizeof(pKnown->sBase), pBase);
        pWorker->nNames++;
    }

    DirectGate_Worker_Link(pWorker, pKnown);
}

/* Its own links only: one that leads to another worker by now is that one's */
static void DirectGate_Worker_Unlink(const directgate_worker_t *pWorker)
{
    char sLink[DIRECTGATE_WORKER_PATH_MAX];
    for (uint32_t i = 0; i < pWorker->nNames; i++)
    {
        if (DirectGate_Worker_GetPath(sLink, sizeof(sLink), pWorker->names[i].sBase, pWorker->nSlot) == XSTDOK &&
            DirectGate_Worker_IsLinkTo(sLink, pWorker->sPath)) unlink(sLink);
    }
}

XSTATUS DirectGate_Worker_Listen(directgate_worker_t *pWorker)
{
    XCHECK_NL((pWorker != NULL && xstrused(pWorker->sBase)), XSTDINV);

    char sDir[XPATH_MAX], sLock[XPATH_MAX], sHost[DIRECTGATE_WORKER_HOST_HEX + 1];
    xstrncpy(sDir, sizeof(sDir), pWorker->sBase);
    char *pSlash = strrchr(sDir, '/');
    XCHECK_NL((pSlash != NULL && DirectGate_Worker_HostTag(sHost, sizeof(sHost)) == XSTDOK), XSTDERR);
    *pSlash = XSTR_NUL;

    /* Workers may start at once: counting those there are and becoming one of them is one step for each */
    xstrncpyf(sLock, sizeof(sLock), "%s/%s.lock", sDir, sHost);
    int nLock = open(sLock, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
    int nLocked = XSTDERR;
    if (nLock >= 0) do nLocked = flock(nLock, LOCK_EX); while (nLocked != 0 && errno == EINTR);

    XSTATUS nStatus = XSTDERR;
    if (nLocked == 0)
    {
        uint32_t nLive = 0;
        DirectGate_Worker_ForEach(sDir, XFALSE, DirectGate_Worker_Sweep, &nLive);
        DirectGate_Worker_ForEach(sDir, XTRUE, DirectGate_Worker_SweepLink, NULL);
        nStatus = nLive < pWorker->nCount ? DirectGate_Worker_TakeSlot(pWorker) : XSTDNON;
    }

    if (nStatus == XSTDERR) xlogw("The connection is not kept open: cannot listen in %s: %s", sDir, strerror(errno));
    if (nStatus == XSTDOK && pWorker->nNames) DirectGate_Worker_Link(pWorker, &pWorker->names[0]);
    if (nLock >= 0) close(nLock);
    return nStatus;
}

XSTATUS DirectGate_Worker_Register(directgate_worker_t *pWorker, xapi_t *pApi)
{
    XCHECK_NL((pWorker != NULL && pApi != NULL && pWorker->nListenFd != XSOCK_INVALID), XSTDINV);

    xapi_endpoint_t endpt;
    XAPI_InitEndpoint(&endpt);
    endpt.eType = XAPI_EVENT;
    endpt.eRole = XAPI_CUSTOM;
    endpt.nEvents = XPOLLIN;
    endpt.bUnix = XTRUE;
    endpt.pSessionData = pWorker;
    endpt.nFD = pWorker->nListenFd;

    /* The descriptor is the event loop's from here on, whatever comes of it */
    pWorker->nListenFd = XSOCK_INVALID;
    return XAPI_AddEndpoint(pApi, &endpt) >= 0 ? XSTDOK : XSTDERR;
}

xbool_t DirectGate_Worker_Owns(const directgate_worker_t *pWorker, const xapi_session_t *pSession)
{
    return (pWorker != NULL &&
            pSession != NULL &&
            pSession->pSessionData == pWorker) ?
            XTRUE : XFALSE;
}

void DirectGate_Worker_Retire(directgate_worker_t *pWorker)
{
    XCHECK_VOID_NL((pWorker != NULL));

    /* The links first: once the socket's name is free, the next worker to have it may be making links of its own */
    if (pWorker->bBound) DirectGate_Worker_Unlink(pWorker);
    if (pWorker->bBound) unlink(pWorker->sPath);
    pWorker->bBound = XFALSE;
    pWorker->bRetiring = XTRUE;
}

void DirectGate_Worker_Destroy(directgate_worker_t *pWorker)
{
    XCHECK_VOID_NL((pWorker != NULL));
    DirectGate_Worker_Retire(pWorker);
    if (pWorker->nListenFd != XSOCK_INVALID) close(pWorker->nListenFd);
    pWorker->nListenFd = XSOCK_INVALID;
}

void DirectGate_Worker_OnHeard(directgate_worker_t *pWorker)
{
    XCHECK_VOID_NL((pWorker != NULL));
    pWorker->nHeardMs = pWorker->clockFn();
}

void DirectGate_Worker_Open(directgate_worker_t *pWorker, uint32_t nSessionId)
{
    XCHECK_VOID_NL((pWorker != NULL));
    pWorker->nSessionId = nSessionId;
    pWorker->nStartMs = pWorker->clockFn();
    pWorker->nIdleMs = pWorker->nStartMs;
    pWorker->nHeardMs = pWorker->nStartMs;
    pWorker->bOpen = XTRUE;
}

static void DirectGate_Worker_PauseRoute(directgate_worker_t *pWorker, xbool_t bPause)
{
    if (pWorker->bRoutePaused == bPause) return;
    pWorker->bRoutePaused = bPause;
    pWorker->route.pauseFn(pWorker->route.pCtx, bPause);
}

void DirectGate_Worker_End(directgate_worker_t *pWorker, const char *pReason)
{
    XCHECK_VOID_NL((pWorker != NULL));
    DirectGate_Worker_Retire(pWorker);
    if (pWorker->bOver) return;

    pWorker->bOver = XTRUE;
    pWorker->nOverMs = pWorker->clockFn();

    /* Whoever is attached gets what the device still said, and then
       there is no more of it. Nothing it sends can go anywhere now. */
    xapi_session_t *pLink = pWorker->pLink;
    if (pLink == NULL) return;

    XAPI_DisableEvent(pLink, XPOLLIN);
    pWorker->bLinkPaused = XFALSE;

    const uint8_t *pText = (const uint8_t*)pReason;
    size_t nText = xstrused(pReason) ? strlen(pReason) : 0;
    if (nText && DirectGate_Worker_AddFrame(&pLink->txBuffer, DIRECTGATE_WORKER_LOST, pText, nText) == XSTDOK)
        XAPI_EnableEvent(pLink, XPOLLOUT);
}

/* Answers a peer, with what this worker keeps when pWorker is given. A peer that is not
   let in - it gets no session - is heard no more, and put out once the answer is sent. */
static int DirectGate_Worker_Reply(const directgate_worker_t *pWorker, xapi_session_t *pSession,
                                   const char *pStatus, uint32_t nSessionId, xbool_t bRunning)
{
    xjson_obj_t *pRoot = XJSON_NewObject(NULL, NULL, 0);
    XCHECK_NL((pRoot != NULL), XAPI_DISCONNECT);

    XJSON_AddString(pRoot, "status", pStatus);
    if (nSessionId) XJSON_AddU32(pRoot, "sessionId", nSessionId);
    if (pWorker != NULL) XJSON_AddString(pRoot, "device", pWorker->sDeviceName);
    if (pWorker != NULL && !bRunning) XJSON_AddU64(pRoot, "idleMs", pWorker->clockFn() - pWorker->nIdleMs);
    if (bRunning) XJSON_AddBool(pRoot, "running", XTRUE);

    if (DirectGate_Worker_AddJson(&pSession->txBuffer, DIRECTGATE_WORKER_REPLY, pRoot) != XSTDOK) return XAPI_DISCONNECT;
    if (!nSessionId && XAPI_DisableEvent(pSession, XPOLLIN) < 0) return XAPI_DISCONNECT;
    return XAPI_EnableEvent(pSession, XPOLLOUT) < 0 ? XAPI_DISCONNECT : XAPI_CONTINUE;
}

static int DirectGate_Worker_LetIn(directgate_worker_t *pWorker, xapi_session_t *pSession)
{
    XAPI_DeleteTimer(pSession);
    pWorker->pWaiting = NULL;
    pWorker->pLink = pSession;
    pWorker->nLetIn++;
    pWorker->bLinkSent = XFALSE;
    pWorker->bLinkPaused = XFALSE;

    int nStatus = DirectGate_Worker_Reply(pWorker, pSession, "ok", pWorker->nSessionId, XFALSE);
    if (nStatus != XAPI_CONTINUE) pWorker->pLink = NULL;
    return nStatus;
}

static int DirectGate_Worker_OnAttach(directgate_worker_t *pWorker, xapi_session_t *pSession)
{
    /* Over, or about to be: "gone" makes the operation start a worker of its own, where "busy" would not */
    uint64_t nNowMs = pWorker->clockFn();
    if (pWorker->bOpen && !pWorker->bRetiring && pWorker->pLink == NULL &&
        (!pWorker->route.aliveFn(pWorker->route.pCtx) || nNowMs - pWorker->nStartMs >= pWorker->nLifetimeMs))
        DirectGate_Worker_End(pWorker, NULL);

    if (pWorker->bOver) return DirectGate_Worker_Reply(NULL, pSession, "gone", 0, XFALSE);
    if (!pWorker->bOpen || pWorker->bRetiring || pWorker->pLink != NULL || pWorker->pWaiting != NULL)
        return DirectGate_Worker_Reply(NULL, pSession, "busy", 0, XFALSE);

    if (nNowMs - pWorker->nHeardMs < DIRECTGATE_WORKER_FRESH_MS) return DirectGate_Worker_LetIn(pWorker, pSession);

    xjson_obj_t *pPing = DirectGate_Proto_BuildKeepalive("ping", pWorker->nSessionId);
    int nStatus = pPing != NULL ? pWorker->route.sendFn(pPing, NULL, 0, pWorker->route.pCtx) : XSTDERR;
    XJSON_FreeObject(pPing);

    if (nStatus < 0)
    {
        DirectGate_Worker_End(pWorker, NULL);
        return DirectGate_Worker_Reply(NULL, pSession, "gone", 0, XFALSE);
    }

    pWorker->pWaiting = pSession;
    pWorker->nPingMs = nNowMs;
    return XAPI_CONTINUE;
}

/* By its id, its whole name, or whatever was typed for it. Not by the start of its name, though dg takes that to connect:
   there it is looked up among all the devices of the account, and here "relay1" would end what is kept to "relay10". */
static xbool_t DirectGate_Worker_IsFor(const directgate_worker_t *pWorker, const char *pDevice)
{
    XCHECK_NL((xstrused(pDevice)), XTRUE);
    if (!strcasecmp(pDevice, pWorker->sDeviceId) || !strcasecmp(pDevice, pWorker->sDeviceName)) return XTRUE;

    for (uint32_t i = 0; i < pWorker->nNames; i++)
        if (!strcasecmp(pDevice, pWorker->names[i].sName)) return XTRUE;

    return XFALSE;
}

/* Open, and nobody has it or is about to */
static xbool_t DirectGate_Worker_IsIdle(const directgate_worker_t *pWorker)
{
    return (pWorker->bOpen && pWorker->pLink == NULL && pWorker->pWaiting == NULL) ? XTRUE : XFALSE;
}

static int DirectGate_Worker_Hello(directgate_worker_t *pWorker, xapi_session_t *pSession,
                                   const directgate_worker_frame_t *pFrame)
{
    xjson_t json;
    if (!XJSON_Parse(&json, NULL, (const char*)pFrame->pData, pFrame->nLength))
    {
        XJSON_Destroy(&json);
        return XAPI_DISCONNECT;
    }

    const char *pOp = XJSON_GetString(XJSON_GetObject(json.pRootObj, "op"));
    const char *pDevice = XJSON_GetString(XJSON_GetObject(json.pRootObj, "device"));
    int nStatus = XAPI_DISCONNECT;

    if (xstrcmp(pOp, "attach"))
    {
        /* Taken or not: the name is the device's either way */
        const char *pName = XJSON_GetString(XJSON_GetObject(json.pRootObj, "name"));
        const char *pBase = XJSON_GetString(XJSON_GetObject(json.pRootObj, "base"));
        DirectGate_Worker_AddName(pWorker, pName, pBase);
        nStatus = DirectGate_Worker_OnAttach(pWorker, pSession);
    }
    else if (xstrcmp(pOp, "state"))
    {
        nStatus = DirectGate_Worker_Reply(pWorker, pSession, "ok", 0, DirectGate_Worker_IsIdle(pWorker) ? XFALSE : XTRUE);
    }
    else if (xstrcmp(pOp, "yield") && !DirectGate_Worker_IsIdle(pWorker))
    {
        nStatus = DirectGate_Worker_Reply(NULL, pSession, "busy", 0, XFALSE);
    }
    else if (xstrcmp(pOp, "yield"))
    {
        DirectGate_Worker_End(pWorker, NULL);
        nStatus = DirectGate_Worker_Reply(NULL, pSession, "ok", 0, XFALSE);
    }
    else if (xstrcmp(pOp, "close") && !DirectGate_Worker_IsFor(pWorker, pDevice))
    {
        nStatus = DirectGate_Worker_Reply(NULL, pSession, "other", 0, XFALSE);
    }
    else if (xstrcmp(pOp, "close"))
    {
        /* An operation that runs is left to finish, and so is one that waits
           for the connection to be made: the connection goes with it */
        xbool_t bRunning = (pWorker->pLink != NULL || !pWorker->bOpen) ? XTRUE : XFALSE;
        DirectGate_Worker_Retire(pWorker);
        if (!bRunning) DirectGate_Worker_End(pWorker, NULL);
        nStatus = DirectGate_Worker_Reply(pWorker, pSession, "ok", 0, bRunning);
    }

    XJSON_Destroy(&json);
    return nStatus;
}

/* The operation is over. Anything that may be left of it on the device - a command still running,
   half an upload - ends the connection, as it always ended with the dg that asked for it. */
static void DirectGate_Worker_LetOut(directgate_worker_t *pWorker, xbool_t bClean)
{
    pWorker->pLink = NULL;
    pWorker->bLinkPaused = XFALSE;
    pWorker->nIdleMs = pWorker->clockFn();
    DirectGate_Worker_PauseRoute(pWorker, XFALSE);

    if (pWorker->bRetiring || (pWorker->bLinkSent && !bClean)) DirectGate_Worker_End(pWorker, NULL);
    pWorker->bLinkSent = XFALSE;
}

/* A message of the operation's own, for this session: nothing else goes to the device in its name */
static XSTATUS DirectGate_Worker_Forward(directgate_worker_t *pWorker, const directgate_worker_frame_t *pFrame)
{
    directgate_pkg_t pkg;
    if (!DirectGate_Package_Parse(&pkg, pFrame->pData, pFrame->nLength)) return XSTDERR;

    const directgate_pkg_data_t *pBody = NULL;
    directgate_pkg_type_t eType = pkg.pPackage != NULL ? pkg.header.eType : DIRECTGATE_PKG_NONE;
    if (eType == DIRECTGATE_PKG_EXEC) pBody = &((const directgate_pkg_exec_t*)pkg.pPackage)->data;
    else if (eType == DIRECTGATE_PKG_FILE) pBody = &((const directgate_pkg_file_t*)pkg.pPackage)->data;
    else if (eType == DIRECTGATE_PKG_MANAGER) pBody = &((const directgate_pkg_manager_t*)pkg.pPackage)->data;

    /* A transfer's messages carry its id and no session */
    uint32_t nSessionId = pkg.header.nSessionId;
    xbool_t bOwn = (pBody != NULL && (!nSessionId || nSessionId == pWorker->nSessionId)) ? XTRUE : XFALSE;
    XSTATUS nStatus = XSTDERR;

    if (bOwn)
    {
        pWorker->bLinkSent = XTRUE;
        XJSON_SetStrict(pkg.jsonHeader.pRootObj, XTRUE);
        nStatus = pWorker->route.sendFn(pkg.jsonHeader.pRootObj, pBody->pPayload, pBody->nPayloadLength, pWorker->route.pCtx);
        if (nStatus < 0) DirectGate_Worker_End(pWorker, NULL);
    }

    DirectGate_Package_Clear(&pkg);
    return bOwn && nStatus >= 0 ? XSTDOK : XSTDERR;
}

/* Everything a peer has sent, as far as the route to the device has room for it */
static int DirectGate_Worker_Read(directgate_worker_t *pWorker, xapi_session_t *pSession)
{
    xbyte_buffer_t *pBuffer = &pSession->rxBuffer;
    directgate_worker_frame_t frame;
    size_t nOffset = 0;
    int nStatus = XAPI_CONTINUE;

    while (nStatus == XAPI_CONTINUE && !pWorker->bLinkPaused)
    {
        xbool_t bLink = pSession == pWorker->pLink ? XTRUE : XFALSE;
        XSTATUS nNext = DirectGate_Worker_NextFrame(&frame, pBuffer->pData + nOffset, pBuffer->nUsed - nOffset,
            bLink ? DIRECTGATE_WORKER_FRAME_MAX : DIRECTGATE_WORKER_HELLO_MAX);

        if (nNext == XSTDNON) break;
        if (nNext == XSTDOK) nOffset += frame.nTotal;

        if (nNext != XSTDOK) nStatus = XAPI_DISCONNECT;
        else if (bLink && frame.eKind == DIRECTGATE_WORKER_DONE)
        {
            DirectGate_Worker_LetOut(pWorker, (frame.nLength == 1 && frame.pData[0] == '1') ? XTRUE : XFALSE);
            return XAPI_DISCONNECT;
        }
        else if (bLink && frame.eKind == DIRECTGATE_WORKER_PACKAGE)
        {
            if (DirectGate_Worker_Forward(pWorker, &frame) != XSTDOK) nStatus = XAPI_DISCONNECT;
            else if (pWorker->route.queuedFn(pWorker->route.pCtx) >= DIRECTGATE_REMOTE_TX_WINDOW)
            {
                pWorker->bLinkPaused = XTRUE;
                if (XAPI_DisableEvent(pSession, XPOLLIN) < 0) nStatus = XAPI_DISCONNECT;
            }
        }
        else if (!bLink && frame.eKind == DIRECTGATE_WORKER_HELLO && pSession != pWorker->pWaiting)
        {
            /* One hello, and nothing after it until it is answered */
            nStatus = nOffset == pBuffer->nUsed ? DirectGate_Worker_Hello(pWorker, pSession, &frame) : XAPI_DISCONNECT;
            break;
        }
        else nStatus = XAPI_DISCONNECT;
    }

    if (nStatus == XAPI_CONTINUE && nOffset) XByteBuffer_Advance(pBuffer, nOffset);
    return nStatus;
}

static int DirectGate_Worker_Accept(directgate_worker_t *pWorker, xapi_session_t *pListener)
{
    int nFd = accept(pListener->sock.nFD, NULL, NULL);
    if (nFd < 0)
    {
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR || errno == ECONNABORTED) return XAPI_CONTINUE;
        pWorker->nAcceptMs = pWorker->clockFn() + DIRECTGATE_WORKER_ACCEPT_MS;
        XAPI_DisableEvent(pListener, XPOLLIN);
        return XAPI_CONTINUE;
    }

    if (pWorker->nPeers >= DIRECTGATE_WORKER_PEERS_MAX || !DirectGate_Worker_IsOwnPeer(nFd) || !DirectGate_Worker_Prepare(nFd))
    {
        close(nFd);
        return XAPI_CONTINUE;
    }

    xapi_endpoint_t endpt;
    XAPI_InitEndpoint(&endpt);
    endpt.eType = XAPI_SOCK;
    endpt.nEvents = XPOLLIN;
    endpt.bUnix = XTRUE;
    endpt.pSessionData = pWorker;
    endpt.nFD = nFd;

    XAPI_AddPeer(pListener->pApi, &endpt);
    return XAPI_CONTINUE;
}

static int DirectGate_Worker_Registered(directgate_worker_t *pWorker, xapi_session_t *pSession)
{
    if (pSession->eRole == XAPI_CUSTOM)
    {
        pWorker->pListener = pSession;
        return XAPI_CONTINUE;
    }

    pWorker->nPeers++;
    pSession->bKeepRxBuffer = XTRUE;
    return XAPI_AddTimer(pSession, DIRECTGATE_WORKER_HELLO_MS) < 0 ? XAPI_DISCONNECT : XAPI_CONTINUE;
}

static int DirectGate_Worker_Closed(directgate_worker_t *pWorker, xapi_session_t *pSession)
{
    if (pSession->eRole == XAPI_CUSTOM)
    {
        pWorker->pListener = NULL;
        return XAPI_CONTINUE;
    }

    if (pWorker->nPeers) pWorker->nPeers--;
    if (pSession == pWorker->pWaiting) pWorker->pWaiting = NULL;

    /* Gone without a word: killed, or cut short */
    if (pSession == pWorker->pLink) DirectGate_Worker_LetOut(pWorker, XFALSE);
    return XAPI_CONTINUE;
}

int DirectGate_Worker_OnEvent(directgate_worker_t *pWorker, const xapi_ctx_t *pCtx, xapi_session_t *pSession)
{
    XCHECK_NL((pWorker != NULL && pCtx != NULL && pSession != NULL), XAPI_DISCONNECT);

    switch (pCtx->eCbType)
    {
        case XAPI_CB_REGISTERED:
            return DirectGate_Worker_Registered(pWorker, pSession);
        case XAPI_CB_READ:
            if (pSession->eRole == XAPI_CUSTOM) return DirectGate_Worker_Accept(pWorker, pSession);
            return DirectGate_Worker_Read(pWorker, pSession);
        case XAPI_CB_COMPLETE:
            if (pSession != pWorker->pLink) return XAPI_DISCONNECT;
            DirectGate_Worker_PauseRoute(pWorker, XFALSE);
            break;
        case XAPI_CB_TIMEOUT:
            return XAPI_DISCONNECT;
        case XAPI_CB_CLOSED:
            return DirectGate_Worker_Closed(pWorker, pSession);
        default:
            break;
    }

    return XAPI_CONTINUE;
}

void DirectGate_Worker_OnPackage(directgate_worker_t *pWorker, directgate_pkg_type_t eType, const uint8_t *pData, size_t nLength)
{
    XCHECK_VOID_NL((pWorker != NULL && pWorker->pLink != NULL && pData != NULL && nLength > 0));

    /* A shell's output and the like have no place in an operation */
    if (eType != DIRECTGATE_PKG_EXEC &&
        eType != DIRECTGATE_PKG_MANAGER &&
        eType != DIRECTGATE_PKG_FILE &&
        eType != DIRECTGATE_PKG_ERROR &&
        eType != DIRECTGATE_PKG_STATUS) return;

    xapi_session_t *pLink = pWorker->pLink;
    if (DirectGate_Worker_AddFrame(&pLink->txBuffer, DIRECTGATE_WORKER_PACKAGE, pData, nLength) != XSTDOK ||
        XAPI_EnableEvent(pLink, XPOLLOUT) < 0)
    {
        /* A message short, the operation would wait for ever or - worse - not know it */
        XAPI_Disconnect(pLink);
        return;
    }

    if (pLink->txBuffer.nUsed >= DIRECTGATE_REMOTE_TX_WINDOW)
        DirectGate_Worker_PauseRoute(pWorker, XTRUE);
}

/* The route has room again: what the operation sent meanwhile goes on */
static void DirectGate_Worker_Resume(directgate_worker_t *pWorker)
{
    xapi_session_t *pLink = pWorker->pLink;
    if (pLink == NULL || !pWorker->bLinkPaused) return;
    if (pWorker->route.queuedFn(pWorker->route.pCtx) >= DIRECTGATE_REMOTE_TX_WINDOW) return;

    pWorker->bLinkPaused = XFALSE;
    if (XAPI_EnableEvent(pLink, XPOLLIN) < 0 || XAPI_ProcessBuffered(pLink) == XAPI_DISCONNECT) XAPI_Disconnect(pLink);
}

/* One that waits for the device to answer is let in once it has, and told there is no connection when it does not */
static void DirectGate_Worker_Admit(directgate_worker_t *pWorker)
{
    xapi_session_t *pWaiting = pWorker->pWaiting;
    if (pWaiting == NULL) return;

    int nStatus = XAPI_CONTINUE;
    if (!pWorker->bOver && pWorker->nHeardMs >= pWorker->nPingMs) nStatus = DirectGate_Worker_LetIn(pWorker, pWaiting);
    else if (pWorker->bOver || pWorker->clockFn() - pWorker->nPingMs >= DIRECTGATE_WORKER_PONG_MS)
    {
        pWorker->pWaiting = NULL;
        DirectGate_Worker_End(pWorker, NULL);
        nStatus = DirectGate_Worker_Reply(NULL, pWaiting, "gone", 0, XFALSE);
    }

    if (nStatus != XAPI_CONTINUE) XAPI_Disconnect(pWaiting);
}

xbool_t DirectGate_Worker_Service(directgate_worker_t *pWorker)
{
    XCHECK_NL((pWorker != NULL), XFALSE);
    DirectGate_Worker_Admit(pWorker);
    DirectGate_Worker_Resume(pWorker);

    uint64_t nNowMs = pWorker->clockFn();
    if (pWorker->bOpen && !pWorker->bOver && pWorker->pLink == NULL && pWorker->pWaiting == NULL &&
        (pWorker->bRetiring || nNowMs - pWorker->nIdleMs >= pWorker->nIdleLimitMs ||
         nNowMs - pWorker->nStartMs >= pWorker->nLifetimeMs)) DirectGate_Worker_End(pWorker, NULL);

    if (!pWorker->bOver)
    {
        if (pWorker->pListener == NULL || !pWorker->nAcceptMs || nNowMs < pWorker->nAcceptMs) return XTRUE;
        pWorker->nAcceptMs = 0;
        XAPI_EnableEvent(pWorker->pListener, XPOLLIN);
        return XTRUE;
    }

    /* What the device said last goes to the operation attached however slowly it reads -
       it leaves with its process - and the last answers to anyone else are given a moment */
    if (pWorker->pLink != NULL && pWorker->pLink->txBuffer.nUsed) return XTRUE;
    if (pWorker->pLink != NULL) XAPI_Disconnect(pWorker->pLink);

    return (pWorker->nPeers && nNowMs - pWorker->nOverMs < DIRECTGATE_WORKER_LINGER_MS) ? XTRUE : XFALSE;
}

int DirectGate_Worker_GetWaitMs(const directgate_worker_t *pWorker)
{
    /* A data channel draining says nothing, so a route that was full is looked at again and again;
       a peer waits for an answer that has a time limit; otherwise only the limits are left to notice */
    XCHECK_NL((pWorker != NULL), 100);
    if (pWorker->bLinkPaused) return 5;
    return (!pWorker->bOpen || pWorker->bOver || pWorker->nPeers) ? 100 : 1000;
}

void DirectGate_Worker_Seal(void)
{
    struct rlimit none = { .rlim_cur = 0, .rlim_max = 0 };
    if (setrlimit(RLIMIT_CORE, &none) != 0) xlogd("Cannot turn core files off: %s", strerror(errno));
#ifdef __linux__
    if (prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0) xlogd("Cannot keep others from tracing: %s", strerror(errno));
#endif
}

void DirectGate_Worker_Report(directgate_worker_verdict_t eVerdict, const char *pReason)
{
    /* Made safe for a terminal, a reason is also one line */
    char sReason[XSTR_MIN] = "";
    if (xstrused(pReason)) DirectGate_CopyDisplaySafe(sReason, sizeof(sReason), pReason);

    char sLine[XSTR_MIN + XSTR_MICRO];
    int nLength = snprintf(sLine, sizeof(sLine), "%s%s%s\n", g_workerVerdicts[eVerdict], xstrused(sReason) ? " " : "", sReason);
    fflush(NULL);

    if (write(STDOUT_FILENO, sLine, (size_t)nLength) != nLength) xlogw("Nobody is waiting for this worker");
    if (eVerdict != DIRECTGATE_WORKER_READY) return;

    int nNull = open("/dev/null", O_RDWR);
    for (int nFd = STDIN_FILENO; nNull >= 0 && nFd <= STDERR_FILENO; nFd++) dup2(nNull, nFd);
    if (nNull > STDERR_FILENO) close(nNull);

    if (chdir("/") != 0) xlogd("Cannot leave the working directory: %s", strerror(errno));
}

xbool_t DirectGate_Worker_IsOrphan(void)
{
    /* Its setup is read: the only thing left to come on stdin is its end */
    struct pollfd pfd = { .fd = STDIN_FILENO, .events = POLLIN, .revents = 0 };
    return poll(&pfd, 1, 0) > 0 ? XTRUE : XFALSE;
}

#else /* _WIN32 */

/* Windows is still to come: there are no workers, and every operation connects on its own */
XSTATUS DirectGate_Worker_GetBase(char *pBase, size_t nSize, const directgate_worker_id_t *pId)
{
    (void)pId;
    if (pBase != NULL && nSize) pBase[0] = XSTR_NUL;
    return XSTDERR;
}

XSTATUS DirectGate_Worker_GetPath(char *pPath, size_t nSize, const char *pBase, uint32_t nSlot)
{
    (void)pBase;
    (void)nSlot;
    if (pPath != NULL && nSize) pPath[0] = XSTR_NUL;
    return XSTDERR;
}

directgate_worker_attach_t DirectGate_Worker_Attach(const char *pBase, const directgate_worker_name_t *pName,
                                                    directgate_worker_silent_t *pSilent, XSOCKET *pFd, uint32_t *pSessionId)
{
    (void)pBase;
    (void)pName;
    (void)pSilent;
    (void)pFd;
    (void)pSessionId;
    return DIRECTGATE_WORKER_NONE;
}

int DirectGate_Worker_Disconnect(const char *pDevice, xbool_t bQuiet)
{
    (void)pDevice;
    (void)bQuiet;
    return 0;
}

XSTATUS DirectGate_Worker_WriteSetup(int nFd, const directgate_worker_setup_t *pSetup)
{
    (void)nFd;
    (void)pSetup;
    return XSTDERR;
}

XSTATUS DirectGate_Worker_ReadSetup(int nFd, directgate_worker_setup_t *pSetup)
{
    (void)nFd;
    (void)pSetup;
    return XSTDERR;
}

directgate_worker_verdict_t DirectGate_Worker_Start(const char *pSelf, const directgate_worker_setup_t *pSetup,
                                                    directgate_worker_stop_fn stopFn, char *pReason, size_t nReason)
{
    (void)pSelf;
    (void)pSetup;
    (void)stopFn;
    if (pReason != NULL && nReason) pReason[0] = XSTR_NUL;
    return DIRECTGATE_WORKER_FAILED;
}

void DirectGate_Worker_Init(directgate_worker_t *pWorker, const directgate_worker_setup_t *pSetup,
                            const directgate_worker_route_t *pRoute)
{
    (void)pSetup;
    (void)pRoute;
    if (pWorker != NULL) memset(pWorker, 0, sizeof(*pWorker));
}

XSTATUS DirectGate_Worker_MakeRoom(uint32_t nCount, directgate_worker_silent_t *pSilent)
{
    (void)nCount;
    (void)pSilent;
    return XSTDNON;
}

void DirectGate_Worker_PrintOpen(void) { }

XSTATUS DirectGate_Worker_Listen(directgate_worker_t *pWorker) { (void)pWorker; return XSTDERR; }
XSTATUS DirectGate_Worker_Register(directgate_worker_t *pWorker, xapi_t *pApi) { (void)pWorker; (void)pApi; return XSTDERR; }
void DirectGate_Worker_Open(directgate_worker_t *pWorker, uint32_t nSessionId) { (void)pWorker; (void)nSessionId; }
void DirectGate_Worker_End(directgate_worker_t *pWorker, const char *pReason) { (void)pWorker; (void)pReason; }
int DirectGate_Worker_GetWaitMs(const directgate_worker_t *pWorker) { (void)pWorker; return 100; }
xbool_t DirectGate_Worker_Service(directgate_worker_t *pWorker) { (void)pWorker; return XFALSE; }
void DirectGate_Worker_OnHeard(directgate_worker_t *pWorker) { (void)pWorker; }
void DirectGate_Worker_Destroy(directgate_worker_t *pWorker) { (void)pWorker; }
void DirectGate_Worker_Retire(directgate_worker_t *pWorker) { (void)pWorker; }
xbool_t DirectGate_Worker_IsOrphan(void) { return XFALSE; }

/* What is left to the other processes of this user: to see that this one runs, to wait for it and to end it. Not to
   read or write its memory, to take over its handles, or to start a thread in it. */
#define DIRECTGATE_WORKER_OTHERS_ACCESS (PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE | SYNCHRONIZE | READ_CONTROL)

void DirectGate_Worker_Seal(void)
{
    /* A crash is not written out: no report of it is made, and one made all the same goes without the heap */
    SetErrorMode(GetErrorMode() | SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
    HRESULT hReports = WerSetFlags(WER_FAULT_REPORTING_FLAG_NOHEAP);
    if (FAILED(hReports)) xlogd("Cannot keep the heap out of crash reports: hresult(0x%lx)", (unsigned long)hReports);

    /* OW is the owner of the process, which is this user: without an entry of its own the owner may always
       rewrite the list. The system keeps its access, and an administrator can take it, as with any process. */
    char sSDDL[XSTR_TINY];
    xstrncpyf(sSDDL, sizeof(sSDDL), "D:P(A;;0x%lx;;;SY)(A;;0x%lx;;;OW)",
        (unsigned long)PROCESS_ALL_ACCESS, (unsigned long)DIRECTGATE_WORKER_OTHERS_ACCESS);

    PSECURITY_DESCRIPTOR pDescriptor = NULL;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorA(sSDDL, SDDL_REVISION_1, &pDescriptor, NULL))
    {
        xlogw("Cannot build the access list of this process: error(%lu)", GetLastError());
        return;
    }

    if (!SetKernelObjectSecurity(GetCurrentProcess(), DACL_SECURITY_INFORMATION, pDescriptor))
        xlogw("Cannot keep others from reading this process: error(%lu)", GetLastError());

    LocalFree(pDescriptor);
}

xbool_t DirectGate_Worker_Owns(const directgate_worker_t *pWorker, const xapi_session_t *pSession)
{
    (void)pWorker;
    (void)pSession;
    return XFALSE;
}

void DirectGate_Worker_Report(directgate_worker_verdict_t eVerdict, const char *pReason)
{
    (void)eVerdict;
    (void)pReason;
}

int DirectGate_Worker_OnEvent(directgate_worker_t *pWorker, const xapi_ctx_t *pCtx, xapi_session_t *pSession)
{
    (void)pWorker;
    (void)pCtx;
    (void)pSession;
    return XAPI_DISCONNECT;
}

void DirectGate_Worker_OnPackage(directgate_worker_t *pWorker, directgate_pkg_type_t eType, const uint8_t *pData, size_t nLength)
{
    (void)pWorker;
    (void)eType;
    (void)pData;
    (void)nLength;
}

#endif /* _WIN32 */
