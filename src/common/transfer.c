/*!
 * @file directgate-agent/src/common/filetransfer.c
 * @brief Chunked file transfer over WebSocket or WebRTC data channel.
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

#include "transfer.h"

#define XSHA256_HEX_LENGTH ((XSHA256_DIGEST_SIZE * 2) + 1)

/* Windows and the 32 bit packages only have this with _FILE_OFFSET_BITS=64, which comes from libxutils' CMakeLists.txt.
   Without it a file past 2 GB can not be listed, opened or sent there, and nothing would say so before a user did. */
_Static_assert(sizeof(((xstat_t*)NULL)->st_size) == sizeof(uint64_t), "a file size needs 64 bits");

static FILE* DirectGate_Transfer_OpenDestination(const char *pPath)
{
    XCHECK((xstrused(pPath)), NULL);

#ifdef _WIN32
    /* O_NOFOLLOW analog: refuse a destination that is a reparse point so
       the transfer cannot be redirected through a planted link. O_EXCL
       below still rejects any pre-existing regular file. */
    DWORD nAttrs = GetFileAttributesA(pPath);
    if (nAttrs != INVALID_FILE_ATTRIBUTES && (nAttrs & FILE_ATTRIBUTE_REPARSE_POINT))
        return NULL;

    /* _O_NOINHERIT = FD_CLOEXEC analog, _O_BINARY keeps payload bytes exact */
    int nFlags = _O_WRONLY | _O_CREAT | _O_EXCL | _O_BINARY | _O_NOINHERIT;

    int nFd = -1;
    if (_sopen_s(&nFd, pPath, nFlags, _SH_DENYWR, _S_IREAD | _S_IWRITE) != 0 || nFd < 0)
        return NULL;

    FILE *pFile = _fdopen(nFd, "wb");
    if (pFile == NULL)
    {
        int nError = errno;
        _close(nFd);
        remove(pPath);
        errno = nError;
        return NULL;
    }

    return pFile;
#else
    int nFlags = O_WRONLY | O_CREAT | O_EXCL;
#ifdef O_CLOEXEC
    nFlags |= O_CLOEXEC;
#endif
#ifdef O_NOFOLLOW
    nFlags |= O_NOFOLLOW;
#endif

    int nFd = open(pPath, nFlags, 0600);
    if (nFd < 0) return NULL;

#ifndef O_CLOEXEC
    int nFdFlags = fcntl(nFd, F_GETFD);
    if (nFdFlags >= 0) (void)fcntl(nFd, F_SETFD, nFdFlags | FD_CLOEXEC);
#endif

    FILE *pFile = fdopen(nFd, "wb");
    if (pFile == NULL)
    {
        int nError = errno;
        close(nFd);
        unlink(pPath);
        errno = nError;
        return NULL;
    }

    return pFile;
#endif
}

static FILE* DirectGate_Transfer_OpenSource(const char *pPath, uint64_t *pSize)
{
    XCHECK((xstrused(pPath)), NULL);

#ifdef _WIN32
    /* O_NOFOLLOW analog: refuse a source that is a reparse point so the
       transfer cannot be redirected through a planted link between this
       open and the reads that follow. */
    DWORD nAttrs = GetFileAttributesA(pPath);
    if (nAttrs != INVALID_FILE_ATTRIBUTES && (nAttrs & FILE_ATTRIBUTE_REPARSE_POINT))
        return NULL;

    /* _O_NOINHERIT = FD_CLOEXEC analog, _O_BINARY keeps payload bytes exact */
    int nFlags = _O_RDONLY | _O_BINARY | _O_NOINHERIT;

    int nFd = -1;
    if (_sopen_s(&nFd, pPath, nFlags, _SH_DENYNO, _S_IREAD) != 0 || nFd < 0)
        return NULL;

    /* Validate the object behind the descriptor we just opened, not the path:
       fstat() on the fd closes the stat()/open() TOCTOU race because the check
       and the subsequent reads operate on the very same inode. */
    struct stat st;
    if (fstat(nFd, &st) != 0 || !S_ISREG(st.st_mode))
    {
        _close(nFd);
        return NULL;
    }

    FILE *pFile = _fdopen(nFd, "rb");
    if (pFile == NULL)
    {
        _close(nFd);
        return NULL;
    }

    if (pSize != NULL) *pSize = (uint64_t)st.st_size;
    return pFile;
#else
    /* A FIFO must not block the event loop before fstat can reject it. */
    int nFlags = O_RDONLY | O_NONBLOCK;
#ifdef O_CLOEXEC
    nFlags |= O_CLOEXEC;
#endif
#ifdef O_NOFOLLOW
    nFlags |= O_NOFOLLOW;
#endif

    int nFd = open(pPath, nFlags);
    if (nFd < 0) return NULL;

#ifndef O_CLOEXEC
    int nFdFlags = fcntl(nFd, F_GETFD);
    if (nFdFlags >= 0) (void)fcntl(nFd, F_SETFD, nFdFlags | FD_CLOEXEC);
#endif

    /* Validate the object behind the descriptor we just opened, not the path:
       fstat() on the fd closes the stat()/open() TOCTOU race because the check
       and the subsequent reads operate on the very same inode. */
    struct stat st;
    if (fstat(nFd, &st) != 0 || !S_ISREG(st.st_mode))
    {
        close(nFd);
        return NULL;
    }

    FILE *pFile = fdopen(nFd, "rb");
    if (pFile == NULL)
    {
        close(nFd);
        return NULL;
    }

    if (pSize != NULL) *pSize = (uint64_t)st.st_size;
    return pFile;
#endif
}

static const char* DirectGate_Transfer_StateToString(directgate_transfer_state_t eState)
{
    switch (eState)
    {
        case XTRANSFER_STATE_IDLE: return "idle";
        case XTRANSFER_STATE_SENDING: return "sending";
        case XTRANSFER_STATE_RECEIVING: return "receiving";
        case XTRANSFER_STATE_DONE: return "done";
        case XTRANSFER_STATE_ERROR: return "error";
        case XTRANSFER_STATE_CANCELLED: return "cancelled";
        default: return "unknown";
    }
}

static const char* DirectGate_Transfer_GetId(const directgate_transfer_t *pFT)
{
    XCHECK_NL((pFT != NULL), "N/A");
    return xstrused(pFT->sId) ? pFT->sId : "N/A";
}

static const char* DirectGate_Transfer_GetName(const directgate_transfer_t *pFT)
{
    XCHECK_NL((pFT != NULL), "N/A");
    return xstrused(pFT->sName) ? pFT->sName : "N/A";
}

static const char* DirectGate_Transfer_GetPath(const directgate_transfer_t *pFT)
{
    XCHECK_NL((pFT != NULL), "N/A");
    return xstrused(pFT->sPath) ? pFT->sPath : "N/A";
}

static void DirectGate_Transfer_SHA256ToHex(const uint8_t *pDigest, char *pHex, size_t nSize)
{
    XCHECK_VOID((pDigest != NULL));
    XCHECK_VOID((pHex != NULL));
    XCHECK_VOID((nSize >= XSHA256_HEX_LENGTH));

    for (size_t i = 0; i < XSHA256_DIGEST_SIZE; i++)
        snprintf(pHex + (i * 2), nSize - (i * 2), "%02x", pDigest[i]);
}

static xbool_t DirectGate_Transfer_IsSHA256Hex(const char *pHex)
{
    XCHECK_NL((xstrused(pHex)), XFALSE);
    XCHECK_NL((strlen(pHex) == (XSHA256_DIGEST_SIZE * 2)), XFALSE);

    for (size_t i = 0; i < (XSHA256_DIGEST_SIZE * 2); i++)
    {
        if (!isxdigit((unsigned char)pHex[i])) return XFALSE;
    }

    return XTRUE;
}

static void DirectGate_Transfer_GenerateId(char *pId, size_t nSize)
{
    XCHECK_VOID((pId != NULL));
    XCHECK_VOID((nSize > 0));

    static unsigned int nCounter = 0;
    unsigned int nNow  = (unsigned int)time(NULL);
    unsigned int nRand = (unsigned int)rand();

    snprintf(pId, nSize, "%08x%04x%04x",
        nNow, nRand & 0xffff, (++nCounter) & 0xffff);
}

static int DirectGate_Transfer_SendMsg(xjson_obj_t *pHeader, const uint8_t *pPayload,
                                       size_t nLen, directgate_file_send_fn sendFn, void *pCtx)
{
    XCHECK((pHeader != NULL), XSTDERR);
    XCHECK((sendFn != NULL), XSTDERR);
    return sendFn(pHeader, pPayload, nLen, pCtx);
}

static void DirectGate_Transfer_HashFree(directgate_transfer_t *pFT)
{
    EVP_MD_CTX_free(pFT->pSha256Md);
    pFT->pSha256Md = NULL;
}

static void DirectGate_Transfer_HashInit(directgate_transfer_t *pFT)
{
    DirectGate_Transfer_HashFree(pFT);
    XSHA256_Init(&pFT->sha256Ctx);

    EVP_MD_CTX *pCtx = EVP_MD_CTX_new();
    if (pCtx != NULL && EVP_DigestInit_ex(pCtx, EVP_sha256(), NULL) == 1)
    {
        pFT->pSha256Md = pCtx;
        return;
    }

    EVP_MD_CTX_free(pCtx);
}

static xbool_t DirectGate_Transfer_HashUpdate(directgate_transfer_t *pFT, const uint8_t *pData, size_t nLength)
{
    if (pFT->pSha256Md != NULL) return EVP_DigestUpdate(pFT->pSha256Md, pData, nLength) == 1 ? XTRUE : XFALSE;

    XSHA256_Update(&pFT->sha256Ctx, pData, nLength);
    return XTRUE;
}

/* Writes the digest into pFT->sha256 and lets go of OpenSSL's context, whose job ends here either way */
static xbool_t DirectGate_Transfer_HashFinal(directgate_transfer_t *pFT)
{
    if (pFT->pSha256Md == NULL)
    {
        XSHA256_Final(&pFT->sha256Ctx, pFT->sha256);
        return XTRUE;
    }

    unsigned int nLength = 0;
    xbool_t bOk = (EVP_DigestFinal_ex(pFT->pSha256Md, pFT->sha256, &nLength) == 1 &&
        nLength == XSHA256_DIGEST_SIZE) ? XTRUE : XFALSE;

    DirectGate_Transfer_HashFree(pFT);
    return bOk;
}

void DirectGate_Transfer_Init(directgate_transfer_t *pFT)
{
    XCHECK_VOID_NL((pFT != NULL));
    memset(pFT, 0, sizeof(*pFT));
    pFT->eState = XTRANSFER_STATE_IDLE;
    pFT->nChunkSize = XFILE_CHUNK_SIZE;
}

void DirectGate_Transfer_Destroy(directgate_transfer_t *pFT)
{
    XCHECK_VOID_NL((pFT != NULL));
    char sPath[XFILE_PATH_SIZE];
    xstrncpy(sPath, sizeof(sPath), pFT->sPath);

    if (pFT->pFile != NULL)
    {
        fclose(pFT->pFile);
        pFT->pFile = NULL;
    }

    if (pFT->bRemoveOnDestroy && xstrused(sPath))
    {
        if (remove(sPath) != 0 && errno != ENOENT)
        {
            xlogw("Failed to remove partial inbound transfer file during destroy: id(%s), path(%s), errno(%d)",
                DirectGate_Transfer_GetId(pFT), sPath, errno);
        }
    }

    DirectGate_Transfer_HashFree(pFT);
    memset(pFT, 0, sizeof(*pFT));
    pFT->eState = XTRANSFER_STATE_IDLE;
    pFT->nChunkSize = XFILE_CHUNK_SIZE;
}

xbool_t DirectGate_Transfer_IsActive(const directgate_transfer_t *pFT)
{
    XCHECK_NL((pFT != NULL), XFALSE);
    return pFT->eState == XTRANSFER_STATE_SENDING ||
           pFT->eState == XTRANSFER_STATE_RECEIVING;
}

xbool_t DirectGate_Transfer_IsDone(const directgate_transfer_t *pFT)
{
    XCHECK_NL((pFT != NULL), XFALSE);
    return pFT->eState == XTRANSFER_STATE_DONE ||
           pFT->eState == XTRANSFER_STATE_ERROR ||
           pFT->eState == XTRANSFER_STATE_CANCELLED;
}

XSTATUS DirectGate_Transfer_Send(directgate_transfer_t *pFT, const char *pPath,
                                 directgate_file_send_fn sendFn, void *pCtx)
{
    XCHECK((pFT != NULL), XSTDERR);
    XCHECK((pPath != NULL), XSTDERR);
    XCHECK((sendFn != NULL), XSTDERR);

    if (DirectGate_Transfer_IsActive(pFT)) return XSTDERR;
    if (!xstrused(pPath) || strlen(pPath) >= sizeof(pFT->sPath)) return XSTDERR;

    DirectGate_Transfer_Destroy(pFT);

    /* Open the source and validate it via fstat() on the resulting descriptor.
       Opening first, then checking the fd (rather than stat()'ing the path and
       re-opening it by name) closes the TOCTOU race where the path could be
       swapped for a symlink, FIFO or another file between the check and the use.
       fstat() also yields the size of exactly the object we will read. */
    uint64_t nSize = 0;
    pFT->pFile = DirectGate_Transfer_OpenSource(pPath, &nSize);
    if (pFT->pFile == NULL)
    {
        xloge("Failed to open transfer source as a regular file: id(%s), path(%s), errno(%d)",
            DirectGate_Transfer_GetId(pFT), pPath, errno);

        pFT->eState = XTRANSFER_STATE_ERROR;
        return XSTDERR;
    }

    /* Extract just the filename from the path */
    const char *pName = strrchr(pPath, '/');
    pName = pName ? pName + 1 : pPath;

    pFT->nSize = nSize;
    pFT->nChunkSize = XFILE_CHUNK_SIZE;

    uint64_t nChunks = nSize / pFT->nChunkSize + (nSize % pFT->nChunkSize != 0);
    if (nChunks > UINT32_MAX)
    {
        fclose(pFT->pFile);
        pFT->pFile = NULL;
        pFT->eState = XTRANSFER_STATE_ERROR;
        return XSTDERR;
    }

    pFT->nTotalChunks = (uint32_t)nChunks;
    pFT->nCurrentChunk = 0;
    pFT->nBytesXferred = 0;
    pFT->eState = XTRANSFER_STATE_SENDING;

    DirectGate_Transfer_HashInit(pFT);
    DirectGate_Transfer_GenerateId(pFT->sId, sizeof(pFT->sId));
    xstrncpy(pFT->sName, sizeof(pFT->sName), pName);
    xstrncpy(pFT->sPath, sizeof(pFT->sPath), pPath);

    xlogi("Starting outbound file transfer: id(%s), name(%s), path(%s), chunks(%u), bytes(%" PRIu64 ")",
        DirectGate_Transfer_GetId(pFT), DirectGate_Transfer_GetName(pFT), DirectGate_Transfer_GetPath(pFT),
        pFT->nTotalChunks, pFT->nSize);

    /* Send start message */
    xjson_obj_t *pHeader = DirectGate_Proto_BuildFileStart(pFT->sId, pFT->sName,
        pFT->nSize, pFT->nTotalChunks, (uint32_t)pFT->nChunkSize);

    if (pHeader == NULL)
    {
        xloge("Failed to build transfer start header: id(%s), path(%s)",
            DirectGate_Transfer_GetId(pFT), DirectGate_Transfer_GetPath(pFT));

        pFT->eState = XTRANSFER_STATE_ERROR;
        return XSTDERR;
    }

    int nRet = DirectGate_Transfer_SendMsg(pHeader, NULL, 0, sendFn, pCtx);
    XJSON_FreeObject(pHeader);

    if (nRet < 0)
    {
        xloge("Failed to send transfer start message: id(%s), path(%s)",
            DirectGate_Transfer_GetId(pFT), DirectGate_Transfer_GetPath(pFT));

        pFT->eState = XTRANSFER_STATE_ERROR;
        return XSTDERR;
    }

    return XSTDOK;
}

XSTATUS DirectGate_Transfer_SendNext(directgate_transfer_t *pFT, directgate_file_send_fn sendFn, void *pCtx)
{
    XCHECK((pFT != NULL), XSTDERR);
    XCHECK((sendFn != NULL), XSTDERR);
    XCHECK_NL((pFT->eState == XTRANSFER_STATE_SENDING), XSTDNON);

    if (pFT->pFile == NULL)
    {
        pFT->eState = XTRANSFER_STATE_ERROR;
        return XSTDERR;
    }

    if (pFT->nCurrentChunk >= pFT->nTotalChunks)
    {
        if (pFT->nBytesXferred != pFT->nSize)
        {
            pFT->eState = XTRANSFER_STATE_ERROR;
            return XSTDERR;
        }

        /* All chunks sent - send end message */
        char sSha256Hex[XSHA256_HEX_LENGTH];
        if (!DirectGate_Transfer_HashFinal(pFT))
        {
            xloge("Failed to finish outbound transfer SHA-256: id(%s), path(%s)",
                DirectGate_Transfer_GetId(pFT), DirectGate_Transfer_GetPath(pFT));

            pFT->eState = XTRANSFER_STATE_ERROR;
            return XSTDERR;
        }

        DirectGate_Transfer_SHA256ToHex(pFT->sha256, sSha256Hex, sizeof(sSha256Hex));

        xjson_obj_t *pHeader = DirectGate_Proto_BuildFileEnd(pFT->sId, sSha256Hex);
        if (pHeader == NULL)
        {
            xloge("Failed to build transfer end header: id(%s), path(%s)",
                DirectGate_Transfer_GetId(pFT), DirectGate_Transfer_GetPath(pFT));

            pFT->eState = XTRANSFER_STATE_ERROR;
            return XSTDERR;
        }

        int nRet = DirectGate_Transfer_SendMsg(pHeader, NULL, 0, sendFn, pCtx);
        XJSON_FreeObject(pHeader);

        fclose(pFT->pFile);
        pFT->pFile = NULL;

        if (nRet < 0)
        {
            xloge("Failed to send transfer end message: id(%s), path(%s)",
                DirectGate_Transfer_GetId(pFT), DirectGate_Transfer_GetPath(pFT));

            pFT->eState = XTRANSFER_STATE_ERROR;
            return XSTDERR;
        }

        xlogi("Completed outbound file transfer: id(%s), path(%s), chunks(%u), bytes(%" PRIu64 "), sha256(%.16s...)",
            DirectGate_Transfer_GetId(pFT), DirectGate_Transfer_GetPath(pFT),
            pFT->nCurrentChunk, pFT->nBytesXferred, sSha256Hex);

        pFT->eState = XTRANSFER_STATE_DONE;
        return XSTDOK;
    }

    /* Read next chunk */
    uint8_t sBuf[XFILE_CHUNK_SIZE];
    if (pFT->nBytesXferred >= pFT->nSize || !pFT->nChunkSize || pFT->nChunkSize > sizeof(sBuf))
    {
        pFT->eState = XTRANSFER_STATE_ERROR;
        return XSTDERR;
    }

    uint64_t nRemaining = pFT->nSize - pFT->nBytesXferred;
    size_t nWant = nRemaining < pFT->nChunkSize ? (size_t)nRemaining : pFT->nChunkSize;
    size_t nRead = fread(sBuf, 1, nWant, pFT->pFile);

    if (nRead != nWant)
    {
        if (ferror(pFT->pFile))
        {
            xloge("Failed to read transfer chunk: id(%s), path(%s), chunk(%u/%u), errno(%d)",
                DirectGate_Transfer_GetId(pFT), DirectGate_Transfer_GetPath(pFT),
                pFT->nCurrentChunk, pFT->nTotalChunks, errno);

            pFT->eState = XTRANSFER_STATE_ERROR;
            return XSTDERR;
        }

        xloge("Transfer source shortened during read: id(%s), path(%s)",
            DirectGate_Transfer_GetId(pFT), DirectGate_Transfer_GetPath(pFT));

        pFT->eState = XTRANSFER_STATE_ERROR;
        return XSTDERR;
    }

    if (!DirectGate_Transfer_HashUpdate(pFT, sBuf, nRead))
    {
        xloge("Failed to hash transfer chunk: id(%s), path(%s), chunk(%u/%u)",
            DirectGate_Transfer_GetId(pFT), DirectGate_Transfer_GetPath(pFT), pFT->nCurrentChunk, pFT->nTotalChunks);

        pFT->eState = XTRANSFER_STATE_ERROR;
        return XSTDERR;
    }

    /* Send chunk */
    xjson_obj_t *pHeader = DirectGate_Proto_BuildFileChunk(pFT->sId, pFT->nCurrentChunk);
    if (pHeader == NULL)
    {
        xloge("Failed to build transfer chunk header: id(%s), chunk(%u/%u)",
            DirectGate_Transfer_GetId(pFT), pFT->nCurrentChunk, pFT->nTotalChunks);

        pFT->eState = XTRANSFER_STATE_ERROR;
        return XSTDERR;
    }

    int nRet = DirectGate_Transfer_SendMsg(pHeader, sBuf, nRead, sendFn, pCtx);
    XJSON_FreeObject(pHeader);

    if (nRet < 0)
    {
        xloge("Failed to send transfer chunk: id(%s), path(%s), chunk(%u/%u), bytes(%zu)",
            DirectGate_Transfer_GetId(pFT), DirectGate_Transfer_GetPath(pFT),
            pFT->nCurrentChunk, pFT->nTotalChunks, nRead);

        pFT->eState = XTRANSFER_STATE_ERROR;
        return XSTDERR;
    }

    pFT->nBytesXferred += nRead;
    pFT->nCurrentChunk++;

    xlogt("Sent transfer chunk: id(%s), chunk(%u/%u), bytes(%zu), total(%" PRIu64 "/%" PRIu64 ")",
        DirectGate_Transfer_GetId(pFT), pFT->nCurrentChunk, pFT->nTotalChunks,
        nRead, pFT->nBytesXferred, pFT->nSize);

    return XSTDOK;
}

XSTATUS DirectGate_Transfer_HandleStartPath(directgate_transfer_t *pFT, const directgate_pkg_t *pPkg, const char *pPath)
{
    XCHECK((pFT != NULL), XSTDERR);
    if (DirectGate_Transfer_IsActive(pFT))
    {
        errno = EBUSY;
        return XSTDERR;
    }

    XCHECK((pPkg != NULL), XSTDERR);
    XCHECK((pPkg->pPackage != NULL), XSTDERR);
    XCHECK((xstrused(pPath)), XSTDERR);

    const directgate_pkg_file_t *pFilePkg = (const directgate_pkg_file_t*)pPkg->pPackage;
    const directgate_pkg_transfer_t *pTransfer = &pFilePkg->transfer;

    if (!xstrused(pTransfer->pTransferId) || !xstrused(pTransfer->pFileName))
    {
        xloge("Inbound transfer start is missing transfer id or file name: path(%s)", pPath);
        return XSTDERR;
    }

    if (strlen(pTransfer->pTransferId) >= sizeof(pFT->sId) ||
        strlen(pTransfer->pFileName) >= sizeof(pFT->sName) ||
        strlen(pPath) >= sizeof(pFT->sPath)) return XSTDERR;

    size_t nChunkSize = pTransfer->nChunkSize ? pTransfer->nChunkSize : XFILE_CHUNK_SIZE;
    uint64_t nChunks = pTransfer->nFileSize / nChunkSize + (pTransfer->nFileSize % nChunkSize != 0);
    if (nChunks > UINT32_MAX || nChunks != pTransfer->nChunks) return XSTDERR;

    if (pTransfer->nChunks == 0 && pTransfer->nFileSize > 0)
    {
        xloge("Inbound transfer start has invalid zero-chunk payload: id(%s), path(%s), bytes(%" PRIu64 ")",
            pTransfer->pTransferId, pPath, pTransfer->nFileSize);

        return XSTDERR;
    }

    /* Close any previous transfer */
    DirectGate_Transfer_Destroy(pFT);
    DirectGate_Transfer_Init(pFT);

    xstrncpy(pFT->sId, sizeof(pFT->sId), pTransfer->pTransferId);
    xstrncpy(pFT->sName, sizeof(pFT->sName), pTransfer->pFileName);
    xstrncpy(pFT->sPath, sizeof(pFT->sPath), pPath);

    pFT->nChunkSize = pTransfer->nChunkSize > 0 ? pTransfer->nChunkSize : XFILE_CHUNK_SIZE;
    pFT->nTotalChunks = pTransfer->nChunks;
    pFT->nCurrentChunk = XSTDNON;
    pFT->nBytesXferred = XSTDNON;
    pFT->nSize = pTransfer->nFileSize;

    pFT->pFile = DirectGate_Transfer_OpenDestination(pFT->sPath);
    if (pFT->pFile == NULL)
    {
        xloge("Failed to open transfer destination for writing: id(%s), path(%s), errno(%d)",
            DirectGate_Transfer_GetId(pFT), DirectGate_Transfer_GetPath(pFT), errno);

        pFT->eState = XTRANSFER_STATE_ERROR;
        return XSTDERR;
    }

    DirectGate_Transfer_HashInit(pFT);
    pFT->bRemoveOnDestroy = XTRUE;
    pFT->eState = XTRANSFER_STATE_RECEIVING;

    xlogi("Starting inbound file transfer: id(%s), name(%s), path(%s), chunks(%u), bytes(%" PRIu64 ")",
        DirectGate_Transfer_GetId(pFT), DirectGate_Transfer_GetName(pFT), DirectGate_Transfer_GetPath(pFT),
        pFT->nTotalChunks, pFT->nSize);

    return XSTDOK;
}

XSTATUS DirectGate_Transfer_HandleStart(directgate_transfer_t *pFT, const directgate_pkg_t *pPkg, const char *pDestDir)
{
    XCHECK((pPkg != NULL && pPkg->pPackage != NULL), XSTDERR);

    const directgate_pkg_file_t *pFilePkg = (const directgate_pkg_file_t*)pPkg->pPackage;
    const directgate_pkg_transfer_t *pTransfer = &pFilePkg->transfer;
    XCHECK((xstrused(pTransfer->pFileName)), XSTDERR);
    const char *pDir = xstrused(pDestDir) ? pDestDir : ".";

    /* The name is peer-supplied and gets joined to a directory this side
       chose, so it must not be able to steer the write out of that directory:
       keep the last component only, and refuse the two that still walk.
       Callers that already know the full destination use HandleStartPath. */
    const char *pName = pTransfer->pFileName;
    const char *pSlash = strrchr(pName, '/');
    if (pSlash != NULL) pName = pSlash + 1;

#ifdef _WIN32
    /* Backslash is a separator here, and "C:name" is drive-relative. */
    const char *pBackSlash = strrchr(pName, '\\');
    if (pBackSlash != NULL) pName = pBackSlash + 1;
    if (strchr(pName, ':') != NULL) pName = "";
#endif

    if (!xstrused(pName) || !strcmp(pName, ".") || !strcmp(pName, ".."))
    {
        xloge("Inbound transfer start has an unusable file name: id(%s), name(%s)",
            xstrused(pTransfer->pTransferId) ? pTransfer->pTransferId : "N/A",
            pTransfer->pFileName);

        return XSTDERR;
    }

    char sPath[XFILE_PATH_SIZE];
    int nPathLen = snprintf(sPath, sizeof(sPath), "%s/%s", pDir, pName);
    if (nPathLen < 0 || (size_t)nPathLen >= sizeof(sPath)) return XSTDERR;

    return DirectGate_Transfer_HandleStartPath(pFT, pPkg, sPath);
}

XSTATUS DirectGate_Transfer_HandleChunk(directgate_transfer_t *pFT, const directgate_pkg_t *pPkg)
{
    XCHECK((pFT != NULL), XSTDERR);
    XCHECK((pPkg != NULL), XSTDERR);
    XCHECK((pPkg->pPackage != NULL), XSTDERR);
    const directgate_pkg_file_t *pFilePkg = (const directgate_pkg_file_t*)pPkg->pPackage;

    if (pFT->eState != XTRANSFER_STATE_RECEIVING)
    {
        xlogd("Received transfer chunk while state is not receiving: id(%s), state(%s), chunk(%u/%u)",
            DirectGate_Transfer_GetId(pFT), DirectGate_Transfer_StateToString(pFT->eState),
            pFT->nCurrentChunk, pFT->nTotalChunks);

        return XSTDERR;
    }

    if (!xstrcmp(pFilePkg->transfer.pTransferId, pFT->sId)) return XSTDERR;

    if (pFT->nCurrentChunk >= pFT->nTotalChunks ||
        pFT->nBytesXferred > pFT->nSize ||
        pFilePkg->data.nPayloadLength > pFT->nChunkSize ||
        pFilePkg->data.nPayloadLength > pFT->nSize - pFT->nBytesXferred)
    {
        pFT->eState = XTRANSFER_STATE_ERROR;
        return XSTDERR;
    }

    if (pFilePkg->data.pPayload == NULL || pFilePkg->data.nPayloadLength == 0)
    {
        xloge("Inbound transfer chunk is missing payload: id(%s), chunk(%u/%u)",
            DirectGate_Transfer_GetId(pFT), pFT->nCurrentChunk, pFT->nTotalChunks);

        return XSTDERR;
    }

    if (pFilePkg->transfer.nChunkIndex != pFT->nCurrentChunk)
    {
        xloge("Inbound transfer chunk index mismatch: id(%s), expected(%u), got(%u)",
            DirectGate_Transfer_GetId(pFT), pFT->nCurrentChunk, pFilePkg->transfer.nChunkIndex);

        pFT->eState = XTRANSFER_STATE_ERROR;
        return XSTDERR;
    }

    /* Receiving without an open destination is not reachable today - the state
       is only set once the file is open - but a chunk is peer-driven and the
       write below would dereference the NULL rather than fail. */
    if (pFT->pFile == NULL)
    {
        xloge("Inbound transfer chunk has no open destination: id(%s), path(%s), chunk(%u/%u)",
            DirectGate_Transfer_GetId(pFT), DirectGate_Transfer_GetPath(pFT),
            pFT->nCurrentChunk, pFT->nTotalChunks);

        pFT->eState = XTRANSFER_STATE_ERROR;
        return XSTDERR;
    }

    size_t nWritten = fwrite(pFilePkg->data.pPayload, 1, pFilePkg->data.nPayloadLength, pFT->pFile);
    if (nWritten != pFilePkg->data.nPayloadLength)
    {
        xloge("Failed to write inbound transfer chunk: id(%s), path(%s), chunk(%u/%u), errno(%d)",
            DirectGate_Transfer_GetId(pFT), DirectGate_Transfer_GetPath(pFT),
            pFT->nCurrentChunk, pFT->nTotalChunks, errno);

        pFT->eState = XTRANSFER_STATE_ERROR;
        return XSTDERR;
    }

    /* Older frontends estimate size as firstChunk.length * totalChunks.
       Recognize only that layout: all preceding chunks were full and this
       is the final, nonempty short chunk. Correct the estimate so existing
       browser sessions still work after an agent upgrade. HandleEnd must
       still validate every chunk and the source SHA-256 before committing. */
    if (pFT->nTotalChunks > 1 && pFT->nCurrentChunk == pFT->nTotalChunks - 1 &&
        pFT->nSize == (uint64_t)pFT->nTotalChunks * pFT->nChunkSize &&
        pFT->nBytesXferred == (uint64_t)pFT->nCurrentChunk * pFT->nChunkSize &&
        pFilePkg->data.nPayloadLength < pFT->nChunkSize)
    {
        uint64_t nActualSize = pFT->nBytesXferred + pFilePkg->data.nPayloadLength;
        xlogd("Corrected legacy inbound transfer size estimate: id(%s), announced(%" PRIu64 "), actual(%" PRIu64 ")",
            DirectGate_Transfer_GetId(pFT), pFT->nSize, nActualSize);

        pFT->nSize = nActualSize;
    }

    if (!DirectGate_Transfer_HashUpdate(pFT, pFilePkg->data.pPayload, pFilePkg->data.nPayloadLength))
    {
        xloge("Failed to hash inbound transfer chunk: id(%s), path(%s), chunk(%u/%u)",
            DirectGate_Transfer_GetId(pFT), DirectGate_Transfer_GetPath(pFT), pFT->nCurrentChunk, pFT->nTotalChunks);

        pFT->eState = XTRANSFER_STATE_ERROR;
        errno = EIO;
        return XSTDERR;
    }

    pFT->nBytesXferred += pFilePkg->data.nPayloadLength;
    pFT->nCurrentChunk++;

    xlogt("Received transfer chunk: id(%s), chunk(%u/%u), bytes(%zu), total(%" PRIu64 "/%" PRIu64 ")",
        DirectGate_Transfer_GetId(pFT), pFT->nCurrentChunk, pFT->nTotalChunks,
        pFilePkg->data.nPayloadLength, pFT->nBytesXferred, pFT->nSize);

    return XSTDOK;
}

XSTATUS DirectGate_Transfer_HandleEnd(directgate_transfer_t *pFT, const directgate_pkg_t *pPkg,
                                      directgate_file_send_fn sendFn, void *pCtx)
{
    XCHECK((pFT != NULL), XSTDERR);
    XCHECK((pPkg != NULL), XSTDERR);
    XCHECK((pPkg->pPackage != NULL), XSTDERR);
    const directgate_pkg_file_t *pFilePkg = (const directgate_pkg_file_t*)pPkg->pPackage;

    if (pFT->eState != XTRANSFER_STATE_RECEIVING)
    {
        xlogd("Received transfer end while state is not receiving: id(%s), state(%s)",
            DirectGate_Transfer_GetId(pFT), DirectGate_Transfer_StateToString(pFT->eState));

        errno = EINVAL;
        return XSTDERR;
    }

    if (!xstrcmp(pFilePkg->transfer.pTransferId, pFT->sId))
    {
        errno = EINVAL;
        return XSTDERR;
    }

    if (pFT->pFile == NULL)
    {
        pFT->eState = XTRANSFER_STATE_ERROR;
        errno = EBADF;
        return XSTDERR;
    }

    if (pFT->nCurrentChunk != pFT->nTotalChunks || pFT->nBytesXferred != pFT->nSize)
    {
        xloge("Inbound transfer is incomplete: id(%s), chunks(%u/%u), bytes(%" PRIu64 "/%" PRIu64 ")",
            DirectGate_Transfer_GetId(pFT), pFT->nCurrentChunk, pFT->nTotalChunks, pFT->nBytesXferred, pFT->nSize);

        pFT->eState = XTRANSFER_STATE_ERROR;
        errno = EINVAL;
        return XSTDERR;
    }

    if (pFT->pFile != NULL)
    {
        /* Buffered bytes reach the file here, so a full disk surfaces as a
           close error rather than as a silently short file that then fails
           its hash check with a misleading reason. */
        int nClosed = fclose(pFT->pFile);
        pFT->pFile = NULL;

        if (nClosed != 0)
        {
            int nError = errno ? errno : EIO;
            xloge("Failed to close inbound transfer destination: id(%s), path(%s), errno(%d)",
                DirectGate_Transfer_GetId(pFT), DirectGate_Transfer_GetPath(pFT), nError);

            pFT->eState = XTRANSFER_STATE_ERROR;
            errno = nError;
            return XSTDERR;
        }
    }

    /* Verify SHA-256 */
    char sRecvHex[XSHA256_HEX_LENGTH];
    if (!DirectGate_Transfer_HashFinal(pFT))
    {
        xloge("Failed to finish inbound transfer SHA-256: id(%s), path(%s)",
            DirectGate_Transfer_GetId(pFT), DirectGate_Transfer_GetPath(pFT));

        pFT->eState = XTRANSFER_STATE_ERROR;
        errno = EIO;
        return XSTDERR;
    }

    DirectGate_Transfer_SHA256ToHex(pFT->sha256, sRecvHex, sizeof(sRecvHex));

    if (!DirectGate_Transfer_IsSHA256Hex(pFilePkg->transfer.pSha256))
    {
        xloge("Inbound transfer end is missing valid SHA-256: id(%s), path(%s)",
            DirectGate_Transfer_GetId(pFT), DirectGate_Transfer_GetPath(pFT));

        pFT->eState = XTRANSFER_STATE_ERROR;
        errno = EINVAL;
        return XSTDERR;
    }

    if (!xstrncasecmp(pFilePkg->transfer.pSha256, sRecvHex, XSHA256_DIGEST_SIZE * 2))
    {
        xloge("Inbound transfer SHA-256 mismatch: id(%s), path(%s), expected(%.16s...), got(%.16s...)",
            DirectGate_Transfer_GetId(pFT), DirectGate_Transfer_GetPath(pFT),
            pFilePkg->transfer.pSha256, sRecvHex);

        pFT->eState = XTRANSFER_STATE_ERROR;
        errno = EINVAL;
        return XSTDERR;
    }

    xlogi("Completed inbound file transfer: id(%s), path(%s), chunks(%u), bytes(%" PRIu64 "), sha256(%.16s...)",
        DirectGate_Transfer_GetId(pFT), DirectGate_Transfer_GetPath(pFT),
        pFT->nCurrentChunk, pFT->nBytesXferred, sRecvHex);

    /* Send ack */
    if (sendFn != NULL)
    {
        xjson_obj_t *pHeader = DirectGate_Proto_BuildFileAck(pFT->sId, pFT->nCurrentChunk);
        if (pHeader != NULL)
        {
            DirectGate_Transfer_SendMsg(pHeader, NULL, 0, sendFn, pCtx);
            XJSON_FreeObject(pHeader);
        }
    }

    pFT->eState = XTRANSFER_STATE_DONE;
    pFT->bRemoveOnDestroy = XFALSE;
    return XSTDOK;
}

XSTATUS DirectGate_Transfer_HandleCancel(directgate_transfer_t *pFT)
{
    XCHECK((pFT != NULL), XSTDERR);
    xbool_t bReceiving = pFT->bRemoveOnDestroy;

    xlogi("Transfer cancelled by remote peer: id(%s), path(%s), state(%s), direction(%s)",
        DirectGate_Transfer_GetId(pFT), DirectGate_Transfer_GetPath(pFT),
        DirectGate_Transfer_StateToString(pFT->eState),
        bReceiving ? "inbound" : "outbound");

    if (pFT->pFile != NULL)
    {
        fclose(pFT->pFile);
        pFT->pFile = NULL;

    }

    /* The error state no longer tells us the direction. Retain ownership
       until commit so failed writes and failed finalization also clean up. */
    if (bReceiving && xstrused(pFT->sPath)) remove(pFT->sPath);

    DirectGate_Transfer_HashFree(pFT);
    pFT->bRemoveOnDestroy = XFALSE;
    pFT->eState = XTRANSFER_STATE_CANCELLED;

    return XSTDOK;
}
