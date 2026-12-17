/*
 * Workers, which keep connections open between commands (src/client/worker.c), without a device: one runs in this
 * process, on a real event loop and a real Unix socket, with a stand-in for the route to the device and a clock the
 * test turns by hand. The dg that attaches is the real DirectGate_Worker_Attach on a thread, or a raw socket where the
 * other side misbehaves. tests/client_e2e_smoke.c ("workers") runs the same with real dg processes.
 *
 * What is held to: an operation only ever finds the connection it would have made itself; one operation at a time on
 * each, and no more of them than may be kept; what ends for one device's name is kept for no other;
 * nothing but the operation's own messages goes to the device; whatever may be left of an operation on the device
 * ends the connection; and a connection that only looks alive is never handed out.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE                 /* struct ucred */
#endif
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#ifdef __linux__
#include <sys/prctl.h>
#endif

#include "src/common/common.h"
#include "src/client/worker.h"

#define CHECK(cond, msg) \
    do { \
        if (!(cond)) { \
            fprintf(stderr, "client_worker_smoke: %s (line %d)\n", msg, __LINE__); \
            return 1; \
        } \
    } while (0)

#define WORKER_SID      7U
#define WORKER_IDLE_SEC 60U
#define WORKER_LIFE_SEC 600U
#define WORKER_COUNT    4U

/* Long enough for a loaded machine under valgrind; nothing waits for it to pass */
#define WAIT_MS         30000U

static char g_sHome[64];
static const char *g_pSelf;         /* This test, as it was started */

#ifdef __linux__
/* Set, whoever is at the other end of a socket is another user */
static int g_nStranger = 0;

int __real_getsockopt(int nFd, int nLevel, int nName, void *pValue, socklen_t *pSize);
int __wrap_getsockopt(int nFd, int nLevel, int nName, void *pValue, socklen_t *pSize);

int __wrap_getsockopt(int nFd, int nLevel, int nName, void *pValue, socklen_t *pSize)
{
    int nStatus = __real_getsockopt(nFd, nLevel, nName, pValue, pSize);
    if (nStatus == 0 && g_nStranger && nLevel == SOL_SOCKET && nName == SO_PEERCRED) ((struct ucred*)pValue)->uid++;
    return nStatus;
}
#endif

/* ---- the worker, its route and its clock ---- */

typedef struct {
    xapi_t api;
    char sBase[DIRECTGATE_WORKER_PATH_MAX];
    directgate_worker_t worker;
    xbool_t bRunning;               /* DirectGate_Worker_Service still has something to do */

    char sSent[8192];               /* What went to the device: "<type> <action> <sid> [<payload>];" each */
    size_t nQueued;                 /* What the route says is waiting */
    xbool_t bAlive;
    xbool_t bSendFails;
    xbool_t bPaused;
    int nPauses;
} fixture_t;

static fixture_t g_fx;
static uint64_t g_nNowMs;

/* More workers on the fixture's event loop, with its route: what else is kept on this machine */
static directgate_worker_t g_more[DIRECTGATE_WORKERS_MAX];
static size_t g_nMore;

static uint64_t fake_clock(void)
{
    return g_nNowMs;
}

static int fake_send(xjson_obj_t *pHeader, const uint8_t *pPayload, size_t nLength, void *pCtx)
{
    fixture_t *pFx = (fixture_t*)pCtx;
    if (pFx->bSendFails) return -1;

    const char *pType = XJSON_GetString(XJSON_GetObject(pHeader, "type"));
    const char *pAction = XJSON_GetString(XJSON_GetObject(pHeader, "action"));
    size_t nUsed = strlen(pFx->sSent);

    snprintf(pFx->sSent + nUsed, sizeof(pFx->sSent) - nUsed, "%s %s %u [%.*s];", pType != NULL ? pType : "?",
        pAction != NULL ? pAction : "?", (unsigned)XJSON_GetU32(XJSON_GetObject(pHeader, "sessionId")),
        (int)(nLength < 64 ? nLength : 64), pPayload != NULL ? (const char*)pPayload : "");
    return XAPI_CONTINUE;
}

static size_t fake_queued(void *pCtx) { return ((fixture_t*)pCtx)->nQueued; }
static xbool_t fake_alive(void *pCtx) { return ((fixture_t*)pCtx)->bAlive; }

static void fake_pause(void *pCtx, xbool_t bPause)
{
    fixture_t *pFx = (fixture_t*)pCtx;
    pFx->bPaused = bPause;
    if (bPause) pFx->nPauses++;
}

static int fixture_callback(xapi_ctx_t *pCtx, xapi_session_t *pSession)
{
    if (DirectGate_Worker_Owns(&g_fx.worker, pSession)) return DirectGate_Worker_OnEvent(&g_fx.worker, pCtx, pSession);

    for (size_t i = 0; i < g_nMore; i++)
        if (DirectGate_Worker_Owns(&g_more[i], pSession)) return DirectGate_Worker_OnEvent(&g_more[i], pCtx, pSession);

    return XAPI_CONTINUE;
}

static const directgate_worker_route_t g_route = { fake_send, fake_queued, fake_alive, fake_pause, &g_fx };

static void fill_setup(directgate_worker_setup_t *pSetup, const char *pBase)
{
    DirectGate_Worker_InitSetup(pSetup);
    xstrncpy(pSetup->sBase, sizeof(pSetup->sBase), pBase);
    xstrncpy(pSetup->name.sName, sizeof(pSetup->name.sName), "box");
    xstrncpy(pSetup->name.sBase, sizeof(pSetup->name.sBase), pBase);
    xstrncpy(pSetup->sDeviceId, sizeof(pSetup->sDeviceId), "dev-0001");
    xstrncpy(pSetup->sDeviceName, sizeof(pSetup->sDeviceName), "Test Device");
    pSetup->workers.nCount = WORKER_COUNT;
    pSetup->workers.nIdleSec = WORKER_IDLE_SEC;
    pSetup->workers.nMaxSec = WORKER_LIFE_SEC;
}

static XSTATUS make_base(char *pBase, size_t nSize, const char *pDevice)
{
    const directgate_worker_id_t id = { "https://api.test", "wss://relay.test", "user:u-1", pDevice, NULL, XTRUE };
    return DirectGate_Worker_GetBase(pBase, nSize, &id);
}

/* The same, and the socket in its first slot: the only one a connection that is alone there has */
static int make_names(char *pBase, char *pPath, const char *pDevice)
{
    return make_base(pBase, DIRECTGATE_WORKER_PATH_MAX, pDevice) == XSTDOK &&
        DirectGate_Worker_GetPath(pPath, DIRECTGATE_WORKER_PATH_MAX, pBase, 0) == XSTDOK;
}

/* A worker that listens; open too, unless told otherwise */
static int fixture_start(xbool_t bOpen)
{
    directgate_worker_setup_t setup;
    memset(&g_fx, 0, sizeof(g_fx));
    CHECK(make_base(g_fx.sBase, sizeof(g_fx.sBase), "box") == XSTDOK, "a name for the fixture");
    fill_setup(&setup, g_fx.sBase);

    g_fx.bAlive = XTRUE;
    g_fx.bRunning = XTRUE;
    g_nNowMs = 1000000;

    XAPI_Init(&g_fx.api, fixture_callback, &g_fx);
    DirectGate_Worker_Init(&g_fx.worker, &setup, &g_route);
    g_fx.worker.clockFn = fake_clock;

    CHECK(DirectGate_Worker_Listen(&g_fx.worker) == XSTDOK, "the worker takes its name");
    CHECK(DirectGate_Worker_Register(&g_fx.worker, &g_fx.api) == XSTDOK, "and its socket is served");
    if (bOpen) DirectGate_Worker_Open(&g_fx.worker, WORKER_SID);
    return 0;
}

/* One more, for a device named here, idle from now on */
static directgate_worker_t* fixture_add(const char *pDevice)
{
    directgate_worker_setup_t setup;
    char sBase[DIRECTGATE_WORKER_PATH_MAX];
    if (make_base(sBase, sizeof(sBase), pDevice) != XSTDOK) return NULL;

    fill_setup(&setup, sBase);
    if (strcmp(pDevice, "box") != 0)
    {
        xstrncpy(setup.name.sName, sizeof(setup.name.sName), pDevice);
        xstrncpyf(setup.sDeviceId, sizeof(setup.sDeviceId), "dev-%s", pDevice);
        xstrncpy(setup.sDeviceName, sizeof(setup.sDeviceName), pDevice);
    }

    directgate_worker_t *pWorker = &g_more[g_nMore];
    DirectGate_Worker_Init(pWorker, &setup, &g_route);
    pWorker->clockFn = fake_clock;
    if (DirectGate_Worker_Listen(pWorker) != XSTDOK) return NULL;

    g_nMore++;
    if (DirectGate_Worker_Register(pWorker, &g_fx.api) != XSTDOK) return NULL;
    DirectGate_Worker_Open(pWorker, WORKER_SID);
    return pWorker;
}

static void fixture_stop(void)
{
    DirectGate_Worker_Retire(&g_fx.worker);
    for (size_t i = 0; i < g_nMore; i++) DirectGate_Worker_Retire(&g_more[i]);
    XAPI_Destroy(&g_fx.api);
    DirectGate_Worker_Destroy(&g_fx.worker);
    for (size_t i = 0; i < g_nMore; i++) DirectGate_Worker_Destroy(&g_more[i]);
    g_nMore = 0;
}

/* One pass of the worker's event loop, as client.c makes it. With no worker there is no loop to wait in, so it sleeps:
   valgrind runs one thread at a time, and whoever spins here hardly ever lets the one it waits for have its turn. */
static void serve(void)
{
    if (g_fx.api.bHaveEvents) XAPI_Service(&g_fx.api, 5);
    else xusleep(5000);

    if (g_fx.worker.bOpen || g_fx.worker.bOver) g_fx.bRunning = DirectGate_Worker_Service(&g_fx.worker);
    for (size_t i = 0; i < g_nMore; i++) DirectGate_Worker_Service(&g_more[i]);
}

/* Passes until cond holds, or far too much time has gone */
#define SERVE_UNTIL(cond) \
    do { \
        uint64_t nDeadlineMs = XTime_GetMonoMs() + WAIT_MS; \
        while (!(cond) && XTime_GetMonoMs() < nDeadlineMs) serve(); \
    } while (0)

/* A number of passes, for what must not happen: it would have on the first of them */
static void serve_some(void)
{
    for (int i = 0; i < 20; i++) serve();
}

/* ---- the other side: dg itself, on a thread while this one serves ---- */

typedef struct {
    const char *pBase;
    const directgate_worker_name_t *pName;
    directgate_worker_silent_t *pSilent;
    XSOCKET nFd;
    uint32_t nSessionId;
    directgate_worker_attach_t eAttach;
    const char *pDevice;
    xbool_t bSay;
    int nEnded;
    uint32_t nCount;
    XSTATUS nRoom;
    xatomic_t bDone;
} caller_t;

static void* attach_thread(void *pArg)
{
    caller_t *pCaller = (caller_t*)pArg;
    pCaller->eAttach = DirectGate_Worker_Attach(pCaller->pBase, pCaller->pName, pCaller->pSilent,
        &pCaller->nFd, &pCaller->nSessionId);
    XSYNC_ATOMIC_SET(&pCaller->bDone, 1);
    return NULL;
}

static void* disconnect_thread(void *pArg)
{
    caller_t *pCaller = (caller_t*)pArg;
    pCaller->nEnded = DirectGate_Worker_Disconnect(pCaller->pDevice, pCaller->bSay ? XFALSE : XTRUE);
    if (pCaller->bSay && !pCaller->nEnded) DirectGate_Worker_PrintOpen();
    XSYNC_ATOMIC_SET(&pCaller->bDone, 1);
    return NULL;
}

static void* room_thread(void *pArg)
{
    caller_t *pCaller = (caller_t*)pArg;
    pCaller->nRoom = DirectGate_Worker_MakeRoom(pCaller->nCount, pCaller->pSilent);
    XSYNC_ATOMIC_SET(&pCaller->bDone, 1);
    return NULL;
}

/* Attaches as dg does. The connection, or -1 with *pAttach saying what came instead. */
static XSOCKET attach_past(const char *pBase, const directgate_worker_name_t *pName, directgate_worker_silent_t *pSilent,
                           directgate_worker_attach_t *pAttach)
{
    caller_t caller = { .pBase = pBase, .pName = pName, .pSilent = pSilent, .nFd = XSOCK_INVALID };
    xthread_t thread;
    if (XThread_Create(&thread, attach_thread, &caller, XFALSE) != XSTDOK) return XSOCK_INVALID;

    while (!XSYNC_ATOMIC_GET(&caller.bDone)) serve();
    XThread_Join(&thread);

    *pAttach = caller.eAttach;
    return caller.eAttach == DIRECTGATE_WORKER_ATTACHED && caller.nSessionId == WORKER_SID ? caller.nFd : XSOCK_INVALID;
}

static XSOCKET attach_to(const char *pBase, const directgate_worker_name_t *pName, directgate_worker_attach_t *pAttach)
{
    return attach_past(pBase, pName, NULL, pAttach);
}

static XSOCKET attach(directgate_worker_attach_t *pAttach)
{
    return attach_to(g_fx.sBase, NULL, pAttach);
}

static int disconnect_device(const char *pDevice)
{
    caller_t caller = { .pDevice = pDevice };
    xthread_t thread;
    if (XThread_Create(&thread, disconnect_thread, &caller, XFALSE) != XSTDOK) return -1;

    while (!XSYNC_ATOMIC_GET(&caller.bDone)) serve();
    XThread_Join(&thread);
    return caller.nEnded;
}

/* As dg disconnect runs it, with what it says: "" when that cannot be told */
static const char* disconnect_says(const char *pDevice)
{
    static char sSaid[1024];
    char sFile[XPATH_MAX];
    sSaid[0] = '\0';
    snprintf(sFile, sizeof(sFile), "%s/said", g_sHome);

    int nFile = open(sFile, O_CREAT | O_TRUNC | O_RDWR | O_CLOEXEC, 0600);
    fflush(stdout);
    int nOwn = dup(STDOUT_FILENO);
    if (nFile < 0 || nOwn < 0 || dup2(nFile, STDOUT_FILENO) < 0) return sSaid;

    caller_t caller = { .pDevice = pDevice, .bSay = XTRUE };
    xthread_t thread;
    if (XThread_Create(&thread, disconnect_thread, &caller, XFALSE) == XSTDOK)
    {
        while (!XSYNC_ATOMIC_GET(&caller.bDone)) serve();
        XThread_Join(&thread);
    }

    fflush(stdout);
    dup2(nOwn, STDOUT_FILENO);
    close(nOwn);

    ssize_t nSaid = pread(nFile, sSaid, sizeof(sSaid) - 1, 0);
    sSaid[nSaid > 0 ? nSaid : 0] = '\0';
    close(nFile);
    unlink(sFile);
    return sSaid;
}

static XSTATUS make_room_past(uint32_t nCount, directgate_worker_silent_t *pSilent)
{
    caller_t caller = { .nCount = nCount, .pSilent = pSilent, .nRoom = XSTDERR };
    xthread_t thread;
    if (XThread_Create(&thread, room_thread, &caller, XFALSE) != XSTDOK) return XSTDERR;

    while (!XSYNC_ATOMIC_GET(&caller.bDone)) serve();
    XThread_Join(&thread);
    return caller.nRoom;
}

static XSTATUS make_room(uint32_t nCount)
{
    return make_room_past(nCount, NULL);
}

/* ---- the other side, byte by byte ---- */

static int raw_connect(const char *pPath)
{
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", pPath);

    int nFd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (nFd < 0) return -1;
    if (connect(nFd, (struct sockaddr*)&addr, sizeof(addr)) == 0)
    {
        fcntl(nFd, F_SETFL, fcntl(nFd, F_GETFL, 0) | O_NONBLOCK);
        return nFd;
    }

    close(nFd);
    return -1;
}

static int raw_send(int nFd, const void *pData, size_t nLength)
{
    const uint8_t *pBytes = (const uint8_t*)pData;
    uint64_t nDeadlineMs = XTime_GetMonoMs() + WAIT_MS;

    while (nLength > 0 && XTime_GetMonoMs() < nDeadlineMs)
    {
        ssize_t nSent = write(nFd, pBytes, nLength);
        if (nSent > 0) { pBytes += nSent; nLength -= (size_t)nSent; }
        else if (nSent < 0 && errno != EAGAIN && errno != EINTR) return 0;
        else serve();
    }

    return nLength == 0;
}

static int raw_frame(int nFd, char cKind, const void *pData, size_t nLength)
{
    xbyte_buffer_t frame;
    XByteBuffer_Init(&frame, XSTDNON, XFALSE);
    int nOk = DirectGate_Worker_AddFrame(&frame, (directgate_worker_kind_t)cKind, (const uint8_t*)pData, nLength) == XSTDOK &&
        raw_send(nFd, frame.pData, frame.nUsed);

    XByteBuffer_Clear(&frame);
    return nOk;
}

/* A protocol message in a package frame */
static int raw_package(int nFd, xjson_obj_t *pHeader, const char *pPayload)
{
    xbyte_buffer_t msg;
    XByteBuffer_Init(&msg, XSTDNON, XFALSE);
    size_t nPayload = pPayload != NULL ? strlen(pPayload) : 0;

    int nOk = pHeader != NULL && DirectGate_Proto_Build(&msg, pHeader, (const uint8_t*)pPayload, nPayload, XFALSE) &&
        raw_frame(nFd, DIRECTGATE_WORKER_PACKAGE, msg.pData, msg.nUsed);

    XJSON_FreeObject(pHeader);
    XByteBuffer_Clear(&msg);
    return nOk;
}

/* The next frame the worker sends, as "<kind><body>" with the body at pOut + 1; "" when it hung up instead */
static size_t raw_next(int nFd, char *pOut, size_t nSize)
{
    static uint8_t sBuffer[DIRECTGATE_WORKER_FRAME_HEADER + 65536];
    uint64_t nDeadlineMs = XTime_GetMonoMs() + WAIT_MS;
    directgate_worker_frame_t frame;
    size_t nUsed = 0;
    pOut[0] = '\0';

    while (XTime_GetMonoMs() < nDeadlineMs)
    {
        XSTATUS nStatus = DirectGate_Worker_NextFrame(&frame, sBuffer, nUsed, sizeof(sBuffer) - DIRECTGATE_WORKER_FRAME_HEADER);
        if (nStatus == XSTDERR) return 0;
        if (nStatus == XSTDOK)
        {
            if (frame.nLength + 2 > nSize) return 0;
            pOut[0] = (char)frame.eKind;
            memcpy(pOut + 1, frame.pData, frame.nLength);
            pOut[1 + frame.nLength] = '\0';
            return 1 + frame.nLength;
        }

        /* Byte for byte: what follows the frame stays for the next call */
        size_t nWant = nUsed < DIRECTGATE_WORKER_FRAME_HEADER ? DIRECTGATE_WORKER_FRAME_HEADER - nUsed :
            (((size_t)sBuffer[1] << 24) | ((size_t)sBuffer[2] << 16) | ((size_t)sBuffer[3] << 8) | sBuffer[4]) +
            DIRECTGATE_WORKER_FRAME_HEADER - nUsed;

        if (nWant > sizeof(sBuffer) - nUsed) return 0;
        ssize_t nRead = read(nFd, sBuffer + nUsed, nWant);
        if (nRead > 0) nUsed += (size_t)nRead;
        else if (nRead == 0 || (errno != EAGAIN && errno != EINTR)) return 0;
        else serve();
    }

    return 0;
}

static int raw_is_closed(int nFd)
{
    uint64_t nDeadlineMs = XTime_GetMonoMs() + WAIT_MS;
    char sIgnored[256];

    while (XTime_GetMonoMs() < nDeadlineMs)
    {
        ssize_t nRead = read(nFd, sIgnored, sizeof(sIgnored));
        if (nRead == 0 || (nRead < 0 && errno != EAGAIN && errno != EINTR)) return 1;
        if (nRead < 0) serve();
    }

    return 0;
}

/* Whatever may be at a socket's path in a worker's place */
typedef struct {
    int nFd;
    const void *pReply;
    size_t nReply;
    xbool_t bStays;                 /* For the callers after the first too, until bEnough and one more that wakes it */
    xatomic_t bEnough;
} impostor_t;

/* Answers a caller with given bytes and hangs up. Those that only look whether somebody is there are not callers. */
static void* impostor_thread(void *pArg)
{
    impostor_t *pImpostor = (impostor_t*)pArg;
    char sHello[256];
    ssize_t nHeard = 0;

    while (pImpostor->bStays ? !XSYNC_ATOMIC_GET(&pImpostor->bEnough) : nHeard <= 0)
    {
        struct pollfd pfd = { .fd = pImpostor->nFd, .events = POLLIN };
        if (poll(&pfd, 1, WAIT_MS) <= 0) return NULL;

        int nFd = accept(pImpostor->nFd, NULL, NULL);
        if (nFd < 0) return NULL;

        /* The hello first: answered before it is read, it would be the hangup that arrives */
        pfd.fd = nFd;
        nHeard = poll(&pfd, 1, WAIT_MS) > 0 ? read(nFd, sHello, sizeof(sHello)) : 0;
        if (nHeard > 0 && pImpostor->nReply && write(nFd, pImpostor->pReply, pImpostor->nReply) < 0) nHeard = 1;
        close(nFd);
    }

    return NULL;
}

static const char *g_pAttach = "{\"op\":\"attach\"}";

/* ---- what frames the two sides' messages ---- */

static int test_frames(void)
{
    const uint8_t body[] = { 'x', 0, 'y' };
    xbyte_buffer_t buffer;
    XByteBuffer_Init(&buffer, XSTDNON, XFALSE);

    CHECK(DirectGate_Worker_AddFrame(&buffer, DIRECTGATE_WORKER_PACKAGE, body, sizeof(body)) == XSTDOK &&
        DirectGate_Worker_AddFrame(&buffer, DIRECTGATE_WORKER_DONE, NULL, 0) == XSTDOK, "frames are added one after another");
    CHECK(buffer.nUsed == 2 * DIRECTGATE_WORKER_FRAME_HEADER + sizeof(body), "each with its header");

    directgate_worker_frame_t frame;
    for (size_t i = 0; i < DIRECTGATE_WORKER_FRAME_HEADER + sizeof(body); i++)
        CHECK(DirectGate_Worker_NextFrame(&frame, buffer.pData, i, 16) == XSTDNON, "part of a frame is not one yet");

    CHECK(DirectGate_Worker_NextFrame(&frame, buffer.pData, buffer.nUsed, 16) == XSTDOK, "a whole one is read");
    CHECK(frame.eKind == DIRECTGATE_WORKER_PACKAGE && frame.nLength == sizeof(body) &&
        memcmp(frame.pData, body, sizeof(body)) == 0 && frame.nTotal == DIRECTGATE_WORKER_FRAME_HEADER + sizeof(body),
        "with its kind, its bytes and where the next one starts");
    CHECK(DirectGate_Worker_NextFrame(&frame, buffer.pData + frame.nTotal, buffer.nUsed - frame.nTotal, 0) == XSTDOK &&
        frame.eKind == DIRECTGATE_WORKER_DONE && frame.nLength == 0, "an empty one is a frame too");

    CHECK(DirectGate_Worker_NextFrame(&frame, buffer.pData, DIRECTGATE_WORKER_FRAME_HEADER, sizeof(body) - 1) == XSTDERR,
        "a frame over the limit is refused before a byte of it is waited for");
    CHECK(DirectGate_Worker_NextFrame(&frame, (const uint8_t*)"GET /", 1, 16) == XSTDERR, "something else is refused at once");
    CHECK(DirectGate_Worker_NextFrame(NULL, buffer.pData, buffer.nUsed, 16) == XSTDERR &&
        DirectGate_Worker_NextFrame(&frame, NULL, 4, 16) == XSTDERR &&
        DirectGate_Worker_NextFrame(&frame, NULL, 0, 16) == XSTDNON,
        "and so is nothing to read into or from");

    size_t nUsed = buffer.nUsed;
    size_t nOver = (size_t)DIRECTGATE_WORKER_FRAME_MAX + 1;
    CHECK(DirectGate_Worker_AddFrame(&buffer, DIRECTGATE_WORKER_PACKAGE, body, nOver) == XSTDERR &&
        DirectGate_Worker_AddFrame(&buffer, DIRECTGATE_WORKER_PACKAGE, NULL, 4) == XSTDERR &&
        DirectGate_Worker_AddFrame(NULL, DIRECTGATE_WORKER_PACKAGE, body, 1) == XSTDERR && buffer.nUsed == nUsed,
        "what cannot be a frame adds nothing");

    XByteBuffer_Clear(&buffer);
    return 0;
}

/* ---- the socket's name: which connection an operation finds ---- */

static int test_path(void)
{
    char sBase[DIRECTGATE_WORKER_PATH_MAX], sPath[DIRECTGATE_WORKER_PATH_MAX], sDir[XPATH_MAX];
    const directgate_worker_id_t base = { "https://api.test", "wss://relay.test", "user:u-1", "box", "KEYKEY", XFALSE };
    struct stat st;

    snprintf(sDir, sizeof(sDir), "%s/.config/directgate/run", g_sHome);
    CHECK(DirectGate_Worker_Disconnect(NULL, XTRUE) == 0 && access(sDir, F_OK) != 0, "with no workers there is nothing to end");
    CHECK(DirectGate_Worker_GetBase(sBase, sizeof(sBase), &base) == XSTDOK, "a connection has a path");
    CHECK(!strncmp(sBase, sDir, strlen(sDir)), "under the home");
    CHECK(lstat(sDir, &st) == 0 && S_ISDIR(st.st_mode) && (st.st_mode & 0777) == 0700, "in a directory nobody else may open");
    CHECK(DirectGate_Worker_GetBase(sPath, sizeof(sPath), &base) == XSTDOK && !strcmp(sPath, sBase), "the same one every time");
    CHECK(strstr(sBase, "box") == NULL && strstr(sBase, "u-1") == NULL, "and it tells nothing of whose it is");

    const directgate_worker_id_t others[] = {
        { "https://api.test2", "wss://relay.test", "user:u-1", "box", "KEYKEY", XFALSE },
        { "https://api.test", "wss://relay.test2", "user:u-1", "box", "KEYKEY", XFALSE },
        { "https://api.test", "wss://relay.test", "user:u-2", "box", "KEYKEY", XFALSE },
        { "https://api.test", "wss://relay.test", "user:u-1", "box2", "KEYKEY", XFALSE },
        { "https://api.test", "wss://relay.test", "user:u-1", "box", "KEYKEY2", XFALSE },
        { NULL, "wss://relay.test", "user:u-1", "box", "KEYKEY", XFALSE },
        /* The password, where the device did not take this key, another, or where there was none */
        { "https://api.test", "wss://relay.test", "user:u-1", "box", "KEYKEY", XTRUE },
        { "https://api.test", "wss://relay.test", "user:u-1", "box", "KEYKEY2", XTRUE },
        { "https://api.test", "wss://relay.test", "user:u-1", "box", NULL, XTRUE },
        /* The same letters, divided another way */
        { "https://api.testwss", "://relay.test", "user:u-1", "box", "KEYKEY", XFALSE },
        { "https://api.test", "wss://relay.test", "user:u-1b", "ox", "KEYKEY", XFALSE }
    };
    char sSeen[XARR_SIZE(others)][DIRECTGATE_WORKER_PATH_MAX];

    for (size_t i = 0; i < XARR_SIZE(others); i++)
    {
        CHECK(DirectGate_Worker_GetBase(sPath, sizeof(sPath), &others[i]) == XSTDOK && strcmp(sPath, sBase) != 0,
            "another account, device, key, API or relay is another connection");

        xstrncpy(sSeen[i], sizeof(sSeen[i]), sPath);
        for (size_t k = 0; k < i; k++) CHECK(strcmp(sSeen[k], sPath) != 0, "and no two of those are one");
    }

    const directgate_worker_id_t nobody = { "https://api.test", "wss://relay.test", "", "box", NULL, XTRUE };
    const directgate_worker_id_t nowhere = { "https://api.test", "wss://relay.test", "user:u-1", NULL, NULL, XTRUE };
    CHECK(DirectGate_Worker_GetBase(sPath, sizeof(sPath), &nobody) == XSTDERR && !sPath[0] &&
        DirectGate_Worker_GetBase(sPath, sizeof(sPath), &nowhere) == XSTDERR, "nobody's is not kept, nor one to nowhere");
    CHECK(DirectGate_Worker_GetBase(sPath, 20, &base) == XSTDERR && !sPath[0], "nor one whose path does not fit");
    CHECK(DirectGate_Worker_GetBase(NULL, 0, &base) == XSTDINV &&
        DirectGate_Worker_GetBase(sPath, sizeof(sPath), NULL) == XSTDINV, "and nothing asked is nothing answered");

    /* A directory others could get at is not used, whoever made it */
    CHECK(chmod(sDir, 0750) == 0 && DirectGate_Worker_GetBase(sPath, sizeof(sPath), &base) == XSTDERR,
        "a directory its group can open is refused");
    CHECK(DirectGate_Worker_Disconnect(NULL, XTRUE) == 0 && chmod(sDir, 0700) == 0, "for ending connections too");
    CHECK(DirectGate_Worker_GetBase(sPath, sizeof(sPath), &base) == XSTDOK, "made private, it is used again");

    char sAside[XPATH_MAX];
    snprintf(sAside, sizeof(sAside), "%s/elsewhere", g_sHome);
    CHECK(rename(sDir, sAside) == 0 && symlink(sAside, sDir) == 0, "put a link in its place");
    CHECK(DirectGate_Worker_GetBase(sPath, sizeof(sPath), &base) == XSTDERR, "a link to a directory is refused");
    CHECK(unlink(sDir) == 0 && rename(sAside, sDir) == 0, "put it back");

    /* A socket for each slot, and no name for one there is not */
    for (uint32_t i = 0; i < DIRECTGATE_WORKERS_MAX; i++)
    {
        char sSlot[DIRECTGATE_WORKER_PATH_MAX];
        snprintf(sSlot, sizeof(sSlot), "%.90s-%x.sock", sBase, (unsigned)i);
        CHECK(DirectGate_Worker_GetPath(sPath, sizeof(sPath), sBase, i) == XSTDOK && !strcmp(sPath, sSlot) && strlen(sPath) < 104,
            "every slot has a socket of its own, with a path short enough for any system");
    }

    CHECK(DirectGate_Worker_GetPath(sPath, sizeof(sPath), sBase, DIRECTGATE_WORKERS_MAX) == XSTDINV &&
        DirectGate_Worker_GetPath(sPath, sizeof(sPath), "", 0) == XSTDINV &&
        DirectGate_Worker_GetPath(NULL, 0, sBase, 0) == XSTDINV, "there are no others");
    CHECK(DirectGate_Worker_GetPath(sPath, strlen(sBase) + 7, sBase, 0) == XSTDERR && !sPath[0], "nor one that is cut short");

    /* The longest home there is room in, and one letter more */
    char sDeep[160], sLong[XPATH_MAX];
    size_t nOwn = strlen(sBase) - strlen(g_sHome) + strlen("-0.sock");
    for (size_t i = 0; i < 2; i++)
    {
        size_t nHome = DIRECTGATE_WORKER_PATH_MAX - 1 - nOwn + i;
        memset(sDeep, 'e', sizeof(sDeep));
        snprintf(sLong, sizeof(sLong), "%s/%.*s", g_sHome, (int)(nHome - strlen(g_sHome) - 1), sDeep);
        CHECK(strlen(sLong) == nHome && mkdir(sLong, 0700) == 0 && setenv("HOME", sLong, 1) == 0, "a home of a given length");
        CHECK(DirectGate_Worker_GetBase(sPath, sizeof(sPath), &base) == (i ? XSTDERR : XSTDOK) && (sPath[0] == '\0') == (i == 1),
            "has room for a socket's name down to the last letter, or is not used");
    }

    memset(sDeep, 'd', sizeof(sDeep) - 1);
    sDeep[sizeof(sDeep) - 1] = '\0';
    snprintf(sLong, sizeof(sLong), "%s/%s", g_sHome, sDeep);
    CHECK(mkdir(sLong, 0700) == 0 && setenv("HOME", sLong, 1) == 0, "a home with a long name");
    CHECK(DirectGate_Worker_GetBase(sPath, sizeof(sPath), &base) == XSTDERR, "leaves no room for a socket's name");
    CHECK(setenv("HOME", "relative", 1) == 0 && DirectGate_Worker_GetBase(sPath, sizeof(sPath), &base) == XSTDERR,
        "and one that is not a path is no home");
    setenv("HOME", g_sHome, 1);
    return 0;
}

/* ---- what a worker is started with ---- */

static int setup_round_trip(const directgate_worker_setup_t *pSetup, size_t nBytes, directgate_worker_setup_t *pOut)
{
    int fds[2];
    if (pipe(fds) != 0) return XSTDINV;

    /* More than a pipe holds: written from a child, as it is from another process */
    pid_t nPid = fork();
    if (nPid == 0)
    {
        close(fds[0]);
        size_t nDone = 0;
        while (nDone < nBytes)
        {
            ssize_t nWritten = write(fds[1], (const uint8_t*)pSetup + nDone, nBytes - nDone);
            if (nWritten <= 0) break;
            nDone += (size_t)nWritten;
        }

        _exit(0);
    }

    close(fds[1]);
    XSTATUS nStatus = DirectGate_Worker_ReadSetup(fds[0], pOut);
    close(fds[0]);
    waitpid(nPid, NULL, 0);
    return nStatus;
}

static int is_zero(const void *pData, size_t nLength)
{
    const uint8_t *pBytes = (const uint8_t*)pData;
    for (size_t i = 0; i < nLength; i++)
        if (pBytes[i]) return 0;
    return 1;
}

static int test_setup(void)
{
    static directgate_worker_setup_t setup, got;
    memset(&setup, 0xA5, sizeof(setup));
    fill_setup(&setup, "/some/name");
    xstrncpy(setup.sSecret, sizeof(setup.sSecret), "the password");
    setup.nIceSrvCount = 2;

    CHECK(setup_round_trip(&setup, sizeof(setup), &got) == XSTDOK && memcmp(&got, &setup, sizeof(setup)) == 0,
        "a worker reads all it was given");

    CHECK(setup_round_trip(&setup, sizeof(setup) - 1, &got) == XSTDERR && is_zero(&got, sizeof(got)),
        "cut short, it is refused, and none of it is left");
    CHECK(setup_round_trip(&setup, 0, &got) == XSTDERR, "nothing at all is refused");

    setup.nMagic++;
    CHECK(setup_round_trip(&setup, sizeof(setup), &got) == XSTDERR && is_zero(&got, sizeof(got)), "so is something else");
    setup.nMagic--;

    setup.nSize--;
    CHECK(setup_round_trip(&setup, sizeof(setup), &got) == XSTDERR, "another build's");
    setup.nSize++;

    setup.nIceSrvCount = DIRECTGATE_MAX_ICE_SERVERS + 1;
    CHECK(setup_round_trip(&setup, sizeof(setup), &got) == XSTDERR, "more servers than there is room for");
    setup.nIceSrvCount = 0;

    const struct { char *pField; size_t nSize; } fields[] = {
        { setup.sBase, sizeof(setup.sBase) },
        { setup.name.sName, sizeof(setup.name.sName) },
        { setup.name.sBase, sizeof(setup.name.sBase) },
        { setup.sDeviceId, sizeof(setup.sDeviceId) },
        { setup.sDeviceName, sizeof(setup.sDeviceName) },
        { setup.sRelayUrl, sizeof(setup.sRelayUrl) },
        { setup.sAccessToken, sizeof(setup.sAccessToken) },
        { setup.sRoutingKey, sizeof(setup.sRoutingKey) },
        { setup.sAgentPub, sizeof(setup.sAgentPub) },
        { setup.sSecret, sizeof(setup.sSecret) }
    };

    for (size_t i = 0; i < XARR_SIZE(fields); i++)
    {
        memset(fields[i].pField, 'a', fields[i].nSize);
        CHECK(setup_round_trip(&setup, sizeof(setup), &got) == XSTDERR, "a text that never ends is refused");
        memset(fields[i].pField, 0, fields[i].nSize);
    }

    CHECK(setup_round_trip(&setup, sizeof(setup), &got) == XSTDOK, "with its texts ended it is read");

    int fds[2];
    CHECK(pipe(fds) == 0, "a pipe");
    close(fds[0]);
    CHECK(DirectGate_Worker_WriteSetup(fds[1], &setup) == XSTDERR, "a worker that is gone is noticed");
    close(fds[1]);
    CHECK(DirectGate_Worker_WriteSetup(-1, NULL) == XSTDINV && DirectGate_Worker_ReadSetup(-1, NULL) == XSTDINV, "no setup");

    DirectGate_Worker_CleanseSetup(&setup);
    CHECK(is_zero(&setup, sizeof(setup)), "what was in it is wiped");
    return 0;
}

/* ---- one socket, one worker, and no more of them than there may be ---- */

static int test_listen(void)
{
    directgate_worker_setup_t setup;
    directgate_worker_t first, second;
    char sBase[DIRECTGATE_WORKER_PATH_MAX], sPath[DIRECTGATE_WORKER_PATH_MAX], sNext[DIRECTGATE_WORKER_PATH_MAX];
    char sOther[DIRECTGATE_WORKER_PATH_MAX], sOtherPath[DIRECTGATE_WORKER_PATH_MAX], sForeign[XPATH_MAX];
    struct stat st;

    CHECK(make_names(sBase, sPath, "one") && make_names(sOther, sOtherPath, "two"), "two names");
    CHECK(DirectGate_Worker_GetPath(sNext, sizeof(sNext), sBase, 1) == XSTDOK, "and the next slot of the first");
    fill_setup(&setup, sBase);
    DirectGate_Worker_Init(&first, &setup, &g_route);
    DirectGate_Worker_Init(&second, &setup, &g_route);

    /* A looser umask than the user's own does not open the socket to anyone */
    mode_t nMask = umask(0);
    CHECK(DirectGate_Worker_Listen(&first) == XSTDOK && !strcmp(first.sPath, sPath), "the first takes the first slot");
    CHECK(umask(nMask) == 0, "and leaves the umask as it was");
    CHECK(lstat(sPath, &st) == 0 && S_ISSOCK(st.st_mode) && (st.st_mode & 0777) == 0600, "its socket is its user's alone");
    CHECK(DirectGate_Worker_Listen(&second) == XSTDOK && !strcmp(second.sPath, sNext), "the second takes the next");
    DirectGate_Worker_Destroy(&second);
    CHECK(access(sPath, F_OK) == 0 && access(sNext, F_OK) != 0, "and gives up its own only");

    DirectGate_Worker_Destroy(&first);
    CHECK(access(sPath, F_OK) != 0, "a name goes with its worker");

    /* Once: whoever has the name next keeps it */
    CHECK(DirectGate_Worker_Listen(&second) == XSTDOK && !strcmp(second.sPath, sPath), "free, the slot is taken again");
    DirectGate_Worker_Destroy(&first);
    CHECK(access(sPath, F_OK) == 0, "and not removed by the one that had it before");

    /* What a killed worker leaves: a socket nobody listens on. Another's is cleared away with it, this machine's only. */
    close(second.nListenFd);
    second.nListenFd = XSOCK_INVALID;
    fill_setup(&setup, sOther);
    DirectGate_Worker_Init(&first, &setup, &g_route);

    snprintf(sForeign, sizeof(sForeign), "%s", sPath);
    char *pName = strrchr(sForeign, '/') + 1;
    pName[0] = pName[0] == '0' ? '1' : '0';
    CHECK(link(sPath, sForeign) == 0, "a socket another machine left in a shared home");

    /* And names that are almost one: without a slot, with too long a one, and nothing but a machine */
    char sAlmost[3][XPATH_MAX];
    snprintf(sAlmost[0], sizeof(sAlmost[0]), "%s.sock", sBase);
    snprintf(sAlmost[1], sizeof(sAlmost[1]), "%s-0a.sock", sBase);
    snprintf(sAlmost[2], sizeof(sAlmost[2]), "%.*s.sock", (int)(strrchr(sBase, '/') - sBase) + 7, sBase);
    for (size_t i = 0; i < XARR_SIZE(sAlmost); i++) CHECK(link(sPath, sAlmost[i]) == 0, "something else in the directory");

    CHECK(access(sPath, F_OK) == 0 && DirectGate_Worker_Listen(&first) == XSTDOK, "start another worker");
    for (size_t i = 0; i < XARR_SIZE(sAlmost); i++) CHECK(unlink(sAlmost[i]) == 0, "what is not a worker's socket is left alone");
    CHECK(access(sPath, F_OK) != 0, "the dead one's socket is gone");
    CHECK(access(sForeign, F_OK) == 0, "the other machine's is not touched");
    unlink(sForeign);

    /* Its own name, left by one that was killed */
    close(first.nListenFd);
    first.nListenFd = XSOCK_INVALID;
    DirectGate_Worker_Init(&second, &setup, &g_route);
    CHECK(DirectGate_Worker_Listen(&second) == XSTDOK && !strcmp(second.sPath, sOtherPath), "a dead worker's slot is taken over");

    /* The limit is on all of them together, whatever they are for */
    fill_setup(&setup, sBase);
    setup.workers.nCount = 1;
    DirectGate_Worker_Init(&first, &setup, &g_route);
    CHECK(DirectGate_Worker_Listen(&first) == XSTDNON && first.nListenFd == XSOCK_INVALID && access(sPath, F_OK) != 0,
        "where there may be one there is no place for another, though it is another device's");
    DirectGate_Worker_Destroy(&first);
    DirectGate_Worker_Destroy(&second);
    CHECK(DirectGate_Worker_Listen(&first) == XSTDOK, "until that one is gone");
    DirectGate_Worker_Destroy(&first);

    fill_setup(&setup, "");
    DirectGate_Worker_Init(&first, &setup, &g_route);
    CHECK(DirectGate_Worker_Listen(&first) == XSTDINV && DirectGate_Worker_Listen(NULL) == XSTDINV, "no name, no worker");
    fill_setup(&setup, "/nonexistent-dir/x");
    DirectGate_Worker_Init(&first, &setup, &g_route);
    CHECK(DirectGate_Worker_Listen(&first) == XSTDERR, "nor where there is no directory");

    /* Something else has the name, and it is not a socket to be cleared away */
    fill_setup(&setup, sBase);
    DirectGate_Worker_Init(&first, &setup, &g_route);
    CHECK(mkdir(sPath, 0700) == 0, "a directory where the socket goes");
    CHECK(DirectGate_Worker_Listen(&first) == XSTDERR && first.nListenFd == XSOCK_INVALID, "is a name that cannot be had");
    DirectGate_Worker_Destroy(&first);
    CHECK(rmdir(sPath) == 0, "and is left alone");
    return 0;
}

/* Many at the same moment, each a process of its own as workers are: as many as may be get a socket, each another */
static int test_crowd(void)
{
    enum { CROWD = 12 };
    directgate_worker_setup_t setup;
    char sBase[DIRECTGATE_WORKER_PATH_MAX], sPath[DIRECTGATE_WORKER_PATH_MAX];
    int go[2], said[2], stay[2], aPids[CROWD];

    CHECK(make_names(sBase, sPath, "crowd"), "a name");
    CHECK(pipe(go) == 0 && pipe(said) == 0 && pipe(stay) == 0, "pipes");
    fill_setup(&setup, sBase);

    for (size_t i = 0; i < CROWD; i++)
    {
        aPids[i] = fork();
        CHECK(aPids[i] >= 0, "start one");
        if (aPids[i]) continue;

        char cWord = 0;
        close(go[1]);
        close(stay[1]);
        directgate_worker_t worker;
        DirectGate_Worker_Init(&worker, &setup, &g_route);

        /* All start when the pipe ends, and those that got a place stay until the other does */
        ssize_t nRead = read(go[0], &cWord, 1);
        XSTATUS nStatus = DirectGate_Worker_Listen(&worker);
        cWord = nStatus == XSTDNON ? '-' : '?';
        if (nStatus == XSTDOK) cWord = worker.sPath[strlen(worker.sPath) - strlen(".sock") - 1];
        nRead += write(said[1], &cWord, 1);
        nRead += read(stay[0], &cWord, 1);
        _exit(nRead == 1 ? 0 : 1);
    }

    close(go[0]);
    close(go[1]);
    close(said[1]);
    close(stay[0]);

    char sSaid[CROWD + 1] = "";
    for (size_t i = 0; i < CROWD; i++) CHECK(read(said[0], sSaid + i, 1) == 1, "each says how it went");
    sSaid[CROWD] = '\0';
    close(stay[1]);
    close(said[0]);

    int nBad = 0;
    for (size_t i = 0; i < CROWD; i++)
    {
        int nExit = 1;
        waitpid(aPids[i], &nExit, 0);
        if (nExit) nBad++;
    }

    size_t nPlaces = 0, nTurned = 0;
    for (size_t i = 0; i < CROWD; i++)
    {
        if (sSaid[i] == '-') nTurned++;
        if (sSaid[i] >= '0' && sSaid[i] < (char)('0' + WORKER_COUNT) && strchr(sSaid, sSaid[i]) == sSaid + i) nPlaces++;
    }

    CHECK(!nBad && nPlaces == WORKER_COUNT && nTurned == CROWD - WORKER_COUNT, "as many get a place as there are, each its own");

    /* None of them gave its socket up: the next one clears them away */
    directgate_worker_t next;
    DirectGate_Worker_Init(&next, &setup, &g_route);
    CHECK(DirectGate_Worker_Listen(&next) == XSTDOK && !strcmp(next.sPath, sPath), "killed, they are in nobody's way");
    DirectGate_Worker_Destroy(&next);
    CHECK(DirectGate_Worker_GetPath(sPath, sizeof(sPath), sBase, 1) == XSTDOK && access(sPath, F_OK) != 0, "nor their sockets");
    return 0;
}

/* ---- room for one more ---- */

static int test_room(void)
{
    directgate_worker_attach_t eAttach;
    CHECK(make_room(1) == XSTDOK, "with no workers there is room");
    CHECK(fixture_start(XTRUE) == 0, "a worker, idle the longest");
    CHECK(make_room(2) == XSTDOK && !g_fx.worker.bOver, "below the limit nothing has to go");

    g_nNowMs += 1000;
    directgate_worker_t *pFar = fixture_add("far");
    g_nNowMs += 1000;
    directgate_worker_t *pSecond = fixture_add("box");
    CHECK(pFar != NULL && pSecond != NULL, "one to another device, and another to the same");
    CHECK(strstr(pSecond->sPath, "-1.sock") != NULL && strstr(pFar->sPath, "-0.sock") != NULL, "each device has its own slots");

    /* An operation takes the first that is free, and the one after it the next */
    XSOCKET nFirst = attach(&eAttach);
    CHECK(nFirst != XSOCK_INVALID && g_fx.worker.pLink != NULL && pSecond->pLink == NULL, "an operation has the first");
    XSOCKET nNext = attach(&eAttach);
    CHECK(nNext != XSOCK_INVALID && pSecond->pLink != NULL && pFar->pLink == NULL, "the next has the second of its device");
    attach(&eAttach);
    CHECK(eAttach == DIRECTGATE_WORKER_BUSY, "for a third both are taken");

    CHECK(make_room(4) == XSTDOK && !pFar->bOver, "there is room for a fourth");
    CHECK(make_room(3) == XSTDOK && pFar->bOver, "the one that is idle makes it, however long the others have had theirs");
    CHECK(access(pFar->sPath, F_OK) != 0, "and its socket is gone by then");
    CHECK(make_room(2) == XSTDNON && !g_fx.worker.bOver && !pSecond->bOver, "with every one at work there is none");

    /* Free again, the one that has waited longer goes: the time since its last operation, not its age */
    CHECK(raw_frame(nNext, DIRECTGATE_WORKER_DONE, "1", 1) && raw_is_closed(nNext), "the second is free");
    close(nNext);
    g_nNowMs += 1000;
    CHECK(raw_frame(nFirst, DIRECTGATE_WORKER_DONE, "1", 1) && raw_is_closed(nFirst), "and a second later the first");
    close(nFirst);
    CHECK(make_room(2) == XSTDOK && pSecond->bOver && !g_fx.worker.bOver, "the one longest without an operation goes");
    fixture_stop();

    /* A config that allows fewer than there are: as many go as it takes */
    CHECK(fixture_start(XTRUE) == 0, "a worker");
    CHECK(fixture_add("a") != NULL && fixture_add("b") != NULL && fixture_add("c") != NULL, "and three more");
    CHECK(fixture_add("d") == NULL, "which are all there may be");
    CHECK(make_room(1) == XSTDOK && g_fx.worker.bOver && g_more[0].bOver && g_more[1].bOver && g_more[2].bOver, "all of them go");
    fixture_stop();

    /* One that is being made, or about to be given out, is somebody's already */
    CHECK(fixture_start(XFALSE) == 0, "a worker that is still connecting");
    CHECK(make_room(1) == XSTDNON && !g_fx.worker.bRetiring, "is not idle");
    char sReply[256];
    int nRaw = raw_connect(g_fx.worker.sPath);
    CHECK(raw_frame(nRaw, DIRECTGATE_WORKER_HELLO, "{\"op\":\"yield\"}", 14) && raw_next(nRaw, sReply, sizeof(sReply)) &&
        strstr(sReply, "\"busy\"") != NULL && !g_fx.worker.bRetiring, "nor does it go when it is asked to");
    close(nRaw);

    DirectGate_Worker_Open(&g_fx.worker, WORKER_SID);
    g_nNowMs += DIRECTGATE_WORKER_FRESH_MS;
    nRaw = raw_connect(g_fx.worker.sPath);
    CHECK(raw_frame(nRaw, DIRECTGATE_WORKER_HELLO, g_pAttach, strlen(g_pAttach)), "an operation asks for one that has rested");
    SERVE_UNTIL(g_fx.worker.pWaiting != NULL);
    CHECK(make_room(1) == XSTDNON && !g_fx.worker.bOver, "which is its own while the device is asked");
    close(nRaw);
    fixture_stop();

    /* One that is idle by its word, says it goes, and stays - or says nothing of use: it is not asked for ever */
    static const char *pAnswers[] = { "{\"status\":\"ok\",\"idleMs\":1}", "{\"status\":\"what\"}" };
    for (size_t i = 0; i < XARR_SIZE(pAnswers); i++)
    {
        char sBase[DIRECTGATE_WORKER_PATH_MAX];
        directgate_worker_setup_t setup;
        directgate_worker_t stays;
        CHECK(make_base(sBase, sizeof(sBase), "stays") == XSTDOK, "a name");
        fill_setup(&setup, sBase);
        DirectGate_Worker_Init(&stays, &setup, &g_route);
        CHECK(DirectGate_Worker_Listen(&stays) == XSTDOK, "a socket with something else behind it");

        xbyte_buffer_t reply;
        XByteBuffer_Init(&reply, XSTDNON, XFALSE);
        DirectGate_Worker_AddFrame(&reply, DIRECTGATE_WORKER_REPLY, (const uint8_t*)pAnswers[i], strlen(pAnswers[i]));
        impostor_t impostor = { .nFd = (int)stays.nListenFd, .pReply = reply.pData, .nReply = reply.nUsed, .bStays = XTRUE };
        xthread_t thread;
        CHECK(XThread_Create(&thread, impostor_thread, &impostor, XFALSE) == XSTDOK, "that answers everybody");

        XSTATUS nRoom = DirectGate_Worker_MakeRoom(1, NULL);
        XSYNC_ATOMIC_SET(&impostor.bEnough, 1);
        close(raw_connect(stays.sPath));
        XThread_Join(&thread);
        XByteBuffer_Clear(&reply);
        DirectGate_Worker_Destroy(&stays);
        CHECK(nRoom == XSTDNON, "there is no room while it is there");
    }

    return 0;
}

/* Which of its slots an operation looks at, and for how long */
static int test_slots(void)
{
    char sBase[DIRECTGATE_WORKER_PATH_MAX];
    directgate_worker_setup_t setup;
    directgate_worker_t stale;
    directgate_worker_attach_t eAttach;

    /* One that is over, or taken, is passed over for the next */
    static const char *pAnswers[] = { "{\"status\":\"gone\"}", "{\"status\":\"busy\"}" };
    for (size_t i = 0; i < XARR_SIZE(pAnswers); i++)
    {
        CHECK(make_base(sBase, sizeof(sBase), "box") == XSTDOK, "a name");
        fill_setup(&setup, sBase);
        DirectGate_Worker_Init(&stale, &setup, &g_route);
        CHECK(DirectGate_Worker_Listen(&stale) == XSTDOK, "somebody has the first slot");
        CHECK(fixture_start(XTRUE) == 0 && strstr(g_fx.worker.sPath, "-1.sock") != NULL, "and a worker the second");

        xbyte_buffer_t reply;
        XByteBuffer_Init(&reply, XSTDNON, XFALSE);
        DirectGate_Worker_AddFrame(&reply, DIRECTGATE_WORKER_REPLY, (const uint8_t*)pAnswers[i], strlen(pAnswers[i]));
        impostor_t impostor = { .nFd = (int)stale.nListenFd, .pReply = reply.pData, .nReply = reply.nUsed };
        xthread_t thread;
        CHECK(XThread_Create(&thread, impostor_thread, &impostor, XFALSE) == XSTDOK, "the first has nothing to give");

        XSOCKET nFd = attach(&eAttach);
        XThread_Join(&thread);
        XByteBuffer_Clear(&reply);
        CHECK(nFd != XSOCK_INVALID && g_fx.worker.pLink != NULL, "the operation gets the second");
        close(nFd);
        fixture_stop();
        DirectGate_Worker_Destroy(&stale);
    }

    /* Waited for in vain, the first is the last that is: the next one most likely went the same way */
    CHECK(make_base(sBase, sizeof(sBase), "silent") == XSTDOK, "a name");
    directgate_worker_t silent[2];
    fill_setup(&setup, sBase);
    for (size_t i = 0; i < XARR_SIZE(silent); i++)
    {
        DirectGate_Worker_Init(&silent[i], &setup, &g_route);
        CHECK(DirectGate_Worker_Listen(&silent[i]) == XSTDOK, "a socket that takes callers and says nothing");
    }

    uint32_t nSessionId = 0;
    XSOCKET nNone = XSOCK_INVALID;
    uint64_t nStartMs = XTime_GetMonoMs();
    CHECK(DirectGate_Worker_Attach(sBase, NULL, NULL, &nNone, &nSessionId) == DIRECTGATE_WORKER_BUSY && nNone == XSOCK_INVALID,
        "a worker that does not answer is as good as busy");
    CHECK(XTime_GetMonoMs() - nStartMs >= DIRECTGATE_WORKER_REPLY_MS - 1000U, "once it has had its time to");

    int nFirst = accept(silent[0].nListenFd, NULL, NULL), nSecond = accept(silent[1].nListenFd, NULL, NULL);
    CHECK(nFirst >= 0 && nSecond < 0, "and the one after it is not tried");
    close(nFirst);
    for (size_t i = 0; i < XARR_SIZE(silent); i++) DirectGate_Worker_Destroy(&silent[i]);
    return 0;
}

/* ---- one device, whatever it is called ---- */

/* What a device is found by when it is given this name, and where that leads: the link in the slot, if there is one */
static int make_alias(directgate_worker_name_t *pName, char *pLink, const char *pTyped, uint32_t nSlot)
{
    xstrncpy(pName->sName, sizeof(pName->sName), pTyped);
    return make_base(pName->sBase, sizeof(pName->sBase), pTyped) == XSTDOK &&
        DirectGate_Worker_GetPath(pLink, DIRECTGATE_WORKER_PATH_MAX, pName->sBase, nSlot) == XSTDOK;
}

/* The link is there, and what it holds is that socket's name with no path before it */
static int leads_to(const char *pLink, const char *pSocket)
{
    char sTarget[XPATH_MAX];
    ssize_t nLength = readlink(pLink, sTarget, sizeof(sTarget) - 1);
    if (nLength <= 0) return 0;

    sTarget[nLength] = '\0';
    return !strcmp(sTarget, strrchr(pSocket, '/') + 1);
}

static int count_links(void)
{
    char sDir[XPATH_MAX];
    snprintf(sDir, sizeof(sDir), "%s/.config/directgate/run", g_sHome);
    DIR *pDir = opendir(sDir);
    if (pDir == NULL) return -1;

    struct dirent *pEntry;
    struct stat st;
    int nLinks = 0;

    while ((pEntry = readdir(pDir)) != NULL)
        if (fstatat(dirfd(pDir), pEntry->d_name, &st, AT_SYMLINK_NOFOLLOW) == 0 && S_ISLNK(st.st_mode)) nLinks++;

    closedir(pDir);
    return nLinks;
}

/* A worker for a device with this id, started by an operation that was given pTyped for it */
static directgate_worker_t* fixture_named(const char *pId, const char *pTyped)
{
    directgate_worker_setup_t setup;
    char sBase[DIRECTGATE_WORKER_PATH_MAX], sLink[DIRECTGATE_WORKER_PATH_MAX];
    if (make_base(sBase, sizeof(sBase), pId) != XSTDOK) return NULL;

    fill_setup(&setup, sBase);
    xstrncpy(setup.sDeviceId, sizeof(setup.sDeviceId), pId);
    if (!make_alias(&setup.name, sLink, pTyped, 0)) return NULL;

    directgate_worker_t *pWorker = &g_more[g_nMore];
    DirectGate_Worker_Init(pWorker, &setup, &g_route);
    pWorker->clockFn = fake_clock;
    if (DirectGate_Worker_Listen(pWorker) != XSTDOK) return NULL;

    g_nMore++;
    if (DirectGate_Worker_Register(pWorker, &g_fx.api) != XSTDOK) return NULL;
    DirectGate_Worker_Open(pWorker, WORKER_SID);
    return pWorker;
}

static int let_go(XSOCKET nFd)
{
    int nOk = raw_frame(nFd, DIRECTGATE_WORKER_DONE, "1", 1) && raw_is_closed(nFd);
    close(nFd);
    return nOk;
}

static int test_names(void)
{
    directgate_worker_attach_t eAttach;
    directgate_worker_name_t part, whole, other;
    char sPart[DIRECTGATE_WORKER_PATH_MAX], sWhole[DIRECTGATE_WORKER_PATH_MAX], sOther[DIRECTGATE_WORKER_PATH_MAX];
    char sReply[512], sHello[1024];

    CHECK(make_alias(&part, sPart, "relay1", 0) && make_alias(&whole, sWhole, "relay1-vps", 0) &&
        make_alias(&other, sOther, "other", 0), "names for a device");

    /* The name it was started under finds it, and so does its id */
    CHECK(fixture_start(XTRUE) == 0 && count_links() == 0, "a worker for a device given by its id has no other name");
    directgate_worker_t *pWorker = fixture_named("id-1", "relay1");
    CHECK(pWorker != NULL && leads_to(sPart, pWorker->sPath) && count_links() == 1, "one given by a name answers to that too");
    XSOCKET nFd = attach_to(part.sBase, NULL, &eAttach);
    CHECK(nFd != XSOCK_INVALID && pWorker->pLink != NULL && let_go(nFd), "the same name finds it");
    nFd = attach_to(pWorker->sBase, NULL, &eAttach);
    CHECK(nFd != XSOCK_INVALID && pWorker->pLink != NULL && let_go(nFd), "and so does the id");

    /* Another name does not, until an operation that looked it up has said so */
    CHECK(attach_to(whole.sBase, NULL, &eAttach) == XSOCK_INVALID && eAttach == DIRECTGATE_WORKER_NONE, "another finds nothing");
    nFd = attach_to(pWorker->sBase, &whole, &eAttach);
    CHECK(nFd != XSOCK_INVALID && leads_to(sWhole, pWorker->sPath), "looked up, it is the worker's from then on");
    CHECK(let_go(nFd), "that one is done");
    nFd = attach_to(whole.sBase, NULL, &eAttach);
    CHECK(nFd != XSOCK_INVALID && pWorker->pLink != NULL, "and finds it");

    /* Taken, it cannot be had under any of them, and still learns what else it is called */
    CHECK(attach_to(part.sBase, NULL, &eAttach) == XSOCK_INVALID && eAttach == DIRECTGATE_WORKER_BUSY,
        "by the first name it is busy");
    CHECK(attach_to(pWorker->sBase, &other, &eAttach) == XSOCK_INVALID && eAttach == DIRECTGATE_WORKER_BUSY &&
        leads_to(sOther, pWorker->sPath), "as it is by a third, which is its name no less");
    CHECK(attach_to(pWorker->sBase, &other, &eAttach) == XSOCK_INVALID && pWorker->nNames == 3 && count_links() == 3, "once");
    CHECK(let_go(nFd), "free again");

    /* However many names: it is one worker, and goes by any of them, with them all */
    CHECK(make_room(3) == XSTDOK && !pWorker->bOver && !g_fx.worker.bOver, "names take no places");
    CHECK(!strcmp(disconnect_says("RELAY1-VPS"), "  Disconnected from Test Device.\n"),
        "the second name ends it, in any letters");
    CHECK(pWorker->bOver && !g_fx.worker.bOver && count_links() == 0, "it alone, and none of its names is left");
    CHECK(attach_to(part.sBase, &part, &eAttach) == XSOCK_INVALID && eAttach == DIRECTGATE_WORKER_NONE, "they find nothing now");

    /* Given back, whatever an operation says: a worker that is going takes no more names */
    pWorker = fixture_named("id-1", "relay1");
    CHECK(pWorker != NULL, "another for the same device");
    nFd = attach_to(pWorker->sBase, NULL, &eAttach);
    int nRaw = raw_connect(pWorker->sPath);
    CHECK(nFd != XSOCK_INVALID && nRaw >= 0, "an operation on it, and one at the door");
    DirectGate_Worker_Retire(pWorker);
    CHECK(count_links() == 0, "its names go with its socket's, before the operation is over");
    snprintf(sHello, sizeof(sHello), "{\"op\":\"attach\",\"name\":\"relay1-vps\",\"base\":\"%s\"}", whole.sBase);
    CHECK(raw_frame(nRaw, DIRECTGATE_WORKER_HELLO, sHello, strlen(sHello)) && raw_next(nRaw, sReply, sizeof(sReply)) &&
        strstr(sReply, "\"busy\"") != NULL && count_links() == 0, "and it gets no new ones");
    close(nRaw);
    close(nFd);
    fixture_stop();
    return 0;
}

/* Two workers for one device, and a name that goes from one device to another */
static int test_names_shared(void)
{
    directgate_worker_attach_t eAttach;
    directgate_worker_name_t part, whole;
    char sFirst[DIRECTGATE_WORKER_PATH_MAX], sSecond[DIRECTGATE_WORKER_PATH_MAX], sWhole[DIRECTGATE_WORKER_PATH_MAX];
    CHECK(make_alias(&part, sFirst, "relay1", 0) && make_alias(&part, sSecond, "relay1", 1) &&
        make_alias(&whole, sWhole, "relay1-vps", 1), "names for a device");

    CHECK(fixture_start(XTRUE) == 0, "a worker for something else");
    directgate_worker_t *pFirst = fixture_named("id-1", "relay1"), *pSecond = fixture_named("id-1", "relay1");
    CHECK(pFirst != NULL && pSecond != NULL && leads_to(sFirst, pFirst->sPath) && leads_to(sSecond, pSecond->sPath),
        "each of two has the name in a slot of its own");

    XSOCKET nOne = attach_to(part.sBase, NULL, &eAttach), nTwo = attach_to(part.sBase, NULL, &eAttach);
    CHECK(nOne != XSOCK_INVALID && nTwo != XSOCK_INVALID && pFirst->pLink != NULL && pSecond->pLink != NULL, "so it finds both");
    CHECK(let_go(nTwo), "the second is done");

    /* The first is taken; by the other name the device is looked up, and the second serves */
    nTwo = attach_to(pFirst->sBase, &whole, &eAttach);
    CHECK(nTwo != XSOCK_INVALID && pSecond->pLink != NULL && leads_to(sWhole, pSecond->sPath), "another name finds the free one");
    CHECK(let_go(nOne) && let_go(nTwo), "both are done");

    CHECK(!strcmp(disconnect_says("relay1"), "  Disconnected from Test Device: 2 connections.\n") && count_links() == 0,
        "its name ends both, and is gone");
    fixture_stop();

    /* Renamed meanwhile: the API says the name is another device's now, and so it leads there. The one
       that had it does not take it along when it goes. */
    CHECK(fixture_start(XTRUE) == 0, "a worker for something else");
    pFirst = fixture_named("id-1", "relay1");
    pSecond = fixture_named("id-2", "relay2");
    CHECK(pFirst != NULL && pSecond != NULL && leads_to(sFirst, pFirst->sPath), "a name, and the device it was looked up for");
    nOne = attach_to(pSecond->sBase, &part, &eAttach);
    CHECK(nOne != XSOCK_INVALID && pSecond->pLink != NULL && leads_to(sFirst, pSecond->sPath), "it is the other's now");
    CHECK(let_go(nOne), "that one is done");
    DirectGate_Worker_Retire(pFirst);
    CHECK(leads_to(sFirst, pSecond->sPath), "and stays so when the one that had it ends");
    nOne = attach_to(part.sBase, NULL, &eAttach);
    CHECK(nOne != XSOCK_INVALID && pSecond->pLink != NULL && pFirst->pLink == NULL && let_go(nOne), "the name finds the other");
    fixture_stop();
    CHECK(count_links() == 0, "which takes it along");
    return 0;
}

/* A name that is none, one too many, and what is in the way of one */
static int test_names_refused(void)
{
    directgate_worker_attach_t eAttach;
    directgate_worker_name_t name;
    char sLink[DIRECTGATE_WORKER_PATH_MAX], sBase[DIRECTGATE_WORKER_PATH_MAX], sHello[1024], sReply[512];

    CHECK(fixture_start(XTRUE) == 0, "a worker");
    directgate_worker_t *pWorker = &g_fx.worker;
    size_t nStem = (size_t)(strrchr(pWorker->sBase, '-') + 1 - pWorker->sBase);
    CHECK(make_alias(&name, sLink, "bad", 0) && strlen(name.sBase) == nStem + 20, "a name");

    /* Where a link goes is the worker's to say: in its own directory, under a name made as its own is */
    char sBad[6][DIRECTGATE_WORKER_PATH_MAX];
    snprintf(sBad[0], sizeof(sBad[0]), "%s", "");
    snprintf(sBad[1], sizeof(sBad[1]), "%.*s", (int)strlen(name.sBase) - 1, name.sBase);
    snprintf(sBad[2], sizeof(sBad[2]), "%s0", name.sBase);
    snprintf(sBad[3], sizeof(sBad[3]), "%s", name.sBase);
    sBad[3][nStem - 3] = '/';
    snprintf(sBad[4], sizeof(sBad[4]), "%.*s../../../../../../up", (int)nStem, name.sBase);
    snprintf(sBad[5], sizeof(sBad[5]), "%.*sABCDEF0123ABCDEF0123", (int)nStem, name.sBase);
    CHECK(strlen(sBad[4]) == strlen(name.sBase) && strlen(sBad[5]) == strlen(name.sBase), "as long as they should be");

    for (size_t i = 0; i < XARR_SIZE(sBad) + 2; i++)
    {
        /* The last two leave one of the halves out */
        const char *pBase = i < XARR_SIZE(sBad) ? sBad[i] : name.sBase;
        snprintf(sHello, sizeof(sHello), "{\"op\":\"attach\",\"name\":\"bad\",\"base\":\"%s\"}", pBase);
        if (i == XARR_SIZE(sBad)) snprintf(sHello, sizeof(sHello), "{\"op\":\"attach\",\"base\":\"%s\"}", pBase);
        if (i > XARR_SIZE(sBad)) snprintf(sHello, sizeof(sHello), "{\"op\":\"attach\",\"name\":\"bad\"}");

        int nRaw = raw_connect(pWorker->sPath);
        CHECK(raw_frame(nRaw, DIRECTGATE_WORKER_HELLO, sHello, strlen(sHello)) && raw_next(nRaw, sReply, sizeof(sReply)) &&
            strstr(sReply, "\"ok\"") != NULL, "an operation is let in whatever it calls the device");
        CHECK(pWorker->nNames == 1 && count_links() == 0, "but nothing is made of what is no name");
        CHECK(let_go(nRaw), "that one is done");
    }

    /* The id is the socket's own name: there is nothing to link, or to remove but the socket */
    xstrncpy(name.sName, sizeof(name.sName), "dev-0001");
    xstrncpy(name.sBase, sizeof(name.sBase), pWorker->sBase);
    XSOCKET nFd = attach_to(pWorker->sBase, &name, &eAttach);
    struct stat st;
    CHECK(nFd != XSOCK_INVALID && pWorker->nNames == 1 && count_links() == 0 && let_go(nFd), "the id is not another name");
    CHECK(lstat(pWorker->sPath, &st) == 0 && S_ISSOCK(st.st_mode), "and the socket is where it was");

    /* Something that is no link has the name: it is left alone, and the operation is let in all the same */
    CHECK(make_alias(&name, sLink, "taken", 0) && mkdir(sLink, 0700) == 0, "a directory where a link goes");
    nFd = attach_to(pWorker->sBase, &name, &eAttach);
    CHECK(nFd != XSOCK_INVALID && let_go(nFd) && rmdir(sLink) == 0, "is not removed for it");
    nFd = attach_to(pWorker->sBase, &name, &eAttach);
    CHECK(nFd != XSOCK_INVALID && let_go(nFd) && leads_to(sLink, pWorker->sPath), "once it is gone the link is made");

    /* As many names as there is room for, and then the operation goes on without */
    for (uint32_t i = pWorker->nNames; i < DIRECTGATE_WORKER_NAMES_MAX + 2U; i++)
    {
        char sName[32];
        snprintf(sName, sizeof(sName), "name-%u", (unsigned)i);
        xbool_t bRoom = i < DIRECTGATE_WORKER_NAMES_MAX;
        CHECK(make_alias(&name, sLink, sName, 0), "one more name");
        nFd = attach_to(pWorker->sBase, &name, &eAttach);
        CHECK(nFd != XSOCK_INVALID && let_go(nFd) && leads_to(sLink, pWorker->sPath) == (bRoom ? 1 : 0),
            "is learnt while there is room");
    }

    CHECK(pWorker->nNames == DIRECTGATE_WORKER_NAMES_MAX, "and there is no more than that");
    xstrncpy(sBase, sizeof(sBase), pWorker->sPath);
    fixture_stop();
    CHECK(count_links() == 0 && access(sBase, F_OK) != 0, "all of it goes with the worker");

    /* A directory that takes no more links: the operation does not suffer for it */
    char sDir[XPATH_MAX];
    snprintf(sDir, sizeof(sDir), "%s/.config/directgate/run", g_sHome);
    CHECK(fixture_start(XTRUE) == 0 && make_alias(&name, sLink, "shut", 0) && chmod(sDir, 0500) == 0, "nothing can be added");
    nFd = attach_to(g_fx.worker.sBase, &name, &eAttach);
    CHECK(nFd != XSOCK_INVALID && let_go(nFd), "and it is let in");
    CHECK(geteuid() == 0 || count_links() == 0, "without the link");
    CHECK(chmod(sDir, 0700) == 0, "open it again");
    fixture_stop();
    return 0;
}

/* What a killed worker leaves: a name must not lead to whoever has its slot next */
static int test_names_left(void)
{
    directgate_worker_setup_t setup;
    directgate_worker_t dead, next;
    directgate_worker_name_t part, whole;
    char sBase[DIRECTGATE_WORKER_PATH_MAX], sPart[DIRECTGATE_WORKER_PATH_MAX], sWhole[DIRECTGATE_WORKER_PATH_MAX];
    XSOCKET nFd = XSOCK_INVALID;
    uint32_t nSessionId = 0;

    CHECK(make_base(sBase, sizeof(sBase), "id-1") == XSTDOK && make_alias(&part, sPart, "relay1", 0) &&
        make_alias(&whole, sWhole, "relay1-vps", 0), "names for a device");
    fill_setup(&setup, sBase);
    setup.name = part;
    DirectGate_Worker_Init(&dead, &setup, &g_route);
    CHECK(DirectGate_Worker_Listen(&dead) == XSTDOK && leads_to(sPart, dead.sPath), "a worker with a name");
    close(dead.nListenFd);
    dead.nListenFd = XSOCK_INVALID;

    CHECK(count_links() == 1 && DirectGate_Worker_Attach(part.sBase, NULL, NULL, &nFd, &nSessionId) == DIRECTGATE_WORKER_NONE,
        "killed, it leaves the name, which finds nobody");

    setup.name = whole;
    DirectGate_Worker_Init(&next, &setup, &g_route);
    CHECK(DirectGate_Worker_Listen(&next) == XSTDOK && !strcmp(next.sPath, dead.sPath), "the next one has its slot");
    CHECK(leads_to(sWhole, next.sPath) && count_links() == 1 && access(sPart, F_OK) != 0, "and its own name, not the dead one's");

    /* While a live one's stays where it is, whoever else starts */
    directgate_worker_t other;
    CHECK(make_base(sBase, sizeof(sBase), "id-2") == XSTDOK, "another device");
    fill_setup(&setup, sBase);
    DirectGate_Worker_Init(&other, &setup, &g_route);
    CHECK(DirectGate_Worker_Listen(&other) == XSTDOK && leads_to(sWhole, next.sPath), "a live one's name is not cleared away");
    DirectGate_Worker_Destroy(&other);
    CHECK(leads_to(sWhole, next.sPath), "nor taken by another that ends");
    DirectGate_Worker_Destroy(&next);
    CHECK(count_links() == 0, "it goes with its own");
    return 0;
}

/* ---- one that never answers ---- */

/* How many have asked something of a socket nobody serves. Those that only looked whether somebody is there have not. */
static int count_asked(XSOCKET nListener)
{
    char sHello[256];
    int nFd, nAsked = 0;

    while ((nFd = accept(nListener, NULL, NULL)) >= 0)
    {
        if (recv(nFd, sHello, sizeof(sHello), MSG_DONTWAIT) > 0) nAsked++;
        close(nFd);
    }

    return nAsked;
}

/* A worker that is stuck: an operation waits for it once, and not again - not for another name of the same device,
   nor when it makes room, nor when it attaches to the worker it has started instead */
static int test_silent(void)
{
    directgate_worker_attach_t eAttach;
    directgate_worker_setup_t setup;
    directgate_worker_t stuck;
    directgate_worker_silent_t first = { .nCount = 0 }, second = { .nCount = 0 }, full = { .nCount = DIRECTGATE_WORKERS_MAX };
    char sBase[DIRECTGATE_WORKER_PATH_MAX], sLink[DIRECTGATE_WORKER_PATH_MAX];

    CHECK(make_base(sBase, sizeof(sBase), "box") == XSTDOK, "a name");
    fill_setup(&setup, sBase);
    CHECK(make_alias(&setup.name, sLink, "relay1", 0), "and another for the same");
    DirectGate_Worker_Init(&stuck, &setup, &g_route);
    CHECK(DirectGate_Worker_Listen(&stuck) == XSTDOK && leads_to(sLink, stuck.sPath), "a worker that answers nobody");

    /* All at once, as each of them waits as long as it may */
    caller_t callers[] = {
        { .pBase = setup.name.sBase, .pSilent = &first, .nFd = XSOCK_INVALID },
        { .pBase = sBase, .pSilent = &full, .nFd = XSOCK_INVALID },
        { .nCount = 1, .pSilent = &second, .nRoom = XSTDERR }
    };

    xthread_t threads[XARR_SIZE(callers)];
    for (size_t i = 0; i < XARR_SIZE(callers); i++)
        CHECK(XThread_Create(&threads[i], i < 2 ? attach_thread : room_thread, &callers[i], XFALSE) == XSTDOK, "ask it");

    for (size_t i = 0; i < XARR_SIZE(callers); i++) XThread_Join(&threads[i]);
    CHECK(callers[0].eAttach == DIRECTGATE_WORKER_BUSY && first.nCount == 1, "one that wants it waits, and remembers");
    CHECK(callers[1].eAttach == DIRECTGATE_WORKER_BUSY && full.nCount == DIRECTGATE_WORKERS_MAX, "unless it has no room to");
    CHECK(callers[2].nRoom == XSTDNON && second.nCount == 1, "and so does one that wants its place");
    CHECK(count_asked(stuck.nListenFd) == 3, "each has asked it once");
    CHECK(attach_past(sBase, NULL, &first, &eAttach) == XSOCK_INVALID && eAttach == DIRECTGATE_WORKER_BUSY,
        "from then on it is as good as busy");

    /* With a worker that does answer in the next slot */
    CHECK(fixture_start(XTRUE) == 0 && strstr(g_fx.worker.sPath, "-1.sock") != NULL, "another for the same device");
    XSOCKET nFd = attach_past(sBase, NULL, &first, &eAttach);
    CHECK(nFd != XSOCK_INVALID && g_fx.worker.pLink != NULL, "goes to the one that waited by another name");
    CHECK(make_room_past(2, &first) == XSTDNON && !g_fx.worker.bOver, "there is no room while it is at work");
    CHECK(let_go(nFd), "that one is done");
    nFd = attach_past(sBase, NULL, &second, &eAttach);
    CHECK(nFd != XSOCK_INVALID && let_go(nFd), "and to the one that had waited for room");
    CHECK(make_room_past(2, &first) == XSTDOK && g_fx.worker.bOver, "idle, it makes room");
    CHECK(count_asked(stuck.nListenFd) == 0 && first.nCount == 1, "and none of that was asked of the one that is stuck");
    fixture_stop();

    DirectGate_Worker_Destroy(&stuck);
    CHECK(attach_past(sBase, NULL, &first, &eAttach) == XSOCK_INVALID && eAttach == DIRECTGATE_WORKER_NONE, "gone, it is none");
    return 0;
}

/* ---- one operation after another ---- */

static int test_operations(void)
{
    directgate_worker_attach_t eAttach;
    char sFrame[4096];

    /* Until the connection is there, whoever comes is told to make its own */
    CHECK(fixture_start(XFALSE) == 0, "a worker that is still connecting");
    CHECK(DirectGate_Worker_GetWaitMs(&g_fx.worker) == 100, "looks often at whoever started it");
    attach(&eAttach);
    CHECK(eAttach == DIRECTGATE_WORKER_BUSY, "before the connection is open it is busy");

    DirectGate_Worker_Open(&g_fx.worker, WORKER_SID);
    XSOCKET nFd = attach(&eAttach);
    CHECK(eAttach == DIRECTGATE_WORKER_ATTACHED && nFd != XSOCK_INVALID, "open, it takes an operation, and names its session");
    CHECK(g_fx.sSent[0] == '\0', "which costs the device nothing");

    attach(&eAttach);
    CHECK(eAttach == DIRECTGATE_WORKER_BUSY, "one at a time");

    /* Its messages go to the device as they are */
    CHECK(raw_package(nFd, DirectGate_Proto_BuildExec("start", NULL, NULL, WORKER_SID), NULL) &&
        raw_package(nFd, DirectGate_Proto_BuildExec("input", NULL, NULL, WORKER_SID), "typed"), "send a command");
    SERVE_UNTIL(strstr(g_fx.sSent, "[typed];") != NULL);
    CHECK(!strcmp(g_fx.sSent, "exec start 7 [];exec input 7 [typed];"), "each with its payload, in order");

    g_fx.sSent[0] = '\0';
    CHECK(raw_package(nFd, DirectGate_Proto_BuildManager("list", NULL, "/srv", NULL, WORKER_SID), NULL) &&
        raw_package(nFd, DirectGate_Proto_BuildFileChunk("up-1", 0), "piece"), "send file operations");
    SERVE_UNTIL(strstr(g_fx.sSent, "[piece];") != NULL);
    CHECK(!strcmp(g_fx.sSent, "manager list 7 [];file chunk 0 [piece];"), "a transfer's messages carry no session of their own");

    /* And the device's to it: those an operation has a use for, byte for byte */
    DirectGate_Worker_OnPackage(&g_fx.worker, DIRECTGATE_PKG_DATA, (const uint8_t*)"shell", 5);
    DirectGate_Worker_OnPackage(&g_fx.worker, DIRECTGATE_PKG_EXEC, (const uint8_t*)"a\0b", 3);
    DirectGate_Worker_OnPackage(&g_fx.worker, DIRECTGATE_PKG_ERROR, (const uint8_t*)"err", 3);
    CHECK(raw_next(nFd, sFrame, sizeof(sFrame)) == 4 && memcmp(sFrame, "Pa\0b", 4) == 0, "a shell's output is not among them");
    CHECK(raw_next(nFd, sFrame, sizeof(sFrame)) == 4 && memcmp(sFrame, "Perr", 4) == 0, "an error is");

    /* Over, with nothing left of it: the connection waits for the next */
    CHECK(raw_frame(nFd, DIRECTGATE_WORKER_DONE, "1", 1) && raw_is_closed(nFd), "the worker hangs up when it is told so");
    close(nFd);
    CHECK(g_fx.worker.pLink == NULL && !g_fx.worker.bOver && DirectGate_Worker_GetWaitMs(&g_fx.worker) == 1000, "and rests");
    DirectGate_Worker_OnPackage(&g_fx.worker, DIRECTGATE_PKG_EXEC, (const uint8_t*)"late", 4);

    nFd = attach(&eAttach);
    CHECK(eAttach == DIRECTGATE_WORKER_ATTACHED, "the next one is taken");
    CHECK(raw_package(nFd, DirectGate_Proto_BuildExec("start", NULL, NULL, WORKER_SID), NULL), "and sends its own");
    DirectGate_Worker_OnPackage(&g_fx.worker, DIRECTGATE_PKG_STATUS, (const uint8_t*)"mine", 4);
    CHECK(raw_next(nFd, sFrame, sizeof(sFrame)) == 5 && memcmp(sFrame, "Pmine", 5) == 0, "hearing nothing that came before it");
    SERVE_UNTIL(strstr(g_fx.sSent, "exec start") != NULL);

    /* Something may be left of it on the device: only the connection's end takes that away */
    CHECK(raw_frame(nFd, DIRECTGATE_WORKER_DONE, "0", 1) && raw_is_closed(nFd), "an operation that was cut short");
    close(nFd);
    SERVE_UNTIL(!g_fx.bRunning);
    CHECK(!g_fx.bRunning && g_fx.worker.bOver && access(g_fx.worker.sPath, F_OK) != 0, "ends the connection and its name");
    fixture_stop();

    /* As does one that is killed */
    CHECK(fixture_start(XTRUE) == 0, "another worker");
    nFd = attach(&eAttach);
    CHECK(nFd != XSOCK_INVALID, "an operation");
    CHECK(raw_package(nFd, DirectGate_Proto_BuildExec("start", NULL, NULL, WORKER_SID), NULL), "that starts a command");
    SERVE_UNTIL(g_fx.sSent[0]);
    close(nFd);
    SERVE_UNTIL(!g_fx.bRunning);
    CHECK(!g_fx.bRunning, "and goes without a word ends the connection");
    fixture_stop();

    /* Unless it never asked anything of the device */
    CHECK(fixture_start(XTRUE) == 0, "another worker");
    nFd = attach(&eAttach);
    CHECK(nFd != XSOCK_INVALID, "an operation");
    close(nFd);
    SERVE_UNTIL(g_fx.worker.pLink == NULL);
    CHECK(g_fx.worker.pLink == NULL && !g_fx.worker.bOver, "one that asked nothing of the device changes nothing");
    nFd = attach(&eAttach);
    CHECK(nFd != XSOCK_INVALID && raw_frame(nFd, DIRECTGATE_WORKER_DONE, "0", 1) && raw_is_closed(nFd) && !g_fx.worker.bOver,
        "and so when it says it was cut short");
    close(nFd);
    fixture_stop();
    return 0;
}

/* ---- nothing but the operation's own goes to the device ---- */

static int test_refusals(void)
{
    directgate_worker_attach_t eAttach;

    /* Before it is let in, a peer may say one thing */
    static const struct { char cKind; const char *pBody; const char *pWhy; } openings[] = {
        { DIRECTGATE_WORKER_PACKAGE, "x", "a message before the hello" },
        { DIRECTGATE_WORKER_DONE, "1", "an end before the hello" },
        { DIRECTGATE_WORKER_REPLY, "{\"status\":\"ok\"}", "an answer nobody asked for" },
        { DIRECTGATE_WORKER_HELLO, "not json", "a hello that is not JSON" },
        { DIRECTGATE_WORKER_HELLO, "{\"op\":\"steal\"}", "a hello that asks for something else" },
        { DIRECTGATE_WORKER_HELLO, "{\"op\":7}", "a hello whose op is no word" },
        { DIRECTGATE_WORKER_HELLO, "[]", "a hello that is no object" }
    };

    CHECK(fixture_start(XTRUE) == 0, "a worker");
    for (size_t i = 0; i < XARR_SIZE(openings); i++)
    {
        int nFd = raw_connect(g_fx.worker.sPath);
        CHECK(nFd >= 0 && raw_frame(nFd, openings[i].cKind, openings[i].pBody, strlen(openings[i].pBody)), "a wrong opening");
        CHECK(raw_is_closed(nFd), openings[i].pWhy);
        close(nFd);
    }

    int nFd = raw_connect(g_fx.worker.sPath);
    CHECK(raw_send(nFd, "GET / HTTP/1.1\r\n\r\n", 18) && raw_is_closed(nFd), "another protocol is hung up on");
    close(nFd);

    nFd = raw_connect(g_fx.worker.sPath);
    const uint8_t large[] = { DIRECTGATE_WORKER_HELLO, 0, 0, 0x10, 0x01 };
    CHECK(raw_send(nFd, large, sizeof(large)) && raw_is_closed(nFd), "a hello over its limit is not waited for");
    close(nFd);

    /* All there, and one that would be let in but for its size */
    xbyte_buffer_t padded;
    XByteBuffer_Init(&padded, XSTDNON, XFALSE);
    CHECK(XByteBuffer_AddFmt(&padded, "{\"op\":\"attach\",\"pad\":\"%*s\"}", (int)DIRECTGATE_WORKER_HELLO_MAX, "") > 0, "hello");
    nFd = raw_connect(g_fx.worker.sPath);
    CHECK(raw_frame(nFd, DIRECTGATE_WORKER_HELLO, padded.pData, padded.nUsed) && raw_is_closed(nFd), "nor answered");
    XByteBuffer_Clear(&padded);
    close(nFd);

    /* A hello with more after it, in one piece: whoever does that did not wait to be let in */
    xbyte_buffer_t both;
    XByteBuffer_Init(&both, XSTDNON, XFALSE);
    DirectGate_Worker_AddFrame(&both, DIRECTGATE_WORKER_HELLO, (const uint8_t*)g_pAttach, strlen(g_pAttach));
    DirectGate_Worker_AddFrame(&both, DIRECTGATE_WORKER_DONE, (const uint8_t*)"1", 1);
    nFd = raw_connect(g_fx.worker.sPath);
    CHECK(raw_send(nFd, both.pData, both.nUsed) && raw_is_closed(nFd), "nor may anything follow the hello");
    XByteBuffer_Clear(&both);
    close(nFd);

    CHECK(g_fx.sSent[0] == '\0' && !g_fx.worker.bOver && g_fx.worker.pLink == NULL && g_fx.worker.nPeers == 0,
        "none of them reached the device, or got in anybody's way");

    /* A hello in pieces is one all the same */
    char sReply[512];
    nFd = raw_connect(g_fx.worker.sPath);
    const uint8_t header[] = { DIRECTGATE_WORKER_HELLO, 0, 0, 0, (uint8_t)strlen(g_pAttach) };
    CHECK(raw_send(nFd, header, 3), "half a header");
    serve_some();
    CHECK(raw_send(nFd, header + 3, 2) && raw_send(nFd, g_pAttach, strlen(g_pAttach)), "and the rest");
    CHECK(raw_next(nFd, sReply, sizeof(sReply)) && strstr(sReply, "\"status\":\"ok\"") != NULL &&
        strstr(sReply, "Test Device") != NULL, "are one hello");
    close(nFd);
    fixture_stop();

    /* Let in, an operation may send what an operation has to say, for its own session */
    for (int i = 0; i < 9; i++)
    {
        CHECK(fixture_start(XTRUE) == 0, "a worker");
        XSOCKET nLink = attach(&eAttach);
        CHECK(nLink != XSOCK_INVALID, "an operation");

        int nSent = 0;
        if (i == 0) nSent = raw_package(nLink, DirectGate_Proto_BuildExec("start", NULL, NULL, WORKER_SID + 1), NULL);
        if (i == 1) nSent = raw_package(nLink, DirectGate_Proto_BuildData(WORKER_SID), "typed into a shell");
        if (i == 2) nSent = raw_package(nLink, DirectGate_Proto_BuildCmd("start", NULL, "desktop", NULL, WORKER_SID), NULL);
        if (i == 3) nSent = raw_package(nLink, DirectGate_Proto_BuildAdmin("add-key", "AAAA", NULL, NULL, WORKER_SID), NULL);
        if (i == 4) nSent = raw_package(nLink, DirectGate_Proto_BuildWebRTC("offer", WORKER_SID), NULL);
        if (i == 5) nSent = raw_frame(nLink, DIRECTGATE_WORKER_PACKAGE, "junk", 4);
        if (i == 6) nSent = raw_frame(nLink, DIRECTGATE_WORKER_HELLO, g_pAttach, strlen(g_pAttach));
        if (i == 7) nSent = raw_frame(nLink, DIRECTGATE_WORKER_PACKAGE, NULL, 0);
        if (i == 8) nSent = raw_package(nLink, DirectGate_Proto_BuildKeepalive("ping", WORKER_SID), NULL);

        CHECK(nSent && raw_is_closed(nLink), "anything else puts it out");
        CHECK(g_fx.sSent[0] == '\0', "and goes nowhere");
        CHECK(!g_fx.worker.bOver, "with nothing of it on the device, the connection stays");
        close(nLink);
        fixture_stop();
    }

    /* The route is gone by the time a message is to take it */
    CHECK(fixture_start(XTRUE) == 0, "a worker");
    XSOCKET nLink = attach(&eAttach);
    g_fx.bSendFails = XTRUE;
    CHECK(raw_package(nLink, DirectGate_Proto_BuildExec("start", NULL, NULL, WORKER_SID), NULL) && raw_is_closed(nLink),
        "a message that cannot be sent ends the operation");
    SERVE_UNTIL(!g_fx.bRunning);
    CHECK(!g_fx.bRunning, "and the connection");
    close(nLink);
    fixture_stop();
    return 0;
}

/* No descriptor above those open now; the limit it had is in pOld */
static int limit_descriptors(struct rlimit *pOld)
{
    int nFree = dup(STDIN_FILENO);
    if (nFree < 0 || getrlimit(RLIMIT_NOFILE, pOld) != 0) return 0;
    close(nFree);

    struct rlimit low = { .rlim_cur = (rlim_t)nFree, .rlim_max = pOld->rlim_max };
    return setrlimit(RLIMIT_NOFILE, &low) == 0;
}

static int test_descriptors(void)
{
    directgate_worker_attach_t eAttach;
    struct rlimit limit;
    CHECK(fixture_start(XTRUE) == 0, "a worker");

    int nPeer = raw_connect(g_fx.worker.sPath);
    CHECK(nPeer >= 0 && limit_descriptors(&limit), "a peer at the door, and no descriptor to let it in with");
    serve_some();
    CHECK(g_fx.worker.nPeers == 0 && !g_fx.worker.bOver, "it is not let in, and the worker goes on");
    CHECK(!(g_fx.worker.pListener->nEvents & XPOLLIN), "not looking again and again at who it cannot let in");
    CHECK(setrlimit(RLIMIT_NOFILE, &limit) == 0, "there are descriptors again");

    g_nNowMs += DIRECTGATE_WORKER_ACCEPT_MS - 1;
    serve_some();
    CHECK(!(g_fx.worker.pListener->nEvents & XPOLLIN), "for a moment");
    g_nNowMs += 1;
    serve_some();
    CHECK(g_fx.worker.pListener->nEvents & XPOLLIN, "and then it looks");

    XSOCKET nLink = attach(&eAttach);
    CHECK(eAttach == DIRECTGATE_WORKER_ATTACHED && nLink != XSOCK_INVALID, "and the door opens again");
    close(nLink);
    close(nPeer);
    fixture_stop();

    /* Nor can a worker be started without them */
    directgate_worker_setup_t setup;
    fill_setup(&setup, "/some/name");
    CHECK(limit_descriptors(&limit), "no descriptors for pipes");
    directgate_worker_verdict_t eVerdict = DirectGate_Worker_Start("/bin/true", &setup, NULL, NULL, 0);
    CHECK(setrlimit(RLIMIT_NOFILE, &limit) == 0 && eVerdict == DIRECTGATE_WORKER_FAILED, "start no worker");
    return 0;
}

static int test_peers(void)
{
    directgate_worker_attach_t eAttach;
    int fds[DIRECTGATE_WORKER_PEERS_MAX + 1];
    CHECK(fixture_start(XTRUE) == 0, "a worker");

    /* Let in first: the silent ones have a time limit, and it has none */
    XSOCKET nLink = attach(&eAttach);
    CHECK(nLink != XSOCK_INVALID, "an operation");

    for (size_t i = 0; i < DIRECTGATE_WORKER_PEERS_MAX - 1; i++)
        CHECK((fds[i] = raw_connect(g_fx.worker.sPath)) >= 0, "a silent peer");

    SERVE_UNTIL(g_fx.worker.nPeers == DIRECTGATE_WORKER_PEERS_MAX);
    CHECK(g_fx.worker.nPeers == DIRECTGATE_WORKER_PEERS_MAX, "as many as may be in at once");

    int nExtra = raw_connect(g_fx.worker.sPath);
    uint32_t nMost = 0;
    for (int i = 0; i < 20; i++)
    {
        serve();
        if (g_fx.worker.nPeers > nMost) nMost = g_fx.worker.nPeers;
    }

    CHECK(nExtra >= 0 && nMost <= DIRECTGATE_WORKER_PEERS_MAX && raw_is_closed(nExtra), "one more is put out at the door");
    close(nExtra);

    CHECK(raw_is_closed(fds[0]), "and one that says nothing after a while");
    for (size_t i = 0; i < DIRECTGATE_WORKER_PEERS_MAX - 1; i++)
    {
        CHECK(raw_is_closed(fds[i]), "each of them");
        close(fds[i]);
    }

    CHECK(g_fx.worker.nPeers == 1 && g_fx.worker.pLink != NULL, "the operation stays, however long it takes");
    CHECK(raw_frame(nLink, DIRECTGATE_WORKER_DONE, "1", 1) && raw_is_closed(nLink), "until it is over");
    close(nLink);
    fixture_stop();
    return 0;
}

/* ---- a connection that only looks alive ---- */

typedef struct {
    caller_t caller;
    xthread_t thread;
} pending_t;

static int pending_start(pending_t *pPending)
{
    memset(pPending, 0, sizeof(*pPending));
    pPending->caller.pBase = g_fx.sBase;
    pPending->caller.nFd = XSOCK_INVALID;
    return XThread_Create(&pPending->thread, attach_thread, &pPending->caller, XFALSE) == XSTDOK;
}

static directgate_worker_attach_t pending_finish(pending_t *pPending)
{
    while (!XSYNC_ATOMIC_GET(&pPending->caller.bDone)) serve();
    XThread_Join(&pPending->thread);
    if (pPending->caller.nFd != XSOCK_INVALID) close(pPending->caller.nFd);
    return pPending->caller.eAttach;
}

static int test_liveness(void)
{
    directgate_worker_attach_t eAttach;
    pending_t pending;

    /* Heard from a moment ago: taken at its word */
    CHECK(fixture_start(XTRUE) == 0, "a worker");
    g_nNowMs += DIRECTGATE_WORKER_FRESH_MS - 1;
    XSOCKET nFd = attach(&eAttach);
    CHECK(nFd != XSOCK_INVALID && !g_fx.sSent[0], "a device heard from lately is not asked");
    close(nFd);
    SERVE_UNTIL(g_fx.worker.pLink == NULL);

    /* Not for a while: asked, and the operation waits for the answer */
    g_nNowMs += 1;
    CHECK(pending_start(&pending), "an operation comes after a rest");
    SERVE_UNTIL(g_fx.worker.pWaiting != NULL);
    CHECK(!strcmp(g_fx.sSent, "keepalive ping 7 [];"), "the device is asked whether it is there");
    attach(&eAttach);
    CHECK(eAttach == DIRECTGATE_WORKER_BUSY, "and whoever comes meanwhile is told it is taken");
    serve_some();
    CHECK(!XSYNC_ATOMIC_GET(&pending.caller.bDone), "nothing is said until it answers");
    g_nNowMs += DIRECTGATE_WORKER_PONG_MS - 1;
    DirectGate_Worker_OnHeard(&g_fx.worker);
    CHECK(pending_finish(&pending) == DIRECTGATE_WORKER_ATTACHED, "it answers, and the operation is let in");
    SERVE_UNTIL(g_fx.worker.pLink == NULL);

    /* No answer: there is no connection, and the operation makes one */
    g_fx.sSent[0] = '\0';
    g_nNowMs += DIRECTGATE_WORKER_FRESH_MS;
    CHECK(pending_start(&pending), "an operation comes after another rest");
    SERVE_UNTIL(g_fx.worker.pWaiting != NULL);
    g_nNowMs += DIRECTGATE_WORKER_PONG_MS;
    CHECK(pending_finish(&pending) == DIRECTGATE_WORKER_NONE, "a device that does not answer is not there");
    SERVE_UNTIL(!g_fx.bRunning);
    CHECK(!g_fx.bRunning && !strcmp(g_fx.sSent, "keepalive ping 7 [];"), "and the connection ends, with nothing else sent on it");
    fixture_stop();

    /* Whoever waited is gone before the answer */
    CHECK(fixture_start(XTRUE) == 0, "a worker");
    g_nNowMs += DIRECTGATE_WORKER_FRESH_MS;
    int nRaw = raw_connect(g_fx.worker.sPath);
    CHECK(raw_frame(nRaw, DIRECTGATE_WORKER_HELLO, g_pAttach, strlen(g_pAttach)), "an operation asks");
    SERVE_UNTIL(g_fx.worker.pWaiting != NULL);
    close(nRaw);
    SERVE_UNTIL(g_fx.worker.pWaiting == NULL);
    DirectGate_Worker_OnHeard(&g_fx.worker);
    nFd = attach(&eAttach);
    CHECK(nFd != XSOCK_INVALID, "and leaves the connection to the next");
    close(nFd);
    fixture_stop();

    /* The question itself cannot be sent; the transport is known to be down; its life is over: "gone", so that the one
       who asked keeps a new one - "busy" would have it connect and keep nothing */
    for (int i = 0; i < 3; i++)
    {
        CHECK(fixture_start(XTRUE) == 0, "a worker");
        char sReply[256];
        if (i == 0) { g_nNowMs += DIRECTGATE_WORKER_FRESH_MS; g_fx.bSendFails = XTRUE; }
        if (i == 1) g_fx.bAlive = XFALSE;

        /* Before the loop notices by itself */
        nRaw = raw_connect(g_fx.worker.sPath);
        CHECK(raw_frame(nRaw, DIRECTGATE_WORKER_HELLO, g_pAttach, strlen(g_pAttach)), "an operation asks");
        if (i == 2) g_fx.worker.nStartMs = g_nNowMs - WORKER_LIFE_SEC * 1000ULL;
        XAPI_Service(&g_fx.api, 5);
        while (g_fx.worker.nPeers == 0) XAPI_Service(&g_fx.api, 5);
        XAPI_Service(&g_fx.api, 5);
        CHECK(raw_next(nRaw, sReply, sizeof(sReply)) && strstr(sReply, "\"status\":\"gone\"") != NULL, "it is told so");
        CHECK(raw_is_closed(nRaw) && access(g_fx.worker.sPath, F_OK) != 0, "and the name is free by then");
        close(nRaw);
        fixture_stop();
    }

    return 0;
}

/* ---- how long it lasts ---- */

static int test_limits(void)
{
    directgate_worker_attach_t eAttach;
    CHECK(fixture_start(XTRUE) == 0, "a worker");
    g_nNowMs += WORKER_IDLE_SEC * 1000ULL - 1;
    serve_some();
    CHECK(g_fx.bRunning, "it waits out its idle time");

    /* An operation starts it over, and is never cut off by it */
    DirectGate_Worker_OnHeard(&g_fx.worker);
    XSOCKET nFd = attach(&eAttach);
    CHECK(nFd != XSOCK_INVALID, "an operation in time");
    g_nNowMs += WORKER_IDLE_SEC * 2000ULL;
    serve_some();
    CHECK(g_fx.bRunning && g_fx.worker.pLink != NULL, "a running operation is not idle");
    CHECK(raw_frame(nFd, DIRECTGATE_WORKER_DONE, "1", 1) && raw_is_closed(nFd), "it ends");
    close(nFd);
    g_nNowMs += WORKER_IDLE_SEC * 1000ULL - 1;
    serve_some();
    CHECK(g_fx.bRunning, "the idle time counts from its end");
    g_nNowMs += 1;
    SERVE_UNTIL(!g_fx.bRunning);
    CHECK(!g_fx.bRunning && access(g_fx.worker.sPath, F_OK) != 0, "and then the connection ends");
    fixture_stop();

    /* The longest life: not under an operation, but right after it */
    CHECK(fixture_start(XTRUE) == 0, "a worker");
    nFd = attach(&eAttach);
    CHECK(nFd != XSOCK_INVALID, "an operation");
    g_nNowMs += WORKER_LIFE_SEC * 1000ULL;
    serve_some();
    CHECK(g_fx.bRunning && !g_fx.worker.bOver, "outlives the connection's longest life");
    CHECK(raw_frame(nFd, DIRECTGATE_WORKER_DONE, "1", 1) && raw_is_closed(nFd), "until it is over");
    close(nFd);
    SERVE_UNTIL(!g_fx.bRunning);
    CHECK(!g_fx.bRunning, "and so is the connection");
    fixture_stop();
    return 0;
}

/* ---- dg disconnect ---- */

static int test_disconnect(void)
{
    directgate_worker_attach_t eAttach;
    const char *pNames[] = { "dev-0001", "DEV-0001", "box", "BOX", "Test Device", "TEST DEVICE", NULL };
    const char *pOthers[] = { "other", "dev-000", "Test Device 2", "Test Devic", "Test", "T", "bo" };

    for (size_t i = 0; i < XARR_SIZE(pNames); i++)
    {
        CHECK(fixture_start(XTRUE) == 0, "a worker");
        for (size_t k = 0; !i && k < XARR_SIZE(pOthers); k++)
            CHECK(disconnect_device(pOthers[k]) == 0 && !g_fx.worker.bRetiring, "another name is not its, nor part of its own");
        CHECK(disconnect_device(pNames[i]) == 1, "any of its own ends it, and so does no name at all");
        SERVE_UNTIL(!g_fx.bRunning);
        CHECK(!g_fx.bRunning && access(g_fx.worker.sPath, F_OK) != 0, "with its socket");
        fixture_stop();
    }

    /* With an operation on it */
    CHECK(fixture_start(XTRUE) == 0, "a worker");
    XSOCKET nFd = attach(&eAttach);
    CHECK(nFd != XSOCK_INVALID, "an operation");
    CHECK(raw_package(nFd, DirectGate_Proto_BuildExec("start", NULL, NULL, WORKER_SID), NULL), "that starts a command");
    SERVE_UNTIL(g_fx.sSent[0]);

    char sReply[512];
    int nRaw = raw_connect(g_fx.worker.sPath);
    CHECK(raw_frame(nRaw, DIRECTGATE_WORKER_HELLO, "{\"op\":\"close\"}", 14) && raw_next(nRaw, sReply, sizeof(sReply)) &&
        strstr(sReply, "\"running\":true") != NULL, "whoever ends the connection is told something runs on it");
    close(nRaw);
    serve_some();
    CHECK(g_fx.bRunning && !g_fx.worker.bOver && access(g_fx.worker.sPath, F_OK) != 0, "it is left to finish, the last one");

    DirectGate_Worker_OnPackage(&g_fx.worker, DIRECTGATE_PKG_EXEC, (const uint8_t*)"out", 3);
    CHECK(raw_next(nFd, sReply, sizeof(sReply)) == 4 && !strcmp(sReply, "Pout"), "its output still comes");
    CHECK(raw_frame(nFd, DIRECTGATE_WORKER_DONE, "1", 1) && raw_is_closed(nFd), "it ends well");
    close(nFd);
    SERVE_UNTIL(!g_fx.bRunning);
    CHECK(!g_fx.bRunning, "and the connection with it, all the same");
    fixture_stop();

    /* While the connection is still being made: it serves the operation it is made for, and no other */
    CHECK(fixture_start(XFALSE) == 0, "a worker that is still connecting");
    CHECK(disconnect_device(NULL) == 1 && g_fx.worker.bRetiring && !g_fx.worker.bOver, "is told to end");
    fixture_stop();

    /* Two names that start alike, and two connections to one of them: each is ended by its own name alone */
    CHECK(fixture_start(XTRUE) == 0, "a worker");
    directgate_worker_t *pOne = fixture_add("relay1"), *pAgain = fixture_add("relay1"), *pTen = fixture_add("relay10");
    CHECK(pOne != NULL && pAgain != NULL && pTen != NULL, "and three more");
    const char *pSaid = disconnect_says("relay");
    CHECK(!pOne->bOver && !pAgain->bOver && !pTen->bOver, "none of them is called that");
    CHECK(!strncmp(pSaid, "  Kept open: ", 13) && strstr(pSaid, "relay10") != NULL && strstr(pSaid, "Test Device") != NULL &&
        strstr(pSaid, ". 'dg disconnect' alone ends them all.\n") != NULL, "and dg says what there is to choose from");

    CHECK(!strcmp(disconnect_says("relay1"), "  Disconnected from relay1: 2 connections.\n"), "relay1 is, twice");
    CHECK(pOne->bOver && pAgain->bOver && !pTen->bOver && !g_fx.worker.bOver, "relay10 is not");
    CHECK(!strcmp(disconnect_says("relay10"), "  Disconnected from relay10.\n") && pTen->bOver, "but for its own name");
    CHECK(!strcmp(disconnect_says("relay1"), "  Kept open: Test Device. 'dg disconnect' alone ends them all.\n"),
        "what is gone is not kept");

    /* What runs is left to end, and said to be running */
    nFd = attach(&eAttach);
    CHECK(nFd != XSOCK_INVALID && fixture_add("box") != NULL && fixture_add("box") != NULL, "one at work, and two idle");
    XSOCKET nAlso = attach(&eAttach);
    CHECK(nAlso != XSOCK_INVALID, "and then one");
    CHECK(!strcmp(disconnect_says(NULL), "  Disconnected from Test Device.\n"
        "  2 operations are running on Test Device: their connections close when they end.\n"), "without a name, all of them");
    CHECK(!strcmp(disconnect_says(NULL), ""), "and then there are none");
    close(nFd);
    close(nAlso);
    fixture_stop();

    CHECK(fixture_start(XTRUE) == 0, "a worker");
    nFd = attach(&eAttach);
    CHECK(!strcmp(disconnect_says("box"), "  An operation is running on Test Device: the connection closes when it ends.\n"),
        "one operation is told as one");
    close(nFd);
    fixture_stop();
    return 0;
}

/* ---- the connection's end, under an operation ---- */

static int test_end(void)
{
    directgate_worker_attach_t eAttach;
    char sFrame[512];

    CHECK(fixture_start(XTRUE) == 0, "a worker");
    XSOCKET nFd = attach(&eAttach);
    CHECK(nFd != XSOCK_INVALID, "an operation");
    DirectGate_Worker_OnPackage(&g_fx.worker, DIRECTGATE_PKG_EXEC, (const uint8_t*)"last words", 10);
    DirectGate_Worker_End(&g_fx.worker, "the link broke");
    DirectGate_Worker_End(&g_fx.worker, "said once");
    CHECK(access(g_fx.worker.sPath, F_OK) != 0, "the name goes at once");
    CHECK(g_fx.bRunning && DirectGate_Worker_Service(&g_fx.worker), "the worker stays for the one who is attached");
    CHECK(raw_next(nFd, sFrame, sizeof(sFrame)) && !strcmp(sFrame, "Plast words"), "who hears what the device said last");
    CHECK(raw_next(nFd, sFrame, sizeof(sFrame)) && !strcmp(sFrame, "Lthe link broke"), "then why there is no more");
    CHECK(raw_is_closed(nFd), "and then nothing");
    SERVE_UNTIL(!g_fx.bRunning);
    CHECK(!g_fx.bRunning, "the worker is done");
    close(nFd);
    fixture_stop();

    /* Without a reason the end is all there is: that is what a closed session looks like */
    CHECK(fixture_start(XTRUE) == 0, "a worker");
    nFd = attach(&eAttach);
    DirectGate_Worker_End(&g_fx.worker, NULL);
    CHECK(raw_next(nFd, sFrame, sizeof(sFrame)) == 0 && raw_is_closed(nFd), "no reason, no word of one");
    close(nFd);
    fixture_stop();

    /* A slow reader gets all of it, however long that takes */
    static uint8_t big[256 * 1024];
    memset(big, 'b', sizeof(big));
    CHECK(fixture_start(XTRUE) == 0, "a worker");
    nFd = attach(&eAttach);
    for (int i = 0; i < 8; i++) DirectGate_Worker_OnPackage(&g_fx.worker, DIRECTGATE_PKG_FILE, big, sizeof(big));
    DirectGate_Worker_End(&g_fx.worker, NULL);
    g_nNowMs += 3600 * 1000ULL;
    serve_some();
    CHECK(g_fx.bRunning, "time alone does not take its output away");

    size_t nGot = 0;
    uint64_t nDeadlineMs = XTime_GetMonoMs() + WAIT_MS;
    static uint8_t sink[65536];
    while (XTime_GetMonoMs() < nDeadlineMs)
    {
        ssize_t nRead = read(nFd, sink, sizeof(sink));
        if (nRead > 0) nGot += (size_t)nRead;
        else if (nRead == 0 || (errno != EAGAIN && errno != EINTR)) break;
        else serve();
    }

    CHECK(nGot == 8 * (sizeof(big) + DIRECTGATE_WORKER_FRAME_HEADER), "every byte of it arrives");
    SERVE_UNTIL(!g_fx.bRunning);
    CHECK(!g_fx.bRunning, "and then the worker goes");
    close(nFd);
    fixture_stop();

    /* Somebody else at the door, saying nothing, holds it only for a moment */
    CHECK(fixture_start(XTRUE) == 0, "a worker");
    int nRaw = raw_connect(g_fx.worker.sPath);
    SERVE_UNTIL(g_fx.worker.nPeers == 1);
    DirectGate_Worker_End(&g_fx.worker, NULL);
    serve_some();
    CHECK(g_fx.bRunning, "an answer may still be on its way to it");
    g_nNowMs += DIRECTGATE_WORKER_LINGER_MS;
    serve();
    CHECK(!g_fx.bRunning, "for so long and no longer");
    close(nRaw);
    fixture_stop();
    return 0;
}

/* ---- neither side outruns the other ---- */

static int test_flow(void)
{
    directgate_worker_attach_t eAttach;
    static char sChunk[4096];
    memset(sChunk, 'c', sizeof(sChunk) - 1);

    /* The route to the device is full: the operation is not read from until it has room */
    CHECK(fixture_start(XTRUE) == 0, "a worker");
    XSOCKET nFd = attach(&eAttach);
    CHECK(nFd != XSOCK_INVALID, "an operation");
    g_fx.nQueued = DIRECTGATE_REMOTE_TX_WINDOW;
    CHECK(raw_package(nFd, DirectGate_Proto_BuildExec("input", NULL, NULL, WORKER_SID), "one") &&
        raw_package(nFd, DirectGate_Proto_BuildExec("input", NULL, NULL, WORKER_SID), "two") &&
        raw_package(nFd, DirectGate_Proto_BuildExec("input", NULL, NULL, WORKER_SID), "three"), "three messages at once");
    SERVE_UNTIL(g_fx.worker.bLinkPaused);
    serve_some();
    CHECK(!strcmp(g_fx.sSent, "exec input 7 [one];"), "one goes, and fills it");
    CHECK(DirectGate_Worker_GetWaitMs(&g_fx.worker) == 5, "nothing will say when there is room again: the worker looks");

    g_fx.nQueued = DIRECTGATE_REMOTE_TX_WINDOW - 1;
    SERVE_UNTIL(strstr(g_fx.sSent, "three") != NULL);
    CHECK(!strcmp(g_fx.sSent, "exec input 7 [one];exec input 7 [two];exec input 7 [three];"), "the rest goes once there is");
    CHECK(!g_fx.worker.bLinkPaused, "and it is read from again");

    /* An end that was behind a full route is seen too */
    g_fx.nQueued = DIRECTGATE_REMOTE_TX_WINDOW;
    CHECK(raw_package(nFd, DirectGate_Proto_BuildExec("eof", NULL, NULL, WORKER_SID), NULL) &&
        raw_frame(nFd, DIRECTGATE_WORKER_DONE, "1", 1), "a last message, and the end");
    SERVE_UNTIL(g_fx.worker.bLinkPaused);
    serve_some();
    CHECK(g_fx.worker.pLink != NULL, "the end waits its turn");
    g_fx.nQueued = 0;
    CHECK(raw_is_closed(nFd) && g_fx.worker.pLink == NULL && !g_fx.worker.bOver, "and is a clean one");
    close(nFd);

    /* The operation does not read what the device sends: the device is not read from until it does */
    nFd = attach(&eAttach);
    CHECK(nFd != XSOCK_INVALID, "another operation");
    g_fx.nPauses = 0;
    size_t nPut = 0;
    for (; !g_fx.bPaused && nPut < 64U * 1024U * 1024U; nPut += sizeof(sChunk))
        DirectGate_Worker_OnPackage(&g_fx.worker, DIRECTGATE_PKG_EXEC, (const uint8_t*)sChunk, sizeof(sChunk));
    CHECK(g_fx.bPaused && g_fx.nPauses == 1 && nPut <= 2U * DIRECTGATE_REMOTE_TX_WINDOW, "the device is held off at the window");

    uint64_t nDeadlineMs = XTime_GetMonoMs() + WAIT_MS;
    static uint8_t sink[65536];
    while (g_fx.bPaused && XTime_GetMonoMs() < nDeadlineMs)
        if (read(nFd, sink, sizeof(sink)) <= 0) serve();
    CHECK(!g_fx.bPaused, "and read from again once it is all taken");

    /* Gone while the device was held off: the next operation must hear it */
    while (!g_fx.bPaused) DirectGate_Worker_OnPackage(&g_fx.worker, DIRECTGATE_PKG_EXEC, (const uint8_t*)sChunk, sizeof(sChunk));
    close(nFd);
    SERVE_UNTIL(g_fx.worker.pLink == NULL);
    CHECK(!g_fx.bPaused, "an operation that goes leaves nothing held");
    fixture_stop();
    return 0;
}

/* ---- dg's side: whatever is at the socket's path ---- */

static int test_attach(void)
{
    char sBase[DIRECTGATE_WORKER_PATH_MAX];
    directgate_worker_setup_t setup;
    directgate_worker_t listener;
    XSOCKET nFd = 5;
    uint32_t nSessionId = 0;

    CHECK(make_base(sBase, sizeof(sBase), "impostor") == XSTDOK, "a name");
    CHECK(DirectGate_Worker_Attach(sBase, NULL, NULL, &nFd, &nSessionId) == DIRECTGATE_WORKER_NONE && nFd == XSOCK_INVALID,
        "nobody there");
    CHECK(DirectGate_Worker_Attach("", NULL, NULL, &nFd, &nSessionId) == DIRECTGATE_WORKER_NONE &&
        DirectGate_Worker_Attach(sBase, NULL, NULL, NULL, &nSessionId) == DIRECTGATE_WORKER_NONE, "or nowhere to look");

    char sLong[200];
    memset(sLong, 'x', sizeof(sLong) - 1);
    sLong[sizeof(sLong) - 1] = '\0';
    CHECK(DirectGate_Worker_Attach(sLong, NULL, NULL, &nFd, &nSessionId) == DIRECTGATE_WORKER_NONE,
        "or no path a socket can have");

    static const struct { char cKind; const char *pBody; const char *pAfter; directgate_worker_attach_t eAttach; } replies[] = {
        { 'R', "{\"status\":\"ok\",\"sessionId\":9}", "", DIRECTGATE_WORKER_ATTACHED },
        { 'R', "{\"status\":\"busy\"}", "", DIRECTGATE_WORKER_BUSY },
        { 'R', "{\"status\":\"gone\"}", "", DIRECTGATE_WORKER_NONE },
        { 'R', "{\"status\":\"ok\"}", "", DIRECTGATE_WORKER_NONE },
        { 'R', "{\"sessionId\":9}", "", DIRECTGATE_WORKER_NONE },
        { 'R', "not json", "", DIRECTGATE_WORKER_NONE },
        { 'R', "{\"status\":\"ok\",\"sessionId\":9}", "more", DIRECTGATE_WORKER_NONE },
        { 'P', "{\"status\":\"ok\",\"sessionId\":9}", "", DIRECTGATE_WORKER_NONE },
        { 'x', "{\"status\":\"ok\",\"sessionId\":9}", "", DIRECTGATE_WORKER_NONE },
        { 0, "", "", DIRECTGATE_WORKER_NONE }
    };

    for (size_t i = 0; i < XARR_SIZE(replies); i++)
    {
        fill_setup(&setup, sBase);
        DirectGate_Worker_Init(&listener, &setup, &g_route);
        CHECK(DirectGate_Worker_Listen(&listener) == XSTDOK, "something listens there");

        xbyte_buffer_t reply;
        XByteBuffer_Init(&reply, XSTDNON, XFALSE);
        if (replies[i].cKind) DirectGate_Worker_AddFrame(&reply, (directgate_worker_kind_t)replies[i].cKind,
            (const uint8_t*)replies[i].pBody, strlen(replies[i].pBody));
        if (replies[i].pAfter[0]) XByteBuffer_Add(&reply, (const uint8_t*)replies[i].pAfter, strlen(replies[i].pAfter));

        impostor_t impostor = { .nFd = (int)listener.nListenFd, .pReply = reply.pData, .nReply = reply.nUsed };
        xthread_t thread;
        CHECK(XThread_Create(&thread, impostor_thread, &impostor, XFALSE) == XSTDOK, "and answers");
        directgate_worker_attach_t eAttach = DirectGate_Worker_Attach(sBase, NULL, NULL, &nFd, &nSessionId);
        XThread_Join(&thread);
        XByteBuffer_Clear(&reply);
        DirectGate_Worker_Destroy(&listener);

        CHECK(eAttach == replies[i].eAttach, "only a worker's answer is one");
        CHECK((nFd != XSOCK_INVALID) == (eAttach == DIRECTGATE_WORKER_ATTACHED) &&
            (eAttach != DIRECTGATE_WORKER_ATTACHED || nSessionId == 9), "and only an operation let in has a connection");
        if (nFd != XSOCK_INVALID) close(nFd);
    }

    return 0;
}

/* ---- starting one ---- */

static int g_nStopAfter;
static xbool_t stop_after(void) { return g_nStopAfter > 0 && --g_nStopAfter == 0 ? XTRUE : XFALSE; }

static int write_script(const char *pPath, const char *pBody)
{
    int nFd = open(pPath, O_CREAT | O_TRUNC | O_WRONLY | O_CLOEXEC, 0700);
    if (nFd < 0) return 0;

    char sText[1024];
    int nLength = snprintf(sText, sizeof(sText), "#!/bin/sh\n[ \"$*\" = \"--worker\" ] || exit 9\n%s\n", pBody);
    int nOk = write(nFd, sText, (size_t)nLength) == nLength;
    close(nFd);
    return nOk;
}

/* Another user behind the socket, whichever side dg is on: not a word is said to them */
static int test_strangers(void)
{
#ifdef __linux__
    directgate_worker_attach_t eAttach;
    CHECK(fixture_start(XTRUE) == 0, "a worker");
    g_nStranger = 1;
    int nPeer = raw_connect(g_fx.worker.sPath);
    CHECK(nPeer >= 0 && raw_frame(nPeer, DIRECTGATE_WORKER_HELLO, g_pAttach, strlen(g_pAttach)), "another user's process asks");
    CHECK(raw_is_closed(nPeer) && g_fx.worker.nPeers == 0 && g_fx.worker.pLink == NULL, "and is put out at the door");
    close(nPeer);

    g_nStranger = 0;
    XSOCKET nLink = attach(&eAttach);
    CHECK(eAttach == DIRECTGATE_WORKER_ATTACHED, "its own user's is let in");
    close(nLink);
    fixture_stop();

    char sBase[DIRECTGATE_WORKER_PATH_MAX], sPath[DIRECTGATE_WORKER_PATH_MAX];
    directgate_worker_setup_t setup;
    directgate_worker_t listener, other;
    uint32_t nSessionId = 0;
    XSOCKET nFd = XSOCK_INVALID;

    CHECK(make_names(sBase, sPath, "stranger"), "a name");
    fill_setup(&setup, sBase);
    DirectGate_Worker_Init(&listener, &setup, &g_route);
    CHECK(DirectGate_Worker_Listen(&listener) == XSTDOK, "somebody listens there");

    g_nStranger = 1;
    eAttach = DirectGate_Worker_Attach(sBase, NULL, NULL, &nFd, &nSessionId);
    DirectGate_Worker_Init(&other, &setup, &g_route);
    XSTATUS nStatus = DirectGate_Worker_Listen(&other);
    g_nStranger = 0;

    char cSaid = 0;
    nPeer = accept(listener.nListenFd, NULL, NULL);
    CHECK(eAttach == DIRECTGATE_WORKER_NONE && nFd == XSOCK_INVALID, "another user's connection is not used");
    CHECK(nPeer >= 0 && read(nPeer, &cSaid, 1) == 0, "nor asked for anything");
    CHECK(nStatus == XSTDERR && access(sPath, F_OK) == 0, "and its socket is not taken for a dead one's");
    close(nPeer);
    DirectGate_Worker_Destroy(&other);
    DirectGate_Worker_Destroy(&listener);
#endif
    return 0;
}

static int test_start(void)
{
    char sScript[XPATH_MAX], sReason[64];
    snprintf(sScript, sizeof(sScript), "%s/fake-dg", g_sHome);
    directgate_worker_setup_t setup;
    fill_setup(&setup, "/some/name");

    static const struct { const char *pBody; directgate_worker_verdict_t eVerdict; const char *pReason; } runs[] = {
        { "cat > /dev/null; echo ready", DIRECTGATE_WORKER_READY, "" },
        { "cat > /dev/null; echo no-place", DIRECTGATE_WORKER_NO_PLACE, "" },
        { "cat > /dev/null; echo unsupported", DIRECTGATE_WORKER_UNSUPPORTED, "" },
        { "cat > /dev/null; echo key-refused", DIRECTGATE_WORKER_KEY_REFUSED, "" },
        { "cat > /dev/null; echo failed", DIRECTGATE_WORKER_FAILED, "" },
        { "cat > /dev/null; echo closed the relay says no", DIRECTGATE_WORKER_CLOSED, "the relay says no" },
        { "cat > /dev/null; printf 'rea'; printf 'dy\\n'", DIRECTGATE_WORKER_READY, "" },
        { "cat > /dev/null; printf ready", DIRECTGATE_WORKER_FAILED, "" },
        { "cat > /dev/null; echo whatever", DIRECTGATE_WORKER_FAILED, "" },
        { "cat > /dev/null; exit 1", DIRECTGATE_WORKER_FAILED, "" },
        /* Gone with its setup half read: a write to it is an error, not the end of dg */
        { "exit 1", DIRECTGATE_WORKER_FAILED, "" }
    };

    for (size_t i = 0; i < XARR_SIZE(runs); i++)
    {
        /* The setup is read in full only by a process that waits for its end: cat does, and the pipe ends when the wait does.
           So a script that has to see the end first is given the size to read instead. */
        char sBody[512];
        const char *pCat = strstr(runs[i].pBody, "cat > /dev/null; ");
        if (pCat != NULL) snprintf(sBody, sizeof(sBody), "head -c %zu > /dev/null; %s", sizeof(setup), pCat + 17);
        else snprintf(sBody, sizeof(sBody), "%s", runs[i].pBody);
        CHECK(write_script(sScript, sBody), "a stand-in for dg");

        snprintf(sReason, sizeof(sReason), "left over");
        directgate_worker_verdict_t eVerdict = DirectGate_Worker_Start(sScript, &setup, NULL, sReason, sizeof(sReason));
        CHECK(eVerdict == runs[i].eVerdict && !strcmp(sReason, runs[i].pReason), "its one line is the verdict");
    }

    /* What it says on stderr is said on dg's */
    int fds[2];
    char sSaid[256];
    CHECK(pipe(fds) == 0, "a pipe");
    int nOwn = dup(STDERR_FILENO);
    snprintf(sSaid, sizeof(sSaid), "head -c %zu > /dev/null; echo 'why it failed' >&2; echo failed; echo 'and more' >&2",
        sizeof(setup));
    CHECK(nOwn >= 0 && write_script(sScript, sSaid) && dup2(fds[1], STDERR_FILENO) >= 0, "a stand-in that explains itself");
    directgate_worker_verdict_t eVerdict = DirectGate_Worker_Start(sScript, &setup, NULL, sReason, sizeof(sReason));
    dup2(nOwn, STDERR_FILENO);
    close(nOwn);
    close(fds[1]);
    ssize_t nSaid = read(fds[0], sSaid, sizeof(sSaid) - 1);
    close(fds[0]);
    CHECK(eVerdict == DIRECTGATE_WORKER_FAILED && nSaid > 0, "it fails");
    sSaid[nSaid] = '\0';
    CHECK(!strcmp(sSaid, "why it failed\nand more\n"), "and all it said is passed on before dg goes on");

    /* Ctrl-C: the wait ends, and the one being waited for sees its stdin end */
    char sMark[128], sBody[512];
    snprintf(sMark, sizeof(sMark), "%s/stdin-ended", g_sHome);
    snprintf(sBody, sizeof(sBody), "exec 2>/dev/null; cat > /dev/null; echo x > '%s'", sMark);
    CHECK(write_script(sScript, sBody), "a stand-in that takes long");
    g_nStopAfter = 2;
    CHECK(DirectGate_Worker_Start(sScript, &setup, stop_after, sReason, sizeof(sReason)) == DIRECTGATE_WORKER_FAILED,
        "an interrupt ends the wait");
    uint64_t nDeadlineMs = XTime_GetMonoMs() + WAIT_MS;
    while (access(sMark, F_OK) != 0 && XTime_GetMonoMs() < nDeadlineMs) usleep(10000);
    CHECK(access(sMark, F_OK) == 0, "and the worker learns that nobody waits for it");
    unlink(sMark);
    unlink(sScript);

    CHECK(DirectGate_Worker_Start(sScript, &setup, NULL, NULL, 0) == DIRECTGATE_WORKER_FAILED, "without a dg nothing is kept");
    CHECK(DirectGate_Worker_Start("", &setup, NULL, NULL, 0) == DIRECTGATE_WORKER_FAILED &&
        DirectGate_Worker_Start(sScript, NULL, NULL, NULL, 0) == DIRECTGATE_WORKER_FAILED, "nor can nothing be started");
    while (waitpid(-1, NULL, WNOHANG) > 0);
    return 0;
}

/* ---- what a worker says, and lets go of ---- */

static int report_in_child(directgate_worker_verdict_t eVerdict, const char *pReason, char *pLine, size_t nSize, char *pState)
{
    int out[2], in[2], state[2];
    if (pipe(out) != 0 || pipe(in) != 0 || pipe(state) != 0) return 0;

    pid_t nPid = fork();
    if (nPid == 0)
    {
        dup2(in[0], STDIN_FILENO);
        dup2(out[1], STDOUT_FILENO);
        char sState[8] = "";

        /* Somebody at the other end: not an orphan; stdin ended: one */
        strcat(sState, DirectGate_Worker_IsOrphan() ? "O" : "-");
        close(in[1]);
        strcat(sState, DirectGate_Worker_IsOrphan() ? "O" : "-");
        DirectGate_Worker_Seal();
        DirectGate_Worker_Report(eVerdict, pReason);

        struct stat null, st;
        int nLoose = stat("/dev/null", &null) == 0 ? 0 : 9;
        for (int i = 0; i < 3; i++) nLoose += fstat(i, &st) == 0 && S_ISCHR(st.st_mode) && st.st_rdev == null.st_rdev;

        char sDir[XPATH_MAX] = "";
        struct rlimit limit = { 1, 1 };
        getrlimit(RLIMIT_CORE, &limit);
        strcat(sState, nLoose == 3 ? "N" : "-");
        strcat(sState, getcwd(sDir, sizeof(sDir)) != NULL && !strcmp(sDir, "/") ? "R" : "-");
        strcat(sState, limit.rlim_cur == 0 && limit.rlim_max == 0 ? "C" : "-");
#ifdef __linux__
        strcat(sState, prctl(PR_GET_DUMPABLE, 0, 0, 0, 0) == 0 ? "T" : "-");
#else
        strcat(sState, "T");
#endif

        ssize_t nWritten = write(STDOUT_FILENO, "not for whoever started it\n", 27);
        nWritten += write(state[1], sState, strlen(sState));
        _exit(nWritten > 0 ? 0 : 1);
    }

    close(in[0]);
    close(out[1]);
    close(state[1]);
    int nExit = 0;
    waitpid(nPid, &nExit, 0);

    ssize_t nLine = read(out[0], pLine, nSize - 1);
    ssize_t nState = read(state[0], pState, 15);
    pLine[nLine > 0 ? nLine : 0] = '\0';
    pState[nState > 0 ? nState : 0] = '\0';
    close(in[1]);
    close(out[0]);
    close(state[0]);
    return WIFEXITED(nExit) && WEXITSTATUS(nExit) == 0;
}

static int test_report(void)
{
    char sLine[1024], sState[16];
    CHECK(report_in_child(DIRECTGATE_WORKER_READY, NULL, sLine, sizeof(sLine), sState), "report that it is ready");
    CHECK(!strcmp(sLine, "ready\n"), "in one line, and nothing after it");
    CHECK(!strncmp(sState + 2, "NR", 2), "letting go of the pipes and the directory");
    CHECK(!strcmp(sState + 4, "CT"), "and sealed, it leaves no core file and nobody reads its memory");

    CHECK(report_in_child(DIRECTGATE_WORKER_CLOSED, "two\nlines \x1b[31m", sLine, sizeof(sLine), sState), "report a reason");
    CHECK(!strncmp(sLine, "closed two?lines ?[31m\n", 23), "the relay's words stay on their line, with no escape in them");
    CHECK(sState[2] == '-' && sState[3] == '-', "one that failed has nothing to let go of: it exits");

    /* The other end of stdin is also this process's, so only its own close there is told apart */
    CHECK(sState[0] == '-', "with its starter there it is no orphan");

    int fds[2], nOwn = dup(STDIN_FILENO);
    CHECK(pipe(fds) == 0 && dup2(fds[0], STDIN_FILENO) == STDIN_FILENO, "a stdin of its own");
    close(fds[0]);
    CHECK(!DirectGate_Worker_IsOrphan(), "held open, somebody is waiting");
    close(fds[1]);
    CHECK(DirectGate_Worker_IsOrphan(), "closed, nobody is");
    if (nOwn >= 0) { dup2(nOwn, STDIN_FILENO); close(nOwn); }
    return 0;
}

/* ---- the file dg runs itself again from ---- */

static int test_self(void)
{
    char sSelf[XPATH_MAX], sLink[XPATH_MAX], sTiny[4];
    struct stat st, own;

    CHECK(DirectGate_GetSelfPath(sSelf, sizeof(sSelf), NULL) && sSelf[0] == '/', "the system knows what this process runs");
    CHECK(stat(sSelf, &st) == 0 && S_ISREG(st.st_mode) && access(sSelf, X_OK) == 0, "and it is a program");
    CHECK(stat(g_pSelf, &own) == 0 && own.st_ino == st.st_ino && own.st_dev == st.st_dev, "which is this one");

#ifdef __linux__
    /* No room for that answer: argv[0] is the other way to know, when it names a file */
    snprintf(sLink, sizeof(sLink), "%s/link-to-self", g_sHome);
    CHECK(symlink("/", sLink) == 0 && DirectGate_GetSelfPath(sTiny, sizeof(sTiny), sLink) && !strcmp(sTiny, "/"),
        "a path is followed to where it leads");
    unlink(sLink);
    CHECK(!DirectGate_GetSelfPath(sTiny, sizeof(sTiny), sSelf), "one that does not fit is not cut short");
    CHECK(!DirectGate_GetSelfPath(sTiny, sizeof(sTiny), "dg") && !DirectGate_GetSelfPath(sTiny, sizeof(sTiny), NULL),
        "a bare name says nothing of where the file is");
    CHECK(!DirectGate_GetSelfPath(sTiny, sizeof(sTiny), "/no/such/file"), "nor does a path to nothing");
#else
    (void)sLink;
    (void)sTiny;
#endif

    CHECK(!DirectGate_GetSelfPath(NULL, 0, NULL), "nowhere to put it, nothing to say");
    return 0;
}

static int test_guards(void)
{
    directgate_worker_t worker;
    directgate_worker_setup_t setup;
    fill_setup(&setup, "/some/name");

    DirectGate_Worker_InitSetup(NULL);
    DirectGate_Worker_CleanseSetup(NULL);
    DirectGate_Worker_Init(NULL, &setup, &g_route);
    DirectGate_Worker_Open(NULL, 1);
    DirectGate_Worker_End(NULL, NULL);
    DirectGate_Worker_Retire(NULL);
    DirectGate_Worker_Destroy(NULL);
    DirectGate_Worker_OnHeard(NULL);
    DirectGate_Worker_OnPackage(NULL, DIRECTGATE_PKG_EXEC, NULL, 0);
    DirectGate_Worker_PrintOpen();
    CHECK(!DirectGate_Worker_Service(NULL) && DirectGate_Worker_GetWaitMs(NULL) == 100, "no worker, nothing to do");
    CHECK(DirectGate_Worker_OnEvent(NULL, NULL, NULL) == XAPI_DISCONNECT && !DirectGate_Worker_Owns(NULL, NULL), "or to own");

    DirectGate_Worker_Init(&worker, &setup, &g_route);
    CHECK(DirectGate_Worker_Register(&worker, NULL) == XSTDINV && DirectGate_Worker_Register(&worker, &g_fx.api) == XSTDINV,
        "a worker that does not listen is not served");

    /* The clock a real worker reads moves, and only forward */
    uint64_t nFirst = worker.clockFn();
    usleep(2000);
    CHECK(nFirst > 0 && worker.clockFn() > nFirst, "time passes");
    return 0;
}

int main(int argc, char *argv[])
{
    if (argc < 1) return 1;
    g_pSelf = argv[0];

    signal(SIGPIPE, SIG_IGN);

    char sHome[] = "/tmp/dgworker.XXXXXX";
    if (mkdtemp(sHome) == NULL) return 1;
    xstrncpy(g_sHome, sizeof(g_sHome), sHome);
    setenv("HOME", g_sHome, 1);

    int (*tests[])(void) = { test_frames, test_path, test_setup, test_listen, test_crowd, test_room, test_slots,
        test_names, test_names_shared, test_names_refused, test_names_left, test_silent, test_operations, test_refusals,
        test_peers, test_liveness, test_limits, test_disconnect, test_end, test_flow, test_attach, test_start, test_report,
        test_self, test_descriptors, test_strangers, test_guards };

    int nFailed = 0;
    for (size_t i = 0; i < XARR_SIZE(tests) && !nFailed; i++) nFailed = tests[i]();

    char sCmd[128];
    snprintf(sCmd, sizeof(sCmd), "rm -rf '%s'", g_sHome);
    if (system(sCmd) != 0) fprintf(stderr, "client_worker_smoke: could not remove %s\n", g_sHome);

    if (nFailed) return 1;
    puts("client_worker_smoke: OK");
    return 0;
}
