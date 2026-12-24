/*
 * Saving refreshed tokens without holding the event loop.
 *
 * Two syncs make a config file last, and on a busy disk they take seconds. The disk here is this file's fsync(), which
 * can hold a save back, slow one down or fail it. What is checked is that the loop goes on while a save is out, that
 * no older configuration ends up on top of a newer one, and that a save is given up on neither by a failure nor by the
 * agent stopping: a rotated refresh token that never reached the disk gets the device revoked at its next start.
 */

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "src/agent/directgate.h"

#define CHECK(cond, msg) \
    do { \
        if (!(cond)) { \
            fprintf(stderr, "config_save_smoke: %s (line %d)\n", msg, __LINE__); \
            return 1; \
        } \
    } while (0)

/* Every retry here is far sooner than this, and one on the wall clock lands decades beyond it */
#define HOUR_MS     3600000ULL
#define WAIT_MS     30000U

static xatomic_t g_bHold;       /* saves wait in their sync until it is cleared */
static xatomic_t g_bFail;       /* the disk refuses */
static xatomic_t g_nSlowMs;     /* the next sync takes this long, and only that one */
static xatomic_t g_nSyncs;
static xatomic_t g_bNoThread;

int fsync(int nFd)
{
    (void)nFd;
    XSYNC_ATOMIC_ADD(&g_nSyncs, 1);

    uint32_t nSlowMs = (uint32_t)XSYNC_ATOMIC_SET(&g_nSlowMs, 0);
    if (nSlowMs) xusleep(nSlowMs * 1000U);

    /* Held for good it would hang a loop that waits for the disk, rather than fail it */
    uint64_t nDeadlineMs = XTime_GetMonoMs() + WAIT_MS;
    while (XSYNC_ATOMIC_GET(&g_bHold) && XTime_GetMonoMs() < nDeadlineMs) xusleep(1000);

    if (!XSYNC_ATOMIC_GET(&g_bFail)) return 0;
    errno = EIO;
    return -1;
}

#ifdef DIRECTGATE_TEST_WRAP_THREAD
int __real_XThread_Create(xthread_t *pThread, xthread_cb_t func, void *pArg, uint8_t nDtch);

int __wrap_XThread_Create(xthread_t *pThread, xthread_cb_t func, void *pArg, uint8_t nDtch)
{
    if (!XSYNC_ATOMIC_GET(&g_bNoThread)) return __real_XThread_Create(pThread, func, pArg, nDtch);
    errno = EAGAIN;
    return XSTDERR;
}
#endif

typedef struct {
    directgate_cfg_t cfg;
    directgate_conn_t conn;
} fixture_t;

static void fixture_open(fixture_t *pFix, const char *pRoot, const char *pToken)
{
    memset(pFix, 0, sizeof(*pFix));
    snprintf(pFix->cfg.sCfgPath, sizeof(pFix->cfg.sCfgPath), "%s/agent.json", pRoot);
    unlink(pFix->cfg.sCfgPath);

    xstrncpy(pFix->cfg.enroll.sRefreshToken, sizeof(pFix->cfg.enroll.sRefreshToken), pToken);
    pFix->cfg.enroll.bEnrolled = XTRUE;
    pFix->cfg.bSavePending = XTRUE;
    pFix->conn.pCfg = &pFix->cfg;
}

static void refreshed(fixture_t *pFix, const char *pToken)
{
    xstrncpy(pFix->cfg.enroll.sRefreshToken, sizeof(pFix->cfg.enroll.sRefreshToken), pToken);
    pFix->cfg.bSavePending = XTRUE;
}

static int saved_with(const fixture_t *pFix, const char *pToken)
{
    char sBuffer[8192];
    FILE *pFile = fopen(pFix->cfg.sCfgPath, "rb");
    if (pFile == NULL) return 0;

    size_t nRead = fread(sBuffer, 1, sizeof(sBuffer) - 1, pFile);
    fclose(pFile);
    sBuffer[nRead] = '\0';
    return strstr(sBuffer, pToken) != NULL;
}

/* Loop passes until no save is out and none is due */
static int passes(fixture_t *pFix)
{
    uint64_t nDeadlineMs = XTime_GetMonoMs() + WAIT_MS;
    DirectGate_TestCheckPendingSave(&pFix->conn);

    while (pFix->conn.pSaveJob != NULL && XTime_GetMonoMs() < nDeadlineMs)
    {
        xusleep(1000);
        DirectGate_TestCheckPendingSave(&pFix->conn);
    }

    return pFix->conn.pSaveJob == NULL;
}

static int wait_sync(uint32_t nSyncs)
{
    uint64_t nDeadlineMs = XTime_GetMonoMs() + WAIT_MS;
    while ((uint32_t)XSYNC_ATOMIC_GET(&g_nSyncs) == nSyncs && XTime_GetMonoMs() < nDeadlineMs) xusleep(1000);
    return (uint32_t)XSYNC_ATOMIC_GET(&g_nSyncs) != nSyncs;
}

/* The passes go on while the disk holds a save, and tokens refreshed meanwhile are saved after it */
static int test_off_the_loop(const char *pRoot)
{
    fixture_t fix;
    fixture_open(&fix, pRoot, "refresh-first");
    uint32_t nSyncs = (uint32_t)XSYNC_ATOMIC_GET(&g_nSyncs);
    XSYNC_ATOMIC_SET(&g_bHold, XTRUE);

    /* Written on the loop, this pass would not come back */
    DirectGate_TestCheckPendingSave(&fix.conn);
    directgate_save_job_t *pFirst = fix.conn.pSaveJob;
    CHECK(pFirst != NULL && !fix.cfg.bSavePending, "a save that is due starts on a worker");
    CHECK(wait_sync(nSyncs), "and reaches the disk");

    refreshed(&fix, "refresh-second");
    for (int i = 0; i < 5; i++) DirectGate_TestCheckPendingSave(&fix.conn);
    CHECK(fix.conn.pSaveJob == pFirst && fix.cfg.bSavePending, "the next save waits for the one that is out");
    CHECK(!saved_with(&fix, "refresh"), "which is not on the disk yet");

    XSYNC_ATOMIC_SET(&g_bHold, XFALSE);
    CHECK(passes(&fix), "both saves end");
    CHECK(!fix.cfg.bSavePending && saved_with(&fix, "refresh-second"), "and the later tokens are the ones saved");

    DirectGate_TestCheckPendingSave(&fix.conn);
    CHECK(fix.conn.pSaveJob == NULL, "nothing is saved when nothing is due");
    return 0;
}

/* A save the loop has to wait for, as an added key is, goes behind the one that is out: written at the same time,
   the older configuration could be the one that stays */
static int test_order(const char *pRoot)
{
    fixture_t fix;
    fixture_open(&fix, pRoot, "refresh-older");
    XSYNC_ATOMIC_SET(&g_nSlowMs, 300);
    DirectGate_TestCheckPendingSave(&fix.conn);
    CHECK(fix.conn.pSaveJob != NULL, "a slow save is out");

    refreshed(&fix, "refresh-newer");
    CHECK(DirectGate_TestSaveConfigNow(&fix.conn), "a save in place succeeds");
    CHECK(!fix.cfg.bSavePending, "and the refreshed tokens are in it");
    CHECK(passes(&fix) && saved_with(&fix, "refresh-newer"), "the newer configuration is the one that stays");

    /* One that fails says so, and leaves a save that was due as it was */
    refreshed(&fix, "refresh-refused");
    XSYNC_ATOMIC_SET(&g_bFail, XTRUE);
    errno = 0;
    CHECK(!DirectGate_TestSaveConfigNow(&fix.conn) && errno == EIO, "a save in place that fails says why");
    CHECK(fix.cfg.bSavePending && saved_with(&fix, "refresh-newer"), "the tokens are still due and the file is as it was");
    XSYNC_ATOMIC_SET(&g_bFail, XFALSE);
    return 0;
}

static int test_retry(const char *pRoot)
{
    fixture_t fix;
    fixture_open(&fix, pRoot, "refresh-retried");
    XSYNC_ATOMIC_SET(&g_bFail, XTRUE);

    CHECK(passes(&fix), "a save the disk refuses ends");
    CHECK(fix.cfg.bSavePending && !saved_with(&fix, "refresh"), "and is due again");
    CHECK(fix.conn.nNextSaveRetryMs > XTime_GetMonoMs(), "but not at once");
    CHECK(fix.conn.nNextSaveRetryMs < XTime_GetMonoMs() + HOUR_MS, "the retry is on the monotonic clock");

    uint32_t nSyncs = (uint32_t)XSYNC_ATOMIC_GET(&g_nSyncs);
    DirectGate_TestCheckPendingSave(&fix.conn);
    CHECK(fix.conn.pSaveJob == NULL && (uint32_t)XSYNC_ATOMIC_GET(&g_nSyncs) == nSyncs, "no attempt is made before it is due");

    fix.conn.nNextSaveRetryMs = 1;
    CHECK(passes(&fix) && fix.cfg.bSavePending && fix.conn.nNextSaveRetryMs > 1, "a retry that fails is followed by another");

    XSYNC_ATOMIC_SET(&g_bFail, XFALSE);
    fix.conn.nNextSaveRetryMs = 1;
    CHECK(passes(&fix) && !fix.cfg.bSavePending && fix.conn.nNextSaveRetryMs == 0, "one that succeeds is the last");
    CHECK(saved_with(&fix, "refresh-retried"), "with the tokens on the disk");
    return 0;
}

/* The agent stops: whatever is out is waited for, and whatever is due is written, its retry time or not */
static int test_stop(const char *pRoot)
{
    fixture_t fix;
    fixture_open(&fix, pRoot, "refresh-out");
    XSYNC_ATOMIC_SET(&g_nSlowMs, 100);
    DirectGate_TestCheckPendingSave(&fix.conn);
    DirectGate_TestFlushPendingSave(&fix.conn);
    CHECK(fix.conn.pSaveJob == NULL && saved_with(&fix, "refresh-out"), "the save that was out has landed");

    refreshed(&fix, "refresh-due");
    fix.conn.nNextSaveRetryMs = XTime_GetMonoMs() + HOUR_MS;
    DirectGate_TestFlushPendingSave(&fix.conn);
    CHECK(!fix.cfg.bSavePending && saved_with(&fix, "refresh-due"), "so has the one waiting for its retry");

    refreshed(&fix, "refresh-lost");
    XSYNC_ATOMIC_SET(&g_bFail, XTRUE);
    DirectGate_TestFlushPendingSave(&fix.conn);
    CHECK(fix.cfg.bSavePending && saved_with(&fix, "refresh-due"), "one the disk refuses does not pass for saved");
    XSYNC_ATOMIC_SET(&g_bFail, XFALSE);

    uint32_t nSyncs = (uint32_t)XSYNC_ATOMIC_GET(&g_nSyncs);
    fix.cfg.bSavePending = XFALSE;
    DirectGate_TestFlushPendingSave(&fix.conn);
    CHECK((uint32_t)XSYNC_ATOMIC_GET(&g_nSyncs) == nSyncs, "and with nothing due nothing is written");
    return 0;
}

/* Without a thread to write on the pass does it itself: late is better than lost */
static int test_no_thread(const char *pRoot)
{
#ifdef DIRECTGATE_TEST_WRAP_THREAD
    fixture_t fix;
    fixture_open(&fix, pRoot, "refresh-in-place");
    XSYNC_ATOMIC_SET(&g_bNoThread, XTRUE);
    DirectGate_TestCheckPendingSave(&fix.conn);
    CHECK(fix.conn.pSaveJob == NULL && !fix.cfg.bSavePending, "the save is made in place");
    CHECK(saved_with(&fix, "refresh-in-place"), "and lands");

    refreshed(&fix, "refresh-nowhere");
    XSYNC_ATOMIC_SET(&g_bFail, XTRUE);
    DirectGate_TestCheckPendingSave(&fix.conn);
    CHECK(fix.cfg.bSavePending && fix.conn.nNextSaveRetryMs > 0, "one that fails is due again like any other");
    XSYNC_ATOMIC_SET(&g_bFail, XFALSE);
    XSYNC_ATOMIC_SET(&g_bNoThread, XFALSE);
#endif

    directgate_cfg_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    CHECK(DirectGate_StartSaveConfig(NULL) == NULL && DirectGate_StartSaveConfig(&cfg) == NULL, "no file, no save");
    CHECK(DirectGate_SaveConfigDone(NULL) && !DirectGate_FinishSaveConfig(NULL), "no save is over, and saved nothing");
    (void)pRoot;
    return 0;
}

int main(void)
{
    char sRoot[] = "/tmp/directgate_config_save.XXXXXX";
    CHECK(mkdtemp(sRoot) != NULL, "create the scratch directory");

    int nFailed = test_off_the_loop(sRoot) || test_order(sRoot) || test_retry(sRoot) || test_stop(sRoot) || test_no_thread(sRoot);

    char sPath[128];
    snprintf(sPath, sizeof(sPath), "%s/agent.json", sRoot);
    unlink(sPath);
    rmdir(sRoot);

    if (!nFailed) printf("config_save_smoke: OK\n");
    return nFailed;
}
