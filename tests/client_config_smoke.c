#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <getopt.h>
#include <fcntl.h>

#include "src/client/config.h"

#define CHECK(cond, msg) \
    do { \
        if (!(cond)) { \
            fprintf(stderr, "client_config_smoke: %s\n", msg); \
            return 1; \
        } \
    } while (0)

static int write_text(const char *pPath, const char *pText)
{
    FILE *pFile = fopen(pPath, "wb");
    if (pFile == NULL) return 0;
    size_t nLen = strlen(pText);
    int nOk = fwrite(pText, 1, nLen, pFile) == nLen;
    return fclose(pFile) == 0 && nOk;
}

/* ---- remote operations: what each command line parses into, or that it is refused ---- */

#define RC_F 1  /* -f */
#define RC_R 2  /* -r */
#define RC_J 4  /* -j */
#define RC_M 8  /* mv between the two sides: a copy whose source goes */

typedef struct {
    const char *pWords[10];     /* the verb, then whatever follows "-c <config>" */
    XSTATUS nStatus;            /* what DirectGate_ParseArgs returns */
    directgate_remote_op_t eOp; /* NONE: the device list */
    const char *pDevice;
    const char *pPath;
    const char *pOther;         /* cp: the local side, mv: the target, exec: the command */
    int nFlags;
    uint32_t nTimeoutMs;
    const char *pCwd;
    const char *pWhat;
} remote_case_t;

/* glibc reads the ordering ('+' stops at the first operand) only when getopt starts over: each case starts
   over the way a fresh dg process does */
static void getopt_restart(void)
{
    char *pArgv[] = { (char*)"dg", NULL };
    optind = 0;
    (void)getopt(1, pArgv, "+");
}

static int remote_case(const char *pConfig, const remote_case_t *pCase)
{
    char *pArgv[16];
    int nArgc = 0;
    pArgv[nArgc++] = (char*)"dg";
    pArgv[nArgc++] = (char*)pCase->pWords[0];
    pArgv[nArgc++] = (char*)"-c";
    pArgv[nArgc++] = (char*)pConfig;
    for (int i = 1; pCase->pWords[i] != NULL && nArgc + 1 < 16; i++) pArgv[nArgc++] = (char*)pCase->pWords[i];
    pArgv[nArgc] = NULL;

    directgate_cfg_t cfg;
    getopt_restart();
    XSTATUS nStatus = DirectGate_ParseArgs(&cfg, nArgc, pArgv);
    const directgate_remote_req_t *pReq = &cfg.remote;
    int bPass = nStatus == pCase->nStatus;

    if (bPass && nStatus == XSTDOK && pCase->eOp == DIRECTGATE_REMOTE_NONE)
        bPass = cfg.eCommand == DIRECTGATE_CMD_DEVICES && cfg.bJson == ((pCase->nFlags & RC_J) ? XTRUE : XFALSE);
    else if (bPass && nStatus == XSTDOK)
    {
        const char *pOther = pReq->eOp == DIRECTGATE_REMOTE_EXEC ? pReq->pCommand :
            pReq->eOp == DIRECTGATE_REMOTE_MOVE ? pReq->sTarget : pReq->sLocal;

        bPass = cfg.eCommand == DIRECTGATE_CMD_REMOTE && pReq->eOp == pCase->eOp &&
            strcmp(cfg.sDeviceQuery, pCase->pDevice) == 0 &&
            strcmp(pReq->sPath, pCase->pPath != NULL ? pCase->pPath : "") == 0 &&
            strcmp(pOther != NULL ? pOther : "", pCase->pOther != NULL ? pCase->pOther : "") == 0 &&
            pReq->bForce == ((pCase->nFlags & RC_F) ? XTRUE : XFALSE) &&
            pReq->bRecursive == ((pCase->nFlags & RC_R) ? XTRUE : XFALSE) &&
            pReq->bJson == ((pCase->nFlags & RC_J) ? XTRUE : XFALSE) &&
            pReq->bMove == ((pCase->nFlags & RC_M) ? XTRUE : XFALSE) &&
            pReq->nTimeoutMs == pCase->nTimeoutMs &&
            strcmp(pReq->sCwd, pCase->pCwd != NULL ? pCase->pCwd : "") == 0 &&
            !pReq->bOutputMax && !pReq->nOutputMax;
    }

    if (!bPass) fprintf(stderr, "client_config_smoke: %s (status %d)\n", pCase->pWhat, (int)nStatus);
    DirectGate_Remote_ReqClear(&cfg.remote);
    return bPass;
}

static int remote_cases(const char *pConfig)
{
    static char sLongSpec[XSTR_MID + 16];
    memset(sLongSpec, 'b', XSTR_MID);
    memcpy(sLongSpec + XSTR_MID, ":/x", 4);

    const remote_case_t cases[] = {
        { { "ls", "box:/srv" }, XSTDOK, DIRECTGATE_REMOTE_LIST, "box", "/srv", NULL, 0, 0, NULL, "ls <device>:<path>" },
        { { "ls", "-j", "box:/srv" }, XSTDOK, DIRECTGATE_REMOTE_LIST, "box", "/srv", NULL, RC_J, 0, NULL, "ls -j" },
        { { "ls" }, XSTDOK, DIRECTGATE_REMOTE_NONE, NULL, NULL, NULL, 0, 0, NULL, "ls alone is the device list" },
        { { "ls", "-j" }, XSTDOK, DIRECTGATE_REMOTE_NONE, NULL, NULL, NULL, RC_J, 0, NULL, "ls -j is the device list" },
        { { "cp", "box:/a/b.txt", "." }, XSTDOK, DIRECTGATE_REMOTE_GET, "box", "/a/b.txt", ".", 0, 0, NULL, "cp down" },
        { { "cp", "box:/a/b.txt", "-" }, XSTDOK, DIRECTGATE_REMOTE_GET, "box", "/a/b.txt", "-", 0, 0, NULL, "cp to -" },
        { { "cp", "./x", "box:/tmp/" }, XSTDOK, DIRECTGATE_REMOTE_PUT, "box", "/tmp/", "./x", 0, 0, NULL, "cp up" },
        { { "cp", "-f", "-", "box:/tmp/x" }, XSTDOK, DIRECTGATE_REMOTE_PUT, "box", "/tmp/x", "-", RC_F, 0, NULL, "cp -f -" },
        { { "cp", "-f", "box:/x", "y" }, XSTDOK, DIRECTGATE_REMOTE_GET, "box", "/x", "y", RC_F, 0, NULL, "cp -f down" },
        { { "cp", "C:/x", "box:/tmp/" }, XSTDOK, DIRECTGATE_REMOTE_PUT, "box", "/tmp/", "C:/x", 0, 0, NULL,
            "a single letter before the colon is a local drive" },
        { { "cp", "./a:b", "box:/tmp/" }, XSTDOK, DIRECTGATE_REMOTE_PUT, "box", "/tmp/", "./a:b", 0, 0, NULL,
            "a separator before the colon makes it local" },
        { { "cp", "Test Box:/srv/x", "." }, XSTDOK, DIRECTGATE_REMOTE_GET, "Test Box", "/srv/x", ".", 0, 0, NULL,
            "a device name with a space" },
        { { "cp", "box:C:\\x", "." }, XSTDOK, DIRECTGATE_REMOTE_GET, "box", "C:\\x", ".", 0, 0, NULL,
            "an absolute Windows path on the device" },
        { { "rm", "box:/x" }, XSTDOK, DIRECTGATE_REMOTE_REMOVE, "box", "/x", NULL, 0, 0, NULL, "rm" },
        { { "rm", "-r", "box:/x" }, XSTDOK, DIRECTGATE_REMOTE_REMOVE, "box", "/x", NULL, RC_R, 0, NULL, "rm -r" },
        { { "mkdir", "box:/x" }, XSTDOK, DIRECTGATE_REMOTE_MKDIR, "box", "/x", NULL, 0, 0, NULL, "mkdir" },
        { { "mv", "box:/a", "box:/b" }, XSTDOK, DIRECTGATE_REMOTE_MOVE, "box", "/a", "/b", 0, 0, NULL,
            "mv with the device on both sides renames there" },
        { { "mv", "box:/a", "/b" }, XSTDOK, DIRECTGATE_REMOTE_GET, "box", "/a", "/b", RC_M, 0, NULL,
            "mv with a bare destination moves to this machine, as cp copies" },
        { { "mv", "box:/a", "b" }, XSTDOK, DIRECTGATE_REMOTE_GET, "box", "/a", "b", RC_M, 0, NULL,
            "a relative destination is a local path" },
        { { "mv", "./a", "box:/b/" }, XSTDOK, DIRECTGATE_REMOTE_PUT, "box", "/b/", "./a", RC_M, 0, NULL,
            "mv to the device" },
        { { "mv", "-f", "box:/a", "/b" }, XSTDOK, DIRECTGATE_REMOTE_GET, "box", "/a", "/b", RC_M | RC_F, 0, NULL,
            "mv -f replaces what is at the destination" },
        { { "cp", "-r", "box:/a", "." }, XSTDOK, DIRECTGATE_REMOTE_GET, "box", "/a", ".", RC_R, 0, NULL, "cp -r down" },
        { { "cp", "-r", "-f", "./a", "box:/b" }, XSTDOK, DIRECTGATE_REMOTE_PUT, "box", "/b", "./a", RC_R | RC_F, 0, NULL,
            "cp -r -f up" },
        { { "exec", "box", "ls", "-la" }, XSTDOK, DIRECTGATE_REMOTE_EXEC, "box", NULL, "ls -la", 0, 0, NULL,
            "exec: what follows the device is the command" },
        { { "exec", "box", "--", "ls" }, XSTDOK, DIRECTGATE_REMOTE_EXEC, "box", NULL, "ls", 0, 0, NULL, "exec --" },
        { { "exec", "-d", "box", "ls" }, XSTDOK, DIRECTGATE_REMOTE_EXEC, "box", NULL, "ls", 0, 0, NULL, "exec -d" },
        { { "exec", "-t", "5", "-C", "/srv", "box", "make", "test" }, XSTDOK, DIRECTGATE_REMOTE_EXEC, "box", NULL,
            "make test", 0, 5000, "/srv", "exec -t -C" },
        { { "exec", "box", "gcc", "-c", "x.c" }, XSTDOK, DIRECTGATE_REMOTE_EXEC, "box", NULL, "gcc -c x.c", 0, 0, NULL,
            "a -c after the device is the command's" },
        { { "exec", "box", "head", "-o", "x" }, XSTDOK, DIRECTGATE_REMOTE_EXEC, "box", NULL, "head -o x", 0, 0, NULL,
            "a -o after the device is the command's, and sets no limit" },
        { { "session", "box" }, XSTDOK, DIRECTGATE_REMOTE_SESSION, "box", NULL, NULL, 0, 0, NULL, "session <device>" },
        { { "session", "-t", "60", "box" }, XSTDOK, DIRECTGATE_REMOTE_SESSION, "box", NULL, NULL, 0, 60000, NULL,
            "session -t sets how long it may stay idle" },
        { { "session", "-d", "box" }, XSTDOK, DIRECTGATE_REMOTE_SESSION, "box", NULL, NULL, 0, 0, NULL, "session -d" },

        { { "cp", "a", "b" }, XSTDEXC, 0, NULL, NULL, NULL, 0, 0, NULL, "cp with no remote side" },
        { { "cp", "box:/a", "box:/b" }, XSTDEXC, 0, NULL, NULL, NULL, 0, 0, NULL, "cp with two remote sides" },
        { { "cp", "box:rel", "." }, XSTDEXC, 0, NULL, NULL, NULL, 0, 0, NULL, "a relative remote path" },
        { { "cp", "box:", "." }, XSTDEXC, 0, NULL, NULL, NULL, 0, 0, NULL, "a device with no path" },
        { { "cp", "box:/a" }, XSTDEXC, 0, NULL, NULL, NULL, 0, 0, NULL, "cp with one argument" },
        { { "cp", "box:/a", ".", "x" }, XSTDEXC, 0, NULL, NULL, NULL, 0, 0, NULL, "cp with three arguments" },
        { { "cp", sLongSpec, "." }, XSTDEXC, 0, NULL, NULL, NULL, 0, 0, NULL, "a device name too long" },
        { { "cp", "-r", "box:/a", "-" }, XSTDEXC, 0, NULL, NULL, NULL, 0, 0, NULL, "cp -r to stdout" },
        { { "cp", "-r", "-", "box:/a" }, XSTDEXC, 0, NULL, NULL, NULL, 0, 0, NULL, "cp -r from stdin" },
        { { "mv", "box:/a", "-" }, XSTDEXC, 0, NULL, NULL, NULL, 0, 0, NULL, "mv to stdout" },
        { { "mv", "-", "box:/a" }, XSTDEXC, 0, NULL, NULL, NULL, 0, 0, NULL, "mv from stdin" },
        { { "mv", "a", "b" }, XSTDEXC, 0, NULL, NULL, NULL, 0, 0, NULL, "mv with no device" },
        { { "mv", "-f", "box:/a", "box:/b" }, XSTDEXC, 0, NULL, NULL, NULL, 0, 0, NULL, "a rename on the device refuses -f" },
        { { "mv", "-r", "box:/a", "/b" }, XSTDEXC, 0, NULL, NULL, NULL, 0, 0, NULL, "mv -r is refused: mv takes trees anyway" },
        { { "mv", "box:/a" }, XSTDEXC, 0, NULL, NULL, NULL, 0, 0, NULL, "mv with one argument" },
        { { "cp", "-j", "box:/a", "." }, XSTDEXC, 0, NULL, NULL, NULL, 0, 0, NULL, "cp -j is refused" },
        { { "cp", "-t", "5", "box:/a", "." }, XSTDEXC, 0, NULL, NULL, NULL, 0, 0, NULL, "cp -t is refused" },
        { { "rm", "-f", "box:/x" }, XSTDEXC, 0, NULL, NULL, NULL, 0, 0, NULL, "rm -f is refused" },
        { { "rm", "/x" }, XSTDEXC, 0, NULL, NULL, NULL, 0, 0, NULL, "rm without the device" },
        { { "rm", "box:/x", "box:/y" }, XSTDEXC, 0, NULL, NULL, NULL, 0, 0, NULL, "rm with two paths" },
        { { "rm", "-d", "box", "box:/x" }, XSTDEXC, 0, NULL, NULL, NULL, 0, 0, NULL, "-d with a file operation" },
        { { "mkdir", "-r", "box:/x" }, XSTDEXC, 0, NULL, NULL, NULL, 0, 0, NULL, "mkdir -r is refused" },
        { { "mv", "box:/a", "other:/b" }, XSTDEXC, 0, NULL, NULL, NULL, 0, 0, NULL, "mv across devices" },
        { { "mv", "box:rel", "box:/b" }, XSTDEXC, 0, NULL, NULL, NULL, 0, 0, NULL, "a rename from a relative path" },
        { { "ls", "-r", "box:/x" }, XSTDEXC, 0, NULL, NULL, NULL, 0, 0, NULL, "ls -r is refused" },
        { { "ls", "-f" }, XSTDEXC, 0, NULL, NULL, NULL, 0, 0, NULL, "the device list refuses -f" },
        { { "ls", "-C", "/x" }, XSTDEXC, 0, NULL, NULL, NULL, 0, 0, NULL, "the device list refuses -C" },
        { { "ls", "-n", "x" }, XSTDERR, 0, NULL, NULL, NULL, 0, 0, NULL, "ls takes no -n" },
        { { "ls", "box:/x", "-j" }, XSTDEXC, 0, NULL, NULL, NULL, 0, 0, NULL, "options come before the operands" },
        { { "exec", "box" }, XSTDEXC, 0, NULL, NULL, NULL, 0, 0, NULL, "exec without a command" },
        { { "exec" }, XSTDEXC, 0, NULL, NULL, NULL, 0, 0, NULL, "exec without a device" },
        { { "exec", "box", "--" }, XSTDEXC, 0, NULL, NULL, NULL, 0, 0, NULL, "exec with only --" },
        { { "exec", "-C", "rel", "box", "ls" }, XSTDEXC, 0, NULL, NULL, NULL, 0, 0, NULL, "exec -C relative" },
        { { "exec", "-f", "box", "ls" }, XSTDEXC, 0, NULL, NULL, NULL, 0, 0, NULL, "exec -f is refused" },
        { { "exec", "-j", "box", "ls" }, XSTDEXC, 0, NULL, NULL, NULL, 0, 0, NULL, "exec -j is refused" },
        { { "exec", "-r", "box", "ls" }, XSTDEXC, 0, NULL, NULL, NULL, 0, 0, NULL, "exec -r is refused" },
        { { "exec", "-n", "name", "box", "ls" }, XSTDERR, 0, NULL, NULL, NULL, 0, 0, NULL, "exec takes no -n" },
        { { "exec", "-p", "list", "box", "ls" }, XSTDERR, 0, NULL, NULL, NULL, 0, 0, NULL, "exec takes no -p" },
        { { "exec", "-t", "x", "box", "ls" }, XSTDERR, 0, NULL, NULL, NULL, 0, 0, NULL, "exec -t not a number" },
        { { "exec", "-t", "4294968", "box", "ls" }, XSTDERR, 0, NULL, NULL, NULL, 0, 0, NULL, "exec -t too large" },
        { { "exec", "-o", "x", "box", "ls" }, XSTDERR, 0, NULL, NULL, NULL, 0, 0, NULL, "exec -o not a number" },
        { { "session" }, XSTDEXC, 0, NULL, NULL, NULL, 0, 0, NULL, "session without a device" },
        { { "session", "box", "ls" }, XSTDEXC, 0, NULL, NULL, NULL, 0, 0, NULL, "session takes nothing after the device" },
        { { "session", "-t", "601", "box" }, XSTDEXC, 0, NULL, NULL, NULL, 0, 0, NULL, "session -t past ten minutes" },
        { { "session", "-C", "/x", "box" }, XSTDEXC, 0, NULL, NULL, NULL, 0, 0, NULL, "session -C is refused" },
        { { "session", "-o", "1", "box" }, XSTDEXC, 0, NULL, NULL, NULL, 0, 0, NULL, "session -o is refused" },
        { { "session", "-f", "box" }, XSTDEXC, 0, NULL, NULL, NULL, 0, 0, NULL, "session -f is refused" },
        { { "cp", "-o", "1", "box:/a", "." }, XSTDEXC, 0, NULL, NULL, NULL, 0, 0, NULL, "cp -o is refused" },
        { { "exec", "-o", "", "box", "ls" }, XSTDERR, 0, NULL, NULL, NULL, 0, 0, NULL, "exec -o empty" },
        { { "exec", "-o", "-1", "box", "ls" }, XSTDERR, 0, NULL, NULL, NULL, 0, 0, NULL, "exec -o negative" },
        { { "exec", "-o", "+5", "box", "ls" }, XSTDERR, 0, NULL, NULL, NULL, 0, 0, NULL, "exec -o with a sign" },
        { { "exec", "-o", " 5", "box", "ls" }, XSTDERR, 0, NULL, NULL, NULL, 0, 0, NULL, "exec -o with a space" },
        { { "exec", "-o", "1.5K", "box", "ls" }, XSTDERR, 0, NULL, NULL, NULL, 0, 0, NULL, "exec -o not whole" },
        { { "exec", "-o", "5KB", "box", "ls" }, XSTDERR, 0, NULL, NULL, NULL, 0, 0, NULL, "exec -o with more after K" },
        { { "exec", "-o", "5T", "box", "ls" }, XSTDERR, 0, NULL, NULL, NULL, 0, 0, NULL, "exec -o with an unknown suffix" },
        { { "exec", "-o", "4294967296", "box", "ls" }, XSTDERR, 0, NULL, NULL, NULL, 0, 0, NULL, "exec -o past 32 bits" },
        { { "exec", "-o", "4G", "box", "ls" }, XSTDERR, 0, NULL, NULL, NULL, 0, 0, NULL, "exec -o 4G is past 32 bits" },
        { { "exec", "-o", "99999999999999999999", "box", "ls" }, XSTDERR, 0, NULL, NULL, NULL, 0, 0, NULL,
            "exec -o past 64 bits" },
        { { "cp", "-o", "1K", "box:/a", "." }, XSTDEXC, 0, NULL, NULL, NULL, 0, 0, NULL, "cp -o is refused" },
        { { "ls", "-o", "1K", "box:/x" }, XSTDEXC, 0, NULL, NULL, NULL, 0, 0, NULL, "ls -o is refused" },
        { { "ls", "-o", "1K" }, XSTDEXC, 0, NULL, NULL, NULL, 0, 0, NULL, "the device list refuses -o" },
        { { "rm", "-o", "0", "box:/x" }, XSTDEXC, 0, NULL, NULL, NULL, 0, 0, NULL, "rm -o 0 is refused, not taken as unset" },
        { { "ls", "-c", "/nonexistent", "box:/x" }, XSTDEXC, 0, NULL, NULL, NULL, 0, 0, NULL,
            "a second -c is refused, not ignored" },
        { { "ls", "-fc", "/nonexistent" }, XSTDEXC, 0, NULL, NULL, NULL, 0, 0, NULL,
            "a -c the config scan cannot see is refused, not ignored" },
        { { "forward", "box", "15432:5432" }, XSTDOK, DIRECTGATE_REMOTE_FORWARD, "box", NULL, NULL, 0, 0, NULL,
            "forward <device> <spec>" },
        { { "forward", "-d", "box", "22" }, XSTDOK, DIRECTGATE_REMOTE_FORWARD, "box", NULL, NULL, 0, 0, NULL, "forward -d" },
        { { "forward", "Test Box", "22", "8080:80" }, XSTDOK, DIRECTGATE_REMOTE_FORWARD, "Test Box", NULL, NULL, 0, 0, NULL,
            "forward with a device name with a space, and two specs" },
        { { "forward" }, XSTDEXC, 0, NULL, NULL, NULL, 0, 0, NULL, "forward without a device" },
        { { "forward", "box" }, XSTDEXC, 0, NULL, NULL, NULL, 0, 0, NULL, "forward without a port" },
        { { "forward", "box", "nope" }, XSTDEXC, 0, NULL, NULL, NULL, 0, 0, NULL, "forward with a spec that is not one" },
        { { "forward", "box", "22", "70000" }, XSTDEXC, 0, NULL, NULL, NULL, 0, 0, NULL,
            "forward refuses the whole command for one bad spec" },
        { { "forward", "-t", "5", "box", "22" }, XSTDEXC, 0, NULL, NULL, NULL, 0, 0, NULL, "forward -t is refused" },
        { { "forward", "-f", "box", "22" }, XSTDEXC, 0, NULL, NULL, NULL, 0, 0, NULL, "forward -f is refused" },
        { { "forward", "-C", "/srv", "box", "22" }, XSTDEXC, 0, NULL, NULL, NULL, 0, 0, NULL, "forward -C is refused" },
        { { "forward", "-o", "1K", "box", "22" }, XSTDEXC, 0, NULL, NULL, NULL, 0, 0, NULL, "forward -o is refused" },
        { { "forward", "-j", "box", "22" }, XSTDEXC, 0, NULL, NULL, NULL, 0, 0, NULL, "forward -j is refused" },
    };

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++)
        if (!remote_case(pConfig, &cases[i])) return 0;

    return 1;
}

/* exec -o <value>: what it parses into */
static int output_cases(const char *pConfig)
{
    const struct { const char *pValue; uint32_t nBytes; const char *pWhat; } cases[] = {
        { "131073", 131073, "exec -o in bytes" },
        { "0", 0, "exec -o 0 keeps no output, which is not the same as no limit" },
        { "64K", 65536, "exec -o with K" },
        { "2m", 2097152, "exec -o with m" },
        { "3G", 3221225472U, "exec -o with G" },
        { "1M", 1048576, "exec -o with M" },
        { "1g", 1073741824, "exec -o with g" },
        { "4294967295", 4294967295U, "exec -o at the largest" },
    };

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++)
    {
        char *pArgv[] = { (char*)"dg", (char*)"exec", (char*)"-c", (char*)pConfig, (char*)"-o", (char*)cases[i].pValue,
                          (char*)"box", (char*)"ls", NULL };

        directgate_cfg_t cfg;
        getopt_restart();
        XSTATUS nStatus = DirectGate_ParseArgs(&cfg, 8, pArgv);
        int bPass = nStatus == XSTDOK && cfg.remote.eOp == DIRECTGATE_REMOTE_EXEC && cfg.remote.bOutputMax &&
            cfg.remote.nOutputMax == cases[i].nBytes && xstrcmp(cfg.remote.pCommand, "ls");

        if (!bPass) fprintf(stderr, "client_config_smoke: %s (status %d)\n", cases[i].pWhat, (int)nStatus);
        DirectGate_Remote_ReqClear(&cfg.remote);
        if (!bPass) return 0;
    }

    /* Joined to its option, as getopt allows */
    char *pJoined[] = { (char*)"dg", (char*)"exec", (char*)"-c", (char*)pConfig, (char*)"-o1k", (char*)"box", (char*)"ls", NULL };
    directgate_cfg_t cfg;
    getopt_restart();
    XSTATUS nStatus = DirectGate_ParseArgs(&cfg, 7, pJoined);
    int bPass = nStatus == XSTDOK && cfg.remote.bOutputMax && cfg.remote.nOutputMax == 1024;
    DirectGate_Remote_ReqClear(&cfg.remote);
    if (!bPass)
    {
        fprintf(stderr, "client_config_smoke: exec -o joined to its value (status %d)\n", (int)nStatus);
        return 0;
    }

    /* The config scan steps over -o's value: a -c after it is the config, not an operand's */
    char *pBefore[] = { (char*)"dg", (char*)"exec", (char*)"-o", (char*)"1K", (char*)"-c", (char*)pConfig, (char*)"box",
                        (char*)"ls", NULL };
    getopt_restart();
    nStatus = DirectGate_ParseArgs(&cfg, 8, pBefore);
    bPass = nStatus == XSTDOK && cfg.remote.bOutputMax && cfg.remote.nOutputMax == 1024 && xstrcmp(cfg.sCfgPath, pConfig);
    DirectGate_Remote_ReqClear(&cfg.remote);
    if (!bPass) fprintf(stderr, "client_config_smoke: a -c after exec -o's value is the config (status %d)\n", (int)nStatus);
    return bPass;
}

/* ---- a session's requests: one JSON line each, the words of a one-shot operation on the session's device ---- */

typedef struct {
    const char *pLine;
    XSTATUS nStatus;
    directgate_remote_op_t eOp;
    const char *pPath;          /* exec: the command */
    const char *pStdin;
    size_t nMax;
    const char *pError;         /* what the refusal says */
} request_case_t;

static int request_cases(void)
{
    const request_case_t cases[] = {
        { "{\"argv\":[\"exec\",\"-t\",\"5\",\"-o\",\"100\",\"box\",\"echo\",\"hi\"]}", XSTDOK,
            DIRECTGATE_REMOTE_EXEC, "echo hi", "", DIRECTGATE_REMOTE_CAPTURE_MAX, NULL },
        { "{\"argv\":[\"exec\",\"box\",\"--\",\"ls\",\"-la\"]}", XSTDOK, DIRECTGATE_REMOTE_EXEC, "ls -la", "",
            DIRECTGATE_REMOTE_CAPTURE_MAX, NULL },
        { "{\"argv\":[\"exec\",\"--\",\"box\",\"ls\"]}", XSTDOK, DIRECTGATE_REMOTE_EXEC, "ls", "",
            DIRECTGATE_REMOTE_CAPTURE_MAX, NULL },
        { "{\"argv\":[\"exec\",\"box\",\"cat\"],\"stdin\":\"hello\\n\",\"max\":131073}", XSTDOK,
            DIRECTGATE_REMOTE_EXEC, "cat", "hello\n", 131073, NULL },
        { "{\"argv\":[\"ls\",\"-j\",\"box:/etc\"]}", XSTDOK, DIRECTGATE_REMOTE_LIST, "/etc", "",
            DIRECTGATE_REMOTE_CAPTURE_MAX, NULL },
        { "{\"argv\":[\"cp\",\"box:/a.txt\",\"-\"]}", XSTDOK, DIRECTGATE_REMOTE_GET, "/a.txt", "",
            DIRECTGATE_REMOTE_CAPTURE_MAX, NULL },
        { "{\"argv\":[\"cp\",\"-f\",\"-\",\"box:/tmp/x\"],\"stdin\":\"data\"}", XSTDOK, DIRECTGATE_REMOTE_PUT,
            "/tmp/x", "data", DIRECTGATE_REMOTE_CAPTURE_MAX, NULL },
        { "{\"argv\":[\"rm\",\"-r\",\"box:/tmp/d\"]}", XSTDOK, DIRECTGATE_REMOTE_REMOVE, "/tmp/d", "",
            DIRECTGATE_REMOTE_CAPTURE_MAX, NULL },
        { "{\"argv\":[\"mv\",\"box:/a\",\"box:/b\"]}", XSTDOK, DIRECTGATE_REMOTE_MOVE, "/a", "",
            DIRECTGATE_REMOTE_CAPTURE_MAX, NULL },
        { "{\"argv\":[\"mv\",\"box:/a\",\"/b\"]}", XSTDOK, DIRECTGATE_REMOTE_GET, "/a", "", DIRECTGATE_REMOTE_CAPTURE_MAX,
            NULL },
        { "{\"argv\":[\"cp\",\"-r\",\"/a\",\"box:/b\"]}", XSTDOK, DIRECTGATE_REMOTE_PUT, "/b", "",
            DIRECTGATE_REMOTE_CAPTURE_MAX, NULL },

        { "not json", XSTDERR, 0, NULL, NULL, 0, "a request is one line of JSON" },
        { "{}", XSTDERR, 0, NULL, NULL, 0, "argv is a list" },
        { "{\"argv\":\"exec box ls\"}", XSTDERR, 0, NULL, NULL, 0, "argv is a list" },
        { "{\"argv\":[]}", XSTDERR, 0, NULL, NULL, 0, "argv is a list" },
        { "{\"argv\":[\"exec\",\"box\",1]}", XSTDERR, 0, NULL, NULL, 0, "every word of argv is a string" },
        { "{\"argv\":[\"login\"]}", XSTDERR, 0, NULL, NULL, 0, "the first word is the operation" },
        { "{\"argv\":[\"session\",\"box\"]}", XSTDERR, 0, NULL, NULL, 0, "the first word is the operation" },
        { "{\"argv\":[\"forward\",\"box\",\"22\"]}", XSTDERR, 0, NULL, NULL, 0, "the first word is the operation" },
        { "{\"argv\":[\"exec\",\"-x\",\"box\",\"ls\"]}", XSTDERR, 0, NULL, NULL, 0, "not an option" },
        { "{\"argv\":[\"exec\",\"-t\"]}", XSTDERR, 0, NULL, NULL, 0, "not an option" },
        { "{\"argv\":[\"exec\",\"-t\",\"soon\",\"box\",\"ls\"]}", XSTDERR, 0, NULL, NULL, 0, "-t takes whole seconds" },
        { "{\"argv\":[\"exec\",\"-t\",\"4294968\",\"box\",\"ls\"]}", XSTDERR, 0, NULL, NULL, 0,
            "-t takes whole seconds" },
        { "{\"argv\":[\"exec\",\"-o\",\"lots\",\"box\",\"ls\"]}", XSTDERR, 0, NULL, NULL, 0, "-o takes a number" },
        { "{\"argv\":[\"exec\",\"-f\",\"box\",\"ls\"]}", XSTDERR, 0, NULL, NULL, 0, "-f belongs to cp" },
        { "{\"argv\":[\"exec\"]}", XSTDERR, 0, NULL, NULL, 0, "a device is required" },
        { "{\"argv\":[\"exec\",\"other\",\"ls\"]}", XSTDERR, 0, NULL, NULL, 0, "a session reaches its own device only" },
        { "{\"argv\":[\"ls\",\"other:/etc\"]}", XSTDERR, 0, NULL, NULL, 0, "a session reaches its own device only" },
        { "{\"argv\":[\"ls\",\"box:etc\"]}", XSTDERR, 0, NULL, NULL, 0, "remote paths must be absolute" },
        { "{\"argv\":[\"ls\",\"box:/etc\"],\"stdin\":\"x\"}", XSTDERR, 0, NULL, NULL, 0, "stdin is a string, for exec" },
        { "{\"argv\":[\"exec\",\"box\",\"cat\"],\"stdin\":5}", XSTDERR, 0, NULL, NULL, 0, "stdin is a string" },
        { "{\"argv\":[\"exec\",\"box\",\"ls\"],\"max\":0}", XSTDERR, 0, NULL, NULL, 0, "max is a number of bytes" },
        { "{\"argv\":[\"exec\",\"box\",\"ls\"],\"max\":16777217}", XSTDERR, 0, NULL, NULL, 0, "max is a number of bytes" },
        { "{\"argv\":[\"exec\",\"box\",\"ls\"],\"max\":\"1\"}", XSTDERR, 0, NULL, NULL, 0, "max is a number of bytes" },
    };

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++)
    {
        const request_case_t *pCase = &cases[i];
        directgate_remote_req_t req;
        memset(&req, 0, sizeof(req));

        xbyte_buffer_t stdinData;
        XByteBuffer_Init(&stdinData, XSTDNON, XFALSE);
        char sError[XSTR_MID];
        size_t nMax = 0;

        XSTATUS nStatus = DirectGate_Remote_ParseRequest(&req, pCase->pLine, strlen(pCase->pLine), "box", &stdinData, &nMax,
            sError, sizeof(sError));

        int bPass = nStatus == pCase->nStatus;
        if (bPass && nStatus == XSTDOK)
        {
            const char *pGot = req.eOp == DIRECTGATE_REMOTE_EXEC ? req.pCommand : req.sPath;
            size_t nStdin = strlen(pCase->pStdin);
            bPass = req.eOp == pCase->eOp && pGot != NULL && strcmp(pGot, pCase->pPath) == 0 && nMax == pCase->nMax &&
                stdinData.nUsed == nStdin && (!nStdin || memcmp(stdinData.pData, pCase->pStdin, nStdin) == 0) &&
                req.bStdin == (req.eOp == DIRECTGATE_REMOTE_EXEC && nStdin ? XTRUE : XFALSE);
        }
        else if (bPass)
        {
            bPass = strstr(sError, pCase->pError) != NULL && req.pCommand == NULL && req.eOp == DIRECTGATE_REMOTE_NONE;
        }

        if (!bPass) fprintf(stderr, "client_config_smoke: request %zu: %s (status %d, said %s)\n", i, pCase->pLine,
            (int)nStatus, sError);

        XByteBuffer_Clear(&stdinData);
        DirectGate_Remote_ReqClear(&req);
        if (!bPass) return 0;
    }

    /* More words than a request may have */
    char sMany[2048];
    size_t nUsed = (size_t)snprintf(sMany, sizeof(sMany), "{\"argv\":[\"exec\",\"box\"");
    for (int i = 0; i < DIRECTGATE_REMOTE_REQUEST_WORDS; i++)
        nUsed += (size_t)snprintf(sMany + nUsed, sizeof(sMany) - nUsed, ",\"w\"");
    snprintf(sMany + nUsed, sizeof(sMany) - nUsed, "]}");

    directgate_remote_req_t req;
    memset(&req, 0, sizeof(req));
    xbyte_buffer_t stdinData;
    XByteBuffer_Init(&stdinData, XSTDNON, XFALSE);
    char sError[XSTR_MID];
    size_t nMax = 0;
    XSTATUS nStatus = DirectGate_Remote_ParseRequest(&req, sMany, strlen(sMany), "box", &stdinData, &nMax, sError,
        sizeof(sError));
    XByteBuffer_Clear(&stdinData);
    DirectGate_Remote_ReqClear(&req);
    if (nStatus != XSTDERR || strstr(sError, "up to 64 words") == NULL)
    {
        fprintf(stderr, "client_config_smoke: a request of too many words is refused\n");
        return 0;
    }

    return DirectGate_Remote_ParseRequest(NULL, "{}", 2, "box", &stdinData, &nMax, sError, sizeof(sError)) == XSTDINV;
}

/* The answer: a JSON line, then stdout's bytes, then stderr's */
static int response_cases(void)
{
    char sPath[] = "/tmp/directgate_response.XXXXXX";
    int nFd = mkstemp(sPath);
    if (nFd < 0) return 0;
    unlink(sPath);

    xbyte_buffer_t out, err;
    XByteBuffer_Init(&out, XSTDNON, XFALSE);
    XByteBuffer_Init(&err, XSTDNON, XFALSE);
    XByteBuffer_Add(&out, (const uint8_t*)"a\0b", 3);
    XByteBuffer_Add(&err, (const uint8_t*)"warn\n", 5);

    int bOk = DirectGate_Remote_WriteResponse(nFd, 7, &out, &err, XTRUE) == XSTDOK &&
              DirectGate_Remote_WriteResponse(nFd, 0, NULL, NULL, XFALSE) == XSTDOK;

    char sGot[256] = {0};
    ssize_t nGot = bOk ? pread(nFd, sGot, sizeof(sGot) - 1, 0) : -1;
    const char *pFirst = "{\"exitCode\":7,\"stdout\":3,\"stderr\":5,\"truncated\":true}\n";
    const char *pSecond = "{\"exitCode\":0,\"stdout\":0,\"stderr\":0,\"truncated\":false}\n";
    size_t nFirst = strlen(pFirst), nSecond = strlen(pSecond);

    char sWant[256];
    memcpy(sWant, pFirst, nFirst);
    memcpy(sWant + nFirst, "a\0bwarn\n", 8);
    memcpy(sWant + nFirst + 8, pSecond, nSecond);
    size_t nWant = nFirst + 8 + nSecond;
    bOk = bOk && nGot == (ssize_t)nWant && memcmp(sGot, sWant, nWant) == 0;

    bOk = bOk && DirectGate_Remote_WriteResponse(-1, 0, NULL, NULL, XFALSE) == XSTDERR;
    close(nFd);
    XByteBuffer_Clear(&out);
    XByteBuffer_Clear(&err);
    return bOk;
}

/* What runs with stdout somewhere else: a file, when pPath is given, or nowhere. -1 when stdout could not be moved. */
static int with_stdout(const char *pPath, XSTATUS (*pFn)(void *), void *pCtx)
{
    int nFd = open(pPath != NULL ? pPath : "/dev/null", O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (nFd < 0) return -1;

    fflush(stdout);
    int nSaved = dup(STDOUT_FILENO);
    if (nSaved < 0 || dup2(nFd, STDOUT_FILENO) < 0)
    {
        if (nSaved >= 0) close(nSaved);
        close(nFd);
        return -1;
    }

    int nStatus = pFn(pCtx);
    fflush(stdout);
    dup2(nSaved, STDOUT_FILENO);
    close(nSaved);
    close(nFd);
    return nStatus;
}

static XSTATUS show_help(void *pCtx)
{
    (void)pCtx;
    DirectGate_DisplayUsage();
    return XSTDOK;
}

typedef struct {
    directgate_cfg_t *pCfg;
    int argc;
    char **argv;
} parse_call_t;

static XSTATUS parse_quietly(void *pCtx)
{
    parse_call_t *pCall = (parse_call_t*)pCtx;
    return DirectGate_ParseArgs(pCall->pCfg, pCall->argc, pCall->argv);
}

/* ... and with stderr in a file: what dg says when it refuses a command line */
static int with_stderr(const char *pPath, XSTATUS (*pFn)(void *), void *pCtx)
{
    int nFd = open(pPath, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (nFd < 0) return -1;

    fflush(stderr);
    int nSaved = dup(STDERR_FILENO);
    if (nSaved < 0 || dup2(nFd, STDERR_FILENO) < 0)
    {
        if (nSaved >= 0) close(nSaved);
        close(nFd);
        return -1;
    }

    int nStatus = pFn(pCtx);
    fflush(stderr);
    dup2(nSaved, STDERR_FILENO);
    close(nSaved);
    close(nFd);
    return nStatus;
}

static size_t read_text(const char *pPath, char *pText, size_t nSize)
{
    FILE *pFile = fopen(pPath, "rb");
    size_t nText = pFile != NULL ? fread(pText, 1, nSize - 1, pFile) : 0;
    if (pFile != NULL) fclose(pFile);
    pText[nText] = '\0';
    return nText;
}

/* forward <device> <spec>...: every spec reaches the request, up to 16; one that is not a spec refuses the command
   and is named in what dg says, safe to print whatever it held */
static int forward_cases(const char *pConfig, const char *pRoot)
{
    char *pArgv[32];
    int nArgc = 0;
    pArgv[nArgc++] = (char*)"dg";
    pArgv[nArgc++] = (char*)"forward";
    pArgv[nArgc++] = (char*)"-c";
    pArgv[nArgc++] = (char*)pConfig;
    pArgv[nArgc++] = (char*)"box";
    pArgv[nArgc++] = (char*)"15432:5432";
    pArgv[nArgc++] = (char*)"/tmp/dg-pg.sock:10.0.0.5:5432";
    pArgv[nArgc] = NULL;

    directgate_cfg_t cfg;
    getopt_restart();
    XSTATUS nStatus = DirectGate_ParseArgs(&cfg, nArgc, pArgv);
    const directgate_remote_req_t *pReq = &cfg.remote;
    int bPass = nStatus == XSTDOK && pReq->eOp == DIRECTGATE_REMOTE_FORWARD && pReq->nForwards == 2 &&
        !pReq->forwards[0].bUnix && !strcmp(pReq->forwards[0].sListen, "127.0.0.1") && pReq->forwards[0].nListenPort == 15432 &&
        !strcmp(pReq->forwards[0].sHost, "localhost") && pReq->forwards[0].nPort == 5432 &&
        pReq->forwards[1].bUnix && !strcmp(pReq->forwards[1].sListen, "/tmp/dg-pg.sock") &&
        !strcmp(pReq->forwards[1].sHost, "10.0.0.5") && pReq->forwards[1].nPort == 5432;
    DirectGate_Remote_ReqClear(&cfg.remote);
    if (!bPass) fprintf(stderr, "client_config_smoke: forward's specs reach the request (status %d)\n", (int)nStatus);
    if (!bPass) return 0;

    /* Sixteen at most */
    static char sPorts[DIRECTGATE_REMOTE_FORWARDS_MAX + 1][8];
    nArgc = 5;
    for (int i = 0; i < DIRECTGATE_REMOTE_FORWARDS_MAX; i++)
    {
        snprintf(sPorts[i], sizeof(sPorts[i]), "%d", 2200 + i);
        pArgv[nArgc++] = sPorts[i];
    }

    pArgv[nArgc] = NULL;
    getopt_restart();
    nStatus = DirectGate_ParseArgs(&cfg, nArgc, pArgv);
    bPass = nStatus == XSTDOK && cfg.remote.nForwards == DIRECTGATE_REMOTE_FORWARDS_MAX &&
        cfg.remote.forwards[DIRECTGATE_REMOTE_FORWARDS_MAX - 1].nPort == 2200 + DIRECTGATE_REMOTE_FORWARDS_MAX - 1;
    DirectGate_Remote_ReqClear(&cfg.remote);
    if (!bPass) fprintf(stderr, "client_config_smoke: forward takes 16 specs (status %d)\n", (int)nStatus);
    if (!bPass) return 0;

    char sErrPath[XPATH_MAX], sErr[1024];
    snprintf(sErrPath, sizeof(sErrPath), "%s/forward-err.txt", pRoot);

    snprintf(sPorts[DIRECTGATE_REMOTE_FORWARDS_MAX], sizeof(sPorts[0]), "%d", 2300);
    pArgv[nArgc++] = sPorts[DIRECTGATE_REMOTE_FORWARDS_MAX];
    pArgv[nArgc] = NULL;
    parse_call_t call = { &cfg, nArgc, pArgv };
    getopt_restart();
    nStatus = with_stderr(sErrPath, parse_quietly, &call);
    read_text(sErrPath, sErr, sizeof(sErr));
    DirectGate_Remote_ReqClear(&cfg.remote);
    bPass = nStatus == XSTDEXC && strstr(sErr, "dg: forward: at most 16 ports at once\n") != NULL;
    if (!bPass) fprintf(stderr, "client_config_smoke: forward refuses a 17th spec (status %d): %s\n", (int)nStatus, sErr);
    if (!bPass) return 0;

    /* A bad spec is named, as it can be printed: a control character in it never reaches the terminal */
    pArgv[5] = (char*)"22";
    pArgv[6] = (char*)"80:\x1b[2Jlocalhost:80";
    pArgv[7] = NULL;
    call.argc = 7;
    getopt_restart();
    nStatus = with_stderr(sErrPath, parse_quietly, &call);
    read_text(sErrPath, sErr, sizeof(sErr));
    unlink(sErrPath);
    DirectGate_Remote_ReqClear(&cfg.remote);
    bPass = nStatus == XSTDEXC && strstr(sErr, "dg: forward: 80:") != NULL && strstr(sErr, "localhost:80: ") != NULL &&
        strchr(sErr, '\x1b') == NULL;
    if (!bPass) fprintf(stderr, "client_config_smoke: a bad forward spec is named, safely (status %d): %s\n", (int)nStatus, sErr);
    if (!bPass) return 0;

    /* -S, with -A: the scope a key added to a device has; forward is one of them */
    const struct { const char *pScope; XSTATUS nStatus; uint8_t nScope; } scopes[] = {
        { "forward", XSTDOK, DIRECTGATE_KEY_SCOPE_FORWARD },
        { "files,forward", XSTDOK, DIRECTGATE_KEY_SCOPE_FILES | DIRECTGATE_KEY_SCOPE_FORWARD },
        { "full", XSTDOK, DIRECTGATE_KEY_SCOPE_FULL },
        { "forwards", XSTDEXC, 0 }
    };

    for (size_t i = 0; i < sizeof(scopes) / sizeof(scopes[0]); i++)
    {
        char *pScopeArgv[] = { (char*)"dg", (char*)"-c", (char*)pConfig, (char*)"-A", (char*)"-S", (char*)scopes[i].pScope,
                               (char*)"box", NULL };
        parse_call_t scopeCall = { &cfg, 7, pScopeArgv };
        getopt_restart();
        nStatus = with_stderr(sErrPath, parse_quietly, &scopeCall);
        read_text(sErrPath, sErr, sizeof(sErr));
        unlink(sErrPath);

        bPass = nStatus == scopes[i].nStatus && (nStatus != XSTDOK ||
            (cfg.bAddKey && cfg.bAddKeyScope && cfg.nAddKeyScope == scopes[i].nScope));
        if (bPass && nStatus != XSTDOK) bPass = strstr(sErr, "desktop and forward") != NULL;
        if (!bPass) fprintf(stderr, "client_config_smoke: -S %s (status %d): %s\n", scopes[i].pScope, (int)nStatus, sErr);
        if (!bPass) return 0;
    }

    return 1;
}

/* The help is all an AI agent is told to read: every option, command, tool and rule has to be in it, as plain text */
static int help_cases(const char *pRoot)
{
    char *helpWords[][4] = {
        { (char*)"dg", (char*)"-h", NULL, NULL },
        { (char*)"dg", (char*)"--help", NULL, NULL },
        { (char*)"dg", (char*)"help", NULL, NULL },
        { (char*)"dg", (char*)"cp", (char*)"-h", NULL },
        { (char*)"dg", (char*)"login", (char*)"--help", NULL },
        { (char*)"dg", (char*)"ls", (char*)"-h", NULL },
        { (char*)"dg", (char*)"mcp", (char*)"--help", NULL },
        { (char*)"dg", (char*)"session", (char*)"-h", NULL },
        { (char*)"dg", (char*)"forward", (char*)"--help", NULL }
    };

    for (size_t i = 0; i < sizeof(helpWords) / sizeof(helpWords[0]); i++)
    {
        int argc = helpWords[i][3] != NULL ? 4 : helpWords[i][2] != NULL ? 3 : 2;
        CHECK(DirectGate_IsHelp(argc, helpWords[i]), "a request for the help is one");
    }

    char *otherWords[][4] = {
        { (char*)"dg", NULL, NULL, NULL },
        { (char*)"dg", (char*)"homelab", NULL, NULL },
        { (char*)"dg", (char*)"homelab", (char*)"-h", NULL },
        { (char*)"dg", (char*)"exec", (char*)"homelab", (char*)"-h" },
        { (char*)"dg", (char*)"-hv", NULL, NULL },
        { (char*)"dg", (char*)"--helpful", NULL, NULL },
        { (char*)"dg", (char*)"cp", (char*)"-f", NULL }
    };

    for (size_t i = 0; i < sizeof(otherWords) / sizeof(otherWords[0]); i++)
    {
        int argc = otherWords[i][3] != NULL ? 4 : otherWords[i][2] != NULL ? 3 : otherWords[i][1] != NULL ? 2 : 1;
        CHECK(!DirectGate_IsHelp(argc, otherWords[i]), "only a request for the help is one: a command's -h is its own");
    }

    CHECK(!DirectGate_IsHelp(2, NULL), "no words ask for nothing");

    char sPath[XPATH_MAX];
    snprintf(sPath, sizeof(sPath), "%s/help.txt", pRoot);
    CHECK(with_stdout(sPath, show_help, NULL) == XSTDOK, "write the help to a file");

    static char sHelp[32768];
    FILE *pFile = fopen(sPath, "rb");
    size_t nHelp = pFile != NULL ? fread(sHelp, 1, sizeof(sHelp) - 1, pFile) : 0;
    if (pFile != NULL) fclose(pFile);
    sHelp[nHelp] = '\0';
    unlink(sPath);

    CHECK(nHelp > 1000 && nHelp < sizeof(sHelp) - 1 && sHelp[nHelp - 1] == '\n', "the help is written whole");
    CHECK(strchr(sHelp, '\x1B') == NULL, "with no terminal to color it is plain text");

    /* A line no wider than a terminal is: what an item does is wrapped by hand */
    for (const char *pLine = sHelp; *pLine; )
    {
        const char *pEnd = strchr(pLine, '\n');
        size_t nLine = pEnd != NULL ? (size_t)(pEnd - pLine) : strlen(pLine);
        if (nLine > 92) fprintf(stderr, "client_config_smoke: too wide: %.*s\n", (int)nLine, pLine);
        CHECK(nLine <= 92, "every line of the help fits 92 columns");
        pLine += nLine + (pEnd != NULL ? 1 : 0);
    }

    /* Every option letter of both option strings */
    const char *pLetters = "ndacplvwkASLfgsijBhtCor";
    for (const char *pLetter = pLetters; *pLetter; pLetter++)
    {
        char sOption[3] = { '-', *pLetter, '\0' };
        if (strstr(sHelp, sOption) == NULL) fprintf(stderr, "client_config_smoke: the help leaves out %s\n", sOption);
        CHECK(strstr(sHelp, sOption) != NULL, "the help names every option");
    }

    const char *pWords[] = {
        "USAGE", "login", "logout", "whoami", "devices", "exec ", "cp ", "cp -r", "ls ", "rm ", "mkdir ", "mv ",
        "session ", "mcp ", "disconnect ", "--root", "--help", "dg help", "<device>:<path>", "list_devices", "list_directory",
        "read_file", "write_file", "upload", "download", "remove", "make_directory", "move", "disconnect", "keep_open",
        "{\"ready\":true}", "\"argv\"", "\"stdin\"", "\"max\"", "\"exitCode\"", "\"truncated\"", "255", "137",
        "128+N", "stderr", "SHA-256", "DIRECTGATE_API_URL", "DIRECTGATE_WEB_URL", "NO_COLOR", "EXAMPLES",
        "WORKERS - LINUX", "\"workers\": {\"count\": 2, \"idleSec\": 300, \"maxSec\": 1800}", "\"enabled\": false",
        "DIRECTGATE_WORKERS", "forward ", "FORWARD - dg forward", "ssh -L", "allow list", "127.0.0.1:15432 -> localhost:5432",
        "SIGTERM", "dg forward homelab 15432:5432",
        "~/.config/directgate/client.json", "~/.config/directgate/auth/key.json", "~/.config/directgate/devices"
    };

    for (size_t i = 0; i < sizeof(pWords) / sizeof(pWords[0]); i++)
    {
        if (strstr(sHelp, pWords[i]) == NULL) fprintf(stderr, "client_config_smoke: the help leaves out %s\n", pWords[i]);
        CHECK(strstr(sHelp, pWords[i]) != NULL, "the help names every command, tool and rule");
    }

    return 0;
}

/* workers: off until asked for, and what is asked for either makes sense or is no config at all */
static int workers_cases(const char *pRoot)
{
    directgate_cfg_t cfg;
    char sPath[XPATH_MAX], sText[512];
    snprintf(sPath, sizeof(sPath), "%s/workers.json", pRoot);

    DirectGate_InitConfig(&cfg);
    CHECK(!cfg.workers.bEnabled && cfg.workers.nIdleSec == 300 && cfg.workers.nMaxSec == 1800, "there are none by default");
    CHECK(cfg.workers.nCount == 2, "and turned on they are two, which leaves a free plan one of its three sessions");

    static const struct { const char *pWorkers; xbool_t bOk, bEnabled; uint32_t nIdleSec, nMaxSec; } cases[] = {
        { "{\"enabled\":true}", XTRUE, XTRUE, 300, 1800 },
        { "{\"enabled\":false}", XTRUE, XFALSE, 300, 1800 },
        { "{}", XTRUE, XFALSE, 300, 1800 },
        { "{\"idleSec\":60}", XTRUE, XFALSE, 60, 1800 },
        { "{\"count\":1,\"idleSec\":1,\"maxSec\":1}", XTRUE, XTRUE, 1, 1 },
        { "{\"count\":1,\"idleSec\":1800,\"maxSec\":1800}", XTRUE, XTRUE, 1800, 1800 },
        { "{\"count\":1,\"idleSec\":0}", XFALSE, 0, 0, 0 },
        { "{\"count\":1,\"idleSec\":1801}", XFALSE, 0, 0, 0 },
        { "{\"count\":1,\"idleSec\":-1}", XFALSE, 0, 0, 0 },
        { "{\"count\":1,\"idleSec\":4294967297}", XFALSE, 0, 0, 0 },
        { "{\"count\":1,\"idleSec\":\"60\"}", XFALSE, 0, 0, 0 },
        { "{\"count\":1,\"idleSec\":null}", XFALSE, 0, 0, 0 },
        { "{\"count\":1,\"maxSec\":0}", XFALSE, 0, 0, 0 },
        { "{\"count\":1,\"maxSec\":86400}", XFALSE, 0, 0, 0 },
        { "{\"enabled\":\"yes\"}", XFALSE, 0, 0, 0 },
        { "{\"enabled\":1}", XFALSE, 0, 0, 0 },
        { "{\"enabled\":null}", XFALSE, 0, 0, 0 },
        { "true", XFALSE, 0, 0, 0 },
        { "2", XFALSE, 0, 0, 0 },
        { "[]", XFALSE, 0, 0, 0 }
    };

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++)
    {
        snprintf(sText, sizeof(sText), "{\"workers\":%s}", cases[i].pWorkers);
        CHECK(write_text(sPath, sText), "write a config with workers");
        DirectGate_InitConfig(&cfg);

        xbool_t bOk = DirectGate_LoadConfig(&cfg, sPath);
        if (bOk != cases[i].bOk) fprintf(stderr, "client_config_smoke: workers %s\n", cases[i].pWorkers);
        CHECK(bOk == cases[i].bOk, "workers load when they make sense, and only then");
        if (!bOk) continue;

        if (cfg.workers.bEnabled != cases[i].bEnabled) fprintf(stderr, "client_config_smoke: workers %s\n", cases[i].pWorkers);
        CHECK(cfg.workers.bEnabled == cases[i].bEnabled && cfg.workers.nIdleSec == cases[i].nIdleSec &&
            cfg.workers.nMaxSec == cases[i].nMaxSec, "with what it says, and the defaults for what it does not");
    }

    /* The count turns them on and off by itself, and "enabled" beside it only off. A count that is no number, or too large
       for one, is not a 0: it is told about, not taken for a way to turn them off. */
    static const struct { const char *pWorkers; xbool_t bOk, bEnabled; uint32_t nCount; } counts[] = {
        { "{\"count\":1}", XTRUE, XTRUE, 1 },
        { "{\"count\":16}", XTRUE, XTRUE, 16 },
        { "{\"count\":0}", XTRUE, XFALSE, 0 },
        { "{\"enabled\":true}", XTRUE, XTRUE, 2 },
        { "{\"enabled\":true,\"count\":5}", XTRUE, XTRUE, 5 },
        { "{\"enabled\":true,\"count\":0}", XTRUE, XFALSE, 0 },
        { "{\"enabled\":false,\"count\":5}", XTRUE, XFALSE, 5 },
        { "{\"enabled\":false,\"count\":0}", XTRUE, XFALSE, 0 },
        { "{\"count\":17}", XFALSE, XFALSE, 0 },
        { "{\"count\":-1}", XFALSE, XFALSE, 0 },
        { "{\"count\":4294967296}", XFALSE, XFALSE, 0 },
        { "{\"count\":4294967298}", XFALSE, XFALSE, 0 },
        { "{\"count\":99999999999999999999}", XFALSE, XFALSE, 0 },
        { "{\"count\":0.5}", XFALSE, XFALSE, 0 },
        { "{\"count\":\"0\"}", XFALSE, XFALSE, 0 },
        { "{\"count\":\"4\"}", XFALSE, XFALSE, 0 },
        { "{\"count\":true}", XFALSE, XFALSE, 0 },
        { "{\"count\":false}", XFALSE, XFALSE, 0 },
        { "{\"count\":null}", XFALSE, XFALSE, 0 },
        { "{\"count\":[]}", XFALSE, XFALSE, 0 },
        { "{\"enabled\":false,\"count\":17}", XFALSE, XFALSE, 0 }
    };

    for (size_t i = 0; i < sizeof(counts) / sizeof(counts[0]); i++)
    {
        snprintf(sText, sizeof(sText), "{\"workers\":%s}", counts[i].pWorkers);
        CHECK(write_text(sPath, sText), "write a config that says how many");
        DirectGate_InitConfig(&cfg);

        xbool_t bOk = DirectGate_LoadConfig(&cfg, sPath);
        xbool_t bRight = bOk == counts[i].bOk &&
            (!bOk || (cfg.workers.bEnabled == counts[i].bEnabled && cfg.workers.nCount == counts[i].nCount));

        if (!bRight) fprintf(stderr, "client_config_smoke: workers %s\n", counts[i].pWorkers);
        CHECK(bRight, "a count turns them on, 0 and \"enabled\": false turn them off, and what is no count is no config");
    }

    /* A config that does not load is not one to go on with */
    CHECK(write_text(sPath, "{\"workers\":{\"count\":2,\"idleSec\":0}}"), "write one that makes no sense");
    char *badArgs[] = { (char*)"directgate", (char*)"-c", sPath, (char*)"devices" };
    CHECK(DirectGate_ParseArgs(&cfg, 4, badArgs) == XSTDEXC, "workers that make no sense stop dg");

    /* The environment's count goes over the config, both ways; what is no count is no answer. nOver is over a config with
       none, nOn over one with 3, and nOff over one that has them turned off - 0 where there are none. */
    static const struct { const char *pValue; uint32_t nOver, nOn, nOff; } envs[] = {
        { NULL, 0, 3, 0 }, { "", 0, 3, 0 }, { "1", 1, 1, 1 }, { "16", 16, 16, 16 }, { "0", 0, 0, 0 },
        { "17", 0, 3, 0 }, { "-1", 0, 3, 0 }, { "+1", 0, 3, 0 }, { " 1", 0, 3, 0 }, { "1x", 0, 3, 0 },
        { "yes", 0, 3, 0 }, { "99999999999999999999", 0, 3, 0 }
    };

    for (size_t i = 0; i < sizeof(envs) / sizeof(envs[0]); i++)
    {
        if (envs[i].pValue != NULL) setenv("DIRECTGATE_WORKERS", envs[i].pValue, 1);
        else unsetenv("DIRECTGATE_WORKERS");

        DirectGate_InitConfig(&cfg);
        DirectGate_ApplyEnvConfig(&cfg);
        CHECK((cfg.workers.bEnabled ? cfg.workers.nCount : 0) == envs[i].nOver, "DIRECTGATE_WORKERS over a config that has none");

        static const char *pConfigs[] = { "{\"workers\":{\"count\":3,\"idleSec\":42}}",
            "{\"workers\":{\"enabled\":false,\"count\":3,\"idleSec\":42}}" };
        const uint32_t nExpected[] = { envs[i].nOn, envs[i].nOff };

        for (size_t j = 0; j < sizeof(pConfigs) / sizeof(pConfigs[0]); j++)
        {
            char *goodArgs[] = { (char*)"directgate", (char*)"-c", sPath, (char*)"devices" };
            CHECK(write_text(sPath, pConfigs[j]), "write one that does");
            DirectGate_InitConfig(&cfg);
            CHECK(DirectGate_ParseArgs(&cfg, 4, goodArgs) == XSTDOK && cfg.workers.nIdleSec == 42, "the rest is the config's");
            CHECK((cfg.workers.bEnabled ? cfg.workers.nCount : 0) == nExpected[j], "and how many is the environment's, if given");
        }
    }

    unsetenv("DIRECTGATE_WORKERS");

    /* dg disconnect takes a device or nothing, as dg's other verbs do */
    directgate_cmd_t eCommand = DIRECTGATE_CMD_CONNECT;
    CHECK(DirectGate_ParseCommand("disconnect", &eCommand) && eCommand == DIRECTGATE_CMD_DISCONNECT, "disconnect is a command");
    char *dropArgs[] = { (char*)"directgate", (char*)"disconnect", (char*)"-c", sPath, (char*)"homelab" };
    DirectGate_InitConfig(&cfg);
    CHECK(DirectGate_ParseArgs(&cfg, 5, dropArgs) == XSTDOK && cfg.eCommand == DIRECTGATE_CMD_DISCONNECT &&
        strcmp(cfg.sDeviceQuery, "homelab") == 0, "disconnect takes a device");
    DirectGate_InitConfig(&cfg);
    CHECK(DirectGate_ParseArgs(&cfg, 4, dropArgs) == XSTDOK && cfg.eCommand == DIRECTGATE_CMD_DISCONNECT &&
        !cfg.sDeviceQuery[0], "or none");

    unlink(sPath);
    return 0;
}

int main(void)
{
    DirectGate_InitConfig(NULL);

    directgate_cfg_t cfg;
    DirectGate_InitConfig(&cfg);
    CHECK(cfg.nVerbose == XSTDNON, "default verbose");
    CHECK(cfg.bSaveDevice == XFALSE && cfg.bForce == XFALSE && cfg.bInit == XFALSE,
        "default flags");
    CHECK(cfg.log.bToScreen == XTRUE, "client logs to screen by default");
    CHECK(xstrused(cfg.sCfgPath) && xstrused(cfg.sDeviceList), "default paths");
    /* The leading verb selects the command; everything else is a device name,
       so a verb that is not one must not swallow the argument. */
    directgate_cmd_t eCommand = (directgate_cmd_t)0xFF;
    CHECK(DirectGate_ParseCommand("login", &eCommand) && eCommand == DIRECTGATE_CMD_LOGIN,
        "login selects the login command");
    CHECK(DirectGate_ParseCommand("logout", &eCommand) && eCommand == DIRECTGATE_CMD_LOGOUT,
        "logout selects the logout command");
    CHECK(DirectGate_ParseCommand("devices", &eCommand) && eCommand == DIRECTGATE_CMD_DEVICES,
        "devices selects the device list command");
    CHECK(DirectGate_ParseCommand("ls", &eCommand) && eCommand == DIRECTGATE_CMD_DEVICES,
        "ls is an alias for the device list command");
    CHECK(DirectGate_ParseCommand("whoami", &eCommand) && eCommand == DIRECTGATE_CMD_WHOAMI,
        "whoami selects the identity command");

    eCommand = DIRECTGATE_CMD_WHOAMI;
    CHECK(!DirectGate_ParseCommand("Login", &eCommand),
        "a differently-cased verb is a device name, not a command");
    CHECK(!DirectGate_ParseCommand("laptop", &eCommand),
        "a device name is not a command");
    CHECK(!DirectGate_ParseCommand("", &eCommand), "an empty argument is not a command");
    CHECK(!DirectGate_ParseCommand(NULL, &eCommand), "a missing argument is not a command");
    CHECK(!DirectGate_ParseCommand("login", NULL), "a missing output is refused");
    CHECK(eCommand == DIRECTGATE_CMD_WHOAMI,
        "an argument that is not a command leaves the selected one alone");

    /* The environment overrides the config file but not the command line, and
       an empty variable is not an override. */
    directgate_cfg_t envCfg;
    DirectGate_InitConfig(&envCfg);
    xstrncpy(envCfg.sApiUrl, sizeof(envCfg.sApiUrl), "https://from-config.example.test");
    xstrncpy(envCfg.sWebUrl, sizeof(envCfg.sWebUrl), "https://web-from-config.example.test");

    unsetenv("DIRECTGATE_API_URL");
    unsetenv("DIRECTGATE_WEB_URL");
    DirectGate_ApplyEnvConfig(&envCfg);
    CHECK(strcmp(envCfg.sApiUrl, "https://from-config.example.test") == 0,
        "an unset variable leaves the configured API URL alone");

    setenv("DIRECTGATE_API_URL", "", 1);
    DirectGate_ApplyEnvConfig(&envCfg);
    CHECK(strcmp(envCfg.sApiUrl, "https://from-config.example.test") == 0,
        "an empty variable is not an override");

    setenv("DIRECTGATE_API_URL", "https://from-env.example.test", 1);
    setenv("DIRECTGATE_WEB_URL", "https://web-from-env.example.test", 1);
    DirectGate_ApplyEnvConfig(&envCfg);
    CHECK(strcmp(envCfg.sApiUrl, "https://from-env.example.test") == 0,
        "the environment overrides the configured API URL");
    CHECK(strcmp(envCfg.sWebUrl, "https://web-from-env.example.test") == 0,
        "the environment overrides the configured web URL");

    unsetenv("DIRECTGATE_API_URL");
    unsetenv("DIRECTGATE_WEB_URL");
    DirectGate_ApplyEnvConfig(NULL);

    CHECK(!DirectGate_LoadConfig(NULL, "unused"), "load NULL config");
    CHECK(!DirectGate_LoadConfig(&cfg, NULL), "load NULL path");
    CHECK(!DirectGate_LoadConfig(&cfg, ""), "load empty path");

    char sRoot[] = "/tmp/directgate_client_cfg.XXXXXX";
    CHECK(mkdtemp(sRoot) != NULL, "mkdtemp");
    char sValid[XPATH_MAX];
    char sMalformed[XPATH_MAX];
    char sMissing[XPATH_MAX];
    char sDevices[XPATH_MAX];
    snprintf(sValid, sizeof(sValid), "%s/valid.json", sRoot);
    snprintf(sMalformed, sizeof(sMalformed), "%s/malformed.json", sRoot);
    snprintf(sMissing, sizeof(sMissing), "%s/missing.json", sRoot);
    snprintf(sDevices, sizeof(sDevices), "%s/devices", sRoot);

    const char *pValid =
        "{"
        "\"deviceList\":\"/tmp/devices\","
        "\"signalingUrl\":\"wss://relay.example.test/ws\","
        "\"routingKey\":\"route\","
        "\"accessToken\":\"access\","
        "\"apiUrl\":\"https://api.example.test\","
        "\"apiToken\":\"api-token\","
        "\"iceServers\":[\"turn:one.example.test\",\"stun:two.example.test\"],"
        "\"log\":{\"toScreen\":false,\"toFile\":false,\"flush\":false,"
                  "\"logRTC\":true,\"path\":\"/tmp/logs\",\"ident\":\"client-test\","
                  "\"levels\":[\"error\",\"debug\"]},"
        "\"auth\":{\"srp\":{\"salt\":\"00112233445566778899aabbccddeeff\","
                          "\"verifier\":\"abc123\",\"suite\":7}}"
        "}";
    CHECK(write_text(sValid, pValid), "write valid config");
    CHECK(DirectGate_LoadConfig(&cfg, sValid), "load valid config");
    CHECK(strcmp(cfg.sDeviceList, "/tmp/devices") == 0, "device list");
    CHECK(strcmp(cfg.sSignalingUrl, "wss://relay.example.test/ws") == 0,
        "signaling URL");
    CHECK(strcmp(cfg.sRoutingKey, "route") == 0 &&
          strcmp(cfg.sAccessToken, "access") == 0, "relay credentials");
    CHECK(strcmp(cfg.sApiUrl, "https://api.example.test") == 0 &&
          strcmp(cfg.sApiToken, "api-token") == 0, "API credentials");
    CHECK(cfg.nIceSrvCount == 2 &&
          strcmp(cfg.sIceServers[0], "turn:one.example.test") == 0,
        "ICE servers");
    CHECK(cfg.log.bToScreen == XFALSE && cfg.log.bToFile == XFALSE &&
          cfg.log.bFlush == XFALSE && cfg.log.bLogRTC == XTRUE, "log booleans");
    CHECK(strcmp(cfg.log.sPath, "/tmp/logs") == 0 &&
          strcmp(cfg.log.sIdent, "client-test") == 0, "log strings");
    CHECK((cfg.log.nFlags & XLOG_ERROR) && (cfg.log.nFlags & XLOG_DEBUG),
        "log levels");
    CHECK(strcmp(cfg.auth.sSaltHex, "00112233445566778899aabbccddeeff") == 0 &&
          strcmp(cfg.auth.sVerifierHex, "abc123") == 0 && cfg.auth.nSuite == 7,
        "auth fields");

    CHECK(write_text(sMalformed, "{\"signalingUrl\":}"), "write malformed config");
    CHECK(!DirectGate_LoadConfig(&cfg, sMalformed), "reject malformed config");
    CHECK(!DirectGate_LoadConfig(&cfg, sMissing), "reject missing config");

    CHECK(write_text(sMalformed, "{}"), "write empty config");
    CHECK(DirectGate_LoadConfig(&cfg, sMalformed), "load empty config");
    CHECK(strcmp(cfg.sSignalingUrl, "wss://relay.example.test/ws") == 0,
        "missing fields preserve current values");

    char *saveArgs[] = {
        (char*)"directgate",
        (char*)"-w", (char*)"wss://cli.example.test/ws",
        (char*)"-d", (char*)"cli-device-id",
        (char*)"-n", (char*)"cli-device",
        (char*)"-p", sDevices,
        (char*)"-l", sRoot,
        (char*)"-v", (char*)"5",
        (char*)"-s",
        (char*)"-f"
    };
    CHECK(DirectGate_ParseArgs(&cfg, (int)(sizeof(saveArgs) / sizeof(saveArgs[0])),
        saveArgs) == XSTDNON, "parse save-device CLI path");
    CHECK(cfg.bSaveDevice == XTRUE && cfg.bForce == XTRUE && cfg.nVerbose == 5,
        "CLI flags");
    CHECK(strcmp(cfg.sSignalingUrl, "wss://cli.example.test/ws") == 0 &&
          strcmp(cfg.sDeviceId, "cli-device-id") == 0 &&
          strcmp(cfg.sDeviceName, "cli-device") == 0, "CLI values");

    FILE *pDevices = fopen(sDevices, "rb");
    CHECK(pDevices != NULL, "CLI device list created");
    char sLine[128];
    CHECK(fgets(sLine, sizeof(sLine), pDevices) != NULL &&
          strstr(sLine, "cli-device") != NULL &&
          strstr(sLine, "cli-device-id") != NULL, "CLI device list content");
    CHECK(fclose(pDevices) == 0, "close CLI device list");

    /* -n connects to the device the list names, and a name the list does not
       hold is matched against the account's devices like any other name. */
    char *byNameArgs[] = { (char*)"directgate", (char*)"-p", sDevices, (char*)"-n", (char*)"cli-device" };
    CHECK(DirectGate_ParseArgs(&cfg, 5, byNameArgs) == XSTDOK, "parse a connection by saved name");
    CHECK(strcmp(cfg.sDeviceQuery, "cli-device-id") == 0, "a saved name connects to the id the list holds for it");

    char *unlistedArgs[] = { (char*)"directgate", (char*)"-p", sDevices, (char*)"-n", (char*)"Test Box" };
    CHECK(DirectGate_ParseArgs(&cfg, 5, unlistedArgs) == XSTDOK, "parse a connection by an unlisted name");
    CHECK(strcmp(cfg.sDeviceQuery, "Test Box") == 0, "an unlisted name is looked for among the account's devices");

    char *positionalArgs[] = { (char*)"directgate", (char*)"-p", sDevices, (char*)"-n", (char*)"cli-device", (char*)"other" };
    CHECK(DirectGate_ParseArgs(&cfg, 6, positionalArgs) == XSTDOK, "parse a named device and a positional one");
    CHECK(strcmp(cfg.sDeviceQuery, "other") == 0, "a device given after the options wins over -n");

    /* -h among the options shows the help, and that is all the command does */
    char *helpArgs[] = { (char*)"directgate", (char*)"-v", (char*)"0", (char*)"-h" };
    parse_call_t helpCall = { &cfg, 4, helpArgs };
    CHECK(with_stdout(NULL, parse_quietly, &helpCall) == XSTDNON, "-h is the help, done in the parser");

    char *badArgs[] = { (char*)"directgate", (char*)"-Z" };
    opterr = 0;
    CHECK(DirectGate_ParseArgs(&cfg, 2, badArgs) == XSTDERR, "an unknown option is bad arguments");
    opterr = 1;

    CHECK(help_cases(sRoot) == 0, "the help");
    CHECK(workers_cases(sRoot) == 0, "workers");

    /* A config that does not load is a failure the caller exits on, not a
       finished command: it used to come back as XSTDNON and dg exited 0. */
    char *missingArgs[] = { (char*)"directgate", (char*)"-c", (char*)"/nonexistent/dg.json", (char*)"devices" };
    CHECK(DirectGate_ParseArgs(&cfg, 4, missingArgs) == XSTDEXC, "a missing config is reported as a failure");

    /* Only -i may name a config that is not there yet. The letters of an option's value are not
       options: an 'i' in a device name does not excuse a config that is missing. */
    char *valueArgs[] = { (char*)"directgate", (char*)"-c", (char*)"/nonexistent/dg.json", (char*)"-ninky" };
    CHECK(DirectGate_ParseArgs(&cfg, 4, valueArgs) == XSTDEXC, "an 'i' inside a value does not pass for -i");
    char *spacedArgs[] = { (char*)"directgate", (char*)"-n", (char*)"-i", (char*)"-c", (char*)"/nonexistent/dg.json" };
    CHECK(DirectGate_ParseArgs(&cfg, 5, spacedArgs) == XSTDEXC, "a value that looks like -i does not pass for -i");

    CHECK(write_text(sMalformed, "{\"apiUrl\":"), "write a truncated config");
    char *malformedArgs[] = { (char*)"directgate", (char*)"-c", sMalformed, (char*)"devices" };
    CHECK(DirectGate_ParseArgs(&cfg, 4, malformedArgs) == XSTDEXC, "a malformed config is reported as a failure");

    /* Saving a device into a list that cannot be written fails the same way. */
    char *badSaveArgs[] = {
        (char*)"directgate", (char*)"-d", (char*)"cli-device-id", (char*)"-n", (char*)"cli-device",
        (char*)"-p", (char*)"/proc/directgate-no-such-dir/devices", (char*)"-s"
    };
    CHECK(DirectGate_ParseArgs(&cfg, 8, badSaveArgs) == XSTDEXC, "a device list that cannot be written is a failure");

    CHECK(remote_cases(sValid), "remote operations parse as documented");
    CHECK(output_cases(sValid), "exec -o parses as documented");
    CHECK(forward_cases(sValid, sRoot), "forward parses as documented");
    CHECK(request_cases(), "session requests parse as documented");
    CHECK(response_cases(), "session answers are written as documented");

    CHECK(unlink(sValid) == 0, "unlink valid");
    CHECK(unlink(sMalformed) == 0, "unlink malformed");
    CHECK(unlink(sDevices) == 0, "unlink devices");
    CHECK(rmdir(sRoot) == 0, "rmdir root");

    puts("client_config_smoke: OK");
    return 0;
}
