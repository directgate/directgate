/*!
 * @file directgate-agent/src/client/config.c
 * @brief Client config and CLI parsing.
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
#include "devices.h"
#include "common.h"
#include "config.h"
#include "version.h"

extern char *optarg;
extern int optind;

#define DIRECTGATE_CLIENT_DEVICES   ".config/directgate/devices"
#define DIRECTGATE_CLIENT_CONFIG    ".config/directgate/client.json"
#define DIRECTGATE_CLIENT_AUTH      ".config/directgate/auth/auth.json"
#define DIRECTGATE_CLIENT_KEY       ".config/directgate/auth/key.json"

/* Control-plane endpoints. Overridable at build time so a self-hosted or
 * staging deployment ships a binary that points at its own stack, and at
 * run time through the matching environment variables. */
#ifndef DIRECTGATE_SIGNALING_URL
#define DIRECTGATE_SIGNALING_URL    "wss://directgate.io/websock"
#endif

#ifndef DIRECTGATE_API_URL
#define DIRECTGATE_API_URL          "https://api.directgate.io"
#endif

#ifndef DIRECTGATE_WEB_URL
#define DIRECTGATE_WEB_URL          "https://directgate.io"
#endif

/* Where dg keeps its files, as the help shows them */
#ifdef _WIN32
#define DIRECTGATE_HELP_FILES       "%APPDATA%\\directgate\\"
#define DIRECTGATE_HELP_SEP         "\\"
#else
#define DIRECTGATE_HELP_FILES       "~/.config/directgate/"
#define DIRECTGATE_HELP_SEP         "/"
#endif

/* The help is read by people and AI agents alike: in sections, what to type on the left and what it does on the right,
   with hints dimmed - colored only on a terminal, so that a pipe gets plain text */
typedef enum directgate_help_kind_ {
    DIRECTGATE_HELP_HEAD = 0,               /* A section's title */
    DIRECTGATE_HELP_ITEM,                   /* What to type, what it does, and a default dimmed after it */
    DIRECTGATE_HELP_MORE,                   /* More of what the item above does */
    DIRECTGATE_HELP_TEXT,                   /* A line of prose */
    DIRECTGATE_HELP_HINT,                   /* A line of prose worth knowing rather than typing: dimmed */
    DIRECTGATE_HELP_CODE                    /* A command line, and a comment on it dimmed */
} directgate_help_kind_t;

typedef struct directgate_help_line_ {
    directgate_help_kind_t eKind;
    const char *pText;                      /* What to type, or the line itself; "" when there is none */
    const char *pNote;                      /* What it does, or a comment on a command line; "" when there is none */
    const char *pDefault;                   /* An item's default; "" when there is none */
} directgate_help_line_t;

#define DIRECTGATE_HELP_INDENT      2
#define DIRECTGATE_HELP_COLUMN      36      /* Where what an item does starts */
#define DIRECTGATE_HELP_NOTE        14      /* How much of that a default comes after */
#define DIRECTGATE_HELP_COMMENT     50      /* Where a comment on a command line starts */

#define HELP_HEAD(text)                  { DIRECTGATE_HELP_HEAD, text, "", "" }
#define HELP_ITEM(text, note)            { DIRECTGATE_HELP_ITEM, text, note, "" }
#define HELP_ITEMD(text, note, value)    { DIRECTGATE_HELP_ITEM, text, note, value }
#define HELP_MORE(note)                  { DIRECTGATE_HELP_MORE, "", note, "" }
#define HELP_TEXT(text)                  { DIRECTGATE_HELP_TEXT, text, "", "" }
#define HELP_HINT(text)                  { DIRECTGATE_HELP_HINT, text, "", "" }
#define HELP_CODE(text, note)            { DIRECTGATE_HELP_CODE, text, note, "" }

static const directgate_help_line_t g_helpLines[] = {
    HELP_HEAD("USAGE"),
    HELP_ITEM("dg [<device>]", "Open a terminal on a device; without one, pick it"),
    HELP_ITEM("dg <command> [<args>]", "Do one of the commands below, then exit"),
    HELP_HINT("A device is its id, its name or a unique start of its name; case does not matter."),

    HELP_HEAD("ACCOUNT"),
    HELP_ITEM("login [-B]", "Sign in through the browser. -B only prints the"),
    HELP_MORE("link and takes the code back: for a shell over SSH"),
    HELP_ITEM("logout", "Forget the stored sign-in"),
    HELP_ITEM("whoami", "Show the signed-in account"),
    HELP_ITEM("devices [-j]", "List the account's devices, -j as JSON (or: ls)"),

    HELP_HEAD("KEYS - DEVICES WITHOUT A PASSWORD"),
    HELP_ITEM("-g [-k <file>]", "Make a client key, then exit"),
    HELP_ITEM("-A -d <device> [-k <file>]", "Authorize the key on a device, then exit;"),
    HELP_MORE("the device's password is asked this once"),
    HELP_ITEM("   -S <scope>", "with -A: only exec, files, terminal, desktop"),
    HELP_MORE("or forward, comma separated; full, the default,"),
    HELP_MORE("is all of them"),
    HELP_ITEM("   -L <label>", "with -A: what the device lists the key as"),
    HELP_ITEM("-k <file>", "Use this key, and never a password. Without -k"),
    HELP_MORE("the default key is tried first, when there is one"),
    HELP_HINT("Without a terminal dg never asks for a password: scripts and AI agents need a key."),

    HELP_HEAD("REMOTE OPERATIONS - ONE, THEN EXIT, AS SSH AND SCP DO"),
    HELP_ITEM("exec [-t <sec>] [-C <dir>] [-o <size>] <device> <command...>", "Run a command. Its stdout and stderr stay apart,"),
    HELP_MORE("stdin goes to it, and dg exits with its code."),
    HELP_MORE("The words after the device are the command's own;"),
    HELP_MORE("-- may separate them"),
    HELP_ITEM("   -t <sec>", "kill the command after this many seconds"),
    HELP_ITEM("   -C <dir>", "run it in this directory"),
    HELP_ITEM("   -o <size>", "keep at most this much of each stream (K, M, G);"),
    HELP_MORE("the rest is dropped on the device"),
    HELP_ITEM("cp [-f] <device>:<path> <local>", "Download a file. <local> may be a directory, or"),
    HELP_MORE("for stdout"),
    HELP_ITEM("cp [-f] <local> <device>:<path>", "Upload a file. <local> may be - for stdin; a path"),
    HELP_MORE("that ends in / is a directory: file keeps its name"),
    HELP_ITEM("cp -r [-f] <from> <to>", "Copy a directory and all in it, either way; links"),
    HELP_MORE("are copied as links"),
    HELP_ITEM("ls [-j] <device>:<path>", "List a directory, -j as JSON"),
    HELP_ITEM("rm [-r] <device>:<path>", "Remove a file or an empty directory; -r: a"),
    HELP_MORE("directory and everything in it"),
    HELP_ITEM("mkdir <device>:<path>", "Make a directory, and its missing parents"),
    HELP_ITEM("mv [-f] <from> <to>", "Move a file or a directory, either way. The source"),
    HELP_MORE("goes only once its copy is verified, and whatever"),
    HELP_MORE("changed in it meanwhile stays"),
    HELP_ITEM("mv <device>:<path> <device>:<path>", "Rename on the device; an existing target is refused"),
    HELP_ITEM("disconnect [<device>]", "End the connection kept open to a device, or all of"),
    HELP_MORE("them: see WORKERS"),
    HELP_ITEM("session [-t <sec>] <device>", "Many operations on one connection: see SESSION"),
    HELP_ITEM("forward <device> <spec...>", "Reach ports on the device from local ones, until"),
    HELP_MORE("Ctrl-C: see FORWARD"),
    HELP_ITEM("mcp [--root <dir>]", "Serve these operations to an AI agent: see MCP"),
    HELP_HINT("<device>:<path> is on the device, and absolute. Any other path is local, C:\\dir too;"),
    HELP_HINT("./a:b names a local file whose name holds a colon."),
    HELP_HINT("Nothing is replaced without -f, on either side. Every file is checked against its"),
    HELP_HINT("SHA-256 before it is put in place."),

    HELP_HEAD("EXIT CODES AND OUTPUT"),
    HELP_ITEM("0", "Done"),
    HELP_ITEM("1", "A file operation was refused, by the device or by"),
    HELP_MORE("a local file in the way"),
    HELP_ITEM("255", "dg failed: arguments, sign-in, connection, device"),
    HELP_ITEM("exec", "The command's own code; 128+N when signal N ended"),
    HELP_MORE("it, 137 when -t did"),
    HELP_HINT("stdout carries only the result - output, a file, a listing; dg's own words go to stderr."),

    HELP_HEAD("WORKERS - LINUX AND MACOS, OFF UNTIL TURNED ON"),
    HELP_TEXT("With this in the config file, the first remote operation leaves its connection open in"),
    HELP_TEXT("the background, with a worker, and the next ones on that device use it: no new sign-in,"),
    HELP_TEXT("no password again."),
    HELP_CODE("\"workers\": {\"count\": 2, \"idleSec\": 300, \"maxSec\": 1800}", ""),
    HELP_TEXT("count is how many there may be for all devices together, 16 at most. 0 turns them off,"),
    HELP_TEXT("and so does \"enabled\": false beside it. A worker ends after idleSec seconds without an"),
    HELP_TEXT("operation, after maxSec in all (both 1800 at most), and at dg disconnect and dg logout."),
    HELP_TEXT("It serves one operation at a time: another one meanwhile starts a worker too. With count"),
    HELP_TEXT("of them there, the longest idle one ends to make room, and with none idle the operation"),
    HELP_TEXT("connects for itself alone. dg disconnect takes the device's name in full, and without"),
    HELP_TEXT("one ends them all. Terminals, dg session and dg mcp do not use workers."),

    HELP_HEAD("SESSION - dg session [-t <sec>] <device>"),
    HELP_TEXT("dg writes {\"ready\":true}, then reads one JSON request per line (>). It answers each with"),
    HELP_TEXT("one JSON line (<), and then exactly as many bytes of stdout and of stderr as that says:"),
    HELP_CODE("  > {\"argv\":[\"exec\",\"homelab\",\"uname -a\"]}", ""),
    HELP_CODE("  < {\"exitCode\":0,\"stdout\":64,\"stderr\":0,\"truncated\":false}", ""),
    HELP_TEXT("argv is an operation above that names the device as dg session was given it. \"stdin\""),
    HELP_TEXT("(text, for exec and cp -) and \"max\" (bytes kept of each stream, 16M at most) may be"),
    HELP_TEXT("added. It ends at end of input, after 10 minutes idle (-t: fewer seconds) or after 30"),
    HELP_TEXT("minutes in all."),

    HELP_HEAD("FORWARD - dg forward <device> <spec...>"),
    HELP_TEXT("dg listens here, and each connection that comes is made on the device to the target."),
    HELP_TEXT("Up to 16 specs, as ssh -L takes them, IPv6 addresses in brackets:"),
    HELP_ITEM("<port>", "127.0.0.1:<port> reaches localhost:<port>"),
    HELP_ITEM("<local port>:<port>", "... from another local port; 0: any free one"),
    HELP_ITEM("<local port>:<host>:<port>", "... to an address the device reaches"),
    HELP_ITEM("<bind>:<local port>:<host>:<port>", "... listening on <bind>: localhost, * or an IP"),
    HELP_ITEM("<path>:[<host>:]<port>", "... on a local socket, private to you (not Windows)"),
    HELP_TEXT("<host> is localhost or an IP address: the device resolves no names. It connects only"),
    HELP_TEXT("where its operator's allow list lets it - localhost unless it says more - and every"),
    HELP_TEXT("target is checked before anything listens. Once it does, stdout has a line for each spec:"),
    HELP_CODE("  127.0.0.1:15432 -> localhost:5432", ""),
    HELP_TEXT("It runs until Ctrl-C or SIGTERM, which exit 0; 255 when it fails or the device is lost."),

    HELP_HEAD("MCP - dg mcp [--root <dir>] [-c <file>] [-k <file>] [-a <url>] [-w <url>]"),
    HELP_TEXT("Serves list_devices, exec, list_directory, read_file, write_file, upload, download,"),
    HELP_TEXT("remove, make_directory, move and disconnect as MCP tools over stdio. Each call runs dg"),
    HELP_TEXT("once, with these options; keep_open: true keeps the device's connection for its next"),
    HELP_TEXT("calls. upload and download reach local files only inside --root, and are off without it."),
    HELP_CODE("claude mcp add directgate -- dg mcp --root \"$PWD\"", "for Claude Code"),

    HELP_HEAD("OPTIONS"),
    HELP_ITEM("-d <device>", "The device, when no word after the options names it"),
    HELP_ITEMD("-c <file>", "Config file", DIRECTGATE_HELP_FILES "client.json"),
    HELP_ITEMD("-k <file>", "Client key", DIRECTGATE_HELP_FILES "auth" DIRECTGATE_HELP_SEP "key.json"),
    HELP_ITEMD("-a <url>", "API", DIRECTGATE_API_URL),
    HELP_ITEMD("-w <url>", "Relay", DIRECTGATE_SIGNALING_URL),
    HELP_ITEM("-l <dir>", "Log directory"),
    HELP_ITEM("-v <1-5>", "Log to stderr: 1 errors and warnings ... 5 all"),
    HELP_ITEM("-i", "Write a config file, asking for each value"),
    HELP_ITEM("-h, --help", "This help; dg help and dg <command> -h too"),

    HELP_HEAD("SAVED NAMES"),
    HELP_ITEM("-s -n <name> -d <id> [-f]", "Save a name for a device id; -f replaces one"),
    HELP_ITEM("-n <name>", "Connect to the device saved under that name"),
    HELP_ITEMD("-p <file>", "Saved names", DIRECTGATE_HELP_FILES "devices"),

    HELP_HEAD("ENVIRONMENT"),
    HELP_ITEM("DIRECTGATE_API_URL", "API, over the config's; -a goes over it"),
    HELP_ITEM("DIRECTGATE_WEB_URL", "Where login sends the browser"),
    HELP_ITEM("DIRECTGATE_WORKERS", "How many workers, over the config's; 0 for none"),
    HELP_ITEM("NO_COLOR", "No colors in this help"),

    HELP_HEAD("EXAMPLES"),
    HELP_CODE("dg login", "once, where there is a browser"),
    HELP_CODE("dg homelab", "a terminal on homelab"),
    HELP_CODE("dg exec homelab 'df -h /'", "run a command"),
    HELP_CODE("echo hi | dg exec homelab 'cat > /tmp/x'", "piped stdin goes to the command"),
    HELP_CODE("dg exec -t 30 -C /srv/app homelab -- make test", "in /srv/app, 30 s at most"),
    HELP_CODE("dg cp homelab:/var/log/syslog .", "download into this directory"),
    HELP_CODE("dg cp -r ./site homelab:/srv/", "upload a directory into /srv"),
    HELP_CODE("dg mv homelab:/tmp/build ./build", "move it here, once it is verified"),
    HELP_CODE("dg ls -j homelab:/etc", "a listing, as JSON"),
    HELP_CODE("dg forward homelab 15432:5432", "its PostgreSQL at 127.0.0.1:15432"),
    HELP_CODE("dg -g && dg -A -d homelab -S exec,files", "a key for scripts: commands and files")
};

#undef HELP_HEAD
#undef HELP_ITEM
#undef HELP_ITEMD
#undef HELP_MORE
#undef HELP_TEXT
#undef HELP_HINT
#undef HELP_CODE

/* Colors for a person at a terminal, as long as NO_COLOR does not say otherwise; a pipe gets none */
static xbool_t DirectGate_Help_UseColor(void)
{
    const char *pTerm = getenv("TERM");
    if (xstrused(getenv("NO_COLOR")) || (pTerm != NULL && !strcmp(pTerm, "dumb"))) return XFALSE;
#ifdef _WIN32
    return _isatty(_fileno(stdout)) ? XTRUE : XFALSE;
#else
    return isatty(STDOUT_FILENO) ? XTRUE : XFALSE;
#endif
}

static void DirectGate_Help_Print(const directgate_help_line_t *pLine, xbool_t bColor)
{
    const char *pBold = bColor ? XSTR_FMT_BOLD : "";
    const char *pDim = bColor ? XSTR_FMT_DIM : "";
    const char *pReset = bColor ? XSTR_FMT_RESET : "";
    int nUsed = DIRECTGATE_HELP_INDENT + (int)strlen(pLine->pText);

    switch (pLine->eKind)
    {
        case DIRECTGATE_HELP_HEAD:
            printf("\n%s%s%s\n", pBold, pLine->pText, pReset);
            break;
        case DIRECTGATE_HELP_ITEM:
            /* What does not fit before the column has what it does on the next line */
            printf("%*s%s", DIRECTGATE_HELP_INDENT, "", pLine->pText);
            if (nUsed + 2 > DIRECTGATE_HELP_COLUMN)
            {
                printf("\n");
                nUsed = 0;
            }

            /* Defaults line up after what their items do */
            if (!*pLine->pDefault) printf("%*s%s\n", DIRECTGATE_HELP_COLUMN - nUsed, "", pLine->pNote);
            else printf("%*s%-*s%s%s%s\n", DIRECTGATE_HELP_COLUMN - nUsed, "", DIRECTGATE_HELP_NOTE, pLine->pNote, pDim,
                pLine->pDefault, pReset);
            break;
        case DIRECTGATE_HELP_MORE:
            printf("%*s%s\n", DIRECTGATE_HELP_COLUMN, "", pLine->pNote);
            break;
        case DIRECTGATE_HELP_TEXT:
            printf("%*s%s\n", DIRECTGATE_HELP_INDENT, "", pLine->pText);
            break;
        case DIRECTGATE_HELP_HINT:
            printf("%*s%s%s%s\n", DIRECTGATE_HELP_INDENT, "", pDim, pLine->pText, pReset);
            break;
        case DIRECTGATE_HELP_CODE:
            printf("%*s%s", DIRECTGATE_HELP_INDENT, "", pLine->pText);
            if (*pLine->pNote)
            {
                int nPad = nUsed + 2 > DIRECTGATE_HELP_COMMENT ? 2 : DIRECTGATE_HELP_COMMENT - nUsed;
                printf("%*s%s# %s%s", nPad, "", pDim, pLine->pNote, pReset);
            }

            printf("\n");
            break;
    }
}

void DirectGate_DisplayUsage(void)
{
    xbool_t bColor = DirectGate_Help_UseColor();

#ifdef _WIN32
    /* A Windows console shows escapes only once it is asked to; it is put back as it was */
    HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD nMode = 0;
    xbool_t bMode = (bColor && GetConsoleMode(hOut, &nMode)) ? XTRUE : XFALSE;
    if (bColor && (!bMode || !SetConsoleMode(hOut, nMode | ENABLE_PROCESSED_OUTPUT | ENABLE_VIRTUAL_TERMINAL_PROCESSING)))
        bColor = XFALSE;
#endif

    printf("%sdg%s v%s %s- the DirectGate client%s\n", bColor ? XSTR_FMT_BOLD : "", bColor ? XSTR_FMT_RESET : "",
        DirectGate_GetVersionShort(), bColor ? XSTR_FMT_DIM : "", bColor ? XSTR_FMT_RESET : "");
    printf("Terminals, commands and files on your devices - from a shell, a script or an AI agent.\n");

    for (size_t i = 0; i < XARR_SIZE(g_helpLines); i++) DirectGate_Help_Print(&g_helpLines[i], bColor);
    printf("\n");
    fflush(stdout);

#ifdef _WIN32
    if (bMode) SetConsoleMode(hOut, nMode);
#endif
}

/* "dg -h", "dg --help", "dg help" - and after a command, "dg cp -h", "dg mcp --help". After a device it is the
   command's: "dg exec host -h" runs "-h" there. */
xbool_t DirectGate_IsHelp(int argc, char *argv[])
{
    XCHECK_NL((argc > 1 && argv != NULL && argv[1] != NULL), XFALSE);
    if (!strcmp(argv[1], "-h") || !strcmp(argv[1], "--help") || !strcmp(argv[1], "help")) return XTRUE;
    if (argc < 3 || argv[2] == NULL || (strcmp(argv[2], "-h") && strcmp(argv[2], "--help"))) return XFALSE;

    directgate_cmd_t eCommand;
    return (DirectGate_ParseCommand(argv[1], &eCommand) || !strcmp(argv[1], "mcp")) ? XTRUE : XFALSE;
}

xbool_t DirectGate_ParseCommand(const char *pArg, directgate_cmd_t *pCommand)
{
    XCHECK_NL((xstrused(pArg) && pCommand != NULL), XFALSE);

    if (!strcmp(pArg, "login")) *pCommand = DIRECTGATE_CMD_LOGIN;
    else if (!strcmp(pArg, "logout")) *pCommand = DIRECTGATE_CMD_LOGOUT;
    else if (!strcmp(pArg, "devices") || !strcmp(pArg, "ls")) *pCommand = DIRECTGATE_CMD_DEVICES;
    else if (!strcmp(pArg, "whoami")) *pCommand = DIRECTGATE_CMD_WHOAMI;
    else if (!strcmp(pArg, "disconnect")) *pCommand = DIRECTGATE_CMD_DISCONNECT;
    else if (DirectGate_Remote_ParseOp(pArg, NULL)) *pCommand = DIRECTGATE_CMD_REMOTE;
    else return XFALSE;

    return XTRUE;
}

void DirectGate_ApplyEnvConfig(directgate_cfg_t *pCfg)
{
    XCHECK_VOID_NL((pCfg != NULL));

    static const struct {
        const char *pName;
        size_t nOffset;
        size_t nSize;
    } fields[] = {
        { "DIRECTGATE_API_URL", offsetof(directgate_cfg_t, sApiUrl), sizeof(pCfg->sApiUrl) },
        { "DIRECTGATE_WEB_URL", offsetof(directgate_cfg_t, sWebUrl), sizeof(pCfg->sWebUrl) }
    };

    for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); i++)
    {
        const char *pValue = getenv(fields[i].pName);
        if (!xstrused(pValue)) continue;

        xstrncpy((char*)pCfg + fields[i].nOffset, fields[i].nSize, pValue);
    }

    const char *pWorkers = getenv("DIRECTGATE_WORKERS");
    if (!xstrused(pWorkers)) return;

    char *pEnd = NULL;
    unsigned long nCount = strtoul(pWorkers, &pEnd, 10);
    if (!isdigit((unsigned char)pWorkers[0]) || *pEnd != XSTR_NUL || nCount > DIRECTGATE_WORKERS_MAX)
    {
        xlogw("DIRECTGATE_WORKERS is not a whole number from 0 to %u: ignored", DIRECTGATE_WORKERS_MAX);
        return;
    }

    pCfg->workers.bEnabled = nCount ? XTRUE : XFALSE;
    if (nCount) pCfg->workers.nCount = (uint32_t)nCount;
}

static void DirectGate_SetDefaultConfigPath(directgate_cfg_t *pCfg)
{
#ifdef _WIN32
    /* Windows convention: per-user roaming application data. Forward
       slashes keep the paths JSON-safe wherever they get serialized. */
    const char *pAppData = getenv("APPDATA");
    if (xstrused(pAppData))
    {
        xstrncpyf(pCfg->sDeviceList, sizeof(pCfg->sDeviceList), "%s/directgate/devices", pAppData);
        xstrncpyf(pCfg->sCfgPath, sizeof(pCfg->sCfgPath), "%s/directgate/client.json", pAppData);
        xstrncpyf(pCfg->sAuthPath, sizeof(pCfg->sAuthPath), "%s/directgate/auth/auth.json", pAppData);
        xstrncpyf(pCfg->sKeyPath, sizeof(pCfg->sKeyPath), "%s/directgate/auth/key.json", pAppData);

        DirectGate_PathToSlash(pCfg->sDeviceList);
        DirectGate_PathToSlash(pCfg->sCfgPath);
        DirectGate_PathToSlash(pCfg->sAuthPath);
        DirectGate_PathToSlash(pCfg->sKeyPath);
        return;
    }
#endif

    char sHomeDir[XPATH_MAX];
    DirectGate_GetHomeDir(sHomeDir, sizeof(sHomeDir));

    if (!xstrused(sHomeDir))
    {
        xstrncpyf(pCfg->sDeviceList, sizeof(pCfg->sDeviceList), "./devices");
        xstrncpy(pCfg->sCfgPath, sizeof(pCfg->sCfgPath), "./client.json");
        xstrncpy(pCfg->sAuthPath, sizeof(pCfg->sAuthPath), "./auth.json");
        xstrncpy(pCfg->sKeyPath, sizeof(pCfg->sKeyPath), "./key.json");
    }
    else
    {
        xstrncpyf(pCfg->sDeviceList, sizeof(pCfg->sDeviceList), "%s/%s", sHomeDir, DIRECTGATE_CLIENT_DEVICES);
        xstrncpyf(pCfg->sCfgPath, sizeof(pCfg->sCfgPath), "%s/%s", sHomeDir, DIRECTGATE_CLIENT_CONFIG);
        xstrncpyf(pCfg->sAuthPath, sizeof(pCfg->sAuthPath), "%s/%s", sHomeDir, DIRECTGATE_CLIENT_AUTH);
        xstrncpyf(pCfg->sKeyPath, sizeof(pCfg->sKeyPath), "%s/%s", sHomeDir, DIRECTGATE_CLIENT_KEY);
    }
}

static xbool_t DirectGate_PromptApiUrl(directgate_cfg_t *pCfg)
{
    return DirectGate_PromptString("API URL", pCfg->sApiUrl,
        sizeof(pCfg->sApiUrl), DIRECTGATE_API_URL, XTRUE);
}

static xbool_t DirectGate_PromptSignalingUrl(directgate_cfg_t *pCfg)
{
    return DirectGate_PromptString("Signaling URL", pCfg->sSignalingUrl,
        sizeof(pCfg->sSignalingUrl), DIRECTGATE_SIGNALING_URL, XTRUE);
}

static xbool_t DirectGate_PromptDevicesPath(directgate_cfg_t *pCfg)
{
    return DirectGate_PromptString("Device list path", pCfg->sDeviceList,
        sizeof(pCfg->sDeviceList), DIRECTGATE_CLIENT_DEVICES, XTRUE);
}

static xbool_t DirectGate_PromptDeviceId(directgate_cfg_t *pCfg)
{
    return DirectGate_PromptString("Device ID", pCfg->sDeviceId,
        sizeof(pCfg->sDeviceId), pCfg->sDeviceId, XTRUE);
}

static xbool_t DirectGate_PromptDeviceName(directgate_cfg_t *pCfg)
{
    return DirectGate_PromptString("Device name", pCfg->sDeviceName,
        sizeof(pCfg->sDeviceName), pCfg->sDeviceName, XTRUE);
}

/* -i: whether dg leaves the connections it makes to workers, how many, and for how long one may wait for an operation */
static xbool_t DirectGate_PromptWorkers(directgate_workers_cfg_t *pCfg)
{
    if (!DirectGate_PromptBool("Keep connections open", &pCfg->bEnabled)) return XFALSE;
    if (!pCfg->bEnabled) return XTRUE;

    uint16_t nCount = (uint16_t)(pCfg->nCount ? pCfg->nCount : DIRECTGATE_WORKERS_COUNT);
    if (!DirectGate_PromptU16("How many workers, for all devices", &nCount)) return XFALSE;

    if (nCount < 1 || nCount > DIRECTGATE_WORKERS_MAX)
    {
        xloge("There can be from 1 to %u workers", DIRECTGATE_WORKERS_MAX);
        return XFALSE;
    }

    uint16_t nIdleSec = (uint16_t)pCfg->nIdleSec;
    if (!DirectGate_PromptU16("Seconds one may stay idle", &nIdleSec)) return XFALSE;

    if (nIdleSec < 1 || nIdleSec > DIRECTGATE_WORKERS_LIFETIME_SEC)
    {
        xloge("An idle worker stays from 1 to %u seconds", DIRECTGATE_WORKERS_LIFETIME_SEC);
        return XFALSE;
    }

    pCfg->nCount = nCount;
    pCfg->nIdleSec = nIdleSec;
    return XTRUE;
}

void DirectGate_InitConfig(directgate_cfg_t *pCfg)
{
    XCHECK_VOID_NL((pCfg != NULL));
    memset(pCfg, 0, sizeof(*pCfg));

    DirectGate_AuthInit(&pCfg->auth);
    DirectGate_LogInit(&pCfg->log, "directgate-client", XLOG_DEFAULT);
    pCfg->log.bToScreen = XTRUE;

    DirectGate_SetDefaultConfigPath(pCfg);

    xstrncpy(pCfg->sApiUrl, sizeof(pCfg->sApiUrl), DIRECTGATE_API_URL);
    xstrncpy(pCfg->sWebUrl, sizeof(pCfg->sWebUrl), DIRECTGATE_WEB_URL);

    pCfg->eCommand = DIRECTGATE_CMD_CONNECT;
    pCfg->nVerbose = XSTDNON;
    pCfg->bSaveDevice = XFALSE;
    pCfg->bNoBrowser = XFALSE;
    pCfg->bKeyRequired = XFALSE;
    pCfg->bGenKey = XFALSE;
    pCfg->bAddKey = XFALSE;
    pCfg->bAddKeyScope = XFALSE;
    pCfg->bAddKeyLabel = XFALSE;
    pCfg->nAddKeyScope = DIRECTGATE_KEY_SCOPE_FULL;
    pCfg->sAddKeyLabel[0] = XSTR_NUL;
    pCfg->bForce = XFALSE;
    pCfg->bInit = XFALSE;

    pCfg->workers.bEnabled = XFALSE;
    pCfg->workers.nCount = DIRECTGATE_WORKERS_COUNT;
    pCfg->workers.nIdleSec = DIRECTGATE_WORKERS_IDLE_SEC;
    pCfg->workers.nMaxSec = DIRECTGATE_WORKERS_LIFETIME_SEC;
}

/* A whole number from nMin to nMax. Absent keeps what is there. */
static xbool_t DirectGate_LoadWorkersNumber(uint32_t *pNumber, xjson_obj_t *pWorkers,
                                            const char *pName, uint32_t nMin, uint32_t nMax)
{
    xjson_obj_t *pObj = XJSON_GetObject(pWorkers, pName);
    if (pObj == NULL) return XTRUE;

    /* Read as signed: a negative number is a mistake to be told about, not a very large one. What is not a whole
       number, or does not fit one, reads as 0 too, so a 0 has to be one by its text. */
    int nValue = XJSON_GetInt(pObj);
    xbool_t bZero = (pObj->nType == XJSON_TYPE_NUMBER && !strcmp((const char*)pObj->pData, "0")) ? XTRUE : XFALSE;

    if (nValue < (int)nMin || nValue > (int)nMax || (!nValue && !bZero))
    {
        xloge("workers.%s in the config is not a whole number from %u to %u", pName, nMin, nMax);
        return XFALSE;
    }

    *pNumber = (uint32_t)nValue;
    return XTRUE;
}

/* workers: {"count": 2, "idleSec": 300, "maxSec": 1800}, and "enabled" as a switch beside the count, if wanted. A count
   turns them on by itself, 0 turns them off, and so does "enabled": false whatever the count is; "enabled": true alone
   means the default count. What it holds decides how many authenticated connections outlive the commands that made them,
   and for how long, so a value that makes no sense is refused, never guessed at. */
static xbool_t DirectGate_LoadWorkers(directgate_workers_cfg_t *pCfg, xjson_obj_t *pRoot)
{
    xjson_obj_t *pWorkers = XJSON_GetObject(pRoot, "workers");
    if (pWorkers == NULL) return XTRUE;

    if (pWorkers->nType != XJSON_TYPE_OBJECT)
    {
        xloge("workers in the config is not an object, as {\"count\": %u}", DIRECTGATE_WORKERS_COUNT);
        return XFALSE;
    }

    xjson_obj_t *pEnabled = XJSON_GetObject(pWorkers, "enabled");
    if (pEnabled != NULL && pEnabled->nType != XJSON_TYPE_BOOLEAN)
    {
        xloge("workers.enabled in the config is neither true nor false");
        return XFALSE;
    }

    if (!DirectGate_LoadWorkersNumber(&pCfg->nCount, pWorkers, "count", 0, DIRECTGATE_WORKERS_MAX) ||
        !DirectGate_LoadWorkersNumber(&pCfg->nIdleSec, pWorkers, "idleSec", 1, DIRECTGATE_WORKERS_LIFETIME_SEC) ||
        !DirectGate_LoadWorkersNumber(&pCfg->nMaxSec, pWorkers, "maxSec", 1, DIRECTGATE_WORKERS_LIFETIME_SEC)) return XFALSE;

    xbool_t bAsked = pEnabled != NULL ? XJSON_GetBool(pEnabled) : XJSON_GetObject(pWorkers, "count") != NULL;
    pCfg->bEnabled = (bAsked && pCfg->nCount) ? XTRUE : XFALSE;
    return XTRUE;
}

xbool_t DirectGate_LoadConfig(directgate_cfg_t *pCfg, const char *pPath)
{
    XCHECK((pCfg != NULL), XFALSE);
    XCHECK((xstrused(pPath)), XFALSE);

    xbyte_buffer_t buffer;
    if (XPath_LoadBuffer(pPath, &buffer) <= 0)
    {
        xloge("Failed to load config: %s (%s)", pPath, XSTRERR);
        return XFALSE;
    }

    xjson_t json;
    if (!XJSON_Parse(&json, NULL, (const char*)buffer.pData, buffer.nUsed))
    {
        char sError[256];
        XJSON_GetErrorStr(&json, sError, sizeof(sError));
        xloge("Failed to parse config: %s (%s)", pPath, sError);

        OPENSSL_cleanse(buffer.pData, buffer.nUsed);
        XByteBuffer_Clear(&buffer);
        XJSON_Destroy(&json);
        return XFALSE;
    }

    xjson_obj_t *pRoot = json.pRootObj;
    const char *pList = XJSON_GetString(XJSON_GetObject(pRoot, "deviceList"));
    if (xstrused(pList)) xstrncpy(pCfg->sDeviceList, sizeof(pCfg->sDeviceList), pList);

    const char *pUrl = XJSON_GetString(XJSON_GetObject(pRoot, "signalingUrl"));
    if (xstrused(pUrl)) xstrncpy(pCfg->sSignalingUrl, sizeof(pCfg->sSignalingUrl), pUrl);

    const char *pRoutingKey = XJSON_GetString(XJSON_GetObject(pRoot, "routingKey"));
    if (xstrused(pRoutingKey)) xstrncpy(pCfg->sRoutingKey, sizeof(pCfg->sRoutingKey), pRoutingKey);

    const char *pAccessToken = XJSON_GetString(XJSON_GetObject(pRoot, "accessToken"));
    if (xstrused(pAccessToken)) xstrncpy(pCfg->sAccessToken, sizeof(pCfg->sAccessToken), pAccessToken);

    const char *pApiUrl = XJSON_GetString(XJSON_GetObject(pRoot, "apiUrl"));
    if (xstrused(pApiUrl)) xstrncpy(pCfg->sApiUrl, sizeof(pCfg->sApiUrl), pApiUrl);

    const char *pApiToken = XJSON_GetString(XJSON_GetObject(pRoot, "apiToken"));
    if (xstrused(pApiToken)) xstrncpy(pCfg->sApiToken, sizeof(pCfg->sApiToken), pApiToken);

    const char *pWebUrl = XJSON_GetString(XJSON_GetObject(pRoot, "webUrl"));
    if (xstrused(pWebUrl)) xstrncpy(pCfg->sWebUrl, sizeof(pCfg->sWebUrl), pWebUrl);

    const char *pAuthPath = XJSON_GetString(XJSON_GetObject(pRoot, "authPath"));
    if (xstrused(pAuthPath)) xstrncpy(pCfg->sAuthPath, sizeof(pCfg->sAuthPath), pAuthPath);

    const char *pKeyPath = XJSON_GetString(XJSON_GetObject(pRoot, "keyPath"));
    if (xstrused(pKeyPath)) xstrncpy(pCfg->sKeyPath, sizeof(pCfg->sKeyPath), pKeyPath);

    DirectGate_LogLoad(&pCfg->log, pRoot);
    DirectGate_AuthLoad(&pCfg->auth, pRoot);
    DirectGate_WebRTC_LoadIceServers(pCfg->sIceServers, &pCfg->nIceSrvCount, pRoot);
    xbool_t bOk = DirectGate_LoadWorkers(&pCfg->workers, pRoot);

    /* The file can hold access and API tokens; don't leave them in freed heap */
    OPENSSL_cleanse(buffer.pData, buffer.nUsed);
    XByteBuffer_Clear(&buffer);
    XJSON_Destroy(&json);
    return bOk;
}

/* Written out even when it is off, so that whoever opens the file finds what there is to turn on */
static void DirectGate_SaveWorkers(const directgate_workers_cfg_t *pCfg, xjson_obj_t *pRoot)
{
    xjson_obj_t *pWorkers = XJSON_GetOrCreateObject(pRoot, "workers", 1);
    XCHECK_VOID_NL((pWorkers != NULL));

    XJSON_AddBool(pWorkers, "enabled", pCfg->bEnabled);
    XJSON_AddU32(pWorkers, "count", pCfg->nCount);
    XJSON_AddU32(pWorkers, "idleSec", pCfg->nIdleSec);
    XJSON_AddU32(pWorkers, "maxSec", pCfg->nMaxSec);
}

static xbool_t DirectGate_SaveConfig(const directgate_cfg_t *pCfg)
{
    XCHECK((pCfg != NULL), XFALSE);
    XCHECK((xstrused(pCfg->sCfgPath)), XFALSE);

    if (!DirectGate_EnsurePrivateFileParent(pCfg->sCfgPath))
    {
        xloge("Failed to create private client config directory: cfg(%s), errno(%d)",
            pCfg->sCfgPath, errno);

        return XFALSE;
    }

    xjson_obj_t *pRoot = XJSON_NewObject(NULL, NULL, 4);
    XCHECK((pRoot != NULL), xthrowr(XFALSE, "Failed to create JSON object for config"));
    XJSON_SetStrict(pRoot, XTRUE); /* Never saved short of a field: the dump fails instead */

    if (xstrused(pCfg->sSignalingUrl)) XJSON_AddString(pRoot, "signalingUrl", pCfg->sSignalingUrl);
    if (xstrused(pCfg->sDeviceList)) XJSON_AddString(pRoot, "deviceList", pCfg->sDeviceList);
    if (xstrused(pCfg->sRoutingKey)) XJSON_AddString(pRoot, "routingKey", pCfg->sRoutingKey);
    if (xstrused(pCfg->sAccessToken)) XJSON_AddString(pRoot, "accessToken", pCfg->sAccessToken);
    if (xstrused(pCfg->sApiToken)) XJSON_AddString(pRoot, "apiToken", pCfg->sApiToken);
    if (xstrused(pCfg->sApiUrl)) XJSON_AddString(pRoot, "apiUrl", pCfg->sApiUrl);
    if (xstrused(pCfg->sWebUrl)) XJSON_AddString(pRoot, "webUrl", pCfg->sWebUrl);

    if (pCfg->nIceSrvCount > 0)
    {
        xjson_obj_t *pIce = XJSON_GetOrCreateArray(pRoot, "iceServers", 1);
        if (pIce != NULL)
        {
            for (uint8_t i = 0; i < pCfg->nIceSrvCount; i++)
            {
                xjson_obj_t *pItem = XJSON_NewString(pIce->pPool, NULL, pCfg->sIceServers[i]);
                if (pItem != NULL) XJSON_AddObject(pIce, pItem);
            }
        }
    }

    DirectGate_SaveWorkers(&pCfg->workers, pRoot);
    DirectGate_LogSave(&pCfg->log, pRoot);

    size_t nLength = 0;
    char *pDump = XJSON_DumpObj(pRoot, 2, &nLength);
    XJSON_FreeObject(pRoot);

    if (pDump == NULL || !nLength)
    {
        free(pDump);
        return XFALSE;
    }

    xbool_t bOk = DirectGate_WritePrivateFile(pCfg->sCfgPath, (uint8_t*)pDump, nLength);

    OPENSSL_cleanse(pDump, nLength);
    free(pDump);
    return bOk;
}

static void DirectGate_ClearDevicePair(xmap_pair_t *pPair)
{
    XCHECK_VOID_NL((pPair != NULL));

    if (pPair->pKey != NULL)
    {
        free(pPair->pKey);
        pPair->pKey = NULL;
    }

    if (pPair->pData != NULL)
    {
        free(pPair->pData);
        pPair->pData = NULL;
    }
}

/* -i writes the config -c names, so for it a missing file is the expected case
   rather than a mistake. The same rule as the agent's, with dg's options. */
static xbool_t DirectGate_ArgsInitConfig(int argc, char *argv[])
{
    for (int i = 1; i < argc; i++)
    {
        const char *pArg = argv[i];
        if (!xstrused(pArg)) continue;
        if (xstrcmp(pArg, "--")) break;
        if (pArg[0] != '-' || pArg[1] == XSTR_NUL) continue;
        if (pArg[1] == '-') continue;

        for (size_t j = 1; pArg[j] != XSTR_NUL; j++)
        {
            char ch = pArg[j];
            if (ch == 'i') return XTRUE;

            /* An option that takes a value: the rest of this word, or the next one, is the value. */
            if (ch == 'n' || ch == 'd' || ch == 'a' || ch == 'c' || ch == 'p' ||
                ch == 'l' || ch == 'v' || ch == 'w' || ch == 'k')
            {
                if (pArg[j + 1] == XSTR_NUL && i + 1 < argc)
                    i++;

                break;
            }
        }
    }

    return XFALSE;
}

/* XSTDOK: go on and connect. XSTDNON: the command finished its work here (-i, -s, -h).
   XSTDEXC: it failed, and the caller has to exit with an error. XSTDERR: the
   arguments were wrong, which the caller says. A failure used to come back as
   XSTDNON, and a config that did not load exited 0. */
XSTATUS DirectGate_ParseArgs(directgate_cfg_t *pCfg, int argc, char *argv[])
{
    DirectGate_InitConfig(pCfg);
    int nChar = XSTDNON;

    if (XPath_Exists(pCfg->sCfgPath))
    {
        if (!DirectGate_LoadConfig(pCfg, pCfg->sCfgPath))
            return XSTDEXC;
    }

    /* A remote operation's options end at the device: "exec host gcc -c x.c" names no config file */
    int nScanEnd = argc;
    if (argc > 1 && (DirectGate_Remote_ParseOp(argv[1], NULL) || !strcmp(argv[1], "ls")))
    {
        static const char *pValued = "ndacplvwktCo";
        for (nScanEnd = 2; nScanEnd < argc; nScanEnd++)
        {
            const char *pArg = argv[nScanEnd];
            if (pArg[0] != '-' || pArg[1] == '\0' || !strcmp(pArg, "--")) break;
            if (pArg[2] == '\0' && strchr(pValued, pArg[1]) != NULL) nScanEnd++;
        }
    }

    for (int i = 1; i + 1 < nScanEnd; ++i)
    {
        if (!strcmp(argv[i], "-c") && (i + 1) < argc)
        {
            xstrncpy(pCfg->sCfgPath, sizeof(pCfg->sCfgPath), argv[i + 1]);
            if (DirectGate_ArgsInitConfig(argc, argv) && !XPath_Exists(argv[i + 1])) break;
            if (!DirectGate_LoadConfig(pCfg, argv[i + 1])) return XSTDEXC;
            break;
        }
    }

    DirectGate_ApplyEnvConfig(pCfg);

    /* A leading verb selects the command; everything after it is parsed
     * as usual, so "dg login -v 3" and "dg laptop" both work. */
    int nFirst = 1;
    if (argc > 1 && DirectGate_ParseCommand(argv[1], &pCfg->eCommand)) nFirst = 2;

    /* A remote operation's own arguments follow the device and may look like options themselves
       ("exec host ls -la"): option parsing stops at the first word that is not one. */
    directgate_remote_op_t eRemoteOp = DIRECTGATE_REMOTE_NONE;
    if (pCfg->eCommand == DIRECTGATE_CMD_REMOTE) DirectGate_Remote_ParseOp(argv[1], &eRemoteOp);
    xbool_t bListVerb = (argc > 1 && !strcmp(argv[1], "ls")) ? XTRUE : XFALSE;
    const char *pOptions = (eRemoteOp != DIRECTGATE_REMOTE_NONE || bListVerb) ?
        "+d:a:c:l:v:w:k:t:C:o:fjrBh" : "n:d:a:c:p:l:v:w:k:AS:L:fgsijBh";

    optind = nFirst;
    while ((nChar = getopt(argc, argv, pOptions)) != -1)
    {
        switch (nChar)
        {
            case 't':
            {
                char *pEnd = NULL;
                unsigned long nSeconds = strtoul(optarg, &pEnd, 10);
                if (pEnd == optarg || *pEnd != '\0' || nSeconds > DIRECTGATE_REMOTE_TIMEOUT_MAX) return XSTDERR;
                pCfg->remote.nTimeoutMs = (uint32_t)nSeconds * 1000U;
                break;
            }
            case 'o':
                if (DirectGate_Remote_ParseSize(optarg, &pCfg->remote.nOutputMax) != XSTDOK) return XSTDERR;
                pCfg->remote.bOutputMax = XTRUE;
                break;
            case 'C':
                if (strlen(optarg) >= sizeof(pCfg->remote.sCwd)) return XSTDERR;
                xstrncpy(pCfg->remote.sCwd, sizeof(pCfg->remote.sCwd), optarg);
                break;
            case 'j':
                pCfg->bJson = XTRUE;
                pCfg->remote.bJson = XTRUE;
                break;
            case 'r':
                pCfg->remote.bRecursive = XTRUE;
                break;
            case 'a':
                xstrncpy(pCfg->sApiUrl, sizeof(pCfg->sApiUrl), optarg);
                break;
            case 'n':
                xstrncpy(pCfg->sDeviceName, sizeof(pCfg->sDeviceName), optarg);
                break;
            case 'w':
                xstrncpy(pCfg->sSignalingUrl, sizeof(pCfg->sSignalingUrl), optarg);
                break;
            case 'k':
                xstrncpy(pCfg->sKeyPath, sizeof(pCfg->sKeyPath), optarg);
                pCfg->bKeyRequired = XTRUE;
                break;
            case 'd':
                xstrncpy(pCfg->sDeviceId, sizeof(pCfg->sDeviceId), optarg);
                xstrncpy(pCfg->sDeviceQuery, sizeof(pCfg->sDeviceQuery), optarg);
                break;
            case 'p':
                xstrncpy(pCfg->sDeviceList, sizeof(pCfg->sDeviceList), optarg);
                break;
            case 'l':
                xstrncpy(pCfg->log.sPath, sizeof(pCfg->log.sPath), optarg);
                pCfg->log.bPathFromConfig = XFALSE;
                break;
            case 'v':
                pCfg->nVerbose = (uint16_t)atoi(optarg);
                break;
            case 'A':
                pCfg->bAddKey = XTRUE;
                break;
            case 'S':
                if (!DirectGate_KeyScope_Parse(optarg, &pCfg->nAddKeyScope))
                {
                    fprintf(stderr, "dg: -S takes full, or any of exec, files, "
                        "terminal,  desktop and forward, separated by  commas\n");
                    return XSTDEXC;
                }
                pCfg->bAddKeyScope = XTRUE;
                break;
            case 'L':
                if (!DirectGate_KeyLabel_IsValid(optarg))
                {
                    fprintf(stderr, "dg: -L takes text of at most %d bytes, with no control characters\n",
                        DIRECTGATE_KEY_LABEL_MAX);
                    return XSTDEXC;
                }
                xstrncpy(pCfg->sAddKeyLabel, sizeof(pCfg->sAddKeyLabel), optarg);
                pCfg->bAddKeyLabel = XTRUE;
                break;
            case 'B':
                pCfg->bNoBrowser = XTRUE;
                break;
            case 'g':
                pCfg->bGenKey = XTRUE;
                break;
            case 's':
                pCfg->bSaveDevice = XTRUE;
                break;
            case 'f':
                pCfg->bForce = XTRUE;
                pCfg->remote.bForce = XTRUE;
                break;
            case 'i':
                pCfg->bInit = XTRUE;
                break;
            case 'c':
                /* Loaded before the options were parsed, from "-c <path>" as a word of its own: any other
                   spelling ("-c<path>", "-fc <path>") or a second -c would otherwise be ignored without a word */
                if (strcmp(optarg, pCfg->sCfgPath) != 0)
                {
                    fprintf(stderr, "dg: give one config file, as -c <path>\n");
                    return XSTDEXC;
                }

                break;
            case 'h':
                DirectGate_DisplayUsage();
                return XSTDNON;
            default:
                return XSTDERR;
        }
    }

    /* A scope or a label is what a key is given as it is authorized: on its own it would be quietly ignored */
    if ((pCfg->bAddKeyScope || pCfg->bAddKeyLabel) && !pCfg->bAddKey)
    {
        fprintf(stderr, "dg: -S and -L go with -A\n");
        return XSTDEXC;
    }

    if (pCfg->nVerbose != XSTDNON)
    {
        pCfg->log.bToScreen = XTRUE;
        pCfg->log.nFlags = XLOG_FATAL | XLOG_ERROR;
        pCfg->log.nFlags |= XLOG_WARN | XLOG_NONE;

        if (pCfg->nVerbose > 1) pCfg->log.nFlags |= XLOG_NOTE;
        if (pCfg->nVerbose > 2) pCfg->log.nFlags |= XLOG_INFO;
        if (pCfg->nVerbose > 3) pCfg->log.nFlags |= XLOG_DEBUG;
        if (pCfg->nVerbose > 4) pCfg->log.nFlags |= XLOG_TRACE;

        xlog_setfl(pCfg->log.nFlags);
        xlog_screen(XTRUE);
    }

    if (pCfg->bInit)
    {
        if (!DirectGate_PromptApiUrl(pCfg)) return XSTDEXC;
        if (!DirectGate_PromptSignalingUrl(pCfg)) return XSTDEXC;
        if (!DirectGate_PromptDevicesPath(pCfg)) return XSTDEXC;

        if (!DirectGate_PromptBool("Log to screen", &pCfg->log.bToScreen)) return XSTDEXC;
        if (!DirectGate_PromptBool("Log to file", &pCfg->log.bToFile)) return XSTDEXC;

        if (pCfg->log.bToFile)
        {
            if (!DirectGate_PromptString("Log path", pCfg->log.sPath,
                sizeof(pCfg->log.sPath), pCfg->log.sPath, XFALSE))
                return XSTDEXC;
        }

        if (DIRECTGATE_WORKERS_SUPPORTED && !DirectGate_PromptWorkers(&pCfg->workers)) return XSTDEXC;

        if (!DirectGate_SaveConfig(pCfg))
        {
            xloge("Failed to create config: %s", pCfg->sCfgPath);
            return XSTDEXC;
        }

        return XSTDNON;
    }

    DirectGate_LogApply(&pCfg->log);

    /* "ls" alone lists the devices, as it always has; given a <device>:<path> it lists that directory */
    if (bListVerb && optind < argc)
    {
        pCfg->eCommand = DIRECTGATE_CMD_REMOTE;
        eRemoteOp = DIRECTGATE_REMOTE_LIST;
    }
    else if (bListVerb && DirectGate_Remote_CheckOptions(&pCfg->remote, DIRECTGATE_REMOTE_LIST) != XSTDOK)
    {
        return XSTDEXC;
    }

    if (eRemoteOp != DIRECTGATE_REMOTE_NONE)
    {
        /* exec, session and forward take their device first - unless -d already named it - the file operations in
           <device>:<path> */
        int nArg = optind;
        xbool_t bDeviceFirst = (eRemoteOp == DIRECTGATE_REMOTE_EXEC ||
                                eRemoteOp == DIRECTGATE_REMOTE_SESSION ||
                                eRemoteOp == DIRECTGATE_REMOTE_FORWARD) ? XTRUE : XFALSE;

        if (bDeviceFirst && !xstrused(pCfg->sDeviceQuery))
        {
            if (nArg >= argc || !xstrused(argv[nArg]))
            {
                fprintf(stderr, "dg: %s: a device is required\n", DirectGate_Remote_OpName(eRemoteOp));
                return XSTDEXC;
            }

            xstrncpy(pCfg->sDeviceQuery, sizeof(pCfg->sDeviceQuery), argv[nArg++]);
        }

        if (DirectGate_Remote_ParseArgs(&pCfg->remote, eRemoteOp, argc, argv, nArg,
            pCfg->sDeviceQuery, sizeof(pCfg->sDeviceQuery)) != XSTDOK) return XSTDEXC;
        return XSTDOK;
    }

    /* Whatever is left after the options is the device to connect to */
    if (optind < argc && xstrused(argv[optind]))
        xstrncpy(pCfg->sDeviceQuery, sizeof(pCfg->sDeviceQuery), argv[optind]);

    xmap_t deviceMap;
    XMap_Init(&deviceMap, NULL, XMAP_INITIAL_SIZE);
    deviceMap.clearCb = DirectGate_ClearDevicePair;

    if (xstrused(pCfg->sDeviceList) &&
        DirectGate_Devices_Load(&deviceMap, pCfg->sDeviceList))
        xlogi("Loaded device list from: %s", pCfg->sDeviceList);

    if (xstrused(pCfg->sDeviceName) && !xstrused(pCfg->sDeviceId) && deviceMap.nCount > 0 &&
        DirectGate_Devices_Search(&deviceMap, pCfg->sDeviceName, pCfg->sDeviceId, sizeof(pCfg->sDeviceId)))
        xlogi("Using device ID from list: %s", pCfg->sDeviceId);

    /* The device to connect to is chosen by query, so -n has to become one: the id the
       list holds for it, or else the name itself to match against the account's devices.
       Without this the name was looked up and then ignored, and the picker came up instead. */
    if (!pCfg->bSaveDevice && !xstrused(pCfg->sDeviceQuery) && xstrused(pCfg->sDeviceName))
    {
        xstrncpy(pCfg->sDeviceQuery, sizeof(pCfg->sDeviceQuery),
            xstrused(pCfg->sDeviceId) ? pCfg->sDeviceId : pCfg->sDeviceName);
    }

    if (pCfg->bSaveDevice)
    {
        if (!xstrused(pCfg->sDeviceId) && !DirectGate_PromptDeviceId(pCfg))
        {
            xloge("Missing device ID");
            XMap_Destroy(&deviceMap);
            return XSTDEXC;
        }

        if (!xstrused(pCfg->sDeviceName) && !DirectGate_PromptDeviceName(pCfg))
        {
            xloge("Missing device name");
            XMap_Destroy(&deviceMap);
            return XSTDEXC;
        }

        if (!xstrused(pCfg->sDeviceList) && !DirectGate_PromptDevicesPath(pCfg))
        {
            xloge("Missing device list path");
            XMap_Destroy(&deviceMap);
            return XSTDEXC;
        }

        if (!DirectGate_Devices_Add(&deviceMap, pCfg->sDeviceName, pCfg->sDeviceId, pCfg->bForce))
        {
            xloge("Failed to add device to list: %s", pCfg->sDeviceList);
            XMap_Destroy(&deviceMap);
            return XSTDEXC;
        }

        if (!DirectGate_Devices_Write(&deviceMap, pCfg->sDeviceList))
        {
            xloge("Failed to save device list: %s", pCfg->sDeviceList);
            XMap_Destroy(&deviceMap);
            return XSTDEXC;
        }

        XMap_Destroy(&deviceMap);
        return XSTDNON;
    }

    // No longer needed
    XMap_Destroy(&deviceMap);

    /* The device secret is only prompted for once a device is actually
     * chosen, which happens after the account device list is fetched. */
    return XSTDOK;
}

xbool_t DirectGate_PromptDeviceSecret(directgate_cfg_t *pCfg, const char *pDeviceName)
{
    XCHECK((pCfg != NULL), XFALSE);
    if (xstrused(pCfg->sSecret)) return XTRUE;

    char sPrompt[XSTR_TINY];
    xstrncpyf(sPrompt, sizeof(sPrompt), "Password for %s: ", xstrused(pDeviceName) ? pDeviceName : "device");

    return XCLI_GetPass(sPrompt, pCfg->sSecret, sizeof(pCfg->sSecret)) > 0 ? XTRUE : XFALSE;
}
