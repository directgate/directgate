/* Browser wheel JSON must reach the Wayland portal in native axis units,
 * including subpixel samples. No desktop session is needed for this test. */
#include <math.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "src/agent/desktop/input.c"

struct directgate_wl_portal_ { int unused; };
struct directgate_wl_source_ { directgate_wl_portal_t portal; };

static unsigned int g_nAxisCalls;
static double g_nAxisX, g_nAxisY;

directgate_wl_portal_t* DirectGate_WL_SourcePortal(directgate_wl_source_t *pSource)
{
    return &pSource->portal;
}

xbool_t DirectGate_WL_SourceSize(directgate_wl_source_t *pSource, uint32_t *pWidth, uint32_t *pHeight)
{
    (void)pSource;
    *pWidth = 1920;
    *pHeight = 1080;
    return XTRUE;
}

uint32_t DirectGate_WL_SourceActiveNode(directgate_wl_source_t *pSource)
{
    (void)pSource;
    return 1;
}

int DirectGate_WL_PortalPointerAxis(directgate_wl_portal_t *pPortal, double nDx, double nDy)
{
    (void)pPortal;
    g_nAxisCalls++;
    g_nAxisX += nDx;
    g_nAxisY += nDy;
    return XSTDOK;
}

int DirectGate_WL_PortalPointerMotion(directgate_wl_portal_t *pPortal, uint32_t nStream, double nX, double nY)
{
    (void)pPortal; (void)nStream; (void)nX; (void)nY;
    return XSTDOK;
}

int DirectGate_WL_PortalPointerMotionRelative(directgate_wl_portal_t *pPortal, double nDx, double nDy)
{
    (void)pPortal; (void)nDx; (void)nDy;
    return XSTDOK;
}

/* What the portal has been told of each pointer button: how often it went down and up. */
static unsigned int g_nButtonDown[16], g_nButtonUp[16];

int DirectGate_WL_PortalPointerButton(directgate_wl_portal_t *pPortal, int32_t nButton, xbool_t bPressed)
{
    (void)pPortal;
    if (nButton >= 0x110 && nButton < 0x120) (bPressed ? g_nButtonDown : g_nButtonUp)[nButton - 0x110]++;
    return XSTDOK;
}

/* BTN_LEFT, BTN_RIGHT and BTN_MIDDLE, as the real one maps them; no other button here. */
int32_t DirectGate_WL_PortalButtonCode(uint32_t nButton)
{
    return nButton == 1 ? 0x110 : nButton == 3 ? 0x111 : nButton == 2 ? 0x112 : 0;
}

static unsigned int g_nKeysymCalls;

int DirectGate_WL_PortalKeysym(directgate_wl_portal_t *pPortal, int32_t nKeysym, xbool_t bPressed)
{
    (void)pPortal; (void)nKeysym; (void)bPressed;
    g_nKeysymCalls++;
    return XSTDOK;
}

/* Which evdev keys the portal has been told are down. */
static unsigned char g_keysDown[256];

int DirectGate_WL_PortalKeycode(directgate_wl_portal_t *pPortal, int32_t nKeycode, xbool_t bPressed)
{
    (void)pPortal;
    if (nKeycode >= 0 && nKeycode < 256) g_keysDown[nKeycode] = bPressed ? 1 : 0;
    return XSTDOK;
}

xbool_t DirectGate_Desktop_ClampCursorToCapture(const directgate_desktop_t *pDesktop, int *pX, int *pY)
{
    (void)pDesktop; (void)pX; (void)pY;
    return XFALSE;
}

void DirectGate_Desktop_SendCursorPosition(directgate_session_t *pSession, int nX, int nY, uint32_t nSequence)
{
    (void)pSession; (void)nX; (void)nY; (void)nSequence;
}

static int CheckWheel(directgate_session_t *pSession, const char *pDeltas, unsigned int nRepeat,
                     xbool_t bRelative, double nExpectedX, double nExpectedY)
{
    char sPayload[512];
    int nLength = snprintf(sPayload, sizeof(sPayload),
        "{\"action\":\"pointer\",\"event\":\"wheel\",\"relative\":%s,\"x\":960,\"y\":540,%s}",
        bRelative ? "true" : "false", pDeltas);
    if (nLength < 0 || (size_t)nLength >= sizeof(sPayload)) return 1;

    g_nAxisCalls = 0;
    g_nAxisX = g_nAxisY = 0.0;
    for (unsigned int i = 0; i < nRepeat; i++)
        DirectGate_Desktop_HandleInput(pSession, (const uint8_t*)sPayload, (size_t)nLength);

    unsigned int nExpectedCalls = (nExpectedX != 0.0 || nExpectedY != 0.0) ? nRepeat : 0;
    if (g_nAxisCalls != nExpectedCalls || !isfinite(g_nAxisX) || !isfinite(g_nAxisY) ||
        fabs(g_nAxisX - nExpectedX) > 1e-9 || fabs(g_nAxisY - nExpectedY) > 1e-9)
    {
        fprintf(stderr, "wayland_input_smoke: %s (%s, repeat %u): "
            "got (%g,%g) in %u calls, expected (%g,%g) in %u\n", pDeltas,
            bRelative ? "locked" : "unlocked", nRepeat, g_nAxisX, g_nAxisY, g_nAxisCalls,
            nExpectedX, nExpectedY, nExpectedCalls);
        return 1;
    }
    return 0;
}

/* A text action types one key press and release per character, all on the event loop. The browser sends one
 * character per action; anything past the cap is dropped whole rather than typed for seconds. */
static int CheckText(directgate_session_t *pSession, size_t nChars, unsigned int nExpectCalls)
{
    char *pPayload = (char*)malloc(nChars + 64);
    if (pPayload == NULL) return 1;

    int nLength = snprintf(pPayload, 64, "{\"action\":\"text\",\"text\":\"");
    memset(pPayload + nLength, 'a', nChars);
    nLength += (int)nChars;
    nLength += snprintf(pPayload + nLength, 64, "\"}");

    g_nKeysymCalls = 0;
    DirectGate_Desktop_HandleInput(pSession, (const uint8_t*)pPayload, (size_t)nLength);
    free(pPayload);

    if (g_nKeysymCalls == nExpectCalls) return 0;
    fprintf(stderr, "wayland_input_smoke: text of %zu chars made %u key calls, expected %u\n",
        nChars, g_nKeysymCalls, nExpectCalls);
    return 1;
}

static unsigned int KeysDown(void)
{
    unsigned int nDown = 0;
    for (size_t i = 0; i < sizeof(g_keysDown); i++) nDown += g_keysDown[i];
    return nDown;
}

/* More keys down than the held table keeps: the ones pushed out are let go on
 * the host at once, and the session end lets go of the rest - none stays down. */
static int CheckHeldOverflow(directgate_session_t *pSession)
{
    memset(g_keysDown, 0, sizeof(g_keysDown));

    for (int i = 0; i < 36; i++)
    {
        char sPayload[128];
        int nLength = snprintf(sPayload, sizeof(sPayload), "{\"action\":\"key\",\"code\":\"%s%c\",\"key\":\"%c\",\"down\":true}",
            i < 26 ? "Key" : "Digit", i < 26 ? 'A' + i : '0' + (i - 26), i < 26 ? 'a' + i : '0' + (i - 26));
        DirectGate_Desktop_HandleInput(pSession, (const uint8_t*)sPayload, (size_t)nLength);
    }

    /* KEY_A is evdev 30: the first one pressed, so the first one pushed out. */
    if (KeysDown() != DIRECTGATE_DESKTOP_MAX_HELD_KEYS || g_keysDown[30] != 0)
    {
        fprintf(stderr, "wayland_input_smoke: %u keys down after overflow, KEY_A %s\n",
            KeysDown(), g_keysDown[30] ? "still down" : "released");
        return 1;
    }

    DirectGate_Desktop_ReleaseHeldKeys(&pSession->desktop);
    if (KeysDown() == 0 && pSession->desktop.nHeldKeyCount == 0) return 0;

    fprintf(stderr, "wayland_input_smoke: %u keys still down after release\n", KeysDown());
    return 1;
}

static void SendButton(directgate_session_t *pSession, unsigned int nButton, xbool_t bDown)
{
    char sPayload[160];
    int nLength = snprintf(sPayload, sizeof(sPayload),
        "{\"action\":\"pointer\",\"event\":\"button\",\"x\":9,\"y\":9,\"button\":%u,\"down\":%s}",
        nButton, bDown ? "true" : "false");
    DirectGate_Desktop_HandleInput(pSession, (const uint8_t*)sPayload, (size_t)nLength);
}

/* A viewer that is gone in the middle of a drag: the session end lets go of the button it held and of its key, once,
 * and of nothing it had already let go of itself - a release without a press is not harmless on every host. */
static int CheckHeldAtEnd(directgate_session_t *pSession)
{
    static const char sKey[] = "{\"action\":\"key\",\"code\":\"ShiftLeft\",\"key\":\"Shift\",\"down\":true}";
    memset(g_nButtonDown, 0, sizeof(g_nButtonDown));
    memset(g_nButtonUp, 0, sizeof(g_nButtonUp));
    memset(g_keysDown, 0, sizeof(g_keysDown));

    SendButton(pSession, 1, XTRUE);
    SendButton(pSession, 1, XFALSE);
    SendButton(pSession, 3, XTRUE);
    DirectGate_Desktop_HandleInput(pSession, (const uint8_t*)sKey, sizeof(sKey) - 1);
    if (g_nButtonDown[0] != 1 || g_nButtonUp[0] != 1 || g_nButtonDown[1] != 1 || g_nButtonUp[1] != 0 || KeysDown() != 1)
    {
        fprintf(stderr, "wayland_input_smoke: the drag to interrupt did not start\n");
        return 1;
    }

    DirectGate_Desktop_ReleaseHeldInput(NULL);
    DirectGate_Desktop_ReleaseHeldInput(&pSession->desktop);
    DirectGate_Desktop_ReleaseHeldInput(&pSession->desktop);
    if (g_nButtonUp[0] == 1 && g_nButtonUp[1] == 1 && g_nButtonUp[2] == 0 && KeysDown() == 0 &&
        pSession->desktop.nPointerButtons == 0)
    {
        /* A button held on a host there is no way to any more is forgotten with it */
        void *pWayland = pSession->desktop.pWayland;
        SendButton(pSession, 1, XTRUE);
        pSession->desktop.pWayland = NULL;
        DirectGate_Desktop_ReleaseHeldInput(&pSession->desktop);
        pSession->desktop.pWayland = pWayland;

        if (g_nButtonUp[0] == 1 && pSession->desktop.nPointerButtons == 0) return 0;
        fprintf(stderr, "wayland_input_smoke: a button is still held without a host\n");
        return 1;
    }

    fprintf(stderr, "wayland_input_smoke: left up %u times, right %u, middle %u, %u keys still down\n",
        g_nButtonUp[0], g_nButtonUp[1], g_nButtonUp[2], KeysDown());
    return 1;
}

int main(void)
{
    static directgate_session_t session;
    directgate_wl_source_t source = {0};
    session.desktop.pWayland = &source;
    session.desktop.bRunning = session.desktop.bInputReady = XTRUE;
    session.desktop.nFrameWidth = session.desktop.nCaptureWidth = 1920;
    session.desktop.nFrameHeight = session.desktop.nCaptureHeight = 1080;

    int nFailures = 0;
    for (int nRelative = 0; nRelative <= 1; nRelative++)
    {
        /* Our wire convention is 100 browser pixels per notch; Mutter's
         * smooth axis API uses 10 units per notch. Preserve both axes. */
        nFailures += CheckWheel(&session, "\"deltaY\":100,\"deltaX\":0", 1, nRelative, 0, 10);
        nFailures += CheckWheel(&session, "\"deltaY\":-120,\"deltaX\":99", 1, nRelative, 9.9, -12);
        nFailures += CheckWheel(&session, "\"deltaY\":100.0,\"deltaX\":1e2", 1, nRelative, 10, 10);
        /* Every tiny sample must be sent, with no rounding or batching. */
        nFailures += CheckWheel(&session, "\"deltaY\":0.25,\"deltaX\":-0.5", 40, nRelative, -2, 1);
        nFailures += CheckWheel(&session, "\"deltaY\":-0.25", 1, nRelative, 0, -0.025);
        nFailures += CheckWheel(&session, "\"deltaY\":0,\"deltaX\":0", 1, nRelative, 0, 0);
        /* Untrusted numeric values stay bounded; non-numbers and infinities
         * never reach the compositor. */
        nFailures += CheckWheel(&session, "\"deltaY\":2147483647,\"deltaX\":-2147483648", 1, nRelative, -10000, 10000);
        nFailures += CheckWheel(&session, "\"deltaY\":1e100,\"deltaX\":-1e100", 1, nRelative, -10000, 10000);
        nFailures += CheckWheel(&session, "\"deltaY\":1e999,\"deltaX\":-1e999", 1, nRelative, 0, 0);
        nFailures += CheckWheel(&session, "\"deltaY\":\"100\",\"deltaX\":true", 1, nRelative, 0, 0);
        nFailures += CheckWheel(&session, "\"deltaY\":null,\"deltaX\":{}", 1, nRelative, 0, 0);
    }

    nFailures += CheckText(&session, 2, 4);
    nFailures += CheckText(&session, DIRECTGATE_DESKTOP_MAX_TEXT_BYTES, DIRECTGATE_DESKTOP_MAX_TEXT_BYTES * 2);
    nFailures += CheckText(&session, DIRECTGATE_DESKTOP_MAX_TEXT_BYTES + 1, 0);
    nFailures += CheckText(&session, 1024 * 1024, 0);
    nFailures += CheckHeldOverflow(&session);
    nFailures += CheckHeldAtEnd(&session);

    if (nFailures != 0) return 1;
    puts("wayland_input_smoke: OK");
    return 0;
}
