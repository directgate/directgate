/*!
 * @file directgate-agent/src/agent/desktop/priv.h
 * @brief Internal helpers shared across the desktop streaming units.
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

/* Cross-unit declarations for the desktop streaming code. desktop.c carries
 * the shared controller/state and geometry helpers; the platform capture,
 * input and display units (display.c / input.c /
 * stream.c) reuse them through this internal header. None of these
 * symbols are part of the public desktop API (see desktop.h). */

#ifndef __DIRECTGATE_DESKTOP_PRIV_H__
#define __DIRECTGATE_DESKTOP_PRIV_H__

#include "desktop.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Default capture/encode rate used before a preset is applied and by the
 * platform frame timers. Shared by desktop.c and stream.c. */
#define DIRECTGATE_DESKTOP_DEFAULT_FPS       6U

/* Shared controller/state helpers (desktop.c). */
void DirectGate_Desktop_SetReason(directgate_desktop_t *pDesktop, const char *pReason);
void DirectGate_Desktop_SetFallbackReason(directgate_desktop_t *pDesktop, const char *pReason);
int DirectGate_Desktop_SendStatus(directgate_session_t *pSession, const char *pStatus, const char *pReason);
void DirectGate_Desktop_SendCursorPosition(directgate_session_t *pSession, int nScreenX, int nScreenY, uint32_t nSequence);
xbool_t DirectGate_Desktop_ClampCursorToCapture(const directgate_desktop_t *pDesktop, int *pScreenX, int *pScreenY);
xbool_t DirectGate_Desktop_FallbackToDataChannel(directgate_session_t *pSession);
void DirectGate_Desktop_ReadResizeRequest(directgate_desktop_t *pDesktop, xjson_obj_t *pRoot);
void DirectGate_Desktop_LimitFrameSize(const directgate_desktop_t *pDesktop, uint32_t *pWidth, uint32_t *pHeight);

/* Shared geometry / monitor-table helpers (desktop.c). */
void DirectGate_Desktop_SetCapture(directgate_desktop_t *pDesktop,
                                   const char *pMonitorId,
                                   int32_t nX,
                                   int32_t nY,
                                   uint32_t nWidth,
                                   uint32_t nHeight);

void DirectGate_Desktop_AddMonitor(directgate_desktop_t *pDesktop,
                                   const char *pId,
                                   const char *pName,
                                   int32_t nX,
                                   int32_t nY,
                                   uint32_t nWidth,
                                   uint32_t nHeight,
                                   xbool_t bPrimary);

void DirectGate_Desktop_ComputeFrameSize(directgate_desktop_t *pDesktop);

/* Restates the preset's bitrate for the size actually being encoded, so a
 * monitor much larger than 1080p is not starved of bits per pixel. */
uint32_t DirectGate_Desktop_BitrateForSize(const directgate_desktop_t *pDesktop,
                                           uint32_t nWidth, uint32_t nHeight);
void DirectGate_Desktop_ApplyBitrateForSize(directgate_desktop_t *pDesktop,
                                            uint32_t nWidth, uint32_t nHeight);

/* One adaptive-bitrate decision. Pure over the desktop struct's nAbr* state
 * so the policy is unit-testable; returns the rate the encoder should use. */
uint32_t DirectGate_Desktop_AbrStep(directgate_desktop_t *pDesktop,
                                    xbool_t bHaveReport,
                                    uint8_t nFractionLost,
                                    xbool_t bBackpressure);
const directgate_desktop_monitor_t* DirectGate_Desktop_FindMonitor(const directgate_desktop_t *pDesktop, const char *pMonitorId);

#if defined(__linux__) || defined(__APPLE__) || defined(_WIN32)
/* Platform display open, monitor enumeration and mode switching
 * (display.c). */
void DirectGate_Desktop_RestoreDisplayMode(directgate_desktop_t *pDesktop);
int DirectGate_Desktop_SetDisplayResolution(directgate_desktop_t *pDesktop,
                                            const directgate_desktop_monitor_t *pMonitor,
                                            uint32_t nWidth, uint32_t nHeight);
#endif

#if defined(__linux__)
void DirectGate_Desktop_InstallX11ErrorHandlers(void);

/* Keeps the process alive when this X connection is lost: *pLost turns 1 and
 * the calls on the connection fail. pLost must outlive the connection. Does
 * nothing on a libX11 older than 1.7, which always ends the process. */
void DirectGate_Desktop_WatchDisplay(void *pDisplay, uint32_t *pLost);

/* Closes the session's X connection if its server is gone and forgets what
 * was held on it. bAsk finds that out with a round trip instead of going by
 * what earlier calls noticed. Returns XTRUE when the connection was lost. */
xbool_t DirectGate_Desktop_DropLostDisplay(directgate_desktop_t *pDesktop, xbool_t bAsk);

/* XSTDOK when the desktop is open, XSTDERR when it cannot be, and XSTDNON
 * when a Wayland portal prompt is still waiting for someone to answer it -
 * the session then ticks on DirectGate_Desktop_ResumeWayland until they do. */
int DirectGate_Desktop_OpenX11(directgate_session_t *pSession);

#ifdef DIRECTGATE_DESKTOP_HAS_WAYLAND
int DirectGate_Desktop_ResumeWayland(directgate_session_t *pSession);
#endif

#ifdef DIRECTGATE_TESTING
/* The X11 raw capture's frame conversion (stream.c), for images of any
 * layout a test can build without a server. */
struct _XImage;
void DirectGate_Desktop_TestConvertRaw(uint8_t *pFrame, uint32_t nFrameWidth, uint32_t nFrameHeight,
                                       struct _XImage *pImage, uint32_t nCaptureWidth, uint32_t nCaptureHeight);
#endif
#elif defined(__APPLE__)
int DirectGate_Desktop_OpenMacOS(directgate_session_t *pSession);
#elif defined(_WIN32)
int DirectGate_Desktop_OpenWindows(directgate_session_t *pSession);
#endif

#ifdef __cplusplus
}
#endif

#endif
