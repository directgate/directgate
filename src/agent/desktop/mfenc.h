/*!
 * @file directgate-agent/src/agent/desktop/mfenc.h
 * @brief Runtime-loaded Media Foundation H.264 encoder wrapper for desktop streaming.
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

#ifndef __DIRECTGATE_MFENC_H__
#define __DIRECTGATE_MFENC_H__

#include "includes.h"
#include "desktop.h"

#ifdef __cplusplus
extern "C" {
#endif

/* mfplat.dll is loaded at runtime (like OpenH264 on Linux) instead of being
 * linked: Windows N editions ship without Media Foundation, and the agent
 * must keep working with the raw-RGBA fallback there instead of failing to
 * start with STATUS_DLL_NOT_FOUND before main().
 *
 * The wrapper prefers a hardware H.264 encoder MFT (Quick Sync, NVENC, AMF -
 * whatever the GPU vendor registered) and falls back to the Microsoft
 * software encoder. Hardware MFTs are asynchronous; both processing models
 * are handled internally so the caller sees one synchronous Encode call.
 *
 * Not thread-safe: every function including Load must be called from the
 * single capture/encode thread that owns the encoder (desktop_win.c). */

typedef struct directgate_mfenc_ directgate_mfenc_t;

#define DIRECTGATE_MFENC_MAX_REJECTED   8
#define DIRECTGATE_MFENC_NAME_LEN       64

/* MFTs that were selected once and then failed to produce a frame.
 *
 * A hardware MFT that activates and accepts its media types has proved
 * nothing: the only proof a GPU encoder works is a frame coming out of it.
 * When one turns out to be a liar it goes in here, and the next Create skips
 * it and moves on to the next candidate - the other vendor's hardware MFT,
 * then the Microsoft software encoder. The caller owns the list so it
 * survives the Destroy/Create cycle that swaps encoders.
 *
 * Entries are enumeration keys rather than plain friendly names, because a
 * name does not identify an MFT: a machine can offer the same encoder name
 * more than once.
 *
 * Zero-initialise before the first Create. */
typedef struct directgate_mfenc_rejects_ {
    char keys[DIRECTGATE_MFENC_MAX_REJECTED][DIRECTGATE_MFENC_NAME_LEN];
    uint32_t nCount;
} directgate_mfenc_rejects_t;

/* Loads mfplat.dll and starts Media Foundation once per process
 * (idempotent). Returns XSTDOK on success; on failure writes a
 * human-readable reason into pErrBuf and returns XSTDERR. */
int DirectGate_MFEnc_Load(char *pErrBuf, size_t nErrSize);

/* Creates and initializes an encoder for NV12 input of nWidth x nHeight
 * (both must be even) using the given quality settings. Candidates named in
 * @p pRejects (may be NULL) are skipped.
 *
 * @p pDevice is the capture ID3D11Device (may be NULL), handed to hardware
 * MFTs so they can open an encode session on the adapter that owns the
 * display. It must have been created with D3D11_CREATE_DEVICE_VIDEO_SUPPORT
 * and marked multithread-protected, because Media Foundation drives it from
 * its own threads.
 *
 * Returns NULL on failure with the reason in pErrBuf. */
directgate_mfenc_t* DirectGate_MFEnc_Create(uint32_t nWidth, uint32_t nHeight,
                                            const directgate_desktop_quality_t *pQuality,
                                            const directgate_mfenc_rejects_t *pRejects,
                                            void *pDevice, char *pErrBuf, size_t nErrSize);

/*!
 * @brief Has this encoder stopped being usable?
 *
 * True once an asynchronous MFT stops answering: immediately if it never
 * produced a frame in the first place, or after several consecutive stalls
 * if it worked before and then died (driver reset, GPU sleep, another
 * process taking the last hardware encode session).
 *
 * The caller's answer to this is to reject the encoder and create the next
 * candidate - not to abandon H.264.
 */
xbool_t DirectGate_MFEnc_IsWedged(const directgate_mfenc_t *pEncoder);

/* Records @p pEncoder in @p pRejects so the next Create picks something
 * else. Silently ignored once the list is full. */
void DirectGate_MFEnc_Reject(directgate_mfenc_rejects_t *pRejects,
                             const directgate_mfenc_t *pEncoder);

void DirectGate_MFEnc_Destroy(directgate_mfenc_t *pEncoder);

/* Friendly name of the active encoder MFT prefixed with "hardware"/"software"
 * (for logs), or "unloaded" before the first successful Create. */
const char* DirectGate_MFEnc_Describe(const directgate_mfenc_t *pEncoder);

/* Encodes one NV12 frame (contiguous Y+UV planes, tightly packed) into an
 * Annex-B access unit appended to pOut (pOut is reset first). Keyframe
 * payloads are made self-contained by prepending the cached SPS/PPS when
 * the encoder did not attach them itself. Returns XSTDOK when pOut holds a
 * frame, XSTDNON when the encoder buffered the input without producing
 * output yet, XSTDERR on encoder failure. *pKeyframe is set when the
 * output is an intra frame. The frame in pOut can be an older one the encoder
 * had not given back yet: *pOutPtsUs is the timestamp it was submitted with. */
int DirectGate_MFEnc_Encode(directgate_mfenc_t *pEncoder,
                            const uint8_t *pNV12,
                            uint64_t nPtsUs,
                            xbool_t bForceKeyframe,
                            xbyte_buffer_t *pOut,
                            xbool_t *pKeyframe,
                            uint64_t *pOutPtsUs);

/* Collects an access unit the encoder is still holding, without feeding it a
 * new frame. Media Foundation encoders hand output back only when asked, and
 * a hardware MFT buffers the first frames of a stream, so without this the
 * last thing that happened on screen stays inside the encoder until the
 * screen changes again - on an idle desktop that can be the taskbar clock a
 * minute later. Returns XSTDOK when pOut holds a frame (*pPtsUs is then the
 * timestamp that frame was submitted with), XSTDNON when the encoder has
 * nothing pending, XSTDERR on encoder failure. */
int DirectGate_MFEnc_Drain(directgate_mfenc_t *pEncoder,
                           xbyte_buffer_t *pOut,
                           xbool_t *pKeyframe,
                           uint64_t *pPtsUs);

/* True while an asynchronous encoder holds a frame it has not given back.
 * Encode waits for its frame only so long, and one that comes late is handed
 * out in place of the next one, that one in place of the one after, and so on:
 * the stream then stays a frame behind until something calls Drain. */
xbool_t DirectGate_MFEnc_IsBehind(const directgate_mfenc_t *pEncoder);

/* Applies bitrate/GOP updates that do not change the encode dimensions.
 * A dimension change requires Destroy + Create by the caller. */
int DirectGate_MFEnc_ApplyQuality(directgate_mfenc_t *pEncoder,
                                  const directgate_desktop_quality_t *pQuality);

/* Live bitrate step without forcing a keyframe; used by the adaptive
 * bitrate controller. Silently ignored when the MFT rejects dynamic
 * bitrate changes. */
int DirectGate_MFEnc_SetBitrate(directgate_mfenc_t *pEncoder, uint32_t nBitrateKbps);

#ifdef __cplusplus
}
#endif

#endif
