/*!
 * @file directgate-agent/src/agent/desktop/desktop_win.c
 * @brief Windows DXGI Desktop Duplication capture + Media Foundation H.264 encoder.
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

#if defined(_WIN32)

#define COBJMACROS

#include "desktop.h"
#include "session.h"
#include "elevated.h"
#include "mfenc.h"
#include "yuv.h"

#include <d3d11.h>
#include <dxgi1_2.h>

/* Counterpart of desktop_mac.m: a push-model pipeline on a dedicated
 * capture thread (the main loop must not block in AcquireNextFrame or the
 * hardware encoder), publishing into a single-slot mailbox:
 *
 *   capture thread: AcquireNextFrame -> staging copy -> scale BGRA ->
 *   BGRA->NV12 -> Media Foundation H.264 -> mailbox -> wake byte on the
 *   timer socket pair
 *
 *   main loop: DirectGate_Desktop_Process -> WinEncoder_DrainMain ->
 *   DirectGate_Desktop_SendEncodedFrame
 *
 * Desktop Duplication only wakes the thread when pixels actually changed,
 * so idle desktops cost nothing (the Linux pipeline needs a memcmp for
 * that). When duplication is unavailable - "all displays" spanning
 * several monitors, rotated outputs, RDP sessions, another duplication
 * client - the thread falls back to paced GDI BitBlt capture with the
 * same encoder behind it. */

/* Consecutive capture/encode failure duration before the pipeline reports
 * itself broken. Longer than the Linux threshold on purpose: a UAC
 * secure-desktop prompt legitimately blocks duplication for a few seconds
 * and must not permanently demote the session to raw RGBA. */
#define DIRECTGATE_WINENC_FAILURE_SECONDS  5U

/* DuplicateOutput re-init duration before flipping to GDI. */
#define DIRECTGATE_WINENC_REINIT_SECONDS   3U

/* How often the capture thread may ask whether the input desktop is still the
 * ordinary one - and, just as importantly, when it is allowed to ask at all.
 *
 * A live DXGI capture never needs this: a desktop switch invalidates the
 * duplication and the ACCESS_LOST branch probes on the spot. So while frames
 * are flowing the probe is skipped entirely and the streaming path issues no
 * extra syscalls whatsoever - which is the whole point, because that path is
 * the one carrying a game.
 *
 * It is only reached when the picture has gone quiet for this long, or on the
 * GDI fallback, where duplication cannot report anything and a UAC prompt
 * looks exactly like a screen that stopped changing. */
#define DIRECTGATE_WINENC_DESKTOP_PROBE_US 250000ULL

/* Pause between two looks for a frame the encoder has not given back yet. */
#define DIRECTGATE_WINENC_CATCHUP_POLL_US  500ULL

/* How long DirectGate_Desktop_WinEncoder_Start waits for the capture thread
 * to bring the pipeline up. First-ever MFT activation can spin up GPU
 * driver components, so this is generous. */
#define DIRECTGATE_WINENC_INIT_WAIT_MS     10000U

typedef struct directgate_winenc_ {
    directgate_session_t *pSession;   /* backpressure checks only (thread-safe) */
    directgate_desktop_t *pDesktop;

    /* The capture thread's own copies of session state. A wedged driver call can outlast the 10s join in
     * DirectGate_Desktop_WinEnc_Free, after which the session is freed while this thread still runs, so what it
     * reads once it returns - the encoder settings a stall recreates the MFT with, the id it logs - has to live
     * here. pendingQuality is written by the main thread under mailboxLock and copied over on bApplyQuality. */
    uint32_t nSessionId;
    directgate_desktop_quality_t quality;
    directgate_desktop_quality_t pendingQuality;

    int32_t nCaptureX;
    int32_t nCaptureY;
    uint32_t nCaptureWidth;
    uint32_t nCaptureHeight;
    uint32_t nEncodeWidth;
    uint32_t nEncodeHeight;
    uint32_t nFps;

    /* Thread control. The main thread only touches the volatile flags and
     * the mailbox; everything else below is owned by the capture thread. */
    HANDLE hThread;
    HANDLE hInitDone;
    volatile LONG bRunning;
    volatile LONG bForceKeyframe;
    volatile LONG nPendingBitrateKbps;  /* 0 = no pending step */
    volatile LONG bApplyQuality;
    volatile LONG nFailures;
    xbool_t bInitOk;

    /* DXGI Desktop Duplication chain (NULL while the GDI path is active). */
    ID3D11Device *pDevice;
    ID3D11DeviceContext *pContext;
    IDXGIOutput1 *pOutput;              /* kept for ACCESS_LOST re-init */
    IDXGIOutputDuplication *pDuplication;
    ID3D11Texture2D *pStaging;
    uint32_t nDxgiReinitFails;
    xbool_t bUseGdi;

    /* Elevated-UI bridge. bElevAttached is the exact counterpart of a
     * successful DirectGate_Elevated_Attach; bBridged is true only while the
     * secure desktop is actually up and frames come from the helper instead
     * of this thread's own capture. */
    xbool_t bElevAttached;
    xbool_t bBridged;

    /* Set when this pipeline never had a capture of its own to begin with -
     * started on the secure desktop, where duplication will not initialise and
     * GDI reads a desktop this process does not own. The helper is then not a
     * fallback but the only source there is, and the bridge is never left. */
    xbool_t bNoLocalCapture;
    uint64_t nDesktopProbeUs;
    uint64_t nLastFrameUs;              /* last capture that actually produced pixels */

    /* GDI BitBlt fallback capture. */
    HDC hScreenDC;
    HDC hMemDC;
    HBITMAP hDib;
    HGDIOBJ hOldBitmap;
    uint8_t *pDibBits;                  /* owned by hDib */

    /* CPU frame pipeline. */
    uint8_t *pFrameBGRA;                /* encode-size BGRA */
    uint8_t *pPrevBGRA;                 /* GDI unchanged-frame detection */
    uint8_t *pNV12;
    xbool_t bHavePrev;
    xbool_t bHaveFrame;                 /* pFrameBGRA holds a valid image */
    xbool_t bPublished;                 /* the viewer has had at least one frame */
    uint64_t nFrameCapturedUs;          /* absolute QPC time of freshest pixels */

    /* Encoder MFTs that configured and then failed to produce. Owned here so
     * it outlives the encoder itself and a re-create moves down the candidate
     * list instead of reselecting the one that just failed. */
    directgate_mfenc_rejects_t encoderRejects;
    xbyte_buffer_t encoded;             /* encoder output scratch */
    directgate_mfenc_t *pEncoder;

    /* Single-slot mailbox: capture thread (producer) -> main loop
     * (consumer). Buffers are swapped under the lock, never copied.
     * hMailboxFree is signalled by the main loop after it takes a frame so
     * the capture thread resumes immediately instead of sleeping out a
     * fixed poll interval. */
    SRWLOCK mailboxLock;
    HANDLE hMailboxFree;
    xbyte_buffer_t mailbox;
    xbyte_buffer_t drain;
    uint32_t nMailboxWidth;
    uint32_t nMailboxHeight;
    xbool_t bMailboxKeyframe;
    uint64_t nMailboxPtsUs;
    uint64_t nMailboxCapturedUs;
    xbool_t bMailboxHasFrame;

    uint64_t nQpcFrequency;
    uint64_t nStartUs;
    HANDLE hWaitTimer;                  /* high-resolution pacing timer */
    char sLastError[DIRECTGATE_DESKTOP_REASON_LEN];
} directgate_winenc_t;

static directgate_winenc_t* DirectGate_Desktop_WinEnc(const directgate_desktop_t *pDesktop)
{
    XCHECK_NL((pDesktop != NULL), NULL);
    return (directgate_winenc_t*)pDesktop->pEncoder;
}

static void DirectGate_Desktop_WinEnc_SetError(directgate_winenc_t *pEnc, const char *pError)
{
    XCHECK_VOID_NL((pEnc != NULL && xstrused(pError)));
    xstrncpy(pEnc->sLastError, sizeof(pEnc->sLastError), pError);
}

static uint64_t DirectGate_Desktop_WinEnc_MonotonicUs(const directgate_winenc_t *pEnc)
{
    LARGE_INTEGER counter;
    if (!pEnc->nQpcFrequency || !QueryPerformanceCounter(&counter)) return 0;
    return (uint64_t)counter.QuadPart * 1000000ULL / pEnc->nQpcFrequency;
}

/* Same policy as the Linux/macOS pipelines: fit the longest capture edge
 * into the preset budget, keep dimensions even (H.264 requirement) and
 * never collapse below 16 pixels. */
static void DirectGate_Desktop_WinEnc_PickSize(const directgate_desktop_t *pDesktop,
                                               uint32_t nSrcW, uint32_t nSrcH,
                                               uint32_t *pWidth, uint32_t *pHeight)
{
    uint32_t nWidth = nSrcW;
    uint32_t nHeight = nSrcH;

    DirectGate_Desktop_ComputeOutputSize(pDesktop, nSrcW, nSrcH, &nWidth, &nHeight);
    nWidth &= ~1U;
    nHeight &= ~1U;

    if (nWidth < 16U) nWidth = 16U;
    if (nHeight < 16U) nHeight = 16U;

    *pWidth = nWidth;
    *pHeight = nHeight;
}

static void DirectGate_Desktop_WinEnc_SleepUs(directgate_winenc_t *pEnc, uint64_t nUs)
{
    if (!nUs) return;

    if (pEnc->hWaitTimer != NULL)
    {
        LARGE_INTEGER due;
        due.QuadPart = -(LONGLONG)(nUs * 10ULL); /* relative, 100 ns units */

        if (SetWaitableTimer(pEnc->hWaitTimer, &due, 0, NULL, NULL, FALSE))
        {
            WaitForSingleObject(pEnc->hWaitTimer, (DWORD)(nUs / 1000ULL) + 20U);
            return;
        }
    }

    Sleep((DWORD)(nUs / 1000ULL) + 1U);
}

static void DirectGate_Desktop_WinEnc_ReleaseDuplication(directgate_winenc_t *pEnc)
{
    if (pEnc->pStaging != NULL)
    {
        ID3D11Texture2D_Release(pEnc->pStaging);
        pEnc->pStaging = NULL;
    }

    if (pEnc->pDuplication != NULL)
    {
        IDXGIOutputDuplication_Release(pEnc->pDuplication);
        pEnc->pDuplication = NULL;
    }
}

static void DirectGate_Desktop_WinEnc_ReleaseDxgi(directgate_winenc_t *pEnc)
{
    DirectGate_Desktop_WinEnc_ReleaseDuplication(pEnc);

    if (pEnc->pOutput != NULL)
    {
        IDXGIOutput1_Release(pEnc->pOutput);
        pEnc->pOutput = NULL;
    }

    if (pEnc->pContext != NULL)
    {
        ID3D11DeviceContext_Release(pEnc->pContext);
        pEnc->pContext = NULL;
    }

    if (pEnc->pDevice != NULL)
    {
        ID3D11Device_Release(pEnc->pDevice);
        pEnc->pDevice = NULL;
    }
}

/* Desktop switches (UAC prompt, lock screen, fast user switching) drop the
 * duplication with ACCESS_LOST; re-duplication only succeeds once this
 * thread is attached to the current input desktop. Best-effort. */
static void DirectGate_Desktop_WinEnc_AttachInputDesktop(void)
{
    HDESK hDesktop = OpenInputDesktop(0, FALSE, GENERIC_ALL);
    if (hDesktop == NULL) return;

    SetThreadDesktop(hDesktop);
    CloseDesktop(hDesktop);
}

static int DirectGate_Desktop_WinEnc_Duplicate(directgate_winenc_t *pEnc)
{
    DirectGate_Desktop_WinEnc_ReleaseDuplication(pEnc);
    XCHECK_NL((pEnc->pOutput != NULL && pEnc->pDevice != NULL), XSTDERR);

    HRESULT hr = IDXGIOutput1_DuplicateOutput(pEnc->pOutput, (IUnknown*)pEnc->pDevice, &pEnc->pDuplication);
    if (FAILED(hr) || pEnc->pDuplication == NULL)
    {
        pEnc->pDuplication = NULL;
        return XSTDERR;
    }

    DXGI_OUTDUPL_DESC desc;
    memset(&desc, 0, sizeof(desc));
    IDXGIOutputDuplication_GetDesc(pEnc->pDuplication, &desc);

    if (desc.Rotation != DXGI_MODE_ROTATION_IDENTITY &&
        desc.Rotation != DXGI_MODE_ROTATION_UNSPECIFIED)
    {
        /* Rotated outputs would need a GPU or CPU rotation pass; the GDI
         * path returns correctly oriented pixels instead. */
        DirectGate_Desktop_WinEnc_ReleaseDuplication(pEnc);
        return XSTDERR;
    }

    return XSTDOK;
}

/* Brings up D3D11 + IDXGIOutputDuplication for the output whose desktop
 * rectangle exactly matches the capture rectangle. XSTDNON means "use the
 * GDI path" (multi-monitor capture, rotated output, duplication denied) -
 * not a failure. */
static int DirectGate_Desktop_WinEnc_InitDxgi(directgate_winenc_t *pEnc)
{
    IDXGIFactory1 *pFactory = NULL;
    IDXGIAdapter *pAdapter = NULL;
    IDXGIOutput *pOutput = NULL;
    IDXGIAdapter *pFoundAdapter = NULL;
    IDXGIOutput1 *pFoundOutput = NULL;

    if (FAILED(CreateDXGIFactory1(&IID_IDXGIFactory1, (void**)&pFactory)) || pFactory == NULL) return XSTDNON;

    for (UINT a = 0; pFoundOutput == NULL && IDXGIFactory1_EnumAdapters(pFactory, a, &pAdapter) == S_OK; a++)
    {
        for (UINT o = 0; IDXGIAdapter_EnumOutputs(pAdapter, o, &pOutput) == S_OK; o++)
        {
            DXGI_OUTPUT_DESC desc;
            memset(&desc, 0, sizeof(desc));

            if (SUCCEEDED(IDXGIOutput_GetDesc(pOutput, &desc)) &&
                desc.AttachedToDesktop &&
                desc.DesktopCoordinates.left == pEnc->nCaptureX &&
                desc.DesktopCoordinates.top == pEnc->nCaptureY &&
                (uint32_t)(desc.DesktopCoordinates.right - desc.DesktopCoordinates.left) == pEnc->nCaptureWidth &&
                (uint32_t)(desc.DesktopCoordinates.bottom - desc.DesktopCoordinates.top) == pEnc->nCaptureHeight &&
                SUCCEEDED(IDXGIOutput_QueryInterface(pOutput, &IID_IDXGIOutput1, (void**)&pFoundOutput)))
            {
                pFoundAdapter = pAdapter;
                IDXGIAdapter_AddRef(pFoundAdapter);
                IDXGIOutput_Release(pOutput);
                break;
            }

            IDXGIOutput_Release(pOutput);
        }

        IDXGIAdapter_Release(pAdapter);
    }

    IDXGIFactory1_Release(pFactory);
    if (pFoundOutput == NULL) return XSTDNON;

    /* Which GPU drives the captured display is the first thing every hardware
     * encoder question turns on, and until now nothing recorded it: a machine
     * with two GPUs could be capturing on either one, and an encoder MFT that
     * belongs to the other behaves like a broken encoder rather than like a
     * mismatch. */
    DXGI_ADAPTER_DESC adapterDesc;
    memset(&adapterDesc, 0, sizeof(adapterDesc));

    if (SUCCEEDED(IDXGIAdapter_GetDesc(pFoundAdapter, &adapterDesc)))
    {
        char sAdapter[128] = { 0 };
        WideCharToMultiByte(CP_UTF8, 0, adapterDesc.Description, -1, sAdapter, (int)sizeof(sAdapter) - 1, NULL, NULL);

        xlogi("Desktop capture adapter selected: gpu(%s), vendor(0x%04X), device(0x%04X), vram(%zu MB)",
            sAdapter[0] ? sAdapter : "unnamed", (unsigned int)adapterDesc.VendorId,
            (unsigned int)adapterDesc.DeviceId, (size_t)(adapterDesc.DedicatedVideoMemory / (1024U * 1024U)));
    }

    HRESULT hr = D3D11CreateDevice(pFoundAdapter, D3D_DRIVER_TYPE_UNKNOWN, NULL, 0,
        NULL, 0, D3D11_SDK_VERSION, &pEnc->pDevice, NULL, &pEnc->pContext);

    IDXGIAdapter_Release(pFoundAdapter);

    if (FAILED(hr) || pEnc->pDevice == NULL)
    {
        IDXGIOutput1_Release(pFoundOutput);
        pEnc->pDevice = NULL;
        pEnc->pContext = NULL;
        return XSTDNON;
    }

    pEnc->pOutput = pFoundOutput;
    if (DirectGate_Desktop_WinEnc_Duplicate(pEnc) != XSTDOK)
    {
        DirectGate_Desktop_WinEnc_ReleaseDxgi(pEnc);
        return XSTDNON;
    }

    return XSTDOK;
}

/* Copies the acquired frame into pFrameBGRA (scaling to the encode size
 * when needed). Returns XSTDOK on a new frame, XSTDNON when nothing
 * changed on screen, XSTDERR on a lost/failed duplication. */
static int DirectGate_Desktop_WinEnc_CaptureDxgi(directgate_winenc_t *pEnc, uint32_t nTimeoutMs)
{
    DXGI_OUTDUPL_FRAME_INFO frameInfo;
    IDXGIResource *pResource = NULL;
    memset(&frameInfo, 0, sizeof(frameInfo));

    /* Re-duplication can fail without reaching the GDI threshold - another
     * duplication client still holding the output for a frame or two is the
     * usual reason - and the loop then comes straight back here with a NULL
     * interface. Reporting it as a lost frame puts it back on the same retry
     * path instead of dereferencing NULL through the COBJMACROS vtable. */
    if (pEnc->pDuplication == NULL) return XSTDERR;

    HRESULT hr = IDXGIOutputDuplication_AcquireNextFrame(pEnc->pDuplication, nTimeoutMs, &frameInfo, &pResource);
    if (hr == DXGI_ERROR_WAIT_TIMEOUT) return XSTDNON;
    if (FAILED(hr) || pResource == NULL) return XSTDERR;

    /* Cursor-only updates carry no new pixels. */
    if (frameInfo.LastPresentTime.QuadPart == 0)
    {
        IDXGIResource_Release(pResource);
        IDXGIOutputDuplication_ReleaseFrame(pEnc->pDuplication);
        return XSTDNON;
    }

    uint64_t nCapturedUs = DirectGate_Desktop_WinEnc_MonotonicUs(pEnc);

    ID3D11Texture2D *pTexture = NULL;
    hr = IDXGIResource_QueryInterface(pResource, &IID_ID3D11Texture2D, (void**)&pTexture);
    IDXGIResource_Release(pResource);
    if (FAILED(hr) || pTexture == NULL)
    {
        IDXGIOutputDuplication_ReleaseFrame(pEnc->pDuplication);
        return XSTDERR;
    }

    D3D11_TEXTURE2D_DESC desc;
    ID3D11Texture2D_GetDesc(pTexture, &desc);

    if (pEnc->pStaging != NULL)
    {
        D3D11_TEXTURE2D_DESC staging;
        ID3D11Texture2D_GetDesc(pEnc->pStaging, &staging);

        if (staging.Width != desc.Width || staging.Height != desc.Height || staging.Format != desc.Format)
        {
            ID3D11Texture2D_Release(pEnc->pStaging);
            pEnc->pStaging = NULL;
        }
    }

    if (pEnc->pStaging == NULL)
    {
        D3D11_TEXTURE2D_DESC staging = desc;
        staging.Usage = D3D11_USAGE_STAGING;
        staging.CPUAccessFlags = D3D11_CPU_ACCESS_READ;
        staging.BindFlags = 0;
        staging.MiscFlags = 0;
        staging.MipLevels = 1;
        staging.ArraySize = 1;

        if (FAILED(ID3D11Device_CreateTexture2D(pEnc->pDevice, &staging, NULL, &pEnc->pStaging)))
        {
            pEnc->pStaging = NULL;
            ID3D11Texture2D_Release(pTexture);
            IDXGIOutputDuplication_ReleaseFrame(pEnc->pDuplication);
            return XSTDERR;
        }
    }

    ID3D11DeviceContext_CopyResource(pEnc->pContext, (ID3D11Resource*)pEnc->pStaging, (ID3D11Resource*)pTexture);
    ID3D11Texture2D_Release(pTexture);
    IDXGIOutputDuplication_ReleaseFrame(pEnc->pDuplication);

    D3D11_MAPPED_SUBRESOURCE mapped;
    memset(&mapped, 0, sizeof(mapped));
    if (FAILED(ID3D11DeviceContext_Map(pEnc->pContext, (ID3D11Resource*)pEnc->pStaging,
        0, D3D11_MAP_READ, 0, &mapped)) || mapped.pData == NULL) return XSTDERR;

    if (desc.Width == pEnc->nEncodeWidth && desc.Height == pEnc->nEncodeHeight)
    {
        size_t nRowBytes = (size_t)pEnc->nEncodeWidth * 4U;
        for (uint32_t y = 0; y < pEnc->nEncodeHeight; y++)
        {
            memcpy(pEnc->pFrameBGRA + (size_t)y * nRowBytes,
                (const uint8_t*)mapped.pData + (size_t)y * mapped.RowPitch, nRowBytes);
        }
    }
    else
    {
        DirectGate_YUV_ScaleBGRA(pEnc->pFrameBGRA, pEnc->nEncodeWidth, pEnc->nEncodeHeight,
            (const uint8_t*)mapped.pData, desc.Width, desc.Height, mapped.RowPitch);
    }

    ID3D11DeviceContext_Unmap(pEnc->pContext, (ID3D11Resource*)pEnc->pStaging, 0);
    pEnc->bHaveFrame = XTRUE;
    pEnc->nFrameCapturedUs = nCapturedUs;
    return XSTDOK;
}

static void DirectGate_Desktop_WinEnc_ReleaseGdi(directgate_winenc_t *pEnc)
{
    if (pEnc->hMemDC != NULL)
    {
        if (pEnc->hOldBitmap != NULL)
        {
            SelectObject(pEnc->hMemDC, pEnc->hOldBitmap);
            pEnc->hOldBitmap = NULL;
        }

        DeleteDC(pEnc->hMemDC);
        pEnc->hMemDC = NULL;
    }

    if (pEnc->hDib != NULL)
    {
        DeleteObject(pEnc->hDib);
        pEnc->hDib = NULL;
        pEnc->pDibBits = NULL;
    }

    if (pEnc->hScreenDC != NULL)
    {
        ReleaseDC(NULL, pEnc->hScreenDC);
        pEnc->hScreenDC = NULL;
    }
}

static int DirectGate_Desktop_WinEnc_InitGdi(directgate_winenc_t *pEnc)
{
    pEnc->hScreenDC = GetDC(NULL);
    if (pEnc->hScreenDC == NULL) return XSTDERR;

    pEnc->hMemDC = CreateCompatibleDC(pEnc->hScreenDC);
    if (pEnc->hMemDC == NULL)
    {
        DirectGate_Desktop_WinEnc_ReleaseGdi(pEnc);
        return XSTDERR;
    }

    BITMAPINFO info;
    memset(&info, 0, sizeof(info));
    info.bmiHeader.biSize = sizeof(info.bmiHeader);
    info.bmiHeader.biWidth = (LONG)pEnc->nCaptureWidth;
    info.bmiHeader.biHeight = -(LONG)pEnc->nCaptureHeight; /* top-down rows */
    info.bmiHeader.biPlanes = 1;
    info.bmiHeader.biBitCount = 32;
    info.bmiHeader.biCompression = BI_RGB;

    void *pBits = NULL;
    pEnc->hDib = CreateDIBSection(pEnc->hScreenDC, &info, DIB_RGB_COLORS, &pBits, NULL, 0);
    if (pEnc->hDib == NULL || pBits == NULL)
    {
        DirectGate_Desktop_WinEnc_ReleaseGdi(pEnc);
        return XSTDERR;
    }

    pEnc->pDibBits = (uint8_t*)pBits;
    pEnc->hOldBitmap = SelectObject(pEnc->hMemDC, pEnc->hDib);

    if (pEnc->pPrevBGRA == NULL)
    {
        pEnc->pPrevBGRA = (uint8_t*)malloc((size_t)pEnc->nEncodeWidth * pEnc->nEncodeHeight * 4U);
        if (pEnc->pPrevBGRA == NULL)
        {
            DirectGate_Desktop_WinEnc_ReleaseGdi(pEnc);
            return XSTDERR;
        }
    }

    pEnc->bHavePrev = XFALSE;
    return XSTDOK;
}

/* BitBlt capture with the same unchanged-frame skip the Linux pipeline
 * uses (GDI has no "did anything change" signal like duplication). */
static int DirectGate_Desktop_WinEnc_CaptureGdi(directgate_winenc_t *pEnc, xbool_t bForceKeyframe)
{
    if (!BitBlt(pEnc->hMemDC, 0, 0, (int)pEnc->nCaptureWidth, (int)pEnc->nCaptureHeight,
        pEnc->hScreenDC, pEnc->nCaptureX, pEnc->nCaptureY, SRCCOPY)) return XSTDERR;

    GdiFlush();
    DirectGate_YUV_ScaleBGRA(pEnc->pFrameBGRA, pEnc->nEncodeWidth, pEnc->nEncodeHeight,
        pEnc->pDibBits, pEnc->nCaptureWidth, pEnc->nCaptureHeight,
        (size_t)pEnc->nCaptureWidth * 4U);

    pEnc->bHaveFrame = XTRUE;
    pEnc->nFrameCapturedUs = DirectGate_Desktop_WinEnc_MonotonicUs(pEnc);

    size_t nFrameBytes = (size_t)pEnc->nEncodeWidth * pEnc->nEncodeHeight * 4U;
    if (!bForceKeyframe && pEnc->bHavePrev &&
        memcmp(pEnc->pFrameBGRA, pEnc->pPrevBGRA, nFrameBytes) == 0)
        return XSTDNON;

    return XSTDOK;
}

/*
 * Secure-desktop hand-over.
 *
 * A UAC prompt, the lock screen and the security screen all live on
 * winsta0\Winlogon, which this process may neither duplicate nor attach to.
 * The SYSTEM helper can, so while one of them is up the frames come from it
 * instead. Everything downstream is untouched: the helper delivers BGRA at
 * exactly this pipeline's encode size, so it feeds the same NV12 conversion,
 * the same Media Foundation encoder and the same mailbox. One encoder, one
 * stream, no discontinuity for the viewer beyond the keyframe forced on each
 * transition - which is warranted anyway, because the whole screen changed.
 */
static xbool_t DirectGate_Desktop_WinEnc_EnterBridge(directgate_winenc_t *pEnc)
{
    if (pEnc->bBridged) return XTRUE;
    if (!pEnc->bElevAttached) return XFALSE;

    if (DirectGate_Elevated_StartCapture(pEnc->nCaptureX, pEnc->nCaptureY,
        pEnc->nCaptureWidth, pEnc->nCaptureHeight,
        pEnc->nEncodeWidth, pEnc->nEncodeHeight, pEnc->nFps) != XSTDOK) return XFALSE;

    /* Drop our own duplication rather than let it fail once per frame; the
     * GDI objects are kept because they cost nothing to hold. */
    DirectGate_Desktop_WinEnc_ReleaseDuplication(pEnc);
    InterlockedExchange(&pEnc->bForceKeyframe, 1);

    pEnc->bBridged = XTRUE;
    return XTRUE;
}

static void DirectGate_Desktop_WinEnc_LeaveBridge(directgate_winenc_t *pEnc)
{
    if (!pEnc->bBridged) return;

    /* Nothing to go back to. A pipeline that started with no capture of its
     * own would trade a working picture for a stream of capture failures, and
     * the helper serves an ordinary desktop just as well as a secure one - so
     * it simply keeps serving. */
    if (pEnc->bNoLocalCapture) return;

    DirectGate_Elevated_StopCapture();
    pEnc->bBridged = XFALSE;
    pEnc->bHavePrev = XFALSE;
    InterlockedExchange(&pEnc->bForceKeyframe, 1);

    DirectGate_Desktop_WinEnc_AttachInputDesktop();
    if (!pEnc->bUseGdi && DirectGate_Desktop_WinEnc_Duplicate(pEnc) == XSTDOK)
        pEnc->nDxgiReinitFails = 0;
}

static int DirectGate_Desktop_WinEnc_CaptureBridged(directgate_winenc_t *pEnc)
{
    uint64_t nCapturedUs = 0;
    int nStatus = DirectGate_Elevated_ReadFrame(pEnc->pFrameBGRA,
        pEnc->nEncodeWidth, pEnc->nEncodeHeight,
        DIRECTGATE_ELEV_FRAME_WAIT_MS, &nCapturedUs);

    if (nStatus != XSTDOK) return nStatus;

    /* The helper stamps frames off the same QPC, so the timestamp carries
     * straight into the pipeline's own timeline. Guard the subtraction
     * anyway - a bogus stamp must not wrap the PTS. */
    uint64_t nNowUs = DirectGate_Desktop_WinEnc_MonotonicUs(pEnc);
    if (nCapturedUs < pEnc->nStartUs || nCapturedUs > nNowUs) nCapturedUs = nNowUs;

    pEnc->bHaveFrame = XTRUE;
    pEnc->nFrameCapturedUs = nCapturedUs;
    return XSTDOK;
}

static void DirectGate_Desktop_WinEnc_WakeMainLoop(directgate_winenc_t *pEnc)
{
    /* Stopped means the main loop may already have given up on this thread and freed the session */
    if (!InterlockedCompareExchange(&pEnc->bRunning, 0, 0)) return;

    XSOCKET nWriteFd = pEnc->pDesktop->nTimerWriteFd;
    if (nWriteFd == XSOCK_INVALID) return;

    const char cWake = 'f';
    send(nWriteFd, &cWake, sizeof(cWake), 0);
}

/* Publish: swap the encoded scratch into the mailbox slot (no copy) and
 * wake the main loop through the timer socket pair. */
static void DirectGate_Desktop_WinEnc_Publish(directgate_winenc_t *pEnc,
                                              xbool_t bKeyframe, uint64_t nPtsUs)
{
    AcquireSRWLockExclusive(&pEnc->mailboxLock);
    xbyte_buffer_t swap = pEnc->mailbox;
    pEnc->mailbox = pEnc->encoded;
    pEnc->encoded = swap;
    pEnc->nMailboxWidth = pEnc->nEncodeWidth;
    pEnc->nMailboxHeight = pEnc->nEncodeHeight;
    pEnc->bMailboxKeyframe = bKeyframe;
    pEnc->nMailboxPtsUs = nPtsUs;
    pEnc->nMailboxCapturedUs = DirectGate_Desktop_WinEnc_MonotonicUs(pEnc);
    pEnc->bMailboxHasFrame = XTRUE;
    ReleaseSRWLockExclusive(&pEnc->mailboxLock);

    pEnc->bPublished = XTRUE;
    DirectGate_Desktop_WinEnc_WakeMainLoop(pEnc);
}

/* Retires the encoder that just stopped producing and builds the next
 * candidate: the other vendor's hardware MFT if the machine has one, then the
 * Microsoft software encoder. A GPU encoder can be a liar from the start (it
 * configures, claims to be ready, then never asks for a frame) or die
 * mid-session on a driver reset, and neither is a reason to give up H.264 -
 * the raw-RGBA path is orders of magnitude worse on both latency and
 * bandwidth, and until now it was the only thing this fell back to. */
static int DirectGate_Desktop_WinEnc_SwapEncoder(directgate_winenc_t *pEnc)
{
    char sError[DIRECTGATE_DESKTOP_REASON_LEN] = { 0 };
    char sFailed[DIRECTGATE_DESKTOP_REASON_LEN] = { 0 };

    /* Describe() points into the encoder, which is about to be freed. */
    xstrncpy(sFailed, sizeof(sFailed), DirectGate_MFEnc_Describe(pEnc->pEncoder));
    xlogw("Retiring unusable H.264 encoder, trying the next candidate: encoder(%s)", sFailed);

    DirectGate_MFEnc_Reject(&pEnc->encoderRejects, pEnc->pEncoder);
    DirectGate_MFEnc_Destroy(pEnc->pEncoder);
    pEnc->pEncoder = NULL;

    pEnc->pEncoder = DirectGate_MFEnc_Create(pEnc->nEncodeWidth, pEnc->nEncodeHeight,
        &pEnc->quality, &pEnc->encoderRejects, pEnc->pDevice, sError, sizeof(sError));

    if (pEnc->pEncoder == NULL)
    {
        xloge("No usable H.264 encoder left: reason(%s)", sError[0] ? sError : "unspecified");
        return XSTDERR;
    }

    /* New encoder, new H.264 stream: the decoder needs an IDR before any of
     * it means anything. */
    InterlockedExchange(&pEnc->bForceKeyframe, 1);
    xlogn("Switched H.264 encoder: from(%s), to(%s)", sFailed,
        DirectGate_MFEnc_Describe(pEnc->pEncoder));

    return XSTDOK;
}

static int DirectGate_Desktop_WinEnc_EncodeFrame(directgate_winenc_t *pEnc, xbool_t bForceKeyframe)
{
    DirectGate_YUV_BGRAToNV12(pEnc->pNV12,
        pEnc->pNV12 + (size_t)pEnc->nEncodeWidth * pEnc->nEncodeHeight,
        pEnc->pFrameBGRA, pEnc->nEncodeWidth, pEnc->nEncodeHeight);

    uint64_t nCapturedUs = pEnc->nFrameCapturedUs ? pEnc->nFrameCapturedUs :
        DirectGate_Desktop_WinEnc_MonotonicUs(pEnc);

    uint64_t nPtsUs = nCapturedUs - pEnc->nStartUs;
    xbool_t bKeyframe = XFALSE;

    int nStatus = DirectGate_MFEnc_Encode(pEnc->pEncoder, pEnc->pNV12,
        nPtsUs, bForceKeyframe, &pEnc->encoded, &bKeyframe, &nPtsUs);

    if (nStatus == XSTDERR)
    {
        /* Swap first, fail the pipeline only once nothing is left to try.
         * The dropped frame costs one capture interval; the old behaviour
         * cost the whole session. */
        if (DirectGate_MFEnc_IsWedged(pEnc->pEncoder) &&
            DirectGate_Desktop_WinEnc_SwapEncoder(pEnc) == XSTDOK)
            return XSTDNON;

        DirectGate_Desktop_WinEnc_SetError(pEnc, "Media Foundation frame encoding failed.");
        return XSTDERR;
    }

    if (nStatus == XSTDNON) return XSTDNON; /* encoder buffered it; drained later */

    DirectGate_Desktop_WinEnc_Publish(pEnc, bKeyframe, nPtsUs);
    return XSTDOK;
}

/* Collects an access unit the encoder is still holding and publishes it.
 * Media Foundation hands output back only when asked, so without this the
 * frame that ends a burst of activity - the one showing where the pointer
 * came to rest, or what a click opened - stays inside the encoder until the
 * screen changes again, which on an otherwise idle desktop can be a minute
 * later. Cheap enough to run on every capture that produced nothing. */
static int DirectGate_Desktop_WinEnc_DrainEncoder(directgate_winenc_t *pEnc)
{
    xbool_t bKeyframe = XFALSE;
    uint64_t nPtsUs = DirectGate_Desktop_WinEnc_MonotonicUs(pEnc) - pEnc->nStartUs;

    int nStatus = DirectGate_MFEnc_Drain(pEnc->pEncoder, &pEnc->encoded, &bKeyframe, &nPtsUs);
    if (nStatus != XSTDOK) return nStatus;

    DirectGate_Desktop_WinEnc_Publish(pEnc, bKeyframe, nPtsUs);
    return XSTDOK;
}

/* Uses the wait for the next capture to collect a frame the encoder still holds. Encode
   gives up on a slow frame - the first one on a GPU that was asleep, usually - and from
   then on every call gets the frame before its own. A quiet screen lets DrainEncoder
   catch up, but a game never goes quiet, and its stream would stay one frame late for
   as long as it runs. Nothing is delayed for this: the thread was going to sleep until
   @p nDueUs anyway. True when a frame was published, which leaves the mailbox occupied. */
static xbool_t DirectGate_Desktop_WinEnc_CatchUp(directgate_winenc_t *pEnc, uint64_t nDueUs)
{
    while (DirectGate_MFEnc_IsBehind(pEnc->pEncoder))
    {
        int nStatus = DirectGate_Desktop_WinEnc_DrainEncoder(pEnc);
        if (nStatus == XSTDOK) return XTRUE;
        if (nStatus == XSTDERR) return XFALSE; /* The next Encode meets the same error and handles it */

        uint64_t nNowUs = DirectGate_Desktop_WinEnc_MonotonicUs(pEnc);
        if (nNowUs >= nDueUs) return XFALSE;

        uint64_t nLeftUs = nDueUs - nNowUs;
        DirectGate_Desktop_WinEnc_SleepUs(pEnc, XSTD_MIN(nLeftUs, DIRECTGATE_WINENC_CATCHUP_POLL_US));
    }

    return XFALSE;
}

static int DirectGate_Desktop_WinEnc_InitPipeline(directgate_winenc_t *pEnc)
{
    LARGE_INTEGER frequency;
    if (!QueryPerformanceFrequency(&frequency) || frequency.QuadPart <= 0)
    {
        DirectGate_Desktop_WinEnc_SetError(pEnc, "QueryPerformanceFrequency failed.");
        return XSTDERR;
    }

    pEnc->nQpcFrequency = (uint64_t)frequency.QuadPart;
    pEnc->nStartUs = DirectGate_Desktop_WinEnc_MonotonicUs(pEnc);

    /* CREATE_WAITABLE_TIMER_HIGH_RESOLUTION (Win10 1803+) gives sub-ms
     * pacing; older systems silently fall back to the regular timer. */
    pEnc->hWaitTimer = CreateWaitableTimerExW(NULL, NULL, CREATE_WAITABLE_TIMER_HIGH_RESOLUTION, TIMER_ALL_ACCESS);
    if (pEnc->hWaitTimer == NULL) pEnc->hWaitTimer = CreateWaitableTimerExW(NULL, NULL, 0, TIMER_ALL_ACCESS);

    pEnc->bUseGdi = (DirectGate_Desktop_WinEnc_InitDxgi(pEnc) != XSTDOK) ? XTRUE : XFALSE;

    char sError[DIRECTGATE_DESKTOP_REASON_LEN] = { 0 };
    memset(&pEnc->encoderRejects, 0, sizeof(pEnc->encoderRejects));

    pEnc->pEncoder = DirectGate_MFEnc_Create(pEnc->nEncodeWidth, pEnc->nEncodeHeight,
        &pEnc->quality, &pEnc->encoderRejects, pEnc->pDevice, sError, sizeof(sError));
    if (pEnc->pEncoder == NULL)
    {
        DirectGate_Desktop_WinEnc_SetError(pEnc, sError[0] ? sError : "Media Foundation H.264 encoder initialization failed.");
        return XSTDERR;
    }

    pEnc->pFrameBGRA = (uint8_t*)malloc((size_t)pEnc->nEncodeWidth * pEnc->nEncodeHeight * 4U);
    pEnc->pNV12 = (uint8_t*)malloc((size_t)pEnc->nEncodeWidth * pEnc->nEncodeHeight * 3U / 2U);
    if (pEnc->pFrameBGRA == NULL || pEnc->pNV12 == NULL)
    {
        DirectGate_Desktop_WinEnc_SetError(pEnc, "Failed to allocate desktop frame buffers.");
        return XSTDERR;
    }

    /* GDI is both the fallback capture and the source of the guaranteed
     * first frame: duplication only delivers frames on screen updates, and
     * an idle desktop would otherwise leave the viewer black until
     * something repaints. */
    xbool_t bLocalCapture = XTRUE;

    if (DirectGate_Desktop_WinEnc_InitGdi(pEnc) != XSTDOK ||
        DirectGate_Desktop_WinEnc_CaptureGdi(pEnc, XTRUE) == XSTDERR)
        bLocalCapture = XFALSE;

    /*
        Neither duplication nor GDI is a requirement when the helper is here.

        On the secure desktop - a logon screen, the lock screen, a UAC prompt
        that was already up before this pipeline started - this process can
        capture nothing at all: duplication will not initialise and GDI reads
        an empty desktop it does not own. That is not a broken pipeline, it is
        precisely the situation the SYSTEM helper exists for, and it is already
        attached by the time this runs.

        Treating it as fatal is what made a device on the logon screen useless:
        the pipeline refused to start, the caller fell back to raw RGBA, the
        fallback released the helper - and the raw path has no bridge to it, so
        the operator got a display list, no picture, and no error. Only the
        already-running case worked, because there the bridge is entered on a
        *lost* duplication rather than on one that never existed.
    */
    if (!bLocalCapture)
    {
        if (!pEnc->bElevAttached)
        {
            DirectGate_Desktop_WinEnc_SetError(pEnc, "GDI screen capture probe failed.");
            return XSTDERR;
        }

        /* Entered here rather than left to the capture loop's probe, so the
           pipeline starts with a frame source instead of a window in which it
           has none and would report failures for a screen it cannot read. */
        if (!DirectGate_Desktop_WinEnc_EnterBridge(pEnc))
        {
            DirectGate_Desktop_WinEnc_SetError(pEnc,
                "Screen capture is unavailable and the elevated desktop helper could not take over.");

            return XSTDERR;
        }

        pEnc->bNoLocalCapture = XTRUE;

        xlogn("Local screen capture is unavailable, starting on the elevated helper: sid(%u), encode(%ux%u)",
              pEnc->nSessionId, pEnc->nEncodeWidth, pEnc->nEncodeHeight);
    }

    return XSTDOK;
}

static void DirectGate_Desktop_WinEnc_ApplyPendingControls(directgate_winenc_t *pEnc)
{
    LONG nBitrateKbps = InterlockedExchange(&pEnc->nPendingBitrateKbps, 0);
    if (nBitrateKbps > 0) DirectGate_MFEnc_SetBitrate(pEnc->pEncoder, (uint32_t)nBitrateKbps);

    if (InterlockedExchange(&pEnc->bApplyQuality, 0))
    {
        AcquireSRWLockExclusive(&pEnc->mailboxLock);
        pEnc->quality = pEnc->pendingQuality;
        ReleaseSRWLockExclusive(&pEnc->mailboxLock);

        DirectGate_MFEnc_ApplyQuality(pEnc->pEncoder, &pEnc->quality);
        InterlockedExchange(&pEnc->bForceKeyframe, 1);
    }
}

static DWORD WINAPI DirectGate_Desktop_WinEnc_Thread(LPVOID pArg)
{
    directgate_winenc_t *pEnc = (directgate_winenc_t*)pArg;
    HRESULT hrCom = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    HANDLE hThread = GetCurrentThread();

#if defined(THREAD_POWER_THROTTLING_CURRENT_VERSION) && defined(THREAD_POWER_THROTTLING_EXECUTION_SPEED)
    THREAD_POWER_THROTTLING_STATE PowerThrottling;
    ZeroMemory(&PowerThrottling, sizeof(PowerThrottling));

    PowerThrottling.Version = THREAD_POWER_THROTTLING_CURRENT_VERSION;
    PowerThrottling.ControlMask = THREAD_POWER_THROTTLING_EXECUTION_SPEED;
    PowerThrottling.StateMask = 0;

    if (!SetThreadInformation(hThread, ThreadPowerThrottling, &PowerThrottling, sizeof(PowerThrottling)))
    {
        xlogw("Failed to configure desktop capture thread as HighQoS: err(%lu)",
            (unsigned long)GetLastError());
    }
#endif

    /* Prevent Windows from applying execution-speed power throttling
     * to the latency-sensitive desktop capture thread. */
    DWORD nPriorityClass = GetPriorityClass(GetCurrentProcess());
    int nThreadPriority = THREAD_PRIORITY_ABOVE_NORMAL;

    if (nPriorityClass == NORMAL_PRIORITY_CLASS)
    {
        /* HIGHEST is base priority 10 in NORMAL_PRIORITY_CLASS, but can become
         * excessively aggressive if the process priority class is raised. */
        nThreadPriority = THREAD_PRIORITY_HIGHEST;
    }

    if (!SetThreadPriority(hThread, nThreadPriority))
    {
        xlogw("Failed to configure desktop capture thread priority: class(%lu), priority(%d), err(%lu)",
            (unsigned long)nPriorityClass, nThreadPriority, (unsigned long)GetLastError());
    }

    pEnc->bInitOk = (DirectGate_Desktop_WinEnc_InitPipeline(pEnc) == XSTDOK) ? XTRUE : XFALSE;
    SetEvent(pEnc->hInitDone);

    uint64_t nIntervalUs = 1000000ULL / (pEnc->nFps ? pEnc->nFps : 30U);
    uint64_t nNextDueUs = DirectGate_Desktop_WinEnc_MonotonicUs(pEnc);

    while (pEnc->bInitOk && InterlockedCompareExchange(&pEnc->bRunning, 0, 0))
    {
        DirectGate_Desktop_WinEnc_ApplyPendingControls(pEnc);

        /* Those are encoder calls too, and the backpressure check below reads the session */
        if (!InterlockedCompareExchange(&pEnc->bRunning, 0, 0)) break;

        /* Mailbox still occupied or transport backed up: skip the capture
         * entirely. Nothing entered the encoder, so its reference chain is
         * untouched and no keyframe is needed on resume (same reasoning as
         * the macOS SCK callback). Duplication keeps accumulating damage,
         * so the next acquired frame is the current screen, not a stale
         * queue. */
        xbool_t bBusy = XFALSE;
        AcquireSRWLockExclusive(&pEnc->mailboxLock);
        bBusy = pEnc->bMailboxHasFrame;
        ReleaseSRWLockExclusive(&pEnc->mailboxLock);

        if (bBusy || DirectGate_Desktop_ShouldSkipForBackpressure(pEnc->pSession))
        {
            /* Wait for the drain rather than a fixed sleep: at 60 fps a 2 ms
             * poll interval is 12% of the frame budget added to every frame
             * the main loop has not picked up yet. The timeout still bounds
             * the backpressure case, which nothing signals. */
            if (pEnc->hMailboxFree != NULL) WaitForSingleObject(pEnc->hMailboxFree, 2U);
            else DirectGate_Desktop_WinEnc_SleepUs(pEnc, 2000ULL);
            continue;
        }

        /* The helper paces the bridged path, so there is no wait to use there. */
        if (!pEnc->bBridged && DirectGate_Desktop_WinEnc_CatchUp(pEnc, nNextDueUs)) continue;

        xbool_t bForceKeyframe = InterlockedExchange(&pEnc->bForceKeyframe, 0) ? XTRUE : XFALSE;
        uint64_t nNowUs = DirectGate_Desktop_WinEnc_MonotonicUs(pEnc);
        int nCapture;

        /* While bridged, every pass, so the bridge is dropped the instant the
         * prompt is dismissed. Otherwise only once the screen has gone quiet
         * (or on the GDI path); a DXGI capture that is still delivering frames
         * cannot be looking at a secure desktop, so it probes nothing at all. */
        xbool_t bProbeDesktop = pEnc->bBridged;

        if (!bProbeDesktop && pEnc->bElevAttached &&
            nNowUs - pEnc->nDesktopProbeUs >= DIRECTGATE_WINENC_DESKTOP_PROBE_US &&
            (pEnc->bUseGdi || nNowUs - pEnc->nLastFrameUs >= DIRECTGATE_WINENC_DESKTOP_PROBE_US))
            bProbeDesktop = XTRUE;

        if (bProbeDesktop)
        {
            pEnc->nDesktopProbeUs = nNowUs;

            if (DirectGate_Elevated_SecureDesktopActive()) DirectGate_Desktop_WinEnc_EnterBridge(pEnc);
            else DirectGate_Desktop_WinEnc_LeaveBridge(pEnc);
        }

        if (pEnc->bBridged)
        {
            /* The helper paces itself and only publishes real changes, so this
             * blocks on its hand-off event rather than on the frame timer. */
            nCapture = DirectGate_Desktop_WinEnc_CaptureBridged(pEnc);

            if (nCapture == XSTDERR)
            {
                if (bForceKeyframe) InterlockedExchange(&pEnc->bForceKeyframe, 1);

                /* Helper gone: back to our own capture and let the normal
                 * recovery paths deal with whatever they find. */
                if (!pEnc->bNoLocalCapture)
                {
                    xlogw("Elevated helper stopped delivering frames, resuming local capture: sid(%u)", pEnc->nSessionId);
                    DirectGate_Desktop_WinEnc_LeaveBridge(pEnc);
                    continue;
                }

                /* A pipeline that started on the helper has none to go back
                 * to. A dead helper answers at once, so without the wait this
                 * loop would take a whole core and fill the log. The failures
                 * add up instead, and end the pipeline like any other lost
                 * capture. */
                if (InterlockedIncrement(&pEnc->nFailures) == 1)
                {
                    xlogw("Elevated helper stopped delivering frames, and there is no other capture: sid(%u)", pEnc->nSessionId);
                    DirectGate_Desktop_WinEnc_SetError(pEnc, "The helper that shows the sign-in screen stopped.");
                }

                DirectGate_Desktop_WinEnc_SleepUs(pEnc, nIntervalUs);
                continue;
            }
        }
        else if (!pEnc->bUseGdi)
        {
            /* AcquireNextFrame wakes on every host present. Merely passing a
             * deadline as its timeout does NOT cap FPS: a 144/240 Hz game
             * returns early every time and can overwhelm a 60 Hz encoder.
             * Wait to the pacing boundary first, then acquire the newest
             * accumulated desktop image. A one-frame timeout preserves the
             * event-driven low-latency path when no image is pending yet. */
            if (nNextDueUs > nNowUs) DirectGate_Desktop_WinEnc_SleepUs(pEnc, nNextDueUs - nNowUs);
            nNowUs = DirectGate_Desktop_WinEnc_MonotonicUs(pEnc);
            uint32_t nTimeoutMs = (uint32_t)(nIntervalUs / 1000ULL);
            nCapture = DirectGate_Desktop_WinEnc_CaptureDxgi(pEnc, nTimeoutMs ? nTimeoutMs : 1U);

            if (nCapture == XSTDERR)
            {
                /* Lost duplication (desktop switch, mode change, another
                 * duplication client). Re-duplicate against the current
                 * input desktop; after too many failed attempts fall back
                 * to GDI so the operator keeps a picture. */
                InterlockedIncrement(&pEnc->nFailures);
                if (bForceKeyframe) InterlockedExchange(&pEnc->bForceKeyframe, 1);

                DirectGate_Desktop_WinEnc_AttachInputDesktop();
                if (DirectGate_Desktop_WinEnc_Duplicate(pEnc) == XSTDOK)
                {
                    pEnc->nDxgiReinitFails = 0;
                    DirectGate_Desktop_WinEnc_SleepUs(pEnc, nIntervalUs);
                    continue;
                }

                if (++pEnc->nDxgiReinitFails >= (pEnc->nFps ? pEnc->nFps : 30U) * DIRECTGATE_WINENC_REINIT_SECONDS)
                {
                    xlogw("Desktop Duplication lost for good, switching to GDI capture: sid(%u)", pEnc->nSessionId);
                    DirectGate_Desktop_WinEnc_ReleaseDxgi(pEnc);
                    pEnc->bUseGdi = XTRUE;
                }

                /* A desktop switch is the usual reason duplication dies, so
                 * ask straight away rather than waiting out the probe
                 * interval - the operator is looking at a prompt right now. */
                pEnc->nDesktopProbeUs = DirectGate_Desktop_WinEnc_MonotonicUs(pEnc);

                if (pEnc->bElevAttached && DirectGate_Elevated_SecureDesktopActive() && DirectGate_Desktop_WinEnc_EnterBridge(pEnc))
                {
                    if (bForceKeyframe) InterlockedExchange(&pEnc->bForceKeyframe, 1);
                    continue;
                }

                /* Otherwise keep a picture flowing instead of going silent for
                 * DIRECTGATE_WINENC_REINIT_SECONDS: GDI still has the last
                 * composed desktop, which beats a stalled viewer. */
                nCapture = DirectGate_Desktop_WinEnc_CaptureGdi(pEnc, bForceKeyframe);
                if (nCapture == XSTDERR)
                {
                    DirectGate_Desktop_WinEnc_SleepUs(pEnc, nIntervalUs);
                    continue;
                }
            }
        }
        else
        {
            /* GDI has no change notification: sleep to the deadline, then
             * capture and skip unchanged frames via memcmp (Linux model). */
            if (nNextDueUs > nNowUs) DirectGate_Desktop_WinEnc_SleepUs(pEnc, nNextDueUs - nNowUs);
            nCapture = DirectGate_Desktop_WinEnc_CaptureGdi(pEnc, bForceKeyframe);
        }

        nNowUs = DirectGate_Desktop_WinEnc_MonotonicUs(pEnc);
        nNextDueUs = (nNextDueUs + nIntervalUs > nNowUs) ? nNextDueUs + nIntervalUs : nNowUs + nIntervalUs;

        if (nCapture == XSTDERR)
        {
            InterlockedIncrement(&pEnc->nFailures);
            if (bForceKeyframe) InterlockedExchange(&pEnc->bForceKeyframe, 1);
            continue;
        }

        /* Evidence that the desktop is alive and ours, which is what lets the
         * probe above stay switched off while a game is streaming. */
        if (nCapture == XSTDOK) pEnc->nLastFrameUs = nNowUs;

        /* Nothing new on screen. Two things still have to happen: a pending
         * keyframe request (new viewer / PLI recovery) re-encodes the last
         * frame as an IDR, and until the viewer has had its first frame the
         * last captured image keeps being fed so the encoder's start-up
         * buffering completes. A hardware MFT holds the first frames until
         * more input arrives, so on a desktop nobody is touching the very
         * first picture would otherwise wait for whatever repaints next -
         * the taskbar clock, a minute away. Anything the encoder is merely
         * holding is collected without new input. */
        xbool_t bWarmUp = (!pEnc->bPublished && pEnc->bHaveFrame) ? XTRUE : XFALSE;

        if (nCapture == XSTDNON && !bWarmUp && (!bForceKeyframe || !pEnc->bHaveFrame))
        {
            if (bForceKeyframe) InterlockedExchange(&pEnc->bForceKeyframe, 1);
            if (DirectGate_Desktop_WinEnc_DrainEncoder(pEnc) == XSTDERR)
                InterlockedIncrement(&pEnc->nFailures);

            continue;
        }

        /* Every warm-up frame is forced intra so whatever the encoder hands
         * back first is decodable on its own - the viewer is waiting on
         * exactly that frame, and the cost stops with the first publish. */
        int nEncode = DirectGate_Desktop_WinEnc_EncodeFrame(pEnc, (bForceKeyframe || bWarmUp) ? XTRUE : XFALSE);
        if (nEncode == XSTDERR)
        {
            InterlockedIncrement(&pEnc->nFailures);
            if (bForceKeyframe) InterlockedExchange(&pEnc->bForceKeyframe, 1);
            continue;
        }

        InterlockedExchange(&pEnc->nFailures, 0);

        /* Remember what was sent for the GDI unchanged-frame check. */
        if (pEnc->bUseGdi && nEncode == XSTDOK)
        {
            uint8_t *pSwap = pEnc->pPrevBGRA;
            pEnc->pPrevBGRA = pEnc->pFrameBGRA;
            pEnc->pFrameBGRA = pSwap;
            pEnc->bHavePrev = XTRUE;
            pEnc->bHaveFrame = XFALSE;
        }
    }

    /* COM objects are apartment-bound: release everything the thread owns
     * before CoUninitialize. Plain buffers are freed after the join. */
    DirectGate_MFEnc_Destroy(pEnc->pEncoder);
    pEnc->pEncoder = NULL;

    DirectGate_Desktop_WinEnc_ReleaseDxgi(pEnc);
    DirectGate_Desktop_WinEnc_ReleaseGdi(pEnc);

    if (pEnc->hWaitTimer != NULL)
    {
        CloseHandle(pEnc->hWaitTimer);
        pEnc->hWaitTimer = NULL;
    }

    if (SUCCEEDED(hrCom)) CoUninitialize();
    return 0;
}

static void DirectGate_Desktop_WinEnc_Free(directgate_winenc_t *pEnc)
{
    XCHECK_VOID_NL((pEnc != NULL));

    if (pEnc->hThread != NULL)
    {
        InterlockedExchange(&pEnc->bRunning, 0);

        /* A healthy loop iteration is bounded by the frame interval plus
         * the encoder waits (< 1s). If the thread is wedged inside a GPU
         * driver or MFT call, leaking this pipeline is the only safe move:
         * freeing buffers under a live thread would be a use-after-free,
         * TerminateThread would corrupt the COM apartment, and blocking
         * forever would freeze every session on the main loop. */
        if (WaitForSingleObject(pEnc->hThread, 10000) != WAIT_OBJECT_0)
        {
            xloge("Desktop capture thread is not responding, leaking its pipeline: sid(%u)", pEnc->nSessionId);
            CloseHandle(pEnc->hThread);
            return;
        }

        CloseHandle(pEnc->hThread);
        pEnc->hThread = NULL;
    }

    /* After the join, so the capture thread can no longer be
     * inside the bridge when its channels go away. */
    if (pEnc->bBridged)
    {
        DirectGate_Elevated_StopCapture();
        pEnc->bBridged = XFALSE;
    }

    if (pEnc->bElevAttached)
    {
        DirectGate_Elevated_Detach();
        pEnc->bElevAttached = XFALSE;
    }

    if (pEnc->hInitDone != NULL)
    {
        CloseHandle(pEnc->hInitDone);
        pEnc->hInitDone = NULL;
    }

    if (pEnc->hMailboxFree != NULL)
    {
        CloseHandle(pEnc->hMailboxFree);
        pEnc->hMailboxFree = NULL;
    }

    XByteBuffer_Clear(&pEnc->encoded);
    XByteBuffer_Clear(&pEnc->mailbox);
    XByteBuffer_Clear(&pEnc->drain);

    free(pEnc->pFrameBGRA);
    free(pEnc->pPrevBGRA);
    free(pEnc->pNV12);
    free(pEnc);
}

void DirectGate_Desktop_WinEncoder_StopDesktop(directgate_desktop_t *pDesktop)
{
    XCHECK_VOID_NL((pDesktop != NULL));
    directgate_winenc_t *pEnc = DirectGate_Desktop_WinEnc(pDesktop);
    if (pEnc == NULL) return;

    pDesktop->pEncoder = NULL;
    DirectGate_Desktop_WinEnc_Free(pEnc);
}

int DirectGate_Desktop_WinEncoder_Start(directgate_session_t *pSession,
                                        int32_t nX, int32_t nY,
                                        uint32_t nWidth, uint32_t nHeight)
{
    XCHECK((pSession != NULL), XSTDERR);
    directgate_desktop_t *pDesktop = &pSession->desktop;

    /* Attached before the old pipeline is torn down, so the reference count
     * never reaches zero across a preset or monitor rebuild and the helper is
     * not released and respawned for every quality change. Costs ~100 ms the
     * first time, which is why it is not deferred to the moment a UAC prompt
     * is already on screen. Never fatal. */
    xbool_t bElevAttached = (DirectGate_Elevated_Attach() == XSTDOK) ? XTRUE : XFALSE;

    DirectGate_Desktop_WinEncoder_StopDesktop(pDesktop);

    if (nWidth == 0 || nHeight == 0)
    {
        xstrncpy(pDesktop->sReason, sizeof(pDesktop->sReason), "Empty Windows capture rectangle.");
        return XSTDERR;
    }

    directgate_winenc_t *pEnc = (directgate_winenc_t*)calloc(1, sizeof(*pEnc));
    if (pEnc == NULL)
    {
        if (bElevAttached) DirectGate_Elevated_Detach();
        xstrncpy(pDesktop->sReason, sizeof(pDesktop->sReason), "Failed to allocate Windows encoder pipeline.");
        return XSTDERR;
    }

    pEnc->bElevAttached = bElevAttached;
    pEnc->pSession = pSession;
    pEnc->pDesktop = pDesktop;
    pEnc->nSessionId = pSession->nSessionId;
    pEnc->pendingQuality = pDesktop->quality;
    pEnc->quality = pDesktop->quality;
    pEnc->nCaptureX = nX;
    pEnc->nCaptureY = nY;
    pEnc->nCaptureWidth = nWidth;
    pEnc->nCaptureHeight = nHeight;
    pEnc->nFps = pDesktop->quality.nFps ? pDesktop->quality.nFps : 30U;
    DirectGate_Desktop_WinEnc_PickSize(pDesktop, nWidth, nHeight, &pEnc->nEncodeWidth, &pEnc->nEncodeHeight);

    InitializeSRWLock(&pEnc->mailboxLock);
    XByteBuffer_Init(&pEnc->encoded, XSTDNON, XFALSE);
    XByteBuffer_Init(&pEnc->mailbox, XSTDNON, XFALSE);
    XByteBuffer_Init(&pEnc->drain, XSTDNON, XFALSE);

    /* Auto-reset: one drain releases exactly one waiting capture pass. */
    pEnc->hMailboxFree = CreateEventW(NULL, FALSE, FALSE, NULL);

    pEnc->hInitDone = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (pEnc->hInitDone == NULL)
    {
        xstrncpy(pDesktop->sReason, sizeof(pDesktop->sReason), "Failed to create encoder init event.");
        DirectGate_Desktop_WinEnc_Free(pEnc);
        return XSTDERR;
    }

    InterlockedExchange(&pEnc->bRunning, 1);
    InterlockedExchange(&pEnc->bForceKeyframe, 1);

    pEnc->hThread = CreateThread(NULL, 0, DirectGate_Desktop_WinEnc_Thread, pEnc, 0, NULL);
    if (pEnc->hThread == NULL)
    {
        xstrncpy(pDesktop->sReason, sizeof(pDesktop->sReason), "Failed to start desktop capture thread.");
        DirectGate_Desktop_WinEnc_Free(pEnc);
        return XSTDERR;
    }

    if (WaitForSingleObject(pEnc->hInitDone, DIRECTGATE_WINENC_INIT_WAIT_MS) != WAIT_OBJECT_0 || !pEnc->bInitOk)
    {
        xstrncpy(pDesktop->sReason, sizeof(pDesktop->sReason),
            xstrused(pEnc->sLastError) ? pEnc->sLastError :
            "Desktop capture pipeline initialization timed out.");

        DirectGate_Desktop_WinEnc_Free(pEnc);
        return XSTDERR;
    }

    pDesktop->pEncoder = pEnc;

    xlogi("Windows H.264 pipeline started: sid(%u), capture(%d,%d %ux%u), encode(%ux%u), "
        "backend(%s), encoder(%s), preset(%s)",
        pSession->nSessionId, nX, nY, nWidth, nHeight,
        pEnc->nEncodeWidth, pEnc->nEncodeHeight,
        pEnc->bUseGdi ? "gdi" : "dxgi-duplication",
        DirectGate_MFEnc_Describe(pEnc->pEncoder),
        DirectGate_Desktop_PresetName(pDesktop->quality.ePreset));

    return XSTDOK;
}

void DirectGate_Desktop_WinEncoder_ApplyQuality(directgate_session_t *pSession)
{
    XCHECK_VOID_NL((pSession != NULL));
    directgate_desktop_t *pDesktop = &pSession->desktop;
    directgate_winenc_t *pEnc = DirectGate_Desktop_WinEnc(pDesktop);
    XCHECK_VOID_NL((pEnc != NULL));

    uint32_t nWidth = 0U;
    uint32_t nHeight = 0U;
    DirectGate_Desktop_WinEnc_PickSize(pDesktop, pEnc->nCaptureWidth, pEnc->nCaptureHeight, &nWidth, &nHeight);

    /* A resolution change needs a full pipeline rebuild; bitrate and GOP
     * updates are marshalled to the capture thread and applied live. */
    if (nWidth != pEnc->nEncodeWidth || nHeight != pEnc->nEncodeHeight || pEnc->nFps != pDesktop->quality.nFps)
    {
        int32_t nX = pEnc->nCaptureX;
        int32_t nY = pEnc->nCaptureY;
        uint32_t nCaptureWidth = pEnc->nCaptureWidth;
        uint32_t nCaptureHeight = pEnc->nCaptureHeight;

        if (DirectGate_Desktop_WinEncoder_Start(pSession, nX, nY, nCaptureWidth, nCaptureHeight) != XSTDOK)
        {
            xlogw("Failed to rebuild Windows H.264 pipeline for preset change: sid(%u), reason(%s)",
                pSession->nSessionId, DirectGate_Desktop_GetReason(pDesktop));
        }

        return;
    }

    AcquireSRWLockExclusive(&pEnc->mailboxLock);
    pEnc->pendingQuality = pDesktop->quality;
    ReleaseSRWLockExclusive(&pEnc->mailboxLock);

    InterlockedExchange(&pEnc->bApplyQuality, 1);
}

void DirectGate_Desktop_WinEncoder_SetBitrate(directgate_session_t *pSession, uint32_t nBitrateKbps)
{
    XCHECK_VOID_NL((pSession != NULL));
    directgate_winenc_t *pEnc = DirectGate_Desktop_WinEnc(&pSession->desktop);
    XCHECK_VOID_NL((pEnc != NULL && nBitrateKbps > 0));

    /* Deliberately no keyframe request: the encoder keeps its reference
     * chain and converges to the new rate, so a congested link is not hit
     * with an IDR burst on top of the loss that triggered the step. */
    InterlockedExchange(&pEnc->nPendingBitrateKbps, (LONG)nBitrateKbps);
}

void DirectGate_Desktop_WinEncoder_RequestKeyframe(directgate_session_t *pSession)
{
    XCHECK_VOID_NL((pSession != NULL));
    directgate_winenc_t *pEnc = DirectGate_Desktop_WinEnc(&pSession->desktop);
    XCHECK_VOID_NL((pEnc != NULL));
    InterlockedExchange(&pEnc->bForceKeyframe, 1);
}

const char* DirectGate_Desktop_WinEncoder_LastError(const directgate_session_t *pSession)
{
    if (pSession == NULL) return "no session";
    const directgate_winenc_t *pEnc = DirectGate_Desktop_WinEnc(&pSession->desktop);
    if (pEnc != NULL && xstrused(pEnc->sLastError)) return pEnc->sLastError;
    if (xstrused(pSession->desktop.sReason)) return pSession->desktop.sReason;
    return "unknown";
}

xbool_t DirectGate_Desktop_WinEncoder_HasFailed(const directgate_session_t *pSession)
{
    XCHECK_NL((pSession != NULL), XFALSE);
    const directgate_winenc_t *pEnc = DirectGate_Desktop_WinEnc(&pSession->desktop);
    if (pEnc == NULL) return XTRUE;

    LONG nMaxFailures = (LONG)((pEnc->nFps ? pEnc->nFps : 30U) * DIRECTGATE_WINENC_FAILURE_SECONDS);
    return (pEnc->nFailures >= nMaxFailures) ? XTRUE : XFALSE;
}

int DirectGate_Desktop_WinEncoder_DrainMain(directgate_session_t *pSession)
{
    XCHECK((pSession != NULL), XAPI_DISCONNECT);
    directgate_winenc_t *pEnc = DirectGate_Desktop_WinEnc(&pSession->desktop);
    XCHECK_NL((pEnc != NULL), XAPI_CONTINUE);

    uint32_t nWidth = 0, nHeight = 0;
    xbool_t bKeyframe = XFALSE, bHasFrame = XFALSE;
    uint64_t nPtsUs = 0;
    uint64_t nNowUs = DirectGate_Desktop_WinEnc_MonotonicUs(pEnc);
    uint64_t nIntervalUs = 1000000ULL / (pEnc->nFps ? pEnc->nFps : 30U);
    uint64_t nMaxAgeUs = nIntervalUs * 3U;
    uint64_t nDroppedAgeUs = 0U;
    xbool_t bDroppedStale = XFALSE;
    xbool_t bDrained = XFALSE;
    if (nMaxAgeUs < 50000ULL) nMaxAgeUs = 50000ULL;

    AcquireSRWLockExclusive(&pEnc->mailboxLock);
    if (pEnc->bMailboxHasFrame)
    {
        uint64_t nAgeUs = (nNowUs >= pEnc->nMailboxCapturedUs) ? nNowUs - pEnc->nMailboxCapturedUs : 0U;
        if (pEnc->nMailboxCapturedUs && nAgeUs > nMaxAgeUs)
        {
            /* Never put an already-obsolete frame on the wire. Dropping an
             * encoded P-frame breaks the decoder reference chain, therefore
             * the very next fresh capture is explicitly made an IDR. */
            pEnc->mailbox.nUsed = 0;
            InterlockedExchange(&pEnc->bForceKeyframe, 1);
            nDroppedAgeUs = nAgeUs;
            bDroppedStale = XTRUE;
        }
        else
        {
            xbyte_buffer_t swap = pEnc->drain;
            pEnc->drain = pEnc->mailbox;
            pEnc->mailbox = swap;
            pEnc->mailbox.nUsed = 0;
            nWidth = pEnc->nMailboxWidth;
            nHeight = pEnc->nMailboxHeight;
            bKeyframe = pEnc->bMailboxKeyframe;
            nPtsUs = pEnc->nMailboxPtsUs;
            bHasFrame = XTRUE;
        }

        pEnc->bMailboxHasFrame = XFALSE;
        bDrained = XTRUE;
    }

    ReleaseSRWLockExclusive(&pEnc->mailboxLock);

    /* Release the capture thread as soon as the slot is free (it parks on
     * this event while the mailbox is occupied). */
    if (bDrained && pEnc->hMailboxFree != NULL) SetEvent(pEnc->hMailboxFree);

    if (bDroppedStale)
    {
        xlogd("Dropping stale Windows desktop frame: sid(%u), ageUs(%llu), maxUs(%llu)",
            pSession->nSessionId, (unsigned long long)nDroppedAgeUs,
            (unsigned long long)nMaxAgeUs);
    }

    if (!bHasFrame || !pEnc->drain.nUsed) return XAPI_CONTINUE;

    return DirectGate_Desktop_SendEncodedFrame(pSession, pEnc->drain.pData,
        pEnc->drain.nUsed, nWidth, nHeight, bKeyframe, nPtsUs);
}

#endif /* _WIN32 */
