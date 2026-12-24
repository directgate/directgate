/*!
 * @file directgate-agent/src/common/webrtc.c
 * @brief WebRTC peer connection wrapper using libdatachannel.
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

#include "webrtc.h"
#include "common.h"
#include "protocol.h"

#define DIRECTGATE_RTC_QUEUE_MAX_BYTES (32U * 1024U * 1024U)
#define DIRECTGATE_RTC_QUEUE_MAX_EVENTS 4096U
#define DIRECTGATE_RTC_MAX_PENDING_ICE 256U

/* A drained swap's retired channel stays open while its queue goes down, for its end mark to be taken.
   The other side closes it on the mark, so these bound only a side that never does: one whose queue
   stopped going down, past the longest drain the other side waits for (DIRECTGATE_CHANNEL_DRAIN_MAX_MS) */
#define DIRECTGATE_RTC_RETIRING_MS 10000U
#define DIRECTGATE_RTC_RETIRING_MAX_MS 90000U

/* ICE says nothing when it moves to a better pair after it has completed, so the route is read this often */
#define DIRECTGATE_RTC_ROUTE_CHECK_MS 200U

/* How long the answering side keeps its reflexive candidate back for the offering side's, which it seldom waits for
   at all: both sides ask their STUN servers at the same time, and one that has no answer yet may never have one */
#define DIRECTGATE_RTC_HELD_ICE_MS 300U

/* What the offering side may hold of the new channel's messages while the old one drains:
   about one round trip of data at full speed, as much again as the event queue may carry */
#define DIRECTGATE_RTC_HELD_MAX_BYTES (32U * 1024U * 1024U)

#define DIRECTGATE_RTC_DEFAULT_MID  "0"
#define DIRECTGATE_RTC_VIDEO_CLOCK_RATE 90000U
#define DIRECTGATE_RTC_AUDIO_CLOCK_RATE 48000U
#define DIRECTGATE_RTC_H264_PAYLOAD_TYPE 102U
#define DIRECTGATE_RTC_OPUS_PAYLOAD_TYPE 111U

/* One 20 ms Opus frame at 48 kHz; the audio RTP timestamp default
 * step and the clock fallback when a PTS gap cannot be measured. */
#define DIRECTGATE_RTC_OPUS_FRAME_SAMPLES 960U
#define DIRECTGATE_RTC_RTP_HEADER_BYTES 12U
#define DIRECTGATE_RTC_RTP_MAX_PAYLOAD 1188U

/* Retransmission cache in packets: ~1s of video at 12 Mbps with
 * 1200-byte packets. Bounded memory (< ~1.5 MB) per session. */
#define DIRECTGATE_RTC_NACK_CACHE 1024U
#define DIRECTGATE_RTC_H264_FU_A 28U
#define DIRECTGATE_RTC_H264_START 0x80U
#define DIRECTGATE_RTC_H264_END 0x40U

static const char *g_pIceServers[] = {
    "stun:stun.cloudflare.com:3478",
    "stun:stun.l.google.com:19302",
};

static xbool_t g_bRtcInitialized = XFALSE;

static int DirectGate_WebRTC_GetPC(const directgate_webrtc_t *pRTC)
{
    XCHECK_NL((pRTC != NULL), XSTDERR);
    return pRTC->nPeerConnectionID;
}

static int DirectGate_WebRTC_GetDC(const directgate_webrtc_t *pRTC)
{
    XCHECK_NL((pRTC != NULL), XSTDERR);
    return pRTC->nDataChannelID;
}

static int DirectGate_WebRTC_GetVideoTrack(const directgate_webrtc_t *pRTC)
{
    XCHECK_NL((pRTC != NULL), XSTDERR);
    return pRTC->nVideoTrackID;
}

static int DirectGate_WebRTC_GetAudioTrack(const directgate_webrtc_t *pRTC)
{
    XCHECK_NL((pRTC != NULL), XSTDERR);
    return pRTC->nAudioTrackID;
}

static int DirectGate_WebRTC_GetPipe(const directgate_webrtc_t *pRTC)
{
    XCHECK_NL((pRTC != NULL), XSTDERR);
    /* SOCKET values fit in 32 bits (WinAPI interop guarantee) and
       INVALID_SOCKET casts to -1, matching the POSIX convention */
    return (int)pRTC->nPipeFds[0];
}

static xbool_t DirectGate_WebRTC_IsCurrentPeerConnection(const directgate_webrtc_t *pRTC, int nPC)
{
    return (pRTC != NULL && nPC >= 0 &&
        pRTC->nPeerConnectionID == nPC) ?
        XTRUE : XFALSE;
}

static xbool_t DirectGate_WebRTC_IsPendingPeerConnection(const directgate_webrtc_t *pRTC, int nPC)
{
    return (pRTC != NULL && nPC >= 0 &&
        pRTC->nPendingPeerConnectionID == nPC) ? XTRUE : XFALSE;
}

static xbool_t DirectGate_WebRTC_IsKnownPeerConnection(const directgate_webrtc_t *pRTC, int nPC)
{
    return (DirectGate_WebRTC_IsCurrentPeerConnection(pRTC, nPC) ||
        DirectGate_WebRTC_IsPendingPeerConnection(pRTC, nPC)) ? XTRUE : XFALSE;
}

static int DirectGate_WebRTC_GetDataChannelForPeer(const directgate_webrtc_t *pRTC, int nPC)
{
    if (DirectGate_WebRTC_IsPendingPeerConnection(pRTC, nPC))
        return pRTC->nPendingDataChannelID;

    return DirectGate_WebRTC_GetDC(pRTC);
}

static uint32_t DirectGate_WebRTC_RandomU32(uint32_t nFallback)
{
    uint32_t nValue = 0;
    if (RAND_bytes((uint8_t*)&nValue, sizeof(nValue)) != 1 || nValue == 0)
        nValue = nFallback ? nFallback : (uint32_t)time(NULL);

    return nValue;
}

static void DirectGate_WebRTC_CopySdpLine(char *pDst, size_t nDstSize,
                                      const char *pLine, size_t nLineLen)
{
    XCHECK_VOID_NL((pDst != NULL && nDstSize > 0));
    if (pLine == NULL)
    {
        pDst[0] = '\0';
        return;
    }

    if (nLineLen >= nDstSize)
        nLineLen = nDstSize - 1U;

    memcpy(pDst, pLine, nLineLen);
    pDst[nLineLen] = '\0';
}

/* SDP payload types are decimal bytes, not arbitrary integers. Parse within
 * the line so malformed/overflowing input cannot wrap into a supported PT. */
static xbool_t DirectGate_WebRTC_ParsePayload(const char *p, const char *pEnd, uint32_t *pValue)
{
    uint32_t nValue = 0;
    if (p == pEnd || *p < '0' || *p > '9') return XFALSE;

    while (p < pEnd && *p >= '0' && *p <= '9')
    {
        nValue = nValue * 10U + (uint32_t)(*p++ - '0');
        if (nValue > 127U) return XFALSE;
    }

    if (p == pEnd || *p != ' ') return XFALSE;
    *pValue = nValue;

    return XTRUE;
}

static xbool_t DirectGate_WebRTC_ParseRemoteH264(const char *pSdp,
                                                 uint8_t *pPayloadType,
                                                 char *pMid,
                                                 size_t nMidSize,
                                                 char *pProfile,
                                                 size_t nProfileSize)
{
    XCHECK_NL(xstrused(pSdp), XFALSE);
    XCHECK_NL((pPayloadType != NULL), XFALSE);
    XCHECK_NL((pMid != NULL && nMidSize > 0), XFALSE);
    XCHECK_NL((pProfile != NULL && nProfileSize > 0), XFALSE);

    xbool_t bInVideo = XFALSE;
    xbool_t bFound = XFALSE;
    uint32_t nPayload = 0;
    pMid[0] = '\0';
    pProfile[0] = '\0';

    const char *p = pSdp;
    while (*p)
    {
        const char *pLine = p;
        while (*p && *p != '\r' && *p != '\n') p++;

        size_t nLineLen = (size_t)(p - pLine);
        while (*p == '\r' || *p == '\n') p++;

        if (nLineLen >= 2 && !strncmp(pLine, "m=", 2))
        {
            if (bFound) break;
            pMid[0] = '\0';
            pProfile[0] = '\0';
            bInVideo = (nLineLen >= 8 && !strncmp(pLine, "m=video ", 8)) ? XTRUE : XFALSE;
            continue;
        }

        if (!bInVideo) continue;

        if (nLineLen > 6 && !strncmp(pLine, "a=mid:", 6))
        {
            DirectGate_WebRTC_CopySdpLine(pMid, nMidSize, pLine + 6, nLineLen - 6);
            continue;
        }

        if (!bFound && nLineLen > 9 && !strncmp(pLine, "a=rtpmap:", 9))
        {
            const char *pCodec = memchr(pLine, ' ', nLineLen);
            if (pCodec == NULL) continue;

            size_t nCodecLen = nLineLen - (size_t)(pCodec - pLine) - 1U;
            if (nCodecLen == 10 && !strncasecmp(pCodec + 1, "H264/90000", 10))
                bFound = DirectGate_WebRTC_ParsePayload(pLine + 9, pLine + nLineLen, &nPayload);

            continue;
        }

        if (bFound && nLineLen > 7 && !strncmp(pLine, "a=fmtp:", 7))
        {
            uint32_t nFmtpPayload;
            if (!DirectGate_WebRTC_ParsePayload(pLine + 7, pLine + nLineLen, &nFmtpPayload) ||
                nFmtpPayload != nPayload) continue;

            const char *pSpace = memchr(pLine, ' ', nLineLen);
            if (pSpace != NULL)
            {
                size_t nProfileLen = nLineLen - (size_t)(pSpace - pLine) - 1U;
                DirectGate_WebRTC_CopySdpLine(pProfile, nProfileSize, pSpace + 1, nProfileLen);
            }
        }
    }

    if (!bFound) return XFALSE;
    *pPayloadType = (uint8_t)nPayload;

    if (!xstrused(pMid))
        xstrncpy(pMid, nMidSize, DIRECTGATE_RTC_DEFAULT_MID);

    return XTRUE;
}

/* Locates the browser offer's recv-only Opus audio m-line and reports its
 * payload type and mid, so the send-only answer track binds to the right
 * transceiver. Mirrors DirectGate_WebRTC_ParseRemoteH264 for the m=audio
 * section; matches "opus/48000/2" case-insensitively. Exposed for tests. */
xbool_t DirectGate_WebRTC_ParseRemoteOpus(const char *pSdp,
                                          uint8_t *pPayloadType,
                                          char *pMid,
                                          size_t nMidSize)
{
    XCHECK_NL(xstrused(pSdp), XFALSE);
    XCHECK_NL((pPayloadType != NULL), XFALSE);
    XCHECK_NL((pMid != NULL && nMidSize > 0), XFALSE);

    xbool_t bInAudio = XFALSE;
    xbool_t bFound = XFALSE;
    uint32_t nPayload = 0;
    pMid[0] = '\0';

    const char *p = pSdp;
    while (*p)
    {
        const char *pLine = p;
        while (*p && *p != '\r' && *p != '\n') p++;
        size_t nLineLen = (size_t)(p - pLine);
        while (*p == '\r' || *p == '\n') p++;

        if (nLineLen >= 2 && !strncmp(pLine, "m=", 2))
        {
            if (bFound) break;
            pMid[0] = '\0';
            bInAudio = (nLineLen >= 8 && !strncmp(pLine, "m=audio ", 8)) ? XTRUE : XFALSE;
            continue;
        }

        if (!bInAudio) continue;

        if (nLineLen > 6 && !strncmp(pLine, "a=mid:", 6))
        {
            DirectGate_WebRTC_CopySdpLine(pMid, nMidSize, pLine + 6, nLineLen - 6);
            continue;
        }

        if (!bFound && nLineLen > 9 && !strncmp(pLine, "a=rtpmap:", 9))
        {
            const char *pCodec = memchr(pLine, ' ', nLineLen);
            if (pCodec == NULL) continue;

            size_t nCodecLen = nLineLen - (size_t)(pCodec - pLine) - 1U;
            if (nCodecLen == 12 && !strncasecmp(pCodec + 1, "opus/48000/2", 12))
                bFound = DirectGate_WebRTC_ParsePayload(pLine + 9, pLine + nLineLen, &nPayload);
        }
    }

    if (!bFound) return XFALSE;
    *pPayloadType = (uint8_t)nPayload;

    if (!xstrused(pMid))
        xstrncpy(pMid, nMidSize, DIRECTGATE_RTC_DEFAULT_MID);

    return XTRUE;
}

static const uint8_t *DirectGate_WebRTC_FindStartCode(const uint8_t *pData,
                                                      const uint8_t *pEnd,
                                                      size_t *pStartLen)
{
    const uint8_t *p = pData;
    while ((size_t)(pEnd - p) >= 3U)
    {
        if (p[0] == 0 && p[1] == 0 && p[2] == 1)
        {
            if (pStartLen != NULL) *pStartLen = 3U;
            return p;
        }

        if ((size_t)(pEnd - p) >= 4U && p[0] == 0 && p[1] == 0 && p[2] == 0 && p[3] == 1)
        {
            if (pStartLen != NULL) *pStartLen = 4U;
            return p;
        }

        p++;
    }

    return NULL;
}

static void DirectGate_WebRTC_WriteRtpHeader(uint8_t *pPacket,
                                             uint8_t nPayloadType,
                                             uint32_t nSsrc,
                                             uint16_t nSeq,
                                             uint32_t nTimestamp,
                                             xbool_t bMarker)
{
    pPacket[0] = 0x80;
    pPacket[1] = (uint8_t)((bMarker ? 0x80U : 0U) | nPayloadType);
    pPacket[2] = (uint8_t)(nSeq >> 8);
    pPacket[3] = (uint8_t)(nSeq & 0xFFU);
    pPacket[4] = (uint8_t)(nTimestamp >> 24);
    pPacket[5] = (uint8_t)(nTimestamp >> 16);
    pPacket[6] = (uint8_t)(nTimestamp >> 8);
    pPacket[7] = (uint8_t)(nTimestamp & 0xFFU);
    pPacket[8] = (uint8_t)(nSsrc >> 24);
    pPacket[9] = (uint8_t)(nSsrc >> 16);
    pPacket[10] = (uint8_t)(nSsrc >> 8);
    pPacket[11] = (uint8_t)(nSsrc & 0xFFU);
}

static int DirectGate_WebRTC_NotifyPipe(directgate_webrtc_t *pRTC)
{
    XCHECK((pRTC != NULL), XSTDERR);
    char cValue = 1; // Send notification byte

#ifdef _WIN32
    return (int)send(pRTC->nPipeFds[1], &cValue, 1, 0);
#else
    return (int)write(pRTC->nPipeFds[1], &cValue, 1);
#endif
}

static void DirectGate_WebRTC_DrainPipe(directgate_webrtc_t *pRTC)
{
    XCHECK_VOID((pRTC != NULL));
    char buf[64]; /* Drain notification bytes from pipe */

#ifdef _WIN32
    while (recv(pRTC->nPipeFds[0], buf, sizeof(buf), 0) > 0){}
#else
    while (read(pRTC->nPipeFds[0], buf, sizeof(buf)) > 0){}
#endif
}

static directgate_webrtc_event_t* XSell_WebRTC_DetachQueue(directgate_webrtc_t *pRTC)
{
    XCHECK((pRTC != NULL), NULL);
    XSync_Lock(&pRTC->queueLock);
    directgate_webrtc_event_t *pHead = pRTC->pQueueHead;
    pRTC->pQueueHead = NULL;
    pRTC->pQueueTail = NULL;
    pRTC->nQueuedBytes = 0;
    pRTC->nQueuedEvents = 0;
    XSync_Unlock(&pRTC->queueLock);
    return pHead;
}

static void DirectGate_WebRTC_QueueFailed(directgate_webrtc_t *pRTC)
{
    XSync_Lock(&pRTC->queueLock);
    pRTC->bQueueFailed = XTRUE;
    XSync_Unlock(&pRTC->queueLock);
    DirectGate_WebRTC_NotifyPipe(pRTC);
}

static xbool_t DirectGate_WebRTC_EnqueueCallback(directgate_webrtc_t *pRTC, directgate_webrtc_event_type_t eType,
                                                 int nSourceID, const uint8_t *pData, size_t nLen, int nValue,
                                                 void (*dispatch)(const directgate_webrtc_event_t *, void *))
{
    XCHECK((pRTC != NULL), XFALSE);
    if (nLen > DIRECTGATE_RTC_QUEUE_MAX_BYTES)
    {
        DirectGate_WebRTC_QueueFailed(pRTC);
        return XFALSE;
    }

    directgate_webrtc_event_t *pEvt = (directgate_webrtc_event_t*)malloc(sizeof(*pEvt));
    if (pEvt == NULL)
    {
        DirectGate_WebRTC_QueueFailed(pRTC);
        return XFALSE;
    }

    pEvt->nSourceID = nSourceID;
    pEvt->eType = eType;
    pEvt->pNext = NULL;
    pEvt->pData = NULL;
    pEvt->nLength = 0;
    pEvt->nValue = nValue;
    pEvt->dispatch = dispatch;

    if (pData != NULL && nLen > 0)
    {
        pEvt->pData = (uint8_t*)malloc(nLen);
        if (pEvt->pData == NULL)
        {
            xloge("Failed to allocate WebRTC event buffer: pc(%d), dc(%d), pipefd(%d), bytes(%zu), errno(%d)",
                -1, nSourceID,
                DirectGate_WebRTC_GetPipe(pRTC), nLen, errno);

            free(pEvt);
            DirectGate_WebRTC_QueueFailed(pRTC);
            return XFALSE;
        }

        memcpy(pEvt->pData, pData, nLen);
        pEvt->nLength = nLen;
    }

    XSync_Lock(&pRTC->queueLock);

    if (pRTC->bQueueFailed || pRTC->nQueuedEvents >= DIRECTGATE_RTC_QUEUE_MAX_EVENTS ||
        pEvt->nLength > DIRECTGATE_RTC_QUEUE_MAX_BYTES - pRTC->nQueuedBytes)
    {
        pRTC->bQueueFailed = XTRUE;
        XSync_Unlock(&pRTC->queueLock);
        free(pEvt->pData);
        free(pEvt);
        DirectGate_WebRTC_NotifyPipe(pRTC);
        return XFALSE;
    }

    pRTC->nQueuedBytes += pEvt->nLength;
    pRTC->nQueuedEvents++;

    if (pRTC->pQueueTail != NULL)
        pRTC->pQueueTail->pNext = pEvt;
    else pRTC->pQueueHead = pEvt;

    pRTC->pQueueTail = pEvt;
    XSync_Unlock(&pRTC->queueLock);

    DirectGate_WebRTC_NotifyPipe(pRTC);
    return XTRUE;
}

static void DirectGate_WebRTC_Enqueue(directgate_webrtc_t *pRTC, directgate_webrtc_event_type_t eType,
                                      int nSourceID, const uint8_t *pData, size_t nLen)
{
    DirectGate_WebRTC_EnqueueCallback(pRTC, eType, nSourceID, pData, nLen, 0, NULL);
}

/* libdatachannel callbacks only copy their arguments to the queue. All peer,
   track, generation and loss-report state belongs to the main loop. Callback
   detachment waits for running callbacks in libdatachannel before Clear frees
   the queue and notification descriptors. */
#define DG_RTC_CALLBACK_SIMPLE(name) \
    static void DirectGate_WebRTC_On##name(int, void *); \
    static void DirectGate_WebRTC_Dispatch##name(const directgate_webrtc_event_t *e, void *ctx) \
    { DirectGate_WebRTC_On##name(e->nSourceID, ctx); } \
    static void DirectGate_WebRTC_Queue##name(int id, void *ctx) \
    { DirectGate_WebRTC_EnqueueCallback(ctx, DIRECTGATE_WEBRTC_CALLBACK, id, NULL, 0, 0, \
        DirectGate_WebRTC_Dispatch##name); }

#define DG_RTC_CALLBACK_VALUE(name, type) \
    static void DirectGate_WebRTC_On##name(int, type, void *); \
    static void DirectGate_WebRTC_Dispatch##name(const directgate_webrtc_event_t *e, void *ctx) \
    { DirectGate_WebRTC_On##name(e->nSourceID, (type)e->nValue, ctx); } \
    static void DirectGate_WebRTC_Queue##name(int id, type value, void *ctx) \
    { DirectGate_WebRTC_EnqueueCallback(ctx, DIRECTGATE_WEBRTC_CALLBACK, id, NULL, 0, (int)value, \
        DirectGate_WebRTC_Dispatch##name); }

#define DG_RTC_CALLBACK_TEXT(name) \
    static void DirectGate_WebRTC_On##name(int, const char *, void *); \
    static void DirectGate_WebRTC_Dispatch##name(const directgate_webrtc_event_t *e, void *ctx) \
    { DirectGate_WebRTC_On##name(e->nSourceID, (const char *)e->pData, ctx); } \
    static void DirectGate_WebRTC_Queue##name(int id, const char *text, void *ctx) \
    { DirectGate_WebRTC_EnqueueCallback(ctx, DIRECTGATE_WEBRTC_CALLBACK, id, \
        (const uint8_t *)text, text ? strlen(text) + 1 : 0, 0, DirectGate_WebRTC_Dispatch##name); }

#define DG_RTC_CALLBACK_MESSAGE(name) \
    static void DirectGate_WebRTC_On##name(int, const char *, int, void *); \
    static void DirectGate_WebRTC_Dispatch##name(const directgate_webrtc_event_t *e, void *ctx) \
    { DirectGate_WebRTC_On##name(e->nSourceID, (const char *)e->pData, (int)e->nLength, ctx); } \
    static void DirectGate_WebRTC_Queue##name(int id, const char *data, int size, void *ctx) \
    { if (data && size > 0) DirectGate_WebRTC_EnqueueCallback(ctx, DIRECTGATE_WEBRTC_CALLBACK, id, \
        (const uint8_t *)data, (size_t)size, 0, DirectGate_WebRTC_Dispatch##name); }

static void DirectGate_WebRTC_QueueStrings(int id, const char *first, const char *second, void *ctx,
                                          void (*dispatch)(const directgate_webrtc_event_t *, void *))
{
    if (ctx == NULL || first == NULL) return;
    if (second == NULL) second = "";
    size_t a = strlen(first) + 1, b = strlen(second) + 1;

    if (a > DIRECTGATE_RTC_QUEUE_MAX_BYTES || b > DIRECTGATE_RTC_QUEUE_MAX_BYTES - a)
    {
        DirectGate_WebRTC_QueueFailed(ctx);
        return;
    }

    uint8_t *data = malloc(a + b);
    if (data == NULL)
    {
        DirectGate_WebRTC_QueueFailed(ctx);
        return;
    }

    memcpy(data, first, a);
    memcpy(data + a, second, b);

    DirectGate_WebRTC_EnqueueCallback(ctx, DIRECTGATE_WEBRTC_CALLBACK, id, data, a + b, 0, dispatch);
    free(data);
}

#define DG_RTC_CALLBACK_STRINGS(name) \
    static void DirectGate_WebRTC_On##name(int, const char *, const char *, void *); \
    static void DirectGate_WebRTC_Dispatch##name(const directgate_webrtc_event_t *e, void *ctx) \
    { const char *first = (const char *)e->pData; \
      DirectGate_WebRTC_On##name(e->nSourceID, first, first + strlen(first) + 1, ctx); } \
    static void DirectGate_WebRTC_Queue##name(int id, const char *first, const char *second, void *ctx) \
    { DirectGate_WebRTC_QueueStrings(id, first, second, ctx, DirectGate_WebRTC_Dispatch##name); }

DG_RTC_CALLBACK_STRINGS(LocalDescription)
DG_RTC_CALLBACK_STRINGS(LocalCandidate)
DG_RTC_CALLBACK_VALUE(GatheringStateChange, rtcGatheringState)
DG_RTC_CALLBACK_VALUE(StateChange, rtcState)
DG_RTC_CALLBACK_VALUE(IceStateChange, rtcIceState)
DG_RTC_CALLBACK_VALUE(SignalingStateChange, rtcSignalingState)

static void DirectGate_WebRTC_CloseDataChannel(int nDC);
static void DirectGate_WebRTC_OnDataChannel(int nPC, int nDC, void *pCtx);
static void DirectGate_WebRTC_QueueDataChannelMessage(int nDC, const char *pMessage, int nSize, void *pPtr);

DG_RTC_CALLBACK_SIMPLE(DataChannelOpen)
DG_RTC_CALLBACK_SIMPLE(DataChannelClosed)
DG_RTC_CALLBACK_TEXT(DataChannelError)
DG_RTC_CALLBACK_SIMPLE(VideoTrackOpen)
DG_RTC_CALLBACK_SIMPLE(VideoTrackClosed)
DG_RTC_CALLBACK_TEXT(VideoTrackError)
DG_RTC_CALLBACK_MESSAGE(VideoTrackMessage)
DG_RTC_CALLBACK_SIMPLE(AudioTrackOpen)
DG_RTC_CALLBACK_SIMPLE(AudioTrackClosed)

static void DirectGate_WebRTC_DispatchDataChannel(const directgate_webrtc_event_t *pEvt, void *pCtx)
{
    DirectGate_WebRTC_OnDataChannel(pEvt->nSourceID, pEvt->nValue, pCtx);
}

static void DirectGate_WebRTC_QueueDataChannel(int nPC, int nDC, void *pCtx)
{
    /* Called on the libdatachannel thread that delivers the channel's messages,
       before it can deliver one: its callbacks go on here, before the event that
       wakes the loop. Set from the loop, the message callback handed over on the
       loop's thread what had come in by then while this thread handed over what
       kept coming, and the two interleaved: a reliable, ordered channel came out
       of order. The loop still decides whether the channel is kept, and closing
       one it rejects or never gets to takes its callbacks off again. */
    rtcSetOpenCallback(nDC, DirectGate_WebRTC_QueueDataChannelOpen);
    rtcSetClosedCallback(nDC, DirectGate_WebRTC_QueueDataChannelClosed);
    rtcSetErrorCallback(nDC, DirectGate_WebRTC_QueueDataChannelError);
    rtcSetMessageCallback(nDC, DirectGate_WebRTC_QueueDataChannelMessage);

    if (!DirectGate_WebRTC_EnqueueCallback(pCtx, DIRECTGATE_WEBRTC_CALLBACK, nPC, NULL, 0, nDC,
        DirectGate_WebRTC_DispatchDataChannel)) DirectGate_WebRTC_CloseDataChannel(nDC);
}

#undef DG_RTC_CALLBACK_SIMPLE
#undef DG_RTC_CALLBACK_VALUE
#undef DG_RTC_CALLBACK_TEXT
#undef DG_RTC_CALLBACK_MESSAGE
#undef DG_RTC_CALLBACK_STRINGS

static void DirectGate_WebRTC_DetachDataChannel(int nDC)
{
    if (nDC < 0) return;
    rtcSetUserPointer(nDC, NULL);
    rtcSetOpenCallback(nDC, NULL);
    rtcSetClosedCallback(nDC, NULL);
    rtcSetErrorCallback(nDC, NULL);
    rtcSetMessageCallback(nDC, NULL);
}

static void DirectGate_WebRTC_CloseDataChannel(int nDC)
{
    if (nDC < 0) return;
    DirectGate_WebRTC_DetachDataChannel(nDC);
    rtcClose(nDC);
    rtcDelete(nDC);
}

/* Incoming channels are owned by their queued notification until dispatch
 * attaches them to the RTC. libdatachannel's C handle table owns them even
 * after their peer is deleted. */
static void DirectGate_WebRTC_DiscardEvent(directgate_webrtc_event_t *pEvt)
{
    if (pEvt->eType == DIRECTGATE_WEBRTC_CALLBACK &&
        pEvt->dispatch == DirectGate_WebRTC_DispatchDataChannel)
        DirectGate_WebRTC_CloseDataChannel(pEvt->nValue);

    free(pEvt->pData);
    free(pEvt);
}

static void DirectGate_WebRTC_DiscardList(directgate_webrtc_event_t *pHead)
{
    while (pHead != NULL)
    {
        directgate_webrtc_event_t *pNext = pHead->pNext;
        DirectGate_WebRTC_DiscardEvent(pHead);
        pHead = pNext;
    }
}

static void DirectGate_WebRTC_DetachVideoTrack(int nTrack)
{
    if (nTrack < 0) return;
    rtcSetUserPointer(nTrack, NULL);
    rtcSetOpenCallback(nTrack, NULL);
    rtcSetClosedCallback(nTrack, NULL);
    rtcSetErrorCallback(nTrack, NULL);
    rtcSetMessageCallback(nTrack, NULL);
}

static void DirectGate_WebRTC_CloseVideoTrack(int nTrack)
{
    if (nTrack < 0) return;
    DirectGate_WebRTC_DetachVideoTrack(nTrack);
    rtcClose(nTrack);
    rtcDeleteTrack(nTrack);
}

static void DirectGate_WebRTC_DetachPeerConnection(int nPC)
{
    if (nPC < 0) return;
    rtcSetUserPointer(nPC, NULL);
    rtcSetLocalDescriptionCallback(nPC, NULL);
    rtcSetLocalCandidateCallback(nPC, NULL);
    rtcSetStateChangeCallback(nPC, NULL);
    rtcSetDataChannelCallback(nPC, NULL);
    rtcSetIceStateChangeCallback(nPC, NULL);
    rtcSetGatheringStateChangeCallback(nPC, NULL);
    rtcSetSignalingStateChangeCallback(nPC, NULL);
}

static void DirectGate_WebRTC_DrainQueue(directgate_webrtc_t *pRTC)
{
    DirectGate_WebRTC_DiscardList(XSell_WebRTC_DetachQueue(pRTC));

    XSync_Lock(&pRTC->queueLock);
    pRTC->bQueueFailed = XFALSE;
    XSync_Unlock(&pRTC->queueLock);
}

/* Puts a candidate last in a list, which holds each one once */
static XSTATUS DirectGate_WebRTC_AppendIce(directgate_pending_ice_t **pTail, const char *pCandidate,
                                           const char *pUseMid, uint32_t nGeneration)
{
    if (strlen(pCandidate) >= sizeof(((directgate_pending_ice_t*)0)->sCandidate) ||
        strlen(pUseMid) >= sizeof(((directgate_pending_ice_t*)0)->sMid)) return XSTDERR;

    size_t nCount = 0;

    while (*pTail != NULL)
    {
        if (++nCount >= DIRECTGATE_RTC_MAX_PENDING_ICE) return XSTDERR;
        if ((*pTail)->nGeneration == nGeneration && !strcmp((*pTail)->sCandidate, pCandidate) &&
            !strcmp((*pTail)->sMid, pUseMid)) return XSTDOK;

        pTail = &(*pTail)->pNext;
    }

    directgate_pending_ice_t *pIce = (directgate_pending_ice_t*)malloc(sizeof(*pIce));
    XCHECK((pIce != NULL), XSTDERR);

    xstrncpy(pIce->sCandidate, sizeof(pIce->sCandidate), pCandidate);
    xstrncpy(pIce->sMid, sizeof(pIce->sMid), pUseMid);
    pIce->nGeneration = nGeneration;
    pIce->pNext = NULL;
    *pTail = pIce;

    return XSTDOK;
}

static XSTATUS DirectGate_WebRTC_BufferIce(directgate_webrtc_t *pRTC,
                                           const char *pCandidate,
                                           const char *pMid,
                                           uint32_t nGeneration)
{
    XCHECK((pRTC != NULL), XSTDERR);
    XCHECK(xstrused(pCandidate), XSTDERR);

    const char *pUseMid = xstrused(pMid) ? pMid : DIRECTGATE_RTC_DEFAULT_MID;
    XCHECK_NL((DirectGate_WebRTC_AppendIce(&pRTC->pPendingIce, pCandidate, pUseMid, nGeneration) == XSTDOK), XSTDERR);

    xlogd("Buffered remote ICE candidate: dc(%d), generation(%u)",
        DirectGate_WebRTC_GetDC(pRTC), nGeneration);

    return XSTDOK;
}

static int DirectGate_WebRTC_AddCandidate(directgate_webrtc_t *pRTC, int nPC, const char *pCand, const char *pMid);

static void DirectGate_WebRTC_FlushPendingIce(directgate_webrtc_t *pRTC)
{
    XCHECK_VOID((pRTC != NULL));

    directgate_pending_ice_t *pIce = pRTC->pPendingIce;
    directgate_pending_ice_t *pFutureHead = NULL;
    directgate_pending_ice_t *pFutureTail = NULL;
    pRTC->pPendingIce = NULL;

    while (pIce != NULL)
    {
        directgate_pending_ice_t *pNext = pIce->pNext;
        int nTargetPC = -1;

        if (pIce->nGeneration && pRTC->nPendingSignalGeneration &&
            pIce->nGeneration == pRTC->nPendingSignalGeneration)
            nTargetPC = pRTC->nPendingPeerConnectionID;
        else if (!pIce->nGeneration || !pRTC->nSignalGeneration ||
            pIce->nGeneration == pRTC->nSignalGeneration)
            nTargetPC = pRTC->nPeerConnectionID;

        if (nTargetPC >= 0)
        {
            xlogd("Applying buffered ICE candidate: pc(%d), mid(%s), generation(%u)",
                nTargetPC, pIce->sMid, pIce->nGeneration);
            DirectGate_WebRTC_AddCandidate(pRTC, nTargetPC, pIce->sCandidate, pIce->sMid);
        }
        else if (pIce->nGeneration > pRTC->nSignalGeneration &&
                 pIce->nGeneration > pRTC->nPendingSignalGeneration)
        {
            /* A future generation raced ahead of its offer. Keep it for the
             * matching peer instead of applying it to the current route. */
            pIce->pNext = NULL;

            if (pFutureTail != NULL) pFutureTail->pNext = pIce;
            else pFutureHead = pIce;

            pFutureTail = pIce;
            pIce = pNext;
            continue;
        }
        else
        {
            xlogd("Dropping stale buffered ICE candidate: currentGeneration(%u), candidateGeneration(%u)",
                pRTC->nSignalGeneration, pIce->nGeneration);
        }

        free(pIce);
        pIce = pNext;
    }

    pRTC->pPendingIce = pFutureHead;
}

static void DirectGate_WebRTC_ClearPendingIce(directgate_webrtc_t *pRTC)
{
    XCHECK_VOID_NL((pRTC != NULL));

    directgate_pending_ice_t *pLists[] = { pRTC->pPendingIce, pRTC->pHeldIce };
    pRTC->nAwaitReflexivePC = -1;
    pRTC->pPendingIce = NULL;
    pRTC->pHeldIce = NULL;

    for (size_t i = 0; i < XARR_SIZE(pLists); i++)
    {
        while (pLists[i] != NULL)
        {
            directgate_pending_ice_t *pNext = pLists[i]->pNext;
            free(pLists[i]);
            pLists[i] = pNext;
        }
    }
}

static void DirectGate_WebRTC_LogCallback(rtcLogLevel level, const char *msg)
{
    switch (level)
    {
        case RTC_LOG_FATAL:
            xlogf("%s", msg); return;
        case RTC_LOG_ERROR:
            xloge("%s", msg); return;
        case RTC_LOG_WARNING:
            xlogw("%s", msg); return;
        case RTC_LOG_INFO:
            xlogi("%s", msg); return;
        case RTC_LOG_DEBUG:
            xlogd("%s", msg); return;
        case RTC_LOG_VERBOSE:
            xlogt("%s", msg); return;
        default: break;
    }
}

static void DirectGate_WebRTC_InitLib(directgate_webrtc_t *pRTC)
{
    if (!g_bRtcInitialized && pRTC)
    {
        rtcInitLogger(pRTC->logLevel, DirectGate_WebRTC_LogCallback);
        g_bRtcInitialized = XTRUE;
    }
}

void DirectGate_WebRTC_Init(directgate_webrtc_t *pRTC)
{
    XCHECK_VOID((pRTC != NULL));
    memset(pRTC, 0, sizeof(*pRTC));

    pRTC->logLevel = RTC_LOG_ERROR;
    pRTC->nPeerConnectionID = -1;
    pRTC->nDataChannelID = -1;
    pRTC->nInputDataChannelID = -1;
    pRTC->nVideoTrackID = -1;
    pRTC->nPendingPeerConnectionID = -1;
    pRTC->nPendingDataChannelID = -1;
    pRTC->nPendingInputDataChannelID = -1;
    pRTC->nPendingVideoTrackID = -1;
    pRTC->nIceSrvCount = 0;
    pRTC->bConnected = XFALSE;
    pRTC->bVideoEnabled = XFALSE;
    pRTC->bVideoTrackOpen = XFALSE;
    pRTC->bVideoKeyframeRequested = XFALSE;
    pRTC->bActiveRelay = XFALSE;
    pRTC->nRouteLogPC = -1;
    pRTC->nSignalGeneration = 0;
    pRTC->nPendingSignalGeneration = 0;
    pRTC->bPendingDataOpen = XFALSE;
    pRTC->bPendingVideoOpen = XFALSE;
    pRTC->bPendingDirect = XFALSE;
    pRTC->bPendingReadySignaled = XFALSE;
    pRTC->nPendingVideoPayloadType = DIRECTGATE_RTC_H264_PAYLOAD_TYPE;
    pRTC->nPendingVideoSeq = 0;
    pRTC->nPendingVideoSsrc = 0;
    pRTC->nPendingVideoTimestamp = 0;
    pRTC->nPendingVideoLastPtsUs = 0;
    pRTC->bPendingVideoHasTimestamp = XFALSE;
    pRTC->sPendingVideoMid[0] = '\0';
    pRTC->nVideoPayloadType = DIRECTGATE_RTC_H264_PAYLOAD_TYPE;
    pRTC->nVideoSeq = (uint16_t)(DirectGate_WebRTC_RandomU32(1U) & 0xFFFFU);
    pRTC->nVideoSsrc = DirectGate_WebRTC_RandomU32(0x58485348U);
    pRTC->nVideoTimestamp = DirectGate_WebRTC_RandomU32(0x44534b54U);
    pRTC->nVideoLastPtsUs = 0;
    pRTC->bVideoHasTimestamp = XFALSE;
    pRTC->bVideoLossUpdated = XFALSE;
    pRTC->nVideoFractionLost = -1;
    pRTC->sVideoMid[0] = '\0';

    pRTC->bAudioEnabled = XFALSE;
    pRTC->nAudioTrackID = -1;
    pRTC->bAudioTrackOpen = XFALSE;
    pRTC->nAudioPayloadType = DIRECTGATE_RTC_OPUS_PAYLOAD_TYPE;
    pRTC->nAudioSeq = (uint16_t)(DirectGate_WebRTC_RandomU32(1U) & 0xFFFFU);
    pRTC->nAudioSsrc = DirectGate_WebRTC_RandomU32(0x4453414FU);
    pRTC->nAudioTimestamp = DirectGate_WebRTC_RandomU32(0x4F505553U);
    pRTC->nAudioLastPtsUs = 0;
    pRTC->bAudioHasTimestamp = XFALSE;
    pRTC->sAudioMid[0] = '\0';
    pRTC->nPendingAudioTrackID = -1;
    pRTC->bPendingAudioOpen = XFALSE;
    pRTC->nPendingAudioPayloadType = DIRECTGATE_RTC_OPUS_PAYLOAD_TYPE;
    pRTC->nPendingAudioSeq = 0;
    pRTC->nPendingAudioSsrc = 0;
    pRTC->nPendingAudioTimestamp = 0;
    pRTC->nPendingAudioLastPtsUs = 0;
    pRTC->bPendingAudioHasTimestamp = XFALSE;
    pRTC->sPendingAudioMid[0] = '\0';

    pRTC->nRetiringPeerConnectionID = -1;
    pRTC->nRetiringDataChannelID = -1;
    pRTC->nRetiringBuffered = 0;
    pRTC->nRetiringSinceMs = 0;
    pRTC->nRetiringMovedMs = 0;
    pRTC->bSwapCommitted = XFALSE;
    pRTC->bOldClosed = XFALSE;
    pRTC->bOfferer = XFALSE;
    pRTC->bSwapped = XFALSE;
    pRTC->pHeldHead = NULL;
    pRTC->pHeldTail = NULL;
    pRTC->nHeldBytes = 0;
    pRTC->pReleaseHead = NULL;

    pRTC->pQueueHead = NULL;
    pRTC->pQueueTail = NULL;
    pRTC->pPendingIce = NULL;
    pRTC->pHeldIce = NULL;
    pRTC->nHeldIceDueMs = 0;
    pRTC->nAwaitReflexivePC = -1;
    pRTC->bAllowTCP = XFALSE;
    XSync_Init(&pRTC->queueLock);

    if (DirectGate_CreateNotifyPair(pRTC->nPipeFds) != XSTDOK)
        xloge("Failed to create nonblocking notification descriptors");
}

xbool_t DirectGate_WebRTC_LoadIceServers(directgate_ice_server_t *pServers, uint8_t *pCount, xjson_obj_t *pRoot)
{
    XCHECK_NL((pServers != NULL), XFALSE);
    XCHECK_NL((pCount != NULL), XFALSE);
    XCHECK_NL((pRoot != NULL), XFALSE);

    *pCount = 0;
    size_t i;

    xjson_obj_t *pIce = XJSON_GetObject(pRoot, "iceServers");
    if (pIce != NULL && pIce->nType == XJSON_TYPE_ARRAY)
    {
        size_t nCount = XJSON_GetArrayLength(pIce);
        if (nCount > DIRECTGATE_MAX_ICE_SERVERS)
            nCount = DIRECTGATE_MAX_ICE_SERVERS;

        for (i = 0; i < nCount; i++)
        {
            xjson_obj_t *pItem = XJSON_GetArrayItem(pIce, i);
            const char *pUrl = XJSON_GetString(pItem);
            if (!xstrused(pUrl)) continue;

            xstrncpy(pServers[*pCount], DIRECTGATE_ICE_URL_SIZE, pUrl);
            (*pCount)++;
        }
    }

    if (*pCount) return XTRUE;

    for (i = 0; i < XARR_SIZE(g_pIceServers) && *pCount < DIRECTGATE_MAX_ICE_SERVERS; i++)
    {
        if (!xstrused(g_pIceServers[i])) continue;
        xstrncpy(pServers[*pCount], DIRECTGATE_ICE_URL_SIZE, g_pIceServers[i]);
        (*pCount)++;
    }

    return (*pCount) ? XTRUE : XFALSE;
}

void DirectGate_WebRTC_SetIceServers(directgate_webrtc_t *pRTC, const directgate_ice_server_t *pServers, uint8_t nCount)
{
    XCHECK_VOID((pRTC != NULL));
    XCHECK_VOID((pServers != NULL));
    XCHECK_VOID_NL((nCount > 0));

    if (nCount > DIRECTGATE_MAX_ICE_SERVERS)
        nCount = DIRECTGATE_MAX_ICE_SERVERS;

    pRTC->nIceSrvCount = 0;
    uint8_t i;

    for (i = 0; i < nCount; i++)
    {
        if (xstrused(pServers[i]))
        {
            char *pIceServer = pRTC->sIceServers[pRTC->nIceSrvCount];
            if (!pRTC->bAllowTCP && strstr(pServers[i], "transport=tcp") != NULL) continue;

            xstrncpy(pIceServer, DIRECTGATE_ICE_URL_SIZE, pServers[i]);
            pRTC->nIceSrvCount++;
        }
    }

    /* By kind only: a TURN URL can carry its credentials */
    uint32_t nTurn = 0;
    for (i = 0; i < pRTC->nIceSrvCount; i++)
        if (!strncmp(pRTC->sIceServers[i], "turn", 4)) nTurn++;

    xlogi("Configured WebRTC ICE servers: stun(%u), turn(%u)", (unsigned)pRTC->nIceSrvCount - nTurn, nTurn);
}

static void DirectGate_WebRTC_DestroyPending(directgate_webrtc_t *pRTC)
{
    XCHECK_VOID_NL((pRTC != NULL));

    int nDC = pRTC->nPendingDataChannelID;
    int nInputDC = pRTC->nPendingInputDataChannelID;
    int nTrack = pRTC->nPendingVideoTrackID;
    int nAudioTrack = pRTC->nPendingAudioTrackID;
    int nPC = pRTC->nPendingPeerConnectionID;

    /* Invalidate first so callbacks produced by close are always stale. */
    pRTC->nPendingDataChannelID = -1;
    pRTC->nPendingInputDataChannelID = -1;
    pRTC->nPendingVideoTrackID = -1;
    pRTC->nPendingAudioTrackID = -1;
    pRTC->nPendingPeerConnectionID = -1;
    pRTC->nPendingSignalGeneration = 0;
    pRTC->bPendingDataOpen = XFALSE;
    pRTC->bPendingVideoOpen = XFALSE;
    pRTC->bPendingAudioOpen = XFALSE;
    pRTC->bPendingDirect = XFALSE;
    pRTC->bPendingReadySignaled = XFALSE;
    pRTC->nPendingVideoPayloadType = DIRECTGATE_RTC_H264_PAYLOAD_TYPE;
    pRTC->nPendingVideoSeq = 0;
    pRTC->nPendingVideoSsrc = 0;
    pRTC->nPendingVideoTimestamp = 0;
    pRTC->nPendingVideoLastPtsUs = 0;
    pRTC->bPendingVideoHasTimestamp = XFALSE;
    pRTC->sPendingVideoMid[0] = '\0';
    pRTC->nPendingAudioPayloadType = DIRECTGATE_RTC_OPUS_PAYLOAD_TYPE;
    pRTC->nPendingAudioSeq = 0;
    pRTC->nPendingAudioSsrc = 0;
    pRTC->nPendingAudioTimestamp = 0;
    pRTC->nPendingAudioLastPtsUs = 0;
    pRTC->bPendingAudioHasTimestamp = XFALSE;
    pRTC->sPendingAudioMid[0] = '\0';

    /* What its channel brought goes with it: nothing of a peer that never took over is ever handed on */
    DirectGate_WebRTC_DiscardList(pRTC->pHeldHead);
    pRTC->pHeldHead = NULL;
    pRTC->pHeldTail = NULL;
    pRTC->nHeldBytes = 0;
    pRTC->bSwapCommitted = XFALSE;
    pRTC->bOldClosed = XFALSE;

    if (nDC >= 0) DirectGate_WebRTC_CloseDataChannel(nDC);
    if (nInputDC >= 0) DirectGate_WebRTC_CloseDataChannel(nInputDC);
    if (nTrack >= 0) DirectGate_WebRTC_CloseVideoTrack(nTrack);
    if (nAudioTrack >= 0) DirectGate_WebRTC_CloseVideoTrack(nAudioTrack);

    if (nPC >= 0)
    {
        DirectGate_WebRTC_DetachPeerConnection(nPC);
        rtcClosePeerConnection(nPC);
        rtcDeletePeerConnection(nPC);
    }
}

static void DirectGate_WebRTC_DestroyRetiring(directgate_webrtc_t *pRTC)
{
    XCHECK_VOID_NL((pRTC != NULL && pRTC->nRetiringPeerConnectionID >= 0));

    int nPC = pRTC->nRetiringPeerConnectionID;
    int nDC = pRTC->nRetiringDataChannelID;

    /* Invalidated first, as everything else here: what closing them produces is stale */
    pRTC->nRetiringPeerConnectionID = -1;
    pRTC->nRetiringDataChannelID = -1;
    pRTC->nRetiringBuffered = 0;
    pRTC->nRetiringSinceMs = 0;
    pRTC->nRetiringMovedMs = 0;

    if (nDC >= 0) DirectGate_WebRTC_CloseDataChannel(nDC);
    DirectGate_WebRTC_DetachPeerConnection(nPC);
    rtcClosePeerConnection(nPC);
    rtcDeletePeerConnection(nPC);

    xlogi("Retired WebRTC peer closed: pc(%d), dc(%d)", nPC, nDC);
}

/* A retired channel is let go once its queue has stopped going down for a while, or after the longest drain */
static void DirectGate_WebRTC_CheckRetiring(directgate_webrtc_t *pRTC, uint64_t nNowMs)
{
    int nBuffered = rtcGetBufferedAmount(pRTC->nRetiringDataChannelID);
    if (nBuffered >= 0 && nBuffered < pRTC->nRetiringBuffered)
    {
        pRTC->nRetiringBuffered = nBuffered;
        pRTC->nRetiringMovedMs = nNowMs;
    }

    if (nNowMs - pRTC->nRetiringMovedMs < DIRECTGATE_RTC_RETIRING_MS &&
        nNowMs - pRTC->nRetiringSinceMs < DIRECTGATE_RTC_RETIRING_MAX_MS) return;

    xlogw("Retired WebRTC peer let go before the other side closed it: pc(%d), dc(%d), buffered(%d), ageMs(%llu)",
        pRTC->nRetiringPeerConnectionID, pRTC->nRetiringDataChannelID, nBuffered,
        (unsigned long long)(nNowMs - pRTC->nRetiringSinceMs));

    DirectGate_WebRTC_DestroyRetiring(pRTC);
}

/* The background peer becomes the current one. bKeepOld keeps the old peer and its data channel open as the retiring
   ones, so that what was queued in the channel still goes out, followed by the end mark (CommitDrained); its other
   channel and its tracks go at once, as the whole of it does otherwise. */
static void DirectGate_WebRTC_SwapPending(directgate_webrtc_t *pRTC, xbool_t bKeepOld)
{
    int nOldPC = pRTC->nPeerConnectionID;
    int nOldDC = pRTC->nDataChannelID;
    int nOldInputDC = pRTC->nInputDataChannelID;
    int nOldTrack = pRTC->nVideoTrackID;
    int nOldAudioTrack = pRTC->nAudioTrackID;

    /* One retiring peer at a time: one still draining from an earlier swap has had its time */
    DirectGate_WebRTC_DestroyRetiring(pRTC);

    /* Promote first. Any close callbacks from the TURN peer are stale as soon
     * as they are emitted and cannot clear the new P2P state. */
    pRTC->nPeerConnectionID = pRTC->nPendingPeerConnectionID;
    pRTC->nDataChannelID = pRTC->nPendingDataChannelID;
    pRTC->nInputDataChannelID = pRTC->nPendingInputDataChannelID;
    pRTC->nVideoTrackID = pRTC->nPendingVideoTrackID;
    pRTC->nSignalGeneration = pRTC->nPendingSignalGeneration;
    pRTC->nVideoPayloadType = pRTC->nPendingVideoPayloadType;
    pRTC->nVideoSeq = pRTC->nPendingVideoSeq;
    pRTC->nVideoSsrc = pRTC->nPendingVideoSsrc;
    pRTC->nVideoTimestamp = pRTC->nPendingVideoTimestamp;
    pRTC->nVideoLastPtsUs = pRTC->nPendingVideoLastPtsUs;
    pRTC->bVideoHasTimestamp = pRTC->bPendingVideoHasTimestamp;
    xstrncpy(pRTC->sVideoMid, sizeof(pRTC->sVideoMid), pRTC->sPendingVideoMid);

    /* Audio rides along; its readiness never gated promotion, so the track may
     * still be opening (IsAudioOpen falls back to rtcIsOpen after promotion). */
    pRTC->nAudioTrackID = pRTC->nPendingAudioTrackID;
    pRTC->nAudioPayloadType = pRTC->nPendingAudioPayloadType;
    pRTC->nAudioSeq = pRTC->nPendingAudioSeq;
    pRTC->nAudioSsrc = pRTC->nPendingAudioSsrc;
    pRTC->nAudioTimestamp = pRTC->nPendingAudioTimestamp;
    pRTC->nAudioLastPtsUs = pRTC->nPendingAudioLastPtsUs;
    pRTC->bAudioHasTimestamp = pRTC->bPendingAudioHasTimestamp;
    pRTC->bAudioTrackOpen = pRTC->bPendingAudioOpen;
    xstrncpy(pRTC->sAudioMid, sizeof(pRTC->sAudioMid), pRTC->sPendingAudioMid);

    pRTC->bConnected = XTRUE;
    pRTC->bVideoTrackOpen = pRTC->bPendingVideoOpen;
    pRTC->bVideoKeyframeRequested = pRTC->bVideoEnabled ? XTRUE : XFALSE;
    pRTC->bActiveRelay = XFALSE;
    pRTC->bVideoLossUpdated = XFALSE;
    pRTC->nVideoFractionLost = -1;

    pRTC->nPendingPeerConnectionID = -1;
    pRTC->nPendingDataChannelID = -1;
    pRTC->nPendingInputDataChannelID = -1;
    pRTC->nPendingVideoTrackID = -1;
    pRTC->nPendingAudioTrackID = -1;
    pRTC->nPendingSignalGeneration = 0;
    pRTC->bPendingDataOpen = XFALSE;
    pRTC->bPendingVideoOpen = XFALSE;
    pRTC->bPendingAudioOpen = XFALSE;
    pRTC->bPendingDirect = XFALSE;
    pRTC->bPendingReadySignaled = XFALSE;
    pRTC->nPendingVideoPayloadType = DIRECTGATE_RTC_H264_PAYLOAD_TYPE;
    pRTC->nPendingVideoSeq = 0;
    pRTC->nPendingVideoSsrc = 0;
    pRTC->nPendingVideoTimestamp = 0;
    pRTC->nPendingVideoLastPtsUs = 0;
    pRTC->bPendingVideoHasTimestamp = XFALSE;
    pRTC->sPendingVideoMid[0] = '\0';
    pRTC->nPendingAudioPayloadType = DIRECTGATE_RTC_OPUS_PAYLOAD_TYPE;
    pRTC->nPendingAudioSeq = 0;
    pRTC->nPendingAudioSsrc = 0;
    pRTC->nPendingAudioTimestamp = 0;
    pRTC->nPendingAudioLastPtsUs = 0;
    pRTC->bPendingAudioHasTimestamp = XFALSE;
    pRTC->sPendingAudioMid[0] = '\0';

    if (bKeepOld && nOldPC >= 0 && nOldDC >= 0)
    {
        pRTC->nRetiringPeerConnectionID = nOldPC;
        pRTC->nRetiringDataChannelID = nOldDC;
        pRTC->nRetiringBuffered = INT_MAX;
        pRTC->nRetiringSinceMs = XTime_GetMonoMs();
        pRTC->nRetiringMovedMs = pRTC->nRetiringSinceMs;
        nOldPC = -1;
        nOldDC = -1;
    }

    if (nOldDC >= 0) DirectGate_WebRTC_CloseDataChannel(nOldDC);
    if (nOldInputDC >= 0) DirectGate_WebRTC_CloseDataChannel(nOldInputDC);
    if (nOldTrack >= 0) DirectGate_WebRTC_CloseVideoTrack(nOldTrack);
    if (nOldAudioTrack >= 0) DirectGate_WebRTC_CloseVideoTrack(nOldAudioTrack);

    if (nOldPC >= 0)
    {
        DirectGate_WebRTC_DetachPeerConnection(nOldPC);
        rtcClosePeerConnection(nOldPC);
        rtcDeletePeerConnection(nOldPC);
    }
}

static xbool_t DirectGate_WebRTC_CanPromote(const directgate_webrtc_t *pRTC)
{
    XCHECK_NL((pRTC != NULL), XFALSE);
    XCHECK_NL((pRTC->nPendingPeerConnectionID >= 0), XFALSE);
    XCHECK_NL(pRTC->bPendingDataOpen, XFALSE);
    XCHECK_NL(pRTC->bPendingDirect, XFALSE);

    if (pRTC->bVideoEnabled)
    {
        XCHECK_NL(pRTC->bPendingVideoOpen, XFALSE);
        XCHECK_NL((pRTC->nPendingVideoTrackID >= 0), XFALSE);
    }

    return XTRUE;
}

static void DirectGate_WebRTC_PromotePending(directgate_webrtc_t *pRTC)
{
    XCHECK_VOID_NL(DirectGate_WebRTC_CanPromote(pRTC));
    int nOldPC = pRTC->nPeerConnectionID;
    DirectGate_WebRTC_SwapPending(pRTC, XFALSE);

    xlogn("Promoted background P2P peer and retired TURN peer: pc(%d), dc(%d), oldPc(%d)",
        pRTC->nPeerConnectionID, pRTC->nDataChannelID, nOldPC);
}

void DirectGate_WebRTC_Destroy(directgate_webrtc_t *pRTC)
{
    XCHECK_VOID_NL((pRTC != NULL));
    if (pRTC->pDispatchAlive != NULL)
    {
        *pRTC->pDispatchAlive = XFALSE;
        pRTC->pDispatchAlive = NULL;
    }

    DirectGate_WebRTC_DestroyPending(pRTC);
    DirectGate_WebRTC_DestroyRetiring(pRTC);

    DirectGate_WebRTC_DiscardList(pRTC->pReleaseHead);
    pRTC->pReleaseHead = NULL;
    pRTC->bSwapped = XFALSE;

    if (pRTC->nDataChannelID >= 0)
    {
        DirectGate_WebRTC_CloseDataChannel(pRTC->nDataChannelID);
        pRTC->nDataChannelID = -1;
    }

    if (pRTC->nInputDataChannelID >= 0)
    {
        DirectGate_WebRTC_CloseDataChannel(pRTC->nInputDataChannelID);
        pRTC->nInputDataChannelID = -1;
    }

    if (pRTC->nVideoTrackID >= 0)
    {
        DirectGate_WebRTC_CloseVideoTrack(pRTC->nVideoTrackID);
        pRTC->nVideoTrackID = -1;
    }

    if (pRTC->nAudioTrackID >= 0)
    {
        DirectGate_WebRTC_CloseVideoTrack(pRTC->nAudioTrackID);
        pRTC->nAudioTrackID = -1;
    }

    if (pRTC->nPeerConnectionID >= 0)
    {
        int nPC = pRTC->nPeerConnectionID;
        pRTC->nPeerConnectionID = -1;
        DirectGate_WebRTC_DetachPeerConnection(nPC);
        rtcClosePeerConnection(nPC);
        rtcDeletePeerConnection(nPC);
    }

    pRTC->bConnected = XFALSE;
    pRTC->bVideoTrackOpen = XFALSE;
    pRTC->bVideoKeyframeRequested = XFALSE;
    pRTC->bVideoHasTimestamp = XFALSE;
    pRTC->bVideoLossUpdated = XFALSE;
    pRTC->nVideoFractionLost = -1;
    pRTC->sVideoMid[0] = '\0';
    pRTC->bAudioTrackOpen = XFALSE;
    pRTC->bAudioHasTimestamp = XFALSE;
    pRTC->sAudioMid[0] = '\0';

    DirectGate_WebRTC_DrainQueue(pRTC);
    DirectGate_WebRTC_ClearPendingIce(pRTC);
}

void DirectGate_WebRTC_Clear(directgate_webrtc_t *pRTC)
{
    XCHECK_VOID_NL((pRTC != NULL));
    DirectGate_WebRTC_Destroy(pRTC);

    if (pRTC->nPipeFds[0] != XSOCK_INVALID)
    {
        xclosesock(pRTC->nPipeFds[0]);
        pRTC->nPipeFds[0] = XSOCK_INVALID;
    }

    if (pRTC->nPipeFds[1] != XSOCK_INVALID)
    {
        xclosesock(pRTC->nPipeFds[1]);
        pRTC->nPipeFds[1] = XSOCK_INVALID;
    }

    XSync_Destroy(&pRTC->queueLock);
}

void DirectGate_WebRTC_Cleanup(void)
{
    rtcCleanup();
}

/* Enqueue a signaling message for dispatch on the main thread */
static void DirectGate_WebRTC_SendSignal(directgate_webrtc_t *pRTC, const char *pJson, size_t nLen)
{
    XCHECK_VOID((pRTC != NULL));
    XCHECK_VOID_NL((pJson != NULL && nLen > 0));
    DirectGate_WebRTC_Enqueue(pRTC, DIRECTGATE_WEBRTC_SIGNAL, -1, (const uint8_t*)pJson, nLen);
}

static xbool_t DirectGate_WebRTC_IsRelayCandidate(const char *pCandidate)
{
    if (!xstrused(pCandidate)) return XFALSE;
    return strstr(pCandidate, " typ relay") != NULL ? XTRUE : XFALSE;
}

static xbool_t DirectGate_WebRTC_IsReflexiveCandidate(const char *pCandidate)
{
    if (!xstrused(pCandidate)) return XFALSE;
    return strstr(pCandidate, " typ srflx") != NULL ? XTRUE : XFALSE;
}

/* What the log calls a candidate: its type - host, srflx, prflx or relay - and never its address */
static void DirectGate_WebRTC_CandidateType(const char *pCandidate, char *pOut, size_t nSize)
{
    const char *pType = xstrused(pCandidate) ? strstr(pCandidate, " typ ") : NULL;
    size_t nLength = 0;

    if (pType != NULL)
    {
        pType += 5;
        while (pType[nLength] != XSTR_NUL && pType[nLength] != ' ' && nLength + 1 < nSize) nLength++;
    }

    if (!nLength)
    {
        xstrncpy(pOut, nSize, "unknown");
        return;
    }

    memcpy(pOut, pType, nLength);
    pOut[nLength] = XSTR_NUL;
}

static void DirectGate_WebRTC_SignalCandidate(directgate_webrtc_t *pRTC, const char *pCand,
                                              const char *pMid, uint32_t nGeneration)
{
    xjson_obj_t *pHeader = XJSON_NewObject(NULL, NULL, XSTDNON);
    XCHECK_VOID((pHeader != NULL));

    XJSON_SetStrict(pHeader, XTRUE);
    XJSON_AddString(pHeader, "type", "webrtc");
    XJSON_AddString(pHeader, "action", "ice");
    XJSON_AddString(pHeader, "candidate", pCand);
    XJSON_AddString(pHeader, "sdpMid", pMid);
    if (nGeneration) XJSON_AddU32(pHeader, "generation", nGeneration);

    size_t nLen = 0;
    char *pJson = XJSON_DumpObj(pHeader, 0, &nLen);
    if (pJson != NULL)
    {
        DirectGate_WebRTC_SendSignal(pRTC, pJson, nLen);
        free(pJson);
    }

    XJSON_FreeObject(pHeader);
}

/* The other side checks this one's outside address as soon as it has it. A NAT here that is reached by that check
   before anything went out to the other side drops it at best, and at worst moves this side to another port, which
   nobody can reach. ICE opens the way the moment the other side's address is in, so the answering side sends its
   own only after that. Host and relay candidates need no way opened, and wait for nothing. */
static xbool_t DirectGate_WebRTC_HoldCandidate(directgate_webrtc_t *pRTC, int nPC, const char *pCand,
                                               const char *pMid, uint32_t nGeneration)
{
    if (nPC != pRTC->nAwaitReflexivePC || !DirectGate_WebRTC_IsReflexiveCandidate(pCand)) return XFALSE;
    return DirectGate_WebRTC_AppendIce(&pRTC->pHeldIce, pCand, pMid, nGeneration) == XSTDOK ? XTRUE : XFALSE;
}

/* The way is open, or there is none to wait for: the candidates kept back go out, unless their peer is gone */
static void DirectGate_WebRTC_ReleaseCandidates(directgate_webrtc_t *pRTC)
{
    xbool_t bKnown = DirectGate_WebRTC_IsKnownPeerConnection(pRTC, pRTC->nAwaitReflexivePC);
    directgate_pending_ice_t *pIce = pRTC->pHeldIce;
    pRTC->nAwaitReflexivePC = -1;
    pRTC->pHeldIce = NULL;

    while (pIce != NULL)
    {
        directgate_pending_ice_t *pNext = pIce->pNext;
        if (bKnown) DirectGate_WebRTC_SignalCandidate(pRTC, pIce->sCandidate, pIce->sMid, pIce->nGeneration);
        free(pIce);
        pIce = pNext;
    }
}

/* Adds the other side's candidate. ICE has sent towards a reflexive one by the time this returns. */
static int DirectGate_WebRTC_AddCandidate(directgate_webrtc_t *pRTC, int nPC, const char *pCand, const char *pMid)
{
    int nRet = rtcAddRemoteCandidate(nPC, pCand, pMid);
    if (nRet >= 0 && nPC == pRTC->nAwaitReflexivePC && DirectGate_WebRTC_IsReflexiveCandidate(pCand))
        DirectGate_WebRTC_ReleaseCandidates(pRTC);

    return nRet;
}

/* Browser getStats() is not consistent about exposing linked candidate
 * records. The agent can inspect its selected pair directly, so report the
 * active route classification as a signaling hint. An ICE state change
 * always reports it, the check in between only when it is another one. */
static void DirectGate_WebRTC_NotifyTransport(directgate_webrtc_t *pRTC, int nPC, xbool_t bStateChange)
{
    XCHECK_VOID_NL((pRTC != NULL));
    if (!DirectGate_WebRTC_IsCurrentPeerConnection(pRTC, nPC)) return;

    char sLocal[XSTR_SUB] = {0};
    char sRemote[XSTR_SUB] = {0};

    if (rtcGetSelectedCandidatePair(nPC, sLocal, sizeof(sLocal), sRemote, sizeof(sRemote)) < 0)
    {
        if (bStateChange) xlogd("Selected ICE candidate pair is not available yet: pc(%d)", nPC);
        return;
    }

    xbool_t bRelay = DirectGate_WebRTC_IsRelayCandidate(sLocal) || DirectGate_WebRTC_IsRelayCandidate(sRemote);
    char sLocalType[XSTR_PICO], sRemoteType[XSTR_PICO], sRoute[XSTR_MICRO];

    DirectGate_WebRTC_CandidateType(sLocal, sLocalType, sizeof(sLocalType));
    DirectGate_WebRTC_CandidateType(sRemote, sRemoteType, sizeof(sRemoteType));
    xstrncpyf(sRoute, sizeof(sRoute), "%s %s %s", bRelay ? "turn" : "p2p", sLocalType, sRemoteType);

    /* ICE reports connected, then completed, most often on the same pair: a route is news once */
    XSync_Lock(&pRTC->queueLock);
    xbool_t bChanged = (pRTC->nRouteLogPC != nPC || strcmp(pRTC->sRouteLog, sRoute)) ? XTRUE : XFALSE;
    pRTC->nRouteLogPC = nPC;
    xstrncpy(pRTC->sRouteLog, sizeof(pRTC->sRouteLog), sRoute);
    XSync_Unlock(&pRTC->queueLock);
    if (!bChanged && !bStateChange) return;

    xlogfl(bChanged ? XLOG_NOTE : XLOG_DEBUG, "Selected WebRTC transport: pc(%d), route(%s), local(%s), remote(%s)",
        nPC, bRelay ? "turn" : "p2p", sLocalType, sRemoteType);

    pRTC->bActiveRelay = bRelay;

    /* The hint is for the side that makes the offers; that side reads its own route here */
    if (pRTC->bOfferer) return;

    xjson_obj_t *pHeader = XJSON_NewObject(NULL, NULL, XSTDNON);
    XCHECK_VOID((pHeader != NULL));

    XJSON_SetStrict(pHeader, XTRUE);
    XJSON_AddString(pHeader, "type", "webrtc");
    XJSON_AddString(pHeader, "action", "transport");
    XJSON_AddBool(pHeader, "relay", bRelay);
    XJSON_AddBool(pHeader, "p2pMigration", XTRUE);
    XJSON_AddBool(pHeader, "migrationDrain", XTRUE);

    if (pRTC->nSignalGeneration)
        XJSON_AddU32(pHeader, "generation", pRTC->nSignalGeneration);

    size_t nLen = 0;
    char *pJson = XJSON_DumpObj(pHeader, 0, &nLen);
    if (pJson != NULL)
    {
        DirectGate_WebRTC_SendSignal(pRTC, pJson, nLen);
        free(pJson);
    }

    XJSON_FreeObject(pHeader);
}

static void DirectGate_WebRTC_NotifyPendingReady(directgate_webrtc_t *pRTC)
{
    XCHECK_VOID_NL((pRTC != NULL));

    /* The answering side says when its half is ready; the offering side waits to be told */
    if (pRTC->bOfferer) return;
    if (pRTC->bPendingReadySignaled || !pRTC->bPendingDirect || !pRTC->bPendingDataOpen) return;
    if (pRTC->bVideoEnabled && !pRTC->bPendingVideoOpen) return;

    xjson_obj_t *pHeader = XJSON_NewObject(NULL, NULL, XSTDNON);
    XCHECK_VOID((pHeader != NULL));

    XJSON_SetStrict(pHeader, XTRUE);
    XJSON_AddString(pHeader, "type", "webrtc");
    XJSON_AddString(pHeader, "action", "migration-ready");

    if (pRTC->nPendingSignalGeneration)
        XJSON_AddU32(pHeader, "generation", pRTC->nPendingSignalGeneration);

    size_t nLen = 0;
    char *pJson = XJSON_DumpObj(pHeader, 0, &nLen);
    if (pJson != NULL)
    {
        pRTC->bPendingReadySignaled = XTRUE;
        DirectGate_WebRTC_SendSignal(pRTC, pJson, nLen);
        free(pJson);
    }

    XJSON_FreeObject(pHeader);
}

/* Callback: local description generated (answer SDP) */
static void DirectGate_WebRTC_OnLocalDescription(int nPC, const char *pSdp, const char *pType, void *pPtr)
{
    directgate_webrtc_t *pRTC = (directgate_webrtc_t*)pPtr;
    XCHECK_VOID((pRTC != NULL));
    XCHECK_VOID((pSdp != NULL));
    XCHECK_VOID((pType != NULL));
    XCHECK_VOID_NL(DirectGate_WebRTC_IsKnownPeerConnection(pRTC, nPC));

    xlogi("Generated local WebRTC description: pc(%d), dc(%d), type(%s)",
        nPC, DirectGate_WebRTC_GetDataChannelForPeer(pRTC, nPC), pType);

    xjson_obj_t *pHeader = XJSON_NewObject(NULL, NULL, XSTDNON);
    XCHECK_VOID((pHeader != NULL));

    /* The SDP goes in as it is: the JSON writer escapes its CR LF, quotes and backslashes. Escaped here as
       well, it reached the browser with literal \r\n in place of line ends, which no browser can apply. */
    XJSON_SetStrict(pHeader, XTRUE);
    XJSON_AddString(pHeader, "type", "webrtc");
    XJSON_AddString(pHeader, "action", pType);
    XJSON_AddString(pHeader, "sdp", pSdp);
    XJSON_AddBool(pHeader, "p2pMigration", XTRUE);

    /* An answer says this side drains a retired channel and marks its end; an offer for the background peer says
       it is one, so that the active peer is left as it is */
    xbool_t bPending = DirectGate_WebRTC_IsPendingPeerConnection(pRTC, nPC);
    if (xstrcmp(pType, "answer")) XJSON_AddBool(pHeader, "migrationDrain", XTRUE);
    else if (bPending) XJSON_AddString(pHeader, "migration", "p2p");

    uint32_t nGeneration = bPending ? pRTC->nPendingSignalGeneration : pRTC->nSignalGeneration;

    if (nGeneration) XJSON_AddU32(pHeader, "generation", nGeneration);
    size_t nLen = 0;

    char *pJson = XJSON_DumpObj(pHeader, 0, &nLen);
    if (pJson != NULL)
    {
        DirectGate_WebRTC_SendSignal(pRTC, pJson, nLen);
        free(pJson);
    }

    XJSON_FreeObject(pHeader);
}

static void DirectGate_WebRTC_CheckRoute(directgate_webrtc_t *pRTC, uint64_t nNowMs)
{
    /* Until ICE has reported a route of this peer there is none to follow */
    if (pRTC->nPeerConnectionID < 0 || pRTC->nRouteLogPC != pRTC->nPeerConnectionID) return;
    if (nNowMs < pRTC->nRouteCheckDueMs) return;

    pRTC->nRouteCheckDueMs = nNowMs + DIRECTGATE_RTC_ROUTE_CHECK_MS;
    DirectGate_WebRTC_NotifyTransport(pRTC, pRTC->nPeerConnectionID, XFALSE);
}

void DirectGate_WebRTC_Service(directgate_webrtc_t *pRTC, uint64_t nNowMs)
{
    XCHECK_VOID_NL((pRTC != NULL));
    if (pRTC->nAwaitReflexivePC >= 0 && nNowMs >= pRTC->nHeldIceDueMs) DirectGate_WebRTC_ReleaseCandidates(pRTC);
    DirectGate_WebRTC_CheckRoute(pRTC, nNowMs);
}

/* Callback: local ICE candidate generated */
static void DirectGate_WebRTC_OnLocalCandidate(int nPC, const char *pCand, const char *pMid, void *pPtr)
{
    directgate_webrtc_t *pRTC = (directgate_webrtc_t*)pPtr;
    XCHECK_VOID((pRTC != NULL));
    XCHECK_VOID((pCand != NULL));
    XCHECK_VOID_NL(DirectGate_WebRTC_IsKnownPeerConnection(pRTC, nPC));

    const char *pUseMid = xstrused(pMid) ? pMid : DIRECTGATE_RTC_DEFAULT_MID;
    uint32_t nGeneration = DirectGate_WebRTC_IsPendingPeerConnection(pRTC, nPC) ?
        pRTC->nPendingSignalGeneration : pRTC->nSignalGeneration;

    char sType[XSTR_PICO];
    DirectGate_WebRTC_CandidateType(pCand, sType, sizeof(sType));
    xbool_t bHeld = DirectGate_WebRTC_HoldCandidate(pRTC, nPC, pCand, pUseMid, nGeneration);

    xlogi("Generated local WebRTC ICE candidate: pc(%d), dc(%d), type(%s), mid(%s), generation(%u), held(%d)",
        nPC, DirectGate_WebRTC_GetDataChannelForPeer(pRTC, nPC), sType, pUseMid, nGeneration, bHeld);

    if (!bHeld) DirectGate_WebRTC_SignalCandidate(pRTC, pCand, pUseMid, nGeneration);
}

/* Callback: ICE gathering state change */
static void DirectGate_WebRTC_OnGatheringStateChange(int nPC, rtcGatheringState state, void *pPtr)
{
    directgate_webrtc_t *pRTC = (directgate_webrtc_t*)pPtr;
    XCHECK_VOID_NL(DirectGate_WebRTC_IsKnownPeerConnection(pRTC, nPC));

    const char *pStates[] = {"new", "inprogress", "complete"};
    const char *pStateStr = (state >= 0 && state <= 2) ? pStates[state] : "unknown";

    xlogi("ICE gathering state changed: pc(%d), dc(%d), state(%s)",
        nPC, DirectGate_WebRTC_GetDataChannelForPeer(pRTC, nPC), pStateStr);
}

/* Callback: peer connection state change */
static void DirectGate_WebRTC_OnStateChange(int nPC, rtcState state, void *pPtr)
{
    directgate_webrtc_t *pRTC = (directgate_webrtc_t*)pPtr;

    /* A retired peer that failed has nothing left to drain: its channel's close lets it go. A disconnect may pass,
       as ICE consent comes back; one that does not ends in a failure, or stops the queue (CheckRetiring). */
    if (pRTC != NULL && nPC >= 0 && nPC == pRTC->nRetiringPeerConnectionID)
    {
        if (state == RTC_FAILED || state == RTC_CLOSED)
            DirectGate_WebRTC_Enqueue(pRTC, DIRECTGATE_WEBRTC_CLOSED, pRTC->nRetiringDataChannelID, NULL, 0);

        return;
    }

    XCHECK_VOID_NL(DirectGate_WebRTC_IsKnownPeerConnection(pRTC, nPC));

    const char *pStates[] = {
        "new",
        "connecting",
        "connected",
        "disconnected",
        "failed",
        "closed"
    };

    xlogi("Peer connection state changed: pc(%d), dc(%d), state(%s)",
        nPC, DirectGate_WebRTC_GetDataChannelForPeer(pRTC, nPC),
        (state >= 0 && state <= 5) ? pStates[state] : "unknown");

    if (DirectGate_WebRTC_IsPendingPeerConnection(pRTC, nPC) && (state == RTC_FAILED || state == RTC_CLOSED))
        DirectGate_WebRTC_Enqueue(pRTC, DIRECTGATE_WEBRTC_PENDING_FAILED, nPC, NULL, 0);
}

/* Callback: ICE connection state change */
static void DirectGate_WebRTC_OnIceStateChange(int nPC, rtcIceState state, void *pPtr)
{
    directgate_webrtc_t *pRTC = (directgate_webrtc_t*)pPtr;
    XCHECK_VOID_NL(DirectGate_WebRTC_IsKnownPeerConnection(pRTC, nPC));

    const char *pStates[] = {
        "new",
        "checking",
        "connected",
        "completed",
        "failed",
        "disconnected",
        "closed"
    };

    xlogi("ICE state changed: pc(%d), dc(%d), state(%s)",
        nPC, DirectGate_WebRTC_GetDataChannelForPeer(pRTC, nPC),
        (state >= 0 && state <= 6) ? pStates[state] : "unknown");

    if (DirectGate_WebRTC_IsCurrentPeerConnection(pRTC, nPC) &&
        (state == RTC_ICE_CONNECTED || state == RTC_ICE_COMPLETED))
    {
        DirectGate_WebRTC_NotifyTransport(pRTC, nPC, XTRUE);
    }

    if (DirectGate_WebRTC_IsPendingPeerConnection(pRTC, nPC) && (state == RTC_ICE_CONNECTED || state == RTC_ICE_COMPLETED))
    {
        char sLocal[XSTR_SUB] = {0};
        char sRemote[XSTR_SUB] = {0};

        if (rtcGetSelectedCandidatePair(nPC, sLocal, sizeof(sLocal), sRemote, sizeof(sRemote)) >= 0)
        {
            if (DirectGate_WebRTC_IsRelayCandidate(sLocal) || DirectGate_WebRTC_IsRelayCandidate(sRemote))
            {
                xlogi("Background ICE connected through TURN; rejecting non-P2P candidate: pc(%d)", nPC);
                DirectGate_WebRTC_Enqueue(pRTC, DIRECTGATE_WEBRTC_PENDING_FAILED, nPC, NULL, 0);
            }
            else
            {
                xlogn("Background ICE selected a direct P2P route: pc(%d)", nPC);
                DirectGate_WebRTC_Enqueue(pRTC, DIRECTGATE_WEBRTC_PENDING_DIRECT, nPC, NULL, 0);
            }
        }
    }

    /* ICE can recover on the same media track while switching between a
     * direct candidate pair and TURN.  The decoder may have lost every
     * reference frame during that gap, so start the recovered route with a
     * fresh SPS/PPS + IDR instead of waiting for its next periodic keyframe. */
    if (DirectGate_WebRTC_IsCurrentPeerConnection(pRTC, nPC) && state == RTC_ICE_CONNECTED && pRTC->nVideoTrackID >= 0)
    {
        xlogi("WebRTC ICE route recovered; requesting video keyframe: pc(%d), track(%d)", nPC, pRTC->nVideoTrackID);
        DirectGate_WebRTC_Enqueue(pRTC, DIRECTGATE_WEBRTC_VIDEO_KEYFRAME, pRTC->nVideoTrackID, NULL, 0);
    }
}

/* Callback: signaling state change */
static void DirectGate_WebRTC_OnSignalingStateChange(int nPC, rtcSignalingState state, void *pPtr)
{
    directgate_webrtc_t *pRTC = (directgate_webrtc_t*)pPtr;
    XCHECK_VOID_NL(DirectGate_WebRTC_IsKnownPeerConnection(pRTC, nPC));

    const char *pStates[] = {
        "stable",
        "have-local-offer",
        "have-remote-offer",
        "have-local-answer",
        "have-remote-answer"
    };

    xlogd("Signaling state changed: pc(%d), dc(%d), state(%s)",
        DirectGate_WebRTC_GetPC(pRTC), DirectGate_WebRTC_GetDC(pRTC),
        (state >= 0 && state <= 4) ? pStates[state] : "unknown");
}

/* Callback: data channel opened (libdatachannel thread) */
static void DirectGate_WebRTC_OnDataChannelOpen(int nDC, void *pPtr)
{
    directgate_webrtc_t *pRTC = (directgate_webrtc_t*)pPtr;
    XCHECK_VOID((pRTC != NULL));

    if (pRTC->nInputDataChannelID == nDC || pRTC->nPendingInputDataChannelID == nDC)
    {
        xlogi("WebRTC fast input channel opened: pc(%d), dc(%d), pipefd(%d)",
            DirectGate_WebRTC_GetPC(pRTC), nDC, DirectGate_WebRTC_GetPipe(pRTC));

        DirectGate_WebRTC_Enqueue(pRTC, DIRECTGATE_WEBRTC_INPUT_OPEN, nDC, NULL, 0);
        return;
    }

    if (pRTC->nDataChannelID != nDC && pRTC->nPendingDataChannelID != nDC)
    {
        xlogd("Ignoring stale WebRTC data channel open: pc(%d), dc(%d), current(%d)",
            DirectGate_WebRTC_GetPC(pRTC), nDC, DirectGate_WebRTC_GetDC(pRTC));

        return;
    }

    xlogi("WebRTC data channel opened: pc(%d), dc(%d), pipefd(%d)",
        DirectGate_WebRTC_GetPC(pRTC), nDC, DirectGate_WebRTC_GetPipe(pRTC));

    DirectGate_WebRTC_Enqueue(pRTC, DIRECTGATE_WEBRTC_OPEN, nDC, NULL, 0);
}

/* Callback: data channel closed (libdatachannel thread) */
static void DirectGate_WebRTC_OnDataChannelClosed(int nDC, void *pPtr)
{
    directgate_webrtc_t *pRTC = (directgate_webrtc_t*)pPtr;
    XCHECK_VOID((pRTC != NULL));

    if (pRTC->nInputDataChannelID == nDC || pRTC->nPendingInputDataChannelID == nDC)
    {
        xlogi("WebRTC fast input channel closed: pc(%d), dc(%d), pipefd(%d)",
            DirectGate_WebRTC_GetPC(pRTC), nDC, DirectGate_WebRTC_GetPipe(pRTC));

        DirectGate_WebRTC_Enqueue(pRTC, DIRECTGATE_WEBRTC_INPUT_CLOSED, nDC, NULL, 0);
        return;
    }

    if (pRTC->nRetiringDataChannelID == nDC)
    {
        xlogi("Retired WebRTC data channel closed: dc(%d)", nDC);
        DirectGate_WebRTC_Enqueue(pRTC, DIRECTGATE_WEBRTC_CLOSED, nDC, NULL, 0);
        return;
    }

    if (pRTC->nDataChannelID != nDC && pRTC->nPendingDataChannelID != nDC)
    {
        xlogd("Ignoring stale WebRTC data channel close: pc(%d), dc(%d), current(%d)",
            DirectGate_WebRTC_GetPC(pRTC), nDC, DirectGate_WebRTC_GetDC(pRTC));

        return;
    }

    xlogi("WebRTC data channel closed: pc(%d), dc(%d), pipefd(%d)",
        DirectGate_WebRTC_GetPC(pRTC), nDC, DirectGate_WebRTC_GetPipe(pRTC));

    DirectGate_WebRTC_Enqueue(pRTC, DIRECTGATE_WEBRTC_CLOSED, nDC, NULL, 0);
}

/* Callback: data channel error */
static void DirectGate_WebRTC_OnDataChannelError(int nDC, const char *pError, void *pPtr)
{
    directgate_webrtc_t *pRTC = (directgate_webrtc_t*)pPtr;

    if (pRTC != NULL && pRTC->nDataChannelID != nDC && pRTC->nInputDataChannelID != nDC &&
        pRTC->nPendingDataChannelID != nDC && pRTC->nPendingInputDataChannelID != nDC)
    {
        xlogd("Ignoring stale WebRTC data channel error: pc(%d), dc(%d), current(%d), error(%s)",
            DirectGate_WebRTC_GetPC(pRTC), nDC, DirectGate_WebRTC_GetDC(pRTC), pError ? pError : "unknown");

        return;
    }

    xloge("WebRTC data channel error: pc(%d), dc(%d), error(%s)",
        DirectGate_WebRTC_GetPC(pRTC), nDC, pError ? pError : "unknown");
}

/* Callback: data channel message received (libdatachannel thread) */
static void DirectGate_WebRTC_QueueDataChannelMessage(int nDC, const char *pMessage, int nSize, void *pPtr)
{
    directgate_webrtc_t *pRTC = (directgate_webrtc_t*)pPtr;
    XCHECK_VOID((pRTC != NULL));
    XCHECK_VOID((pMessage != NULL));
    XCHECK_VOID((nSize > 0));

    /* DATA already has a main-thread dispatcher and stale-channel filtering.
     * Wrapping it in another queued callback adds a second event-loop turn
     * (and potentially a capture/encode tick) to every input message. Only
     * copy here: peer/channel state is still read exclusively on main. */
    DirectGate_WebRTC_Enqueue(pRTC, DIRECTGATE_WEBRTC_DATA, nDC, (const uint8_t*)pMessage, (size_t)nSize);
}

/* Callback: incoming data channel (from remote peer) */
static void DirectGate_WebRTC_OnDataChannel(int nPC, int nDC, void *pPtr)
{
    directgate_webrtc_t *pRTC = (directgate_webrtc_t*)pPtr;
    if (pRTC == NULL || !DirectGate_WebRTC_IsKnownPeerConnection(pRTC, nPC))
    {
        DirectGate_WebRTC_CloseDataChannel(nDC);
        return;
    }

    xbool_t bPending = DirectGate_WebRTC_IsPendingPeerConnection(pRTC, nPC);
    int *pInputID = bPending ? &pRTC->nPendingInputDataChannelID : &pRTC->nInputDataChannelID;
    int *pDataID = bPending ? &pRTC->nPendingDataChannelID : &pRTC->nDataChannelID;

    char sLabel[64] = { 0 };
    if (rtcGetDataChannelLabel(nDC, sLabel, (int)sizeof(sLabel)) < 0) sLabel[0] = '\0';

    if (xstrcmp(sLabel, "directgate-input"))
    {
        if (*pInputID >= 0 && *pInputID != nDC)
        {
            xlogw("Replacing stale WebRTC fast input channel: pc(%d), oldDc(%d), newDc(%d)",
                nPC, *pInputID, nDC);
            DirectGate_WebRTC_CloseDataChannel(*pInputID);
        }

        *pInputID = nDC;
    }
    else if (xstrcmp(sLabel, "directgate"))
    {
        if (*pDataID >= 0 && *pDataID != nDC)
        {
            xlogw("Replacing stale WebRTC data channel: pc(%d), oldDc(%d), newDc(%d)",
                nPC, *pDataID, nDC);

            DirectGate_WebRTC_CloseDataChannel(*pDataID);
        }

        *pDataID = nDC;
    }
    else
    {
        xlogw("Rejecting unknown WebRTC data channel: pc(%d), dc(%d), label(%s)",
            DirectGate_WebRTC_GetPC(pRTC), nDC, xstrused(sLabel) ? sLabel : "unknown");

        DirectGate_WebRTC_CloseDataChannel(nDC);
        return;
    }

    xlogi("Accepted incoming WebRTC data channel: pc(%d), dc(%d), label(%s), pipefd(%d)",
        nPC, nDC, sLabel, DirectGate_WebRTC_GetPipe(pRTC));
}

void DirectGate_WebRTC_ParseRtcp(const uint8_t *pData, size_t nSize,
                                 uint32_t nMediaSsrc,
                                 xbool_t *pKeyframeRequest, int *pFractionLost)
{
    if (pKeyframeRequest != NULL) *pKeyframeRequest = XFALSE;
    if (pFractionLost != NULL) *pFractionLost = -1;
    XCHECK_VOID_NL((pData != NULL && nSize >= 4));

    /* Browsers deliver compound RTCP: RR + SDES + feedback packets in one
     * datagram. Walk every packet; a PLI hiding behind an RR must still be
     * seen, and the RR report blocks carry the loss signal the adaptive
     * bitrate controller feeds on. */
    size_t nOffset = 0;
    while (nOffset + 4U <= nSize)
    {
        const uint8_t *p = pData + nOffset;
        if ((p[0] >> 6U) != 2U) break; /* RTCP version must be 2 */

        uint8_t nCount = p[0] & 0x1FU;
        uint8_t nType = p[1];
        size_t nLength = ((size_t)((p[2] << 8U) | p[3]) + 1U) * 4U;
        if (nOffset + nLength > nSize) break;

        if (nType == 206 && (nCount == 1 || nCount == 4))
        {
            /* PLI: PT=PSFB(206), FMT=1. FIR: PT=PSFB(206), FMT=4. */
            if (pKeyframeRequest != NULL) *pKeyframeRequest = XTRUE;
        }
        else if (nType == 192)
        {
            /* Some legacy stacks still emit FIR as PT=192. */
            if (pKeyframeRequest != NULL) *pKeyframeRequest = XTRUE;
        }
        else if ((nType == 201 || nType == 200) && nCount > 0)
        {
            /* RR(201): report blocks start after header(4) + SSRC(4).
             * SR(200): after header(4) + SSRC(4) + sender info(20).
             * Each 24-byte block leads with the source SSRC followed by
             * the fraction-lost octet (lost/256 since the last report). */
            size_t nBlockBase = (nType == 200) ? 28U : 8U;
            for (uint8_t i = 0; i < nCount; i++)
            {
                size_t nBlock = nBlockBase + (size_t)i * 24U;
                if (nBlock + 24U > nLength) break;

                uint32_t nReportedSsrc = ((uint32_t)p[nBlock] << 24U) |
                                         ((uint32_t)p[nBlock + 1U] << 16U) |
                                         ((uint32_t)p[nBlock + 2U] << 8U) |
                                         (uint32_t)p[nBlock + 3U];
                if (nMediaSsrc && nReportedSsrc != nMediaSsrc) continue;

                int nFraction = p[nBlock + 4U];
                if (pFractionLost != NULL && nFraction > *pFractionLost) *pFractionLost = nFraction;
            }
        }

        nOffset += nLength;
    }
}

static void DirectGate_WebRTC_OnVideoTrackOpen(int nTrack, void *pPtr)
{
    directgate_webrtc_t *pRTC = (directgate_webrtc_t*)pPtr;
    XCHECK_VOID((pRTC != NULL));

    if (pRTC->nVideoTrackID != nTrack && pRTC->nPendingVideoTrackID != nTrack)
    {
        xlogd("Ignoring stale WebRTC video track open: pc(%d), track(%d), current(%d)",
            DirectGate_WebRTC_GetPC(pRTC), nTrack, DirectGate_WebRTC_GetVideoTrack(pRTC));

        return;
    }

    xbool_t bPending = pRTC->nPendingVideoTrackID == nTrack ? XTRUE : XFALSE;
    xlogi("WebRTC video track opened: pc(%d), track(%d), pt(%u), ssrc(%u), mid(%s), pending(%d)",
        bPending ? pRTC->nPendingPeerConnectionID : DirectGate_WebRTC_GetPC(pRTC), nTrack,
        bPending ? pRTC->nPendingVideoPayloadType : pRTC->nVideoPayloadType,
        bPending ? pRTC->nPendingVideoSsrc : pRTC->nVideoSsrc,
        bPending ? pRTC->sPendingVideoMid : pRTC->sVideoMid, bPending);

    DirectGate_WebRTC_Enqueue(pRTC, DIRECTGATE_WEBRTC_VIDEO_OPEN, nTrack, NULL, 0);
}

static void DirectGate_WebRTC_OnVideoTrackClosed(int nTrack, void *pPtr)
{
    directgate_webrtc_t *pRTC = (directgate_webrtc_t*)pPtr;
    XCHECK_VOID((pRTC != NULL));

    if (pRTC->nVideoTrackID != nTrack && pRTC->nPendingVideoTrackID != nTrack)
    {
        xlogd("Ignoring stale WebRTC video track close: pc(%d), track(%d), current(%d)",
            DirectGate_WebRTC_GetPC(pRTC), nTrack, DirectGate_WebRTC_GetVideoTrack(pRTC));

        return;
    }

    xlogi("WebRTC video track closed: pc(%d), track(%d)", DirectGate_WebRTC_GetPC(pRTC), nTrack);
    DirectGate_WebRTC_Enqueue(pRTC, DIRECTGATE_WEBRTC_VIDEO_CLOSED, nTrack, NULL, 0);
}

static void DirectGate_WebRTC_OnAudioTrackOpen(int nTrack, void *pPtr)
{
    directgate_webrtc_t *pRTC = (directgate_webrtc_t*)pPtr;
    XCHECK_VOID((pRTC != NULL));

    if (pRTC->nAudioTrackID != nTrack && pRTC->nPendingAudioTrackID != nTrack)
    {
        xlogd("Ignoring stale WebRTC audio track open: pc(%d), track(%d), current(%d)",
            DirectGate_WebRTC_GetPC(pRTC), nTrack, DirectGate_WebRTC_GetAudioTrack(pRTC));

        return;
    }

    xbool_t bPending = pRTC->nPendingAudioTrackID == nTrack ? XTRUE : XFALSE;
    xlogi("WebRTC audio track opened: pc(%d), track(%d), pt(%u), ssrc(%u), mid(%s), pending(%d)",
        bPending ? pRTC->nPendingPeerConnectionID : DirectGate_WebRTC_GetPC(pRTC), nTrack,
        bPending ? pRTC->nPendingAudioPayloadType : pRTC->nAudioPayloadType,
        bPending ? pRTC->nPendingAudioSsrc : pRTC->nAudioSsrc,
        bPending ? pRTC->sPendingAudioMid : pRTC->sAudioMid, bPending);

    DirectGate_WebRTC_Enqueue(pRTC, DIRECTGATE_WEBRTC_AUDIO_OPEN, nTrack, NULL, 0);
}

static void DirectGate_WebRTC_OnAudioTrackClosed(int nTrack, void *pPtr)
{
    directgate_webrtc_t *pRTC = (directgate_webrtc_t*)pPtr;
    XCHECK_VOID((pRTC != NULL));

    if (pRTC->nAudioTrackID != nTrack && pRTC->nPendingAudioTrackID != nTrack)
    {
        xlogd("Ignoring stale WebRTC audio track close: pc(%d), track(%d), current(%d)",
            DirectGate_WebRTC_GetPC(pRTC), nTrack, DirectGate_WebRTC_GetAudioTrack(pRTC));

        return;
    }

    xlogi("WebRTC audio track closed: pc(%d), track(%d)", DirectGate_WebRTC_GetPC(pRTC), nTrack);
    DirectGate_WebRTC_Enqueue(pRTC, DIRECTGATE_WEBRTC_AUDIO_CLOSED, nTrack, NULL, 0);
}

static void DirectGate_WebRTC_OnVideoTrackError(int nTrack, const char *pError, void *pPtr)
{
    directgate_webrtc_t *pRTC = (directgate_webrtc_t*)pPtr;
    XCHECK_VOID((pRTC != NULL));

    if (pRTC->nVideoTrackID != nTrack && pRTC->nPendingVideoTrackID != nTrack)
    {
        xlogd("Ignoring stale WebRTC video track error: pc(%d), track(%d), current(%d), error(%s)",
            DirectGate_WebRTC_GetPC(pRTC), nTrack, DirectGate_WebRTC_GetVideoTrack(pRTC),
            pError ? pError : "unknown");

        return;
    }

    xloge("WebRTC video track error: pc(%d), track(%d), error(%s)",
        DirectGate_WebRTC_GetPC(pRTC), nTrack, pError ? pError : "unknown");
}

static void DirectGate_WebRTC_OnVideoTrackMessage(int nTrack, const char *pMessage, int nSize, void *pPtr)
{
    directgate_webrtc_t *pRTC = (directgate_webrtc_t*)pPtr;
    XCHECK_VOID((pRTC != NULL));
    XCHECK_VOID((pMessage != NULL));
    XCHECK_VOID((nSize > 0));

    if (pRTC->nVideoTrackID != nTrack && pRTC->nPendingVideoTrackID != nTrack)
    {
        xlogd("Ignoring stale WebRTC video track message: pc(%d), track(%d), current(%d), bytes(%d)",
            DirectGate_WebRTC_GetPC(pRTC), nTrack, DirectGate_WebRTC_GetVideoTrack(pRTC), nSize);

        return;
    }

    int nFractionLost = -1;
    xbool_t bKeyframeRequest = XFALSE;
    uint32_t nVideoSsrc = (pRTC->nVideoTrackID == nTrack) ? pRTC->nVideoSsrc : pRTC->nPendingVideoSsrc;
    DirectGate_WebRTC_ParseRtcp((const uint8_t*)pMessage, (size_t)nSize, nVideoSsrc, &bKeyframeRequest, &nFractionLost);

    if (bKeyframeRequest && pRTC->nVideoTrackID == nTrack)
    {
        xlogd("Received RTCP keyframe request: pc(%d), track(%d), bytes(%d)",
            DirectGate_WebRTC_GetPC(pRTC), nTrack, nSize);

        DirectGate_WebRTC_Enqueue(pRTC, DIRECTGATE_WEBRTC_VIDEO_KEYFRAME, nTrack, NULL, 0);
    }

    if (nFractionLost >= 0 && pRTC->nVideoTrackID == nTrack)
    {
        /* The callback arguments have been marshalled onto the main loop. */
        pRTC->nVideoFractionLost = nFractionLost;
        pRTC->bVideoLossUpdated = XTRUE;
    }
}

static XSTATUS DirectGate_WebRTC_AddDesktopVideoTrack(directgate_webrtc_t *pRTC,
                                                      int nPC,
                                                      const char *pRemoteSdp,
                                                      xbool_t bPending)
{
    XCHECK((pRTC != NULL), XSTDERR);
    XCHECK((nPC >= 0), XSTDERR);
    XCHECK_NL(pRTC->bVideoEnabled, XSTDERR);

    uint8_t nPayloadType = DIRECTGATE_RTC_H264_PAYLOAD_TYPE;
    char sMid[DIRECTGATE_RTC_VIDEO_MID_SIZE];
    char sProfile[256];
    memset(sMid, 0, sizeof(sMid));
    memset(sProfile, 0, sizeof(sProfile));

    if (!DirectGate_WebRTC_ParseRemoteH264(pRemoteSdp, &nPayloadType,
        sMid, sizeof(sMid), sProfile, sizeof(sProfile)))
    {
        xlogw("Remote WebRTC offer does not advertise H.264 video; media track disabled: pc(%d), dc(%d)",
            DirectGate_WebRTC_GetPC(pRTC), DirectGate_WebRTC_GetDC(pRTC));

        return XSTDERR;
    }

    rtcTrackInit init;
    memset(&init, 0, sizeof(init));
    init.direction = RTC_DIRECTION_SENDONLY;
    init.codec = RTC_CODEC_H264;
    init.payloadType = nPayloadType;
    init.ssrc = DirectGate_WebRTC_RandomU32(0x58485348U);
    init.mid = sMid;
    init.name = "desktop";
    init.msid = "directgate-desktop";
    init.trackId = "desktop-video";
    init.profile = xstrused(sProfile) ? sProfile : NULL;

    int nTrack = rtcAddTrackEx(nPC, &init);
    if (nTrack < 0)
    {
        xlogw("Failed to add WebRTC H.264 video track: pc(%d), dc(%d), ret(%d)",
            DirectGate_WebRTC_GetPC(pRTC), DirectGate_WebRTC_GetDC(pRTC), nTrack);

        return XSTDERR;
    }

    if (bPending)
    {
        pRTC->nPendingVideoTrackID = nTrack;
        pRTC->bPendingVideoOpen = XFALSE;
        pRTC->nPendingVideoPayloadType = nPayloadType;
        pRTC->nPendingVideoSeq = (uint16_t)(DirectGate_WebRTC_RandomU32(1U) & 0xFFFFU);
        pRTC->nPendingVideoSsrc = init.ssrc;
        pRTC->nPendingVideoTimestamp = DirectGate_WebRTC_RandomU32(0x44534b54U);
        pRTC->nPendingVideoLastPtsUs = 0;
        pRTC->bPendingVideoHasTimestamp = XFALSE;
        xstrncpy(pRTC->sPendingVideoMid, sizeof(pRTC->sPendingVideoMid), sMid);
    }
    else
    {
        pRTC->nVideoTrackID = nTrack;
        pRTC->bVideoTrackOpen = XFALSE;
        pRTC->bVideoKeyframeRequested = XFALSE;
        pRTC->nVideoPayloadType = nPayloadType;
        pRTC->nVideoSsrc = init.ssrc;
        pRTC->nVideoSeq = (uint16_t)(DirectGate_WebRTC_RandomU32(1U) & 0xFFFFU);
        pRTC->nVideoTimestamp = DirectGate_WebRTC_RandomU32(0x44534b54U);
        pRTC->nVideoLastPtsUs = 0;
        pRTC->bVideoHasTimestamp = XFALSE;
        pRTC->bVideoLossUpdated = XFALSE;
        pRTC->nVideoFractionLost = -1;
        xstrncpy(pRTC->sVideoMid, sizeof(pRTC->sVideoMid), sMid);
    }

    rtcSetUserPointer(nTrack, pRTC);
    rtcSetOpenCallback(nTrack, DirectGate_WebRTC_QueueVideoTrackOpen);
    rtcSetClosedCallback(nTrack, DirectGate_WebRTC_QueueVideoTrackClosed);
    rtcSetErrorCallback(nTrack, DirectGate_WebRTC_QueueVideoTrackError);
    rtcSetMessageCallback(nTrack, DirectGate_WebRTC_QueueVideoTrackMessage);

    /* Cache outgoing RTP so browser NACKs are answered with retransmissions.
     * Without this the browser waits for a retransmission that never comes,
     * escalates to PLI and forces a full IDR burst - the main source of
     * periodic stutter on lossy links (the answer SDP already advertises
     * nack, so the browser expects it to work). */
    if (rtcChainRtcpNackResponder(nTrack, DIRECTGATE_RTC_NACK_CACHE) < 0)
        xlogw("Failed to chain RTCP NACK responder: pc(%d), track(%d)",
        DirectGate_WebRTC_GetPC(pRTC), nTrack);

    xlogi("Added WebRTC H.264 video track: pc(%d), track(%d), pt(%u), ssrc(%u), mid(%s)",
        nPC, nTrack, nPayloadType, init.ssrc, sMid);

    return XSTDOK;
}

/* Adds the send-only Opus track that matches the browser's recv-only audio
 * m-line. Mirrors AddDesktopVideoTrack: same msid ("directgate-desktop") so the
 * browser groups audio and video into one MediaStream, no RTCP NACK responder
 * (Opus conceals loss with PLC/FEC instead of retransmission). A missing Opus
 * m-line is not an error for the caller - audio is simply unavailable and the
 * video track is untouched. */
static XSTATUS DirectGate_WebRTC_AddDesktopAudioTrack(directgate_webrtc_t *pRTC,
                                                      int nPC,
                                                      const char *pRemoteSdp,
                                                      xbool_t bPending)
{
    XCHECK((pRTC != NULL), XSTDERR);
    XCHECK((nPC >= 0), XSTDERR);
    XCHECK_NL(pRTC->bAudioEnabled, XSTDERR);

    uint8_t nPayloadType = DIRECTGATE_RTC_OPUS_PAYLOAD_TYPE;
    char sMid[DIRECTGATE_RTC_VIDEO_MID_SIZE];
    memset(sMid, 0, sizeof(sMid));

    if (!DirectGate_WebRTC_ParseRemoteOpus(pRemoteSdp, &nPayloadType, sMid, sizeof(sMid)))
    {
        xlogd("Remote WebRTC offer does not advertise Opus audio; audio track disabled: pc(%d), dc(%d)",
            DirectGate_WebRTC_GetPC(pRTC), DirectGate_WebRTC_GetDC(pRTC));

        return XSTDERR;
    }

    rtcTrackInit init;
    memset(&init, 0, sizeof(init));
    init.direction = RTC_DIRECTION_SENDONLY;
    init.codec = RTC_CODEC_OPUS;
    init.payloadType = nPayloadType;
    init.ssrc = DirectGate_WebRTC_RandomU32(0x4453414FU);
    init.mid = sMid;
    init.name = "desktop";
    init.msid = "directgate-desktop";
    init.trackId = "desktop-audio";
    init.profile = NULL;

    int nTrack = rtcAddTrackEx(nPC, &init);
    if (nTrack < 0)
    {
        xlogw("Failed to add WebRTC Opus audio track: pc(%d), dc(%d), ret(%d)",
            DirectGate_WebRTC_GetPC(pRTC), DirectGate_WebRTC_GetDC(pRTC), nTrack);

        return XSTDERR;
    }

    if (bPending)
    {
        pRTC->nPendingAudioTrackID = nTrack;
        pRTC->bPendingAudioOpen = XFALSE;
        pRTC->nPendingAudioPayloadType = nPayloadType;
        pRTC->nPendingAudioSeq = (uint16_t)(DirectGate_WebRTC_RandomU32(1U) & 0xFFFFU);
        pRTC->nPendingAudioSsrc = init.ssrc;
        pRTC->nPendingAudioTimestamp = DirectGate_WebRTC_RandomU32(0x4F505553U);
        pRTC->nPendingAudioLastPtsUs = 0;
        pRTC->bPendingAudioHasTimestamp = XFALSE;
        xstrncpy(pRTC->sPendingAudioMid, sizeof(pRTC->sPendingAudioMid), sMid);
    }
    else
    {
        pRTC->nAudioTrackID = nTrack;
        pRTC->bAudioTrackOpen = XFALSE;
        pRTC->nAudioPayloadType = nPayloadType;
        pRTC->nAudioSsrc = init.ssrc;
        pRTC->nAudioSeq = (uint16_t)(DirectGate_WebRTC_RandomU32(1U) & 0xFFFFU);
        pRTC->nAudioTimestamp = DirectGate_WebRTC_RandomU32(0x4F505553U);
        pRTC->nAudioLastPtsUs = 0;
        pRTC->bAudioHasTimestamp = XFALSE;
        xstrncpy(pRTC->sAudioMid, sizeof(pRTC->sAudioMid), sMid);
    }

    rtcSetUserPointer(nTrack, pRTC);
    rtcSetOpenCallback(nTrack, DirectGate_WebRTC_QueueAudioTrackOpen);
    rtcSetClosedCallback(nTrack, DirectGate_WebRTC_QueueAudioTrackClosed);

    xlogi("Added WebRTC Opus audio track: pc(%d), track(%d), pt(%u), ssrc(%u), mid(%s)",
        nPC, nTrack, nPayloadType, init.ssrc, sMid);

    return XSTDOK;
}

/* The ICE servers of a new peer connection. The background one has STUN only: it is there to find a direct route,
   and a TURN pair, which is up long before a direct one can be, would have it refused before it found any. */
static void DirectGate_WebRTC_InitConfig(const directgate_webrtc_t *pRTC, rtcConfiguration *pConfig,
                                         const char **pServers, xbool_t bStunOnly)
{
    int nCount = 0;

    for (int i = 0; i < pRTC->nIceSrvCount; i++)
    {
        const char *pServer = pRTC->sIceServers[i];
        if (!bStunOnly || !strncmp(pServer, "stun:", 5) || !strncmp(pServer, "stuns:", 6)) pServers[nCount++] = pServer;
    }

    /* The built-in list is STUN only, and does for either */
    memset(pConfig, 0, sizeof(*pConfig));
    pConfig->iceServers = nCount > 0 ? pServers : g_pIceServers;
    pConfig->iceServersCount = nCount > 0 ? nCount : (int)XARR_SIZE(g_pIceServers);
}

/* A peer connection with its data channel, for an offer this side makes: creating the channel starts the offer */
static XSTATUS DirectGate_WebRTC_OpenOfferPeer(directgate_webrtc_t *pRTC, const rtcConfiguration *pConfig, int *pPC, int *pDC)
{
    int nPC = rtcCreatePeerConnection(pConfig);
    XCHECK((nPC >= 0), xthrow("Failed to create peer connection: iceServers(%d)", pConfig->iceServersCount));

    rtcSetUserPointer(nPC, pRTC);
    rtcSetLocalDescriptionCallback(nPC, DirectGate_WebRTC_QueueLocalDescription);
    rtcSetLocalCandidateCallback(nPC, DirectGate_WebRTC_QueueLocalCandidate);
    rtcSetStateChangeCallback(nPC, DirectGate_WebRTC_QueueStateChange);
    rtcSetIceStateChangeCallback(nPC, DirectGate_WebRTC_QueueIceStateChange);
    rtcSetGatheringStateChangeCallback(nPC, DirectGate_WebRTC_QueueGatheringStateChange);
    rtcSetSignalingStateChangeCallback(nPC, DirectGate_WebRTC_QueueSignalingStateChange);

    int nDC = rtcCreateDataChannel(nPC, "directgate");
    if (nDC < 0)
    {
        xloge("Failed to create WebRTC data channel: pc(%d)", nPC);
        DirectGate_WebRTC_DetachPeerConnection(nPC);
        rtcClosePeerConnection(nPC);
        rtcDeletePeerConnection(nPC);
        return XSTDERR;
    }

    rtcSetUserPointer(nDC, pRTC);
    rtcSetOpenCallback(nDC, DirectGate_WebRTC_QueueDataChannelOpen);
    rtcSetClosedCallback(nDC, DirectGate_WebRTC_QueueDataChannelClosed);
    rtcSetErrorCallback(nDC, DirectGate_WebRTC_QueueDataChannelError);
    rtcSetMessageCallback(nDC, DirectGate_WebRTC_QueueDataChannelMessage);

    *pPC = nPC;
    *pDC = nDC;
    return XSTDOK;
}

XSTATUS DirectGate_WebRTC_CreateOffer(directgate_webrtc_t *pRTC)
{
    XCHECK((pRTC != NULL), XSTDERR);

    DirectGate_WebRTC_InitLib(pRTC);

    /* Destroy existing connection if any */
    if (pRTC->nPeerConnectionID >= 0)
        DirectGate_WebRTC_Destroy(pRTC);

    rtcConfiguration config;
    const char *pConfigServers[DIRECTGATE_MAX_ICE_SERVERS];
    DirectGate_WebRTC_InitConfig(pRTC, &config, pConfigServers, XFALSE);

    int nPC = -1;
    int nDC = -1;
    XCHECK_NL((DirectGate_WebRTC_OpenOfferPeer(pRTC, &config, &nPC, &nDC) == XSTDOK), XSTDERR);

    pRTC->nPeerConnectionID = nPC;
    pRTC->nDataChannelID = nDC;

    xlogn("Created WebRTC peer connection: pc(%d), iceServers(%d), generation(%u)",
        nPC, config.iceServersCount, pRTC->nSignalGeneration);

    xlogi("Initiated WebRTC offer, waiting for SDP generation: pc(%d), dc(%d)", nPC, nDC);
    return XSTDOK;
}

XSTATUS DirectGate_WebRTC_CreatePendingOffer(directgate_webrtc_t *pRTC, uint32_t nGeneration)
{
    XCHECK((pRTC != NULL), XSTDERR);
    XCHECK((nGeneration > pRTC->nSignalGeneration), XSTDERR);
    XCHECK_NL((DirectGate_WebRTC_IsConnected(pRTC)), XSTDERR);

    DirectGate_WebRTC_InitLib(pRTC);
    DirectGate_WebRTC_DestroyPending(pRTC);

    const char *pConfigServers[DIRECTGATE_MAX_ICE_SERVERS];
    rtcConfiguration config;
    DirectGate_WebRTC_InitConfig(pRTC, &config, pConfigServers, XTRUE);

    int nPC = -1;
    int nDC = -1;
    XCHECK_NL((DirectGate_WebRTC_OpenOfferPeer(pRTC, &config, &nPC, &nDC) == XSTDOK), XSTDERR);

    pRTC->nPendingPeerConnectionID = nPC;
    pRTC->nPendingDataChannelID = nDC;
    pRTC->nPendingSignalGeneration = nGeneration;

    xlogi("Created background WebRTC peer: pc(%d), dc(%d), stunServers(%d), generation(%u)",
        nPC, nDC, config.iceServersCount, nGeneration);

    return XSTDOK;
}

XSTATUS DirectGate_WebRTC_HandleAnswer(directgate_webrtc_t *pRTC, const char *pSdp)
{
    return DirectGate_WebRTC_ApplyAnswer(pRTC, pSdp, 0);
}

XSTATUS DirectGate_WebRTC_ApplyAnswer(directgate_webrtc_t *pRTC, const char *pSdp, uint32_t nGeneration)
{
    XCHECK((pRTC != NULL), XSTDERR);
    XCHECK((pSdp != NULL), XSTDERR);

    int nPC = pRTC->nPeerConnectionID;
    xbool_t bPending = (nGeneration && nGeneration == pRTC->nPendingSignalGeneration &&
        pRTC->nPendingPeerConnectionID >= 0) ? XTRUE : XFALSE;

    if (bPending) nPC = pRTC->nPendingPeerConnectionID;
    else if (nGeneration && pRTC->nSignalGeneration && nGeneration != pRTC->nSignalGeneration)
    {
        xlogd("Dropping stale WebRTC answer: pc(%d), currentGeneration(%u), answerGeneration(%u)",
            DirectGate_WebRTC_GetPC(pRTC), pRTC->nSignalGeneration, nGeneration);

        return XSTDOK;
    }

    if (nPC < 0)
    {
        xlogw("Dropping WebRTC answer, peer connection not exists: dc(%d)",
            DirectGate_WebRTC_GetDC(pRTC));

        return XSTDERR;
    }

    /* The SDP comes from the JSON parser, which has decoded its escapes */
    int nRet = rtcSetRemoteDescription(nPC, pSdp, "answer");
    if (nRet < 0)
    {
        xloge("Failed to set remote WebRTC answer: pc(%d), ret(%d), pending(%d)", nPC, nRet, bPending);
        return XSTDERR;
    }

    xlogi("Remote WebRTC answer applied, waiting for data channel open: pc(%d), dc(%d), pending(%d)",
        nPC, DirectGate_WebRTC_GetDataChannelForPeer(pRTC, nPC), bPending);

    /* Candidates that came before the answer had no description to go with */
    DirectGate_WebRTC_FlushPendingIce(pRTC);
    return XSTDOK;
}

XSTATUS DirectGate_WebRTC_HandleOffer(directgate_webrtc_t *pRTC, const char *pSdp,
                                      uint32_t nGeneration, xbool_t bBackgroundP2P)
{
    XCHECK((pRTC != NULL), XSTDERR);
    XCHECK((pSdp != NULL), XSTDERR);

    DirectGate_WebRTC_InitLib(pRTC);

    xbool_t bPending = (bBackgroundP2P && pRTC->nPeerConnectionID >= 0 &&
        pRTC->bConnected) ? XTRUE : XFALSE;

    uint32_t nLatestGeneration = pRTC->nSignalGeneration;
    if (pRTC->nPendingSignalGeneration > nLatestGeneration)
        nLatestGeneration = pRTC->nPendingSignalGeneration;

    if (nGeneration && nLatestGeneration && nGeneration <= nLatestGeneration)
    {
        xlogd("Dropping stale or duplicate WebRTC offer: pc(%d), currentGeneration(%u), offerGeneration(%u)",
            DirectGate_WebRTC_GetPC(pRTC), nLatestGeneration, nGeneration);

        return XSTDOK;
    }

    if (bPending)
    {
        /* A failed background attempt never touches the active TURN route. */
        DirectGate_WebRTC_DestroyPending(pRTC);
        pRTC->nPendingSignalGeneration = nGeneration;
    }
    else
    {
        /* Candidates for the new generation can race just ahead of its offer.
         * Preserve them while a genuinely failed active peer is replaced. */
        directgate_pending_ice_t *pPendingIce = pRTC->pPendingIce;
        pRTC->pPendingIce = NULL;
        DirectGate_WebRTC_Destroy(pRTC);
        pRTC->pPendingIce = pPendingIce;
        pRTC->nSignalGeneration = nGeneration;
    }

    rtcConfiguration config;
    const char *pConfigServers[DIRECTGATE_MAX_ICE_SERVERS];
    DirectGate_WebRTC_InitConfig(pRTC, &config, pConfigServers, bPending);

    int nPC = rtcCreatePeerConnection(&config);
    if (nPC < 0)
    {
        if (bPending) DirectGate_WebRTC_DestroyPending(pRTC);
        xloge("Failed to create peer connection: iceServers(%d)", config.iceServersCount);
        return XSTDERR;
    }

    /* What an earlier peer still held back goes out now, and this one's waits, unless the offer has it all */
    DirectGate_WebRTC_ReleaseCandidates(pRTC);
    if (bPending) pRTC->nPendingPeerConnectionID = nPC;
    else pRTC->nPeerConnectionID = nPC;

    if (!DirectGate_WebRTC_IsReflexiveCandidate(pSdp))
    {
        pRTC->nAwaitReflexivePC = nPC;
        pRTC->nHeldIceDueMs = XTime_GetMonoMs() + DIRECTGATE_RTC_HELD_ICE_MS;
    }

    xlogn("Created WebRTC peer connection: pc(%d), dc(%d), iceServers(%d), pending(%d)",
        nPC, bPending ? pRTC->nPendingDataChannelID : DirectGate_WebRTC_GetDC(pRTC),
        config.iceServersCount, bPending);

    /* Set callbacks */
    rtcSetUserPointer(nPC, pRTC);
    rtcSetLocalDescriptionCallback(nPC, DirectGate_WebRTC_QueueLocalDescription);
    rtcSetLocalCandidateCallback(nPC, DirectGate_WebRTC_QueueLocalCandidate);
    rtcSetStateChangeCallback(nPC, DirectGate_WebRTC_QueueStateChange);
    rtcSetDataChannelCallback(nPC, DirectGate_WebRTC_QueueDataChannel);
    rtcSetIceStateChangeCallback(nPC, DirectGate_WebRTC_QueueIceStateChange);
    rtcSetGatheringStateChangeCallback(nPC, DirectGate_WebRTC_QueueGatheringStateChange);
    rtcSetSignalingStateChangeCallback(nPC, DirectGate_WebRTC_QueueSignalingStateChange);

    /* The SDP comes from the JSON parser, which has decoded its escapes */
    if (pRTC->bVideoEnabled)
        (void)DirectGate_WebRTC_AddDesktopVideoTrack(pRTC, nPC, pSdp, bPending);

    if (pRTC->bAudioEnabled)
        (void)DirectGate_WebRTC_AddDesktopAudioTrack(pRTC, nPC, pSdp, bPending);

    /* Set the remote description (offer from client) - this triggers answer generation */
    int nRet = rtcSetRemoteDescription(nPC, pSdp, "offer");
    if (nRet < 0)
    {
        xloge("Failed to set remote WebRTC offer: pc(%d), dc(%d), ret(%d)",
            DirectGate_WebRTC_GetPC(pRTC), DirectGate_WebRTC_GetDC(pRTC), nRet);

        if (bPending) DirectGate_WebRTC_DestroyPending(pRTC);
        else DirectGate_WebRTC_Destroy(pRTC);
        return XSTDERR;
    }

    xlogi("Remote WebRTC offer applied, answer generation pending: pc(%d), dc(%d), pending(%d)",
        nPC, bPending ? pRTC->nPendingDataChannelID : DirectGate_WebRTC_GetDC(pRTC), bPending);

    /* Apply any ICE candidates that arrived before the offer */
    DirectGate_WebRTC_FlushPendingIce(pRTC);

    return XSTDOK;
}

xbool_t DirectGate_WebRTC_IsTcpCandidate(const char *pCandidate)
{
    const char *pCursor = pCandidate;
    while (*pCursor == ' ') pCursor++;

    if (!strncmp(pCursor, "a=", 2)) pCursor += 2;
    if (!strncmp(pCursor, "candidate:", 10)) pCursor += 10;

    /* Skip the foundation and the component id. */
    for (int nField = 0; nField < 2; nField++)
    {
        while (*pCursor && *pCursor != ' ') pCursor++;
        while (*pCursor == ' ') pCursor++;
    }

    if (!*pCursor) return XFALSE;

    size_t nLen = 0;
    while (pCursor[nLen] && pCursor[nLen] != ' ') nLen++;

    return (nLen == 3 &&
            (pCursor[0] == 'u' || pCursor[0] == 'U') &&
            (pCursor[1] == 'd' || pCursor[1] == 'D') &&
            (pCursor[2] == 'p' || pCursor[2] == 'P')) ? XFALSE : XTRUE;
}

XSTATUS DirectGate_WebRTC_HandleIceCandidate(directgate_webrtc_t *pRTC,
                                             const char *pCandidate,
                                             const char *pMid,
                                             uint32_t nGeneration)
{
    XCHECK((pRTC != NULL), XSTDERR);
    XCHECK((pCandidate != NULL), XSTDERR);

    if (!pRTC->bAllowTCP && DirectGate_WebRTC_IsTcpCandidate(pCandidate))
    {
        xlogd("Dropping unusable remote TCP ICE candidate: pc(%d), candidate(%s)",
            DirectGate_WebRTC_GetPC(pRTC), pCandidate);

        return XSTDOK;
    }

    int nTargetPC = pRTC->nPeerConnectionID;

    if (nGeneration && pRTC->nPendingSignalGeneration &&
        nGeneration == pRTC->nPendingSignalGeneration)
    {
        nTargetPC = pRTC->nPendingPeerConnectionID;
    }
    else if (nGeneration && nGeneration != pRTC->nSignalGeneration)
    {
        uint32_t nLatestGeneration = pRTC->nSignalGeneration > pRTC->nPendingSignalGeneration ?
                                     pRTC->nSignalGeneration : pRTC->nPendingSignalGeneration;

        if (!nLatestGeneration || nGeneration > nLatestGeneration)
            return DirectGate_WebRTC_BufferIce(pRTC, pCandidate, pMid, nGeneration);

        xlogd("Dropping stale remote ICE candidate: pc(%d), currentGeneration(%u), candidateGeneration(%u)",
            DirectGate_WebRTC_GetPC(pRTC), nLatestGeneration, nGeneration);

        return XSTDOK;
    }

    if (nTargetPC < 0)
    {
        /* Buffer the candidate as it arrived before the offer was processed */
        return DirectGate_WebRTC_BufferIce(pRTC, pCandidate, pMid, nGeneration);
    }

    /* Use DIRECTGATE_RTC_DEFAULT_MID as fallback when sdpMid is NULL or empty */
    const char *pUseMid = xstrused(pMid) ? pMid : DIRECTGATE_RTC_DEFAULT_MID;
    int nRet = DirectGate_WebRTC_AddCandidate(pRTC, nTargetPC, pCandidate, pUseMid);
    if (nRet < 0)
    {
        xloge("Failed to add remote ICE candidate: pc(%d), dc(%d), ret(%d), mid(%s)",
            nTargetPC, DirectGate_WebRTC_GetDC(pRTC), nRet, pUseMid);

        return XSTDERR;
    }

    return XSTDOK;
}

XSTATUS DirectGate_WebRTC_CommitPending(directgate_webrtc_t *pRTC, uint32_t nGeneration)
{
    XCHECK((pRTC != NULL), XSTDERR);
    if (pRTC->nPendingPeerConnectionID < 0 || (nGeneration && nGeneration != pRTC->nPendingSignalGeneration))
    {
        xlogd("Ignoring stale P2P migration commit: pendingPc(%d), pendingGeneration(%u), generation(%u)",
            pRTC->nPendingPeerConnectionID, pRTC->nPendingSignalGeneration, nGeneration);

        return XSTDOK;
    }

    if (!pRTC->bPendingDirect || !pRTC->bPendingDataOpen || (pRTC->bVideoEnabled && !pRTC->bPendingVideoOpen))
    {
        xlogw("Ignoring premature P2P migration commit: pendingPc(%d), direct(%d), dataOpen(%d), videoOpen(%d)",
            pRTC->nPendingPeerConnectionID, pRTC->bPendingDirect,
            pRTC->bPendingDataOpen, pRTC->bPendingVideoOpen);

        return XSTDERR;
    }

    DirectGate_WebRTC_PromotePending(pRTC);
    return XSTDOK;
}

XSTATUS DirectGate_WebRTC_CommitDrained(directgate_webrtc_t *pRTC, uint32_t nGeneration)
{
    XCHECK((pRTC != NULL), XSTDERR);
    if (pRTC->nPendingPeerConnectionID < 0 || (nGeneration && nGeneration != pRTC->nPendingSignalGeneration))
    {
        xlogd("Ignoring stale drained P2P migration commit: pendingPc(%d), pendingGeneration(%u), generation(%u)",
            pRTC->nPendingPeerConnectionID, pRTC->nPendingSignalGeneration, nGeneration);

        return XSTDERR;
    }

    if (!DirectGate_WebRTC_CanPromote(pRTC))
    {
        xlogw("Ignoring premature drained P2P migration commit: pendingPc(%d), direct(%d), dataOpen(%d)",
            pRTC->nPendingPeerConnectionID, pRTC->bPendingDirect, pRTC->bPendingDataOpen);

        return XSTDERR;
    }

    int nOldPC = pRTC->nPeerConnectionID;
    DirectGate_WebRTC_SwapPending(pRTC, XTRUE);

    xlogn("Moved to the direct peer, the old one drains: pc(%d), dc(%d), oldPc(%d), oldDc(%d)",
        pRTC->nPeerConnectionID, pRTC->nDataChannelID, nOldPC, pRTC->nRetiringDataChannelID);

    return XSTDOK;
}

XSTATUS DirectGate_WebRTC_SendRetiring(directgate_webrtc_t *pRTC, const uint8_t *pData, size_t nLen)
{
    XCHECK((pRTC != NULL), XSTDERR);
    XCHECK((pData != NULL), XSTDERR);
    XCHECK((nLen > 0 && nLen <= INT_MAX), XSTDERR);
    XCHECK_NL((pRTC->nRetiringDataChannelID >= 0), XSTDERR);

    int nRet = rtcSendMessage(pRTC->nRetiringDataChannelID, (const char*)pData, (int)nLen);
    return (nRet >= 0) ? XSTDOK : XSTDERR;
}

xbool_t DirectGate_WebRTC_IsRetiring(const directgate_webrtc_t *pRTC)
{
    XCHECK_NL((pRTC != NULL), XFALSE);
    return pRTC->nRetiringDataChannelID >= 0 ? XTRUE : XFALSE;
}

/* The offering side's swap: the background peer takes over, the old one goes, and what the new channel brought
   meanwhile is dispatched before anything that comes after it. Its owner takes note with TakeSwapped. */
XSTATUS DirectGate_WebRTC_PromoteOffered(directgate_webrtc_t *pRTC, xbool_t bRelease)
{
    XCHECK((pRTC != NULL), XSTDERR);
    XCHECK_NL((pRTC->bOfferer && pRTC->nPendingPeerConnectionID >= 0 && pRTC->bPendingDataOpen), XSTDERR);

    if (bRelease)
    {
        directgate_webrtc_event_t **pTail = &pRTC->pReleaseHead;
        while (*pTail != NULL) pTail = &(*pTail)->pNext;
        *pTail = pRTC->pHeldHead;
    }
    else DirectGate_WebRTC_DiscardList(pRTC->pHeldHead);

    size_t nHeld = pRTC->nHeldBytes;
    pRTC->pHeldHead = NULL;
    pRTC->pHeldTail = NULL;
    pRTC->nHeldBytes = 0;
    pRTC->bSwapCommitted = XFALSE;
    pRTC->bOldClosed = XFALSE;

    int nOldPC = pRTC->nPeerConnectionID;
    DirectGate_WebRTC_SwapPending(pRTC, XFALSE);
    pRTC->bSwapped = XTRUE;

    xlogn("Moved to the direct peer: pc(%d), dc(%d), oldPc(%d), generation(%u), heldBytes(%zu), released(%d)",
        pRTC->nPeerConnectionID, pRTC->nDataChannelID, nOldPC, pRTC->nSignalGeneration, nHeld, bRelease);

    /* Called off the queue's dispatch, the held messages still go out on the next pass */
    if (pRTC->pReleaseHead != NULL) DirectGate_WebRTC_NotifyPipe(pRTC);
    return XSTDOK;
}

void DirectGate_WebRTC_DropPending(directgate_webrtc_t *pRTC)
{
    XCHECK_VOID_NL((pRTC != NULL && pRTC->nPendingPeerConnectionID >= 0));
    DirectGate_WebRTC_DestroyPending(pRTC);
}

xbool_t DirectGate_WebRTC_HasPending(const directgate_webrtc_t *pRTC)
{
    XCHECK_NL((pRTC != NULL), XFALSE);
    return pRTC->nPendingPeerConnectionID >= 0 ? XTRUE : XFALSE;
}

xbool_t DirectGate_WebRTC_IsPendingReady(const directgate_webrtc_t *pRTC)
{
    XCHECK_NL((pRTC != NULL), XFALSE);
    return (pRTC->nPendingPeerConnectionID >= 0 && pRTC->bPendingDirect && pRTC->bPendingDataOpen) ? XTRUE : XFALSE;
}

xbool_t DirectGate_WebRTC_TakeSwapped(directgate_webrtc_t *pRTC)
{
    XCHECK_NL((pRTC != NULL && pRTC->bSwapped), XFALSE);
    pRTC->bSwapped = XFALSE;
    return XTRUE;
}

XSTATUS DirectGate_WebRTC_Send(directgate_webrtc_t *pRTC, const uint8_t *pData, size_t nLen)
{
    XCHECK((pRTC != NULL), XSTDERR);
    XCHECK((pData != NULL), XSTDERR);
    XCHECK((nLen > 0 && nLen <= INT_MAX), XSTDERR);

    XCHECK_NL((pRTC->nPeerConnectionID >= 0), XSTDERR);
    XCHECK_NL(pRTC->bConnected, XSTDERR);

    int nRet = rtcSendMessage(pRTC->nDataChannelID, (const char*)pData, (int)nLen);
    return (nRet >= 0) ? XSTDOK : XSTDERR;
}

xbool_t DirectGate_WebRTC_IsConnected(const directgate_webrtc_t *pRTC)
{
    XCHECK_NL((pRTC != NULL), XFALSE);
    return pRTC->bConnected && pRTC->nDataChannelID >= 0;
}

void DirectGate_WebRTC_NoteSendFailure(directgate_webrtc_t *pRTC)
{
    XCHECK_VOID_NL((pRTC != NULL));
    if (pRTC->nDataChannelID >= 0 && rtcIsOpen(pRTC->nDataChannelID)) return;
    pRTC->bConnected = XFALSE;
}

xbool_t DirectGate_WebRTC_IsRelay(const directgate_webrtc_t *pRTC)
{
    XCHECK_NL((pRTC != NULL), XFALSE);
    return pRTC->bActiveRelay ? XTRUE : XFALSE;
}

int DirectGate_WebRTC_GetBufferedAmount(const directgate_webrtc_t *pRTC)
{
    XCHECK((pRTC != NULL), XSTDERR);
    XCHECK_NL((pRTC->nDataChannelID >= 0), XSTDERR);
    int nBuffered = rtcGetBufferedAmount(pRTC->nDataChannelID);

    /* What a retired channel still drains was sent and has not gone yet: what is paced by this waits for it too,
       so the other side, which holds the new channel's messages until the old one's end, holds little */
    if (nBuffered >= 0 && pRTC->nRetiringDataChannelID >= 0)
    {
        int nRetiring = rtcGetBufferedAmount(pRTC->nRetiringDataChannelID);
        if (nRetiring > 0) nBuffered = nRetiring > INT_MAX - nBuffered ? INT_MAX : nBuffered + nRetiring;
    }

    return nBuffered;
}

void DirectGate_WebRTC_SetVideoEnabled(directgate_webrtc_t *pRTC, xbool_t bEnabled)
{
    XCHECK_VOID_NL((pRTC != NULL));
    pRTC->bVideoEnabled = bEnabled ? XTRUE : XFALSE;
}

xbool_t DirectGate_WebRTC_HasVideoTrack(const directgate_webrtc_t *pRTC)
{
    XCHECK_NL((pRTC != NULL), XFALSE);
    return pRTC->nVideoTrackID >= 0 ? XTRUE : XFALSE;
}

xbool_t DirectGate_WebRTC_IsVideoOpen(const directgate_webrtc_t *pRTC)
{
    XCHECK_NL((pRTC != NULL), XFALSE);
    if (pRTC->nVideoTrackID < 0) return XFALSE;
    if (pRTC->bVideoTrackOpen) return XTRUE;
    return rtcIsOpen(pRTC->nVideoTrackID) ? XTRUE : XFALSE;
}

void DirectGate_WebRTC_SetAudioEnabled(directgate_webrtc_t *pRTC, xbool_t bEnabled)
{
    XCHECK_VOID_NL((pRTC != NULL));
    pRTC->bAudioEnabled = bEnabled ? XTRUE : XFALSE;
}

xbool_t DirectGate_WebRTC_HasAudioTrack(const directgate_webrtc_t *pRTC)
{
    XCHECK_NL((pRTC != NULL), XFALSE);
    return pRTC->nAudioTrackID >= 0 ? XTRUE : XFALSE;
}

xbool_t DirectGate_WebRTC_IsAudioOpen(const directgate_webrtc_t *pRTC)
{
    XCHECK_NL((pRTC != NULL), XFALSE);
    if (pRTC->nAudioTrackID < 0) return XFALSE;
    if (pRTC->bAudioTrackOpen) return XTRUE;
    return rtcIsOpen(pRTC->nAudioTrackID) ? XTRUE : XFALSE;
}

xbool_t DirectGate_WebRTC_TakeVideoKeyframeRequest(directgate_webrtc_t *pRTC)
{
    XCHECK_NL((pRTC != NULL), XFALSE);
    if (!pRTC->bVideoKeyframeRequested) return XFALSE;
    pRTC->bVideoKeyframeRequested = XFALSE;
    return XTRUE;
}

xbool_t DirectGate_WebRTC_TakeVideoLossReport(directgate_webrtc_t *pRTC, uint8_t *pFractionLost)
{
    XCHECK_NL((pRTC != NULL), XFALSE);
    if (!pRTC->bVideoLossUpdated) return XFALSE;

    int nFraction = pRTC->nVideoFractionLost;
    pRTC->bVideoLossUpdated = XFALSE;
    if (nFraction < 0) return XFALSE;

    if (pFractionLost != NULL)
        *pFractionLost = (uint8_t)(nFraction > 255 ? 255 : nFraction);

    return XTRUE;
}

static uint32_t DirectGate_WebRTC_NextVideoTimestamp(directgate_webrtc_t *pRTC,
                                                     uint64_t nPtsUs,
                                                     xbool_t bPending)
{
    XCHECK((pRTC != NULL), 0);

    xbool_t *pHasTimestamp = bPending ? &pRTC->bPendingVideoHasTimestamp : &pRTC->bVideoHasTimestamp;
    uint64_t *pLastPtsUs = bPending ? &pRTC->nPendingVideoLastPtsUs : &pRTC->nVideoLastPtsUs;
    uint32_t *pTimestamp = bPending ? &pRTC->nPendingVideoTimestamp : &pRTC->nVideoTimestamp;

    if (!*pHasTimestamp)
    {
        *pHasTimestamp = XTRUE;
        *pLastPtsUs = nPtsUs;
        return *pTimestamp;
    }

    uint32_t nDelta = DIRECTGATE_RTC_VIDEO_CLOCK_RATE / 30U;
    if (nPtsUs > *pLastPtsUs)
    {
        uint64_t nPtsDelta = nPtsUs - *pLastPtsUs;
        uint64_t nRtpDelta = (nPtsDelta * DIRECTGATE_RTC_VIDEO_CLOCK_RATE) / 1000000ULL;
        if (nRtpDelta > 0 && nRtpDelta < UINT32_MAX) nDelta = (uint32_t)nRtpDelta;
    }

    *pTimestamp += nDelta;
    *pLastPtsUs = nPtsUs;
    return *pTimestamp;
}

/* Advances the 48 kHz Opus RTP timestamp from the frame PTS, mirroring the
 * video helper. *pFirst reports the first packet of the stream so the caller
 * can set the RTP marker bit (RFC 7587 start-of-talkspurt). A measured PTS gap
 * naturally inserts the right timestamp jump, so a dropped capture frame keeps
 * audio and video presentation aligned instead of drifting. */
static uint32_t DirectGate_WebRTC_NextAudioTimestamp(directgate_webrtc_t *pRTC,
                                                     uint64_t nPtsUs,
                                                     xbool_t bPending,
                                                     xbool_t *pFirst)
{
    XCHECK((pRTC != NULL), 0);

    xbool_t *pHasTimestamp = bPending ? &pRTC->bPendingAudioHasTimestamp : &pRTC->bAudioHasTimestamp;
    uint64_t *pLastPtsUs = bPending ? &pRTC->nPendingAudioLastPtsUs : &pRTC->nAudioLastPtsUs;
    uint32_t *pTimestamp = bPending ? &pRTC->nPendingAudioTimestamp : &pRTC->nAudioTimestamp;

    if (pFirst != NULL) *pFirst = XFALSE;

    if (!*pHasTimestamp)
    {
        *pHasTimestamp = XTRUE;
        *pLastPtsUs = nPtsUs;

        if (pFirst != NULL) *pFirst = XTRUE;
        return *pTimestamp;
    }

    uint32_t nDelta = DIRECTGATE_RTC_OPUS_FRAME_SAMPLES;
    if (nPtsUs > *pLastPtsUs)
    {
        uint64_t nPtsDelta = nPtsUs - *pLastPtsUs;
        uint64_t nRtpDelta = (nPtsDelta * DIRECTGATE_RTC_AUDIO_CLOCK_RATE) / 1000000ULL;
        if (nRtpDelta > 0 && nRtpDelta < UINT32_MAX) nDelta = (uint32_t)nRtpDelta;
    }

    *pTimestamp += nDelta;
    *pLastPtsUs = nPtsUs;
    return *pTimestamp;
}

static XSTATUS DirectGate_WebRTC_SendRtpPacket(directgate_webrtc_t *pRTC,
                                               const uint8_t *pPayload,
                                               size_t nPayloadLen,
                                               uint32_t nTimestamp,
                                               xbool_t bMarker,
                                               xbool_t bPending)
{
    XCHECK((pRTC != NULL), XSTDERR);
    XCHECK((pPayload != NULL && nPayloadLen > 0), XSTDERR);
    XCHECK((nPayloadLen <= DIRECTGATE_RTC_RTP_MAX_PAYLOAD), XSTDERR);

    int nTrack = bPending ? pRTC->nPendingVideoTrackID : pRTC->nVideoTrackID;
    uint16_t *pSeq = bPending ? &pRTC->nPendingVideoSeq : &pRTC->nVideoSeq;
    uint8_t nPayloadType = bPending ? pRTC->nPendingVideoPayloadType : pRTC->nVideoPayloadType;
    uint32_t nSsrc = bPending ? pRTC->nPendingVideoSsrc : pRTC->nVideoSsrc;
    XCHECK_NL((nTrack >= 0), XSTDERR);

    if (bPending)
    {
        XCHECK_NL((pRTC->bPendingVideoOpen || rtcIsOpen(nTrack)), XSTDERR);
    }
    else
    {
        XCHECK_NL(DirectGate_WebRTC_IsVideoOpen(pRTC), XSTDERR);
    }

    uint8_t packet[DIRECTGATE_RTC_RTP_HEADER_BYTES + DIRECTGATE_RTC_RTP_MAX_PAYLOAD];
    uint16_t nSeq = (*pSeq)++;
    DirectGate_WebRTC_WriteRtpHeader(packet, nPayloadType, nSsrc, nSeq, nTimestamp, bMarker);
    memcpy(packet + DIRECTGATE_RTC_RTP_HEADER_BYTES, pPayload, nPayloadLen);

    int nRet = rtcSendMessage(nTrack, (const char*)packet,
        (int)(DIRECTGATE_RTC_RTP_HEADER_BYTES + nPayloadLen));

    return (nRet >= 0) ? XSTDOK : XSTDERR;
}

static XSTATUS DirectGate_WebRTC_SendH264Nal(directgate_webrtc_t *pRTC,
                                             const uint8_t *pNal,
                                             size_t nNalLen,
                                             uint32_t nTimestamp,
                                             xbool_t bMarker,
                                             xbool_t bPending)
{
    XCHECK((pRTC != NULL), XSTDERR);
    XCHECK((pNal != NULL && nNalLen > 0), XSTDERR);

    if (nNalLen <= DIRECTGATE_RTC_RTP_MAX_PAYLOAD)
        return DirectGate_WebRTC_SendRtpPacket(pRTC, pNal, nNalLen, nTimestamp, bMarker, bPending);

    uint8_t nHeader = pNal[0];
    uint8_t nFuIndicator = (uint8_t)((nHeader & 0xE0U) | DIRECTGATE_RTC_H264_FU_A);
    uint8_t nNalType = (uint8_t)(nHeader & 0x1FU);
    size_t nBodyLen = nNalLen - 1U;
    size_t nOffset = 0;
    size_t nMaxFragment = DIRECTGATE_RTC_RTP_MAX_PAYLOAD - 2U;
    const uint8_t *pBody = pNal + 1;

    while (nOffset < nBodyLen)
    {
        size_t nFragment = nBodyLen - nOffset;
        if (nFragment > nMaxFragment)
            nFragment = nMaxFragment;

        xbool_t bStart = (nOffset == 0) ? XTRUE : XFALSE;
        xbool_t bEnd = (nOffset + nFragment >= nBodyLen) ? XTRUE : XFALSE;
        uint8_t payload[DIRECTGATE_RTC_RTP_MAX_PAYLOAD];

        payload[0] = nFuIndicator;
        payload[1] = (uint8_t)((bStart ? DIRECTGATE_RTC_H264_START : 0U) |
            (bEnd ? DIRECTGATE_RTC_H264_END : 0U) | nNalType);
        memcpy(payload + 2, pBody + nOffset, nFragment);

        if (DirectGate_WebRTC_SendRtpPacket(pRTC, payload, nFragment + 2U,
            nTimestamp, (bMarker && bEnd) ? XTRUE : XFALSE, bPending) < 0) return XSTDERR;

        nOffset += nFragment;
    }

    return XSTDOK;
}

static XSTATUS DirectGate_WebRTC_SendH264AnnexBToPeer(directgate_webrtc_t *pRTC,
                                                      const uint8_t *pData,
                                                      size_t nLen,
                                                      uint64_t nPtsUs,
                                                      xbool_t bPending)
{
    XCHECK((pRTC != NULL), XSTDERR);
    XCHECK((pData != NULL && nLen > 0), XSTDERR);

    if (bPending)
    {
        XCHECK_NL((pRTC->nPendingVideoTrackID >= 0 && pRTC->bPendingVideoOpen), XSTDERR);
    }
    else
    {
        XCHECK_NL((pRTC->nVideoTrackID >= 0), XSTDERR);
        XCHECK_NL(DirectGate_WebRTC_IsVideoOpen(pRTC), XSTDERR);
    }

    const uint8_t *pEnd = pData + nLen;
    const uint8_t *pStart = DirectGate_WebRTC_FindStartCode(pData, pEnd, NULL);
    uint32_t nTimestamp = DirectGate_WebRTC_NextVideoTimestamp(pRTC, nPtsUs, bPending);

    if (pStart == NULL)
        return DirectGate_WebRTC_SendH264Nal(pRTC, pData, nLen, nTimestamp, XTRUE, bPending);

    const uint8_t *pCursor = pStart;
    while (pCursor != NULL && pCursor < pEnd)
    {
        size_t nCurrentStartLen = 0;
        const uint8_t *pNalStart = DirectGate_WebRTC_FindStartCode(pCursor, pEnd, &nCurrentStartLen);
        if (pNalStart == NULL) break;

        const uint8_t *pNal = pNalStart + nCurrentStartLen;
        const uint8_t *pNext = DirectGate_WebRTC_FindStartCode(pNal, pEnd, NULL);
        const uint8_t *pNalEnd = pNext != NULL ? pNext : pEnd;
        while (pNalEnd > pNal && pNalEnd[-1] == 0) pNalEnd--;

        if (pNalEnd > pNal)
        {
            xbool_t bMarker = (pNext == NULL) ? XTRUE : XFALSE;
            if (DirectGate_WebRTC_SendH264Nal(pRTC, pNal, (size_t)(pNalEnd - pNal), nTimestamp, bMarker, bPending) < 0)
                return XSTDERR;
        }

        pCursor = pNext;
    }

    return XSTDOK;
}

XSTATUS DirectGate_WebRTC_SendH264AnnexB(directgate_webrtc_t *pRTC,
                                         const uint8_t *pData,
                                         size_t nLen,
                                         uint64_t nPtsUs)
{
    XSTATUS nStatus = DirectGate_WebRTC_SendH264AnnexBToPeer(pRTC, pData, nLen, nPtsUs, XFALSE);
    if (nStatus < 0) return nStatus;

    /* Once the background track is open, feed it the same encoded access
     * units while TURN remains active. The browser commits only after this
     * track has delivered media, so promotion has no frozen-frame gap. */
    if (pRTC->nPendingVideoTrackID >= 0 && pRTC->bPendingVideoOpen)
        (void)DirectGate_WebRTC_SendH264AnnexBToPeer(pRTC, pData, nLen, nPtsUs, XTRUE);

    return XSTDOK;
}

static XSTATUS DirectGate_WebRTC_SendOpusToPeer(directgate_webrtc_t *pRTC,
                                                const uint8_t *pData,
                                                size_t nLen,
                                                uint64_t nPtsUs,
                                                xbool_t bPending)
{
    XCHECK((pRTC != NULL), XSTDERR);
    XCHECK((pData != NULL && nLen > 0), XSTDERR);
    XCHECK((nLen <= DIRECTGATE_RTC_RTP_MAX_PAYLOAD), XSTDERR);

    int nTrack = bPending ? pRTC->nPendingAudioTrackID : pRTC->nAudioTrackID;
    uint16_t *pSeq = bPending ? &pRTC->nPendingAudioSeq : &pRTC->nAudioSeq;
    uint8_t nPayloadType = bPending ? pRTC->nPendingAudioPayloadType : pRTC->nAudioPayloadType;
    uint32_t nSsrc = bPending ? pRTC->nPendingAudioSsrc : pRTC->nAudioSsrc;
    XCHECK_NL((nTrack >= 0), XSTDERR);

    if (bPending) { XCHECK_NL((pRTC->bPendingAudioOpen || rtcIsOpen(nTrack)), XSTDERR); }
    else { XCHECK_NL(DirectGate_WebRTC_IsAudioOpen(pRTC), XSTDERR); }

    xbool_t bFirst = XFALSE;
    uint32_t nTimestamp = DirectGate_WebRTC_NextAudioTimestamp(pRTC, nPtsUs, bPending, &bFirst);

    uint8_t packet[DIRECTGATE_RTC_RTP_HEADER_BYTES + DIRECTGATE_RTC_RTP_MAX_PAYLOAD];
    uint16_t nSeq = (*pSeq)++;
    DirectGate_WebRTC_WriteRtpHeader(packet, nPayloadType, nSsrc, nSeq, nTimestamp, bFirst);
    memcpy(packet + DIRECTGATE_RTC_RTP_HEADER_BYTES, pData, nLen);

    int nRet = rtcSendMessage(nTrack, (const char*)packet,
        (int)(DIRECTGATE_RTC_RTP_HEADER_BYTES + nLen));

    return (nRet >= 0) ? XSTDOK : XSTDERR;
}

XSTATUS DirectGate_WebRTC_SendOpus(directgate_webrtc_t *pRTC,
                                   const uint8_t *pData,
                                   size_t nLen,
                                   uint64_t nPtsUs)
{
    XSTATUS nStatus = DirectGate_WebRTC_SendOpusToPeer(pRTC, pData, nLen, nPtsUs, XFALSE);
    if (nStatus < 0) return nStatus;

    /* Feed the background P2P audio track too while it is open, so promotion
     * carries audio through without a gap (mirrors the video path). */
    if (pRTC->nPendingAudioTrackID >= 0 && pRTC->bPendingAudioOpen)
        (void)DirectGate_WebRTC_SendOpusToPeer(pRTC, pData, nLen, nPtsUs, XTRUE);

    return XSTDOK;
}

static void DirectGate_WebRTC_DispatchDataCb(directgate_webrtc_t *pRTC, directgate_webrtc_event_t *pEvt)
{
    XCHECK_VOID((pRTC != NULL));
    XCHECK_VOID((pEvt != NULL));
    XCHECK_VOID_NL((pRTC->dataCb != NULL));

    xlogt("Dispatching WebRTC data callback: pc(%d), dc(%d), bytes(%zu)",
        DirectGate_WebRTC_GetPC(pRTC), DirectGate_WebRTC_GetDC(pRTC), pEvt->nLength);

    pRTC->dataCb(pEvt->pData, pEvt->nLength, pRTC->pDataCtx);
}

static void DirectGate_WebRTC_DispatchSignalCb(directgate_webrtc_t *pRTC, directgate_webrtc_event_t *pEvt)
{
    XCHECK_VOID((pRTC != NULL));
    XCHECK_VOID((pEvt != NULL));
    XCHECK_VOID_NL((pRTC->signalCb != NULL));

    xlogd("Dispatching WebRTC signal callback: pc(%d), dc(%d), bytes(%zu)",
        DirectGate_WebRTC_GetPC(pRTC), DirectGate_WebRTC_GetDC(pRTC), pEvt->nLength);

    pRTC->signalCb((const char*)pEvt->pData, pEvt->nLength, pRTC->pSignalCtx);
}

/* Holds a message of the background peer's channel until the swap (offering side). Past what may be held,
   the peer is given up - and what it held with it - as a peer that could not keep up: the old route stays. */
static void DirectGate_WebRTC_Hold(directgate_webrtc_t *pRTC, directgate_webrtc_event_t *pEvt)
{
    if (pEvt->nLength > DIRECTGATE_RTC_HELD_MAX_BYTES - pRTC->nHeldBytes)
    {
        xlogw("Background WebRTC peer brought more than may be held, giving it up: pc(%d), heldBytes(%zu)",
            pRTC->nPendingPeerConnectionID, pRTC->nHeldBytes);

        DirectGate_WebRTC_DiscardEvent(pEvt);
        DirectGate_WebRTC_DestroyPending(pRTC);
        return;
    }

    pEvt->pNext = NULL;
    if (pRTC->pHeldTail != NULL) pRTC->pHeldTail->pNext = pEvt;
    else pRTC->pHeldHead = pEvt;

    pRTC->pHeldTail = pEvt;
    pRTC->nHeldBytes += pEvt->nLength;
}

/* What a swap handed back came in before everything still queued: it goes first */
static directgate_webrtc_event_t* DirectGate_WebRTC_TakeReleased(directgate_webrtc_t *pRTC, directgate_webrtc_event_t *pHead)
{
    directgate_webrtc_event_t *pReleased = pRTC->pReleaseHead;
    directgate_webrtc_event_t *pTail = pReleased;
    pRTC->pReleaseHead = NULL;

    while (pTail->pNext != NULL) pTail = pTail->pNext;
    pTail->pNext = pHead;
    return pReleased;
}

void DirectGate_WebRTC_ProcessQueue(directgate_webrtc_t *pRTC)
{
    XCHECK_VOID((pRTC != NULL));
    if (pRTC->pDispatchAlive != NULL) return;
    xbool_t bAlive = XTRUE;
    pRTC->pDispatchAlive = &bAlive;

    /* Drain notification bytes from pipe */
    DirectGate_WebRTC_DrainPipe(pRTC);

    XSync_Lock(&pRTC->queueLock);
    xbool_t bQueueFailed = pRTC->bQueueFailed;
    XSync_Unlock(&pRTC->queueLock);

    if (bQueueFailed)
    {
        /* Reliable messages cannot be silently dropped. Fail this transport
         * and let the normal session/reconnect path handle the interruption. */
        xloge("Closing WebRTC transport after event queue overflow or allocation failure");
        DirectGate_WebRTC_Destroy(pRTC);
        return;
    }

    if (pRTC->nRetiringPeerConnectionID >= 0)
        DirectGate_WebRTC_CheckRetiring(pRTC, XTime_GetMonoMs());

    directgate_webrtc_event_t *pHead;
    pHead = XSell_WebRTC_DetachQueue(pRTC);

    /* Dispatch events in order on the main thread */
    while (pHead != NULL || pRTC->pReleaseHead != NULL)
    {
        if (pRTC->pReleaseHead != NULL) pHead = DirectGate_WebRTC_TakeReleased(pRTC, pHead);
        directgate_webrtc_event_t *pEvt = pHead;
        pHead = pHead->pNext;

        if (pEvt->eType == DIRECTGATE_WEBRTC_CLOSED && pEvt->nSourceID >= 0 && pEvt->nSourceID == pRTC->nRetiringDataChannelID)
        {
            DirectGate_WebRTC_DestroyRetiring(pRTC);
            free(pEvt->pData);
            free(pEvt);
            continue;
        }

        /* The offering side's background channel: nothing of it is dispatched before the swap */
        if (pEvt->eType == DIRECTGATE_WEBRTC_DATA &&
            pRTC->bOfferer && pEvt->nSourceID >= 0 &&
            pEvt->nSourceID == pRTC->nPendingDataChannelID)
        {
            DirectGate_WebRTC_Hold(pRTC, pEvt);
            continue;
        }

        if (pEvt->eType == DIRECTGATE_WEBRTC_CALLBACK)
        {
            if (pEvt->dispatch != NULL) pEvt->dispatch(pEvt, pRTC);
            free(pEvt->pData);
            free(pEvt);
            continue;
        }

        xbool_t bPendingSource = XFALSE;

        if (pEvt->nSourceID >= 0 && pEvt->eType != DIRECTGATE_WEBRTC_SIGNAL)
        {
            xbool_t bVideoEvent =
                (pEvt->eType == DIRECTGATE_WEBRTC_VIDEO_OPEN ||
                 pEvt->eType == DIRECTGATE_WEBRTC_VIDEO_CLOSED ||
                 pEvt->eType == DIRECTGATE_WEBRTC_VIDEO_KEYFRAME) ? XTRUE : XFALSE;

            xbool_t bAudioEvent =
                (pEvt->eType == DIRECTGATE_WEBRTC_AUDIO_OPEN ||
                 pEvt->eType == DIRECTGATE_WEBRTC_AUDIO_CLOSED) ? XTRUE : XFALSE;

            xbool_t bInputEvent =
                (pEvt->eType == DIRECTGATE_WEBRTC_INPUT_OPEN ||
                 pEvt->eType == DIRECTGATE_WEBRTC_INPUT_CLOSED) ? XTRUE : XFALSE;

            int nCurrent = bVideoEvent ? pRTC->nVideoTrackID :
                (bAudioEvent ? pRTC->nAudioTrackID :
                (bInputEvent ? pRTC->nInputDataChannelID : pRTC->nDataChannelID));

            int nPending = bVideoEvent ? pRTC->nPendingVideoTrackID :
                (bAudioEvent ? pRTC->nPendingAudioTrackID :
                (bInputEvent ? pRTC->nPendingInputDataChannelID : pRTC->nPendingDataChannelID));

            if (pEvt->eType == DIRECTGATE_WEBRTC_PENDING_DIRECT ||
                pEvt->eType == DIRECTGATE_WEBRTC_PENDING_FAILED)
            {
                nCurrent = -1;
                nPending = pRTC->nPendingPeerConnectionID;
            }

            /* Payloads may arrive on either data channel. OPEN/CLOSED stay
             * channel-specific so losing the replaceable-input channel can
             * never mark the reliable session disconnected. */
            if (pEvt->eType == DIRECTGATE_WEBRTC_DATA &&
                (pEvt->nSourceID == pRTC->nDataChannelID ||
                 pEvt->nSourceID == pRTC->nInputDataChannelID ||
                 pEvt->nSourceID == pRTC->nPendingDataChannelID ||
                 pEvt->nSourceID == pRTC->nPendingInputDataChannelID))
            {
                nCurrent = pEvt->nSourceID;
                nPending = pEvt->nSourceID;
            }

            if (pEvt->nSourceID == nPending)
            {
                bPendingSource = XTRUE;
            }
            else if (pEvt->nSourceID != nCurrent)
            {
                xlogd("Dropping stale WebRTC queue event: pc(%d), source(%d), current(%d), type(%d)",
                    DirectGate_WebRTC_GetPC(pRTC), pEvt->nSourceID, nCurrent, (int)pEvt->eType);

                free(pEvt->pData);
                free(pEvt);
                continue;
            }
        }

        switch (pEvt->eType)
        {
            case DIRECTGATE_WEBRTC_OPEN:
            {
                if (bPendingSource)
                {
                    pRTC->bPendingDataOpen = XTRUE;
                    xlogn("Background P2P data channel is ready: pc(%d), dc(%d)",
                        pRTC->nPendingPeerConnectionID, pEvt->nSourceID);

                    DirectGate_WebRTC_NotifyPendingReady(pRTC);
                    break;
                }

                pRTC->bConnected = XTRUE;
                xlogn("WebRTC data channel is active: pc(%d), dc(%d), pipefd(%d)",
                    DirectGate_WebRTC_GetPC(pRTC), DirectGate_WebRTC_GetDC(pRTC), DirectGate_WebRTC_GetPipe(pRTC));

                break;
            }
            case DIRECTGATE_WEBRTC_CLOSED:
            {
                if (bPendingSource)
                {
                    xlogi("Background P2P data channel closed before promotion: pc(%d), dc(%d)",
                        pRTC->nPendingPeerConnectionID, pEvt->nSourceID);

                    DirectGate_WebRTC_DestroyPending(pRTC);
                    break;
                }

                /* The old channel went before its end mark: what it still carried may be lost with it. The
                   session stays up for the move its owner makes next, a lossy one (DirectGate_Channel_Service). */
                if (pRTC->bOfferer && pRTC->bSwapCommitted)
                {
                    xlogw("WebRTC data channel closed before its end mark: pc(%d), dc(%d)",
                        DirectGate_WebRTC_GetPC(pRTC), pEvt->nSourceID);

                    pRTC->bOldClosed = XTRUE;
                    break;
                }

                if (pRTC->bPendingReadySignaled && pRTC->bPendingDataOpen &&
                    (!pRTC->bVideoEnabled || pRTC->bPendingVideoOpen))
                {
                    DirectGate_WebRTC_PromotePending(pRTC);
                    break;
                }

                pRTC->bConnected = XFALSE;
                xlogn("WebRTC data channel is inactive: pc(%d), dc(%d), pipefd(%d)",
                    DirectGate_WebRTC_GetPC(pRTC), pEvt->nSourceID, DirectGate_WebRTC_GetPipe(pRTC));

                if (pRTC->nDataChannelID == pEvt->nSourceID)
                {
                    DirectGate_WebRTC_CloseDataChannel(pRTC->nDataChannelID);
                    pRTC->nDataChannelID = -1;
                }

                break;
            }
            case DIRECTGATE_WEBRTC_INPUT_OPEN:
            {
                if (bPendingSource) break;

                xlogn("WebRTC replaceable-input path is active: pc(%d), dc(%d)",
                    DirectGate_WebRTC_GetPC(pRTC), pEvt->nSourceID);

                break;
            }
            case DIRECTGATE_WEBRTC_INPUT_CLOSED:
            {
                if (bPendingSource)
                {
                    if (pRTC->nPendingInputDataChannelID == pEvt->nSourceID)
                    {
                        DirectGate_WebRTC_CloseDataChannel(pRTC->nPendingInputDataChannelID);
                        pRTC->nPendingInputDataChannelID = -1;
                    }

                    break;
                }

                xlogn("WebRTC replaceable-input path is inactive: pc(%d), dc(%d)",
                    DirectGate_WebRTC_GetPC(pRTC), pEvt->nSourceID);

                if (pRTC->nInputDataChannelID == pEvt->nSourceID)
                {
                    DirectGate_WebRTC_CloseDataChannel(pRTC->nInputDataChannelID);
                    pRTC->nInputDataChannelID = -1;
                }

                break;
            }
            case DIRECTGATE_WEBRTC_VIDEO_OPEN:
            {
                if (bPendingSource)
                {
                    pRTC->bPendingVideoOpen = XTRUE;
                    pRTC->bVideoKeyframeRequested = XTRUE;
                    xlogn("Background P2P video track is ready: pc(%d), track(%d)",
                        pRTC->nPendingPeerConnectionID, pEvt->nSourceID);
                    DirectGate_WebRTC_NotifyPendingReady(pRTC);
                    break;
                }

                pRTC->bVideoTrackOpen = XTRUE;
                pRTC->bVideoKeyframeRequested = XTRUE;

                xlogn("WebRTC media video track is active: pc(%d), track(%d), mid(%s)",
                    DirectGate_WebRTC_GetPC(pRTC), DirectGate_WebRTC_GetVideoTrack(pRTC), pRTC->sVideoMid);

                break;
            }
            case DIRECTGATE_WEBRTC_VIDEO_CLOSED:
            {
                if (bPendingSource)
                {
                    xlogi("Background P2P video track closed before promotion: pc(%d), track(%d)",
                        pRTC->nPendingPeerConnectionID, pEvt->nSourceID);
                    DirectGate_WebRTC_DestroyPending(pRTC);
                    break;
                }

                pRTC->bVideoTrackOpen = XFALSE;
                xlogn("WebRTC media video track is inactive: pc(%d), track(%d)",
                    DirectGate_WebRTC_GetPC(pRTC), pEvt->nSourceID);

                if (pRTC->nVideoTrackID == pEvt->nSourceID)
                {
                    DirectGate_WebRTC_CloseVideoTrack(pRTC->nVideoTrackID);
                    pRTC->nVideoTrackID = -1;
                }

                break;
            }
            case DIRECTGATE_WEBRTC_AUDIO_OPEN:
            {
                if (bPendingSource)
                {
                    /* Informational only: audio never gates promotion, so no NotifyPendingReady here.
                     * Promotion carries the track in whatever open state it has reached. */
                    pRTC->bPendingAudioOpen = XTRUE;
                    xlogn("Background P2P audio track is ready: pc(%d), track(%d)",
                        pRTC->nPendingPeerConnectionID, pEvt->nSourceID);
                    break;
                }

                pRTC->bAudioTrackOpen = XTRUE;
                xlogn("WebRTC media audio track is active: pc(%d), track(%d), mid(%s)",
                    DirectGate_WebRTC_GetPC(pRTC), DirectGate_WebRTC_GetAudioTrack(pRTC), pRTC->sAudioMid);
                break;
            }
            case DIRECTGATE_WEBRTC_AUDIO_CLOSED:
            {
                if (bPendingSource)
                {
                    /* Unlike video, a closed pending audio track must NOT tear down the P2P upgrade:
                     * audio is opt-in and its absence is expected. Just forget the pending audio track. */
                    pRTC->bPendingAudioOpen = XFALSE;
                    if (pRTC->nPendingAudioTrackID == pEvt->nSourceID)
                    {
                        DirectGate_WebRTC_CloseVideoTrack(pRTC->nPendingAudioTrackID);
                        pRTC->nPendingAudioTrackID = -1;
                    }

                    break;
                }

                pRTC->bAudioTrackOpen = XFALSE;
                xlogn("WebRTC media audio track is inactive: pc(%d), track(%d)",
                    DirectGate_WebRTC_GetPC(pRTC), pEvt->nSourceID);

                if (pRTC->nAudioTrackID == pEvt->nSourceID)
                {
                    DirectGate_WebRTC_CloseVideoTrack(pRTC->nAudioTrackID);
                    pRTC->nAudioTrackID = -1;
                }

                break;
            }
            case DIRECTGATE_WEBRTC_PENDING_DIRECT:
            {
                pRTC->bPendingDirect = XTRUE;
                DirectGate_WebRTC_NotifyPendingReady(pRTC);
                break;
            }
            case DIRECTGATE_WEBRTC_PENDING_FAILED:
            {
                xlogi("Background P2P peer failed; keeping active TURN peer: pc(%d)", pEvt->nSourceID);
                DirectGate_WebRTC_DestroyPending(pRTC);
                break;
            }
            case DIRECTGATE_WEBRTC_DATA:
            {
                DirectGate_WebRTC_DispatchDataCb(pRTC, pEvt);
                break;
            }
            case DIRECTGATE_WEBRTC_SIGNAL:
            {
                DirectGate_WebRTC_DispatchSignalCb(pRTC, pEvt);
                break;
            }
            case DIRECTGATE_WEBRTC_VIDEO_KEYFRAME:
            {
                if (!bPendingSource) pRTC->bVideoKeyframeRequested = XTRUE;
                break;
            }
            case DIRECTGATE_WEBRTC_CALLBACK:
                break; /* dispatched above, before channel-event filtering */
        }

        free(pEvt->pData);
        free(pEvt);

        if (!bAlive)
        {
            /* A data/signaling callback destroyed this RTC, possibly freeing
               its session too. Only the detached list and stack flag survive. */
            DirectGate_WebRTC_DiscardList(pHead);
            return;
        }
    }

    pRTC->pDispatchAlive = NULL;
}

int DirectGate_WebRTC_GetPipeFd(const directgate_webrtc_t *pRTC)
{
    XCHECK_NL((pRTC != NULL), XSTDERR);
    return (int)pRTC->nPipeFds[0];
}
