/*
 * Messages a peer sends as soon as its data channel opens reach the answering
 * side in the order they were sent, however late that side's loop adopts it.
 *
 * The answerer learns of the channel on a libdatachannel thread, and the peer
 * may send the moment it is acknowledged. The message callback used to be set
 * only when the answerer's loop adopted the channel, and setting it handed over
 * what had arrived by then on the loop's thread while libdatachannel's thread
 * handed over what kept arriving: the two interleaved, so a reliable, ordered
 * channel delivered 0 1 2 4 5 6 7 8 3 9 and corrupted the stdin of a dg exec.
 *
 * Here the answerer's loop stops once its answer is out, before the channel can
 * even be announced, so every message arrives ahead of the adoption. They have
 * to be in its queue already, in order, and come out of it in that order.
 */

#include <stdio.h>
#include <string.h>
#include "src/common/webrtc.h"
#include "webrtc_teardown.h"

#define ORDER_MESSAGES      64U
#define ORDER_MESSAGE_BYTES 16384U
#define ORDER_WAIT_MS       30000U

typedef struct peer_ {
    directgate_webrtc_t rtc;
    struct peer_ *remote;
    int errors;
    int answered;
    uint32_t received;
    int64_t firstDisorder;
} peer_t;

static void signal_peer(const char *data, size_t len, void *ctx)
{
    peer_t *peer = ctx;
    xjson_t json;
    if (!XJSON_Parse(&json, NULL, data, len)) { peer->errors++; return; }
    xjson_obj_t *root = json.pRootObj;
    const char *action = XJSON_GetString(XJSON_GetObject(root, "action"));
    const char *sdp = XJSON_GetString(XJSON_GetObject(root, "sdp"));
    int result = 0;
    if (xstrcmp(action, "offer"))
        result = DirectGate_WebRTC_HandleOffer(&peer->remote->rtc, sdp, 0, XFALSE);
    else if (xstrcmp(action, "answer"))
    {
        result = DirectGate_WebRTC_HandleAnswer(&peer->remote->rtc, sdp);
        if (result >= 0) peer->remote->answered = 1;
    }
    else if (xstrcmp(action, "ice"))
        result = DirectGate_WebRTC_HandleIceCandidate(&peer->remote->rtc,
            XJSON_GetString(XJSON_GetObject(root, "candidate")),
            XJSON_GetString(XJSON_GetObject(root, "sdpMid")), 0);
    if (result < 0) peer->errors++;
    XJSON_Destroy(&json);
}

/* Each message opens with its number, big-endian, and is filled with that number's low byte */
static void fill_message(uint8_t *pData, uint32_t nSeq)
{
    memset(pData, (int)(nSeq & 0xffU), ORDER_MESSAGE_BYTES);
    pData[0] = (uint8_t)(nSeq >> 24);
    pData[1] = (uint8_t)(nSeq >> 16);
    pData[2] = (uint8_t)(nSeq >> 8);
    pData[3] = (uint8_t)nSeq;
}

static void receive(const uint8_t *data, size_t len, void *ctx)
{
    peer_t *peer = ctx;
    static uint8_t expected[ORDER_MESSAGE_BYTES];
    fill_message(expected, peer->received);

    if (len != ORDER_MESSAGE_BYTES || memcmp(data, expected, len))
    {
        if (peer->firstDisorder < 0) peer->firstDisorder = peer->received;
        peer->errors++;
    }

    peer->received++;
}

/* DATA events in a peer's queue: only its own loop takes them out */
static size_t queued_data(directgate_webrtc_t *pRTC)
{
    size_t nCount = 0;
    XSync_Lock(&pRTC->queueLock);

    for (const directgate_webrtc_event_t *pEvt = pRTC->pQueueHead; pEvt != NULL; pEvt = pEvt->pNext)
        if (pEvt->eType == DIRECTGATE_WEBRTC_DATA) nCount++;

    XSync_Unlock(&pRTC->queueLock);
    return nCount;
}

static int fail(const char *pWhy)
{
    fprintf(stderr, "webrtc_order_smoke: %s\n", pWhy);
    return 0;
}

int main(void)
{
    peer_t a = {0}, b = {0};
    a.firstDisorder = b.firstDisorder = -1;
    DirectGate_WebRTC_Init(&a.rtc);
    DirectGate_WebRTC_Init(&b.rtc);
    a.remote = &b;
    b.remote = &a;
    a.rtc.signalCb = b.rtc.signalCb = signal_peer;
    a.rtc.dataCb = b.rtc.dataCb = receive;
    a.rtc.pSignalCtx = a.rtc.pDataCtx = &a;
    b.rtc.pSignalCtx = b.rtc.pDataCtx = &b;

    /* Host candidates only: no signaling server, STUN or TURN is needed */
    int ok = DirectGate_WebRTC_CreateOffer(&a.rtc) == XSTDOK || fail("the offer was not created");
    uint64_t nDeadlineMs = XTime_GetMonoMs() + ORDER_WAIT_MS;

    /* The answerer's loop runs until its answer is out and no further. Its
       queue is taken whole before the answer is handed over, and the channel
       can be announced only once the offerer has the answer, so it stays out */
    while (ok && !a.answered && XTime_GetMonoMs() < nDeadlineMs)
    {
        DirectGate_WebRTC_ProcessQueue(&a.rtc);
        DirectGate_WebRTC_ProcessQueue(&b.rtc);
        if (!a.answered) xusleep(1000);
    }

    ok = ok && (a.answered || fail("the answer never reached the offerer"));
    while (ok && !DirectGate_WebRTC_IsConnected(&a.rtc) && XTime_GetMonoMs() < nDeadlineMs)
    {
        DirectGate_WebRTC_ProcessQueue(&a.rtc);
        xusleep(1000);
    }

    ok = ok && (DirectGate_WebRTC_IsConnected(&a.rtc) || fail("the offerer's channel never opened"));
    ok = ok && (b.rtc.nDataChannelID < 0 || fail("the answerer adopted the channel before the messages were sent"));

    static uint8_t message[ORDER_MESSAGE_BYTES];
    for (uint32_t i = 0; ok && i < ORDER_MESSAGES; i++)
    {
        fill_message(message, i);
        ok = DirectGate_WebRTC_Send(&a.rtc, message, sizeof(message)) == XSTDOK || fail("a message was not sent");
    }

    /* Whatever came in before the answerer's loop adopted the channel is
       already in its queue, delivered by the thread that delivers the rest */
    while (ok && queued_data(&b.rtc) < ORDER_MESSAGES && XTime_GetMonoMs() < nDeadlineMs)
    {
        DirectGate_WebRTC_ProcessQueue(&a.rtc);
        xusleep(1000);
    }

    ok = ok && (queued_data(&b.rtc) == ORDER_MESSAGES ||
        fail("messages that arrived before the answerer's loop adopted the channel were not in its queue"));

    ok = ok && (b.rtc.nDataChannelID < 0 || fail("the answerer adopted the channel while its loop was held"));

    /* The open event the adoption raises is queued behind the messages, as it always was */
    while (ok && (b.received < ORDER_MESSAGES || !DirectGate_WebRTC_IsConnected(&b.rtc)) &&
        XTime_GetMonoMs() < nDeadlineMs)
    {
        DirectGate_WebRTC_ProcessQueue(&a.rtc);
        DirectGate_WebRTC_ProcessQueue(&b.rtc);
        xusleep(1000);
    }

    ok = ok && (DirectGate_WebRTC_IsConnected(&b.rtc) || fail("the answerer never adopted the channel"));
    ok = ok && (b.received == ORDER_MESSAGES || fail("the answerer did not get every message"));

    if (ok && b.firstDisorder >= 0)
    {
        fprintf(stderr, "webrtc_order_smoke: message %lld was not the one sent in its place\n",
            (long long)b.firstDisorder);
        ok = 0;
    }

    /* What a retired channel still has to send counts in what is paced. The session's own channel stands in for one
       here: right after a burst, what is queued is counted twice - and since a queue only goes down while nothing is
       sent, never less than twice what is left of it a moment later */
    nDeadlineMs = XTime_GetMonoMs() + ORDER_WAIT_MS;
    for (uint32_t i = 0; ok && i < ORDER_MESSAGES; i++)
    {
        fill_message(message, ORDER_MESSAGES + i);
        ok = DirectGate_WebRTC_Send(&a.rtc, message, sizeof(message)) == XSTDOK || fail("a message of the burst was not sent");
    }

    a.rtc.nRetiringDataChannelID = a.rtc.nDataChannelID;
    int nBoth = DirectGate_WebRTC_GetBufferedAmount(&a.rtc);
    int nLeft = rtcGetBufferedAmount(a.rtc.nDataChannelID);
    a.rtc.nRetiringDataChannelID = -1;
    ok = ok && ((nLeft >= 0 && nBoth >= 2 * nLeft) || fail("a retired channel's queue was not counted"));

    while (ok && b.received < 2 * ORDER_MESSAGES && XTime_GetMonoMs() < nDeadlineMs)
    {
        DirectGate_WebRTC_ProcessQueue(&a.rtc);
        DirectGate_WebRTC_ProcessQueue(&b.rtc);
        xusleep(1000);
    }

    ok = ok && (b.received == 2 * ORDER_MESSAGES || fail("the answerer did not get the burst"));
    ok = ok && ((!a.errors && !b.errors && !a.received) || fail("signaling failed or the offerer got data"));
    DirectGate_WebRTC_Clear(&a.rtc);
    DirectGate_WebRTC_Clear(&b.rtc);
    webrtc_cleanup_settled();

    if (!ok) return 1;
    puts("webrtc_order_smoke: OK");
    return 0;
}
