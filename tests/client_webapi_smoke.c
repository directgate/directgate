#include <stdio.h>
#include <string.h>

/* The answer that never comes is waited for once here, and not for long */
#define DIRECTGATE_WEBAPI_TIMEOUT 3
#include "src/client/webapi.c"

#include "fake_https.h"

#define CHECK(cond, msg) \
    do { \
        if (!(cond)) { \
            fprintf(stderr, "client_webapi_smoke: %s\n", msg); \
            return 1; \
        } \
    } while (0)

static int test_url_encode(void)
{
    char sOut[128];

    /* The RFC 3986 unreserved set has to survive untouched, or the PKCE
     * challenge and verifier stop matching what the provider hashed. */
    const char *pUnreserved =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.~";

    CHECK(DirectGate_WebApi_UrlEncode(sOut, sizeof(sOut), pUnreserved) == strlen(pUnreserved),
        "unreserved length");
    CHECK(strcmp(sOut, pUnreserved) == 0, "unreserved characters pass through");

    CHECK(DirectGate_WebApi_UrlEncode(sOut, sizeof(sOut), "http://127.0.0.1:40777/callback") > 0,
        "encode redirect");
    CHECK(strcmp(sOut, "http%3A%2F%2F127.0.0.1%3A40777%2Fcallback") == 0,
        "redirect encoding");

    CHECK(DirectGate_WebApi_UrlEncode(sOut, sizeof(sOut), "a b&c=d") > 0, "encode separators");
    CHECK(strcmp(sOut, "a%20b%26c%3Dd") == 0, "separators are escaped");

    /* High bytes must be escaped per byte, never truncated */
    CHECK(DirectGate_WebApi_UrlEncode(sOut, sizeof(sOut), "\xC3\xA9") > 0, "encode utf-8");
    CHECK(strcmp(sOut, "%C3%A9") == 0, "utf-8 is escaped bytewise");

    CHECK(DirectGate_WebApi_UrlEncode(sOut, sizeof(sOut), "") == 0, "empty input");
    CHECK(sOut[0] == '\0', "empty output is terminated");

    /* A too-small buffer must fail loudly rather than emit a partial URL */
    CHECK(DirectGate_WebApi_UrlEncode(sOut, 4, "a b c") == 0, "reject overflow");
    CHECK(sOut[0] == '\0', "overflow leaves an empty string");
    CHECK(DirectGate_WebApi_UrlEncode(NULL, sizeof(sOut), "x") == 0, "reject NULL output");
    CHECK(DirectGate_WebApi_UrlEncode(sOut, 0, "x") == 0, "reject zero size");
    CHECK(DirectGate_WebApi_UrlEncode(sOut, sizeof(sOut), NULL) == 0, "reject NULL input");

    return 0;
}

static int test_request_guards(void)
{
    directgate_webapi_res_t res;

    CHECK(!DirectGate_WebApi_Request(&res, XHTTP_GET, NULL, "/x", NULL, NULL, NULL),
        "reject missing base URL");
    DirectGate_WebApi_Clear(&res);

    CHECK(!DirectGate_WebApi_Request(&res, XHTTP_GET, "https://api.example.test", NULL,
        NULL, NULL, NULL), "reject missing path");
    DirectGate_WebApi_Clear(&res);

    /* Release builds refuse plaintext endpoints outright */
    CHECK(!DirectGate_WebApi_Request(&res, XHTTP_GET, "wss://api.example.test", "/x",
        NULL, NULL, NULL), "reject non-HTTP scheme");
    CHECK(xstrused(res.sError), "rejection carries a reason");
    DirectGate_WebApi_Clear(&res);

    CHECK(!DirectGate_WebApi_Request(&res, XHTTP_GET, "https://", "/x", NULL, NULL, NULL),
        "reject URL without host");
    DirectGate_WebApi_Clear(&res);

    CHECK(!DirectGate_WebApi_Request(NULL, XHTTP_GET, "https://api.example.test", "/x",
        NULL, NULL, NULL), "reject NULL result");

    /* Clearing an untouched or already cleared result must stay safe */
    memset(&res, 0, sizeof(res));
    DirectGate_WebApi_Clear(&res);
    DirectGate_WebApi_Clear(&res);
    DirectGate_WebApi_Clear(NULL);

    return 0;
}

/*
 * Guards the bearer token against libxutils' header path.
 *
 * XHTTP_AddHeader() formats through a fixed stack buffer (XHTTP_OPTION_MAX)
 * and vsnprintf truncates rather than failing. A Supabase access token signed
 * with an asymmetric key is ~1.4 KB, so a regression here does not fail
 * loudly - it puts a clipped credential on the wire and the API answers with
 * a misleading "Invalid or expired bearer token".
 */
static int test_long_header(void)
{
    char sToken[2048];
    memset(sToken, 'a', sizeof(sToken) - 1);
    sToken[sizeof(sToken) - 1] = '\0';

    xhttp_t handle;
    CHECK(XHTTP_InitRequest(&handle, XHTTP_GET, "/api/v1/devices", NULL) > 0,
        "init request");
    CHECK(XHTTP_AddHeader(&handle, "Authorization", "Bearer %s", sToken) > 0,
        "add long authorization header");

    xbyte_buffer_t *pBuffer = XHTTP_Assemble(&handle, NULL, 0);
    CHECK(pBuffer != NULL && pBuffer->pData != NULL, "assemble request");

    const char *pNeedle = "\r\nAuthorization: Bearer ";
    const char *pAt = strstr((const char*)pBuffer->pData, pNeedle);
    CHECK(pAt != NULL, "authorization header is present");

    pAt += strlen(pNeedle);
    const char *pEnd = strstr(pAt, "\r\n");
    CHECK(pEnd != NULL, "authorization header is terminated");

    CHECK((size_t)(pEnd - pAt) == strlen(sToken),
        "oversized bearer token survives the header path intact");

    XHTTP_Clear(&handle);
    return 0;
}

/*
 * Nest reports validation failures as an array of reasons under "message" and
 * leaves "error" as the bare status text, so a reader that only understands
 * strings turns a precise "code is required" into "Bad Request". That is the
 * CLI's only window into why a request was refused, and it cost a real
 * debugging session once already.
 */
static int test_error_reporting(void)
{
    char sError[XSTR_TINY];
    xjson_t json;

    const char *pNestValidation =
        "{\"message\":[\"code is required\",\"codeVerifier must be a string\"],"
        "\"error\":\"Bad Request\",\"statusCode\":400}";

    CHECK(XJSON_Parse(&json, NULL, pNestValidation, strlen(pNestValidation)),
        "parse a Nest validation body");
    CHECK(DirectGate_WebApi_FormatError(sError, sizeof(sError), json.pRootObj, 400) > 0,
        "format a validation body");
    CHECK(strcmp(sError, "code is required, codeVerifier must be a string") == 0,
        "every validation reason is reported, not the bare status text");
    XJSON_Destroy(&json);

    /* Nest's single-string form */
    const char *pSingle = "{\"message\":\"Session not found\",\"statusCode\":404}";
    CHECK(XJSON_Parse(&json, NULL, pSingle, strlen(pSingle)), "parse a single message");
    CHECK(DirectGate_WebApi_FormatError(sError, sizeof(sError), json.pRootObj, 404) > 0,
        "format a single message");
    CHECK(strcmp(sError, "Session not found") == 0, "single message is used as is");
    XJSON_Destroy(&json);

    /* GoTrue's wording */
    const char *pGoTrue = "{\"error\":\"invalid_grant\",\"error_description\":\"code expired\"}";
    CHECK(XJSON_Parse(&json, NULL, pGoTrue, strlen(pGoTrue)), "parse a provider body");
    CHECK(DirectGate_WebApi_FormatError(sError, sizeof(sError), json.pRootObj, 400) > 0,
        "format a provider body");
    CHECK(strcmp(sError, "code expired") == 0, "the description beats the error code");
    XJSON_Destroy(&json);

    /* An empty array must not swallow the fallback fields */
    const char *pEmptyArray = "{\"message\":[],\"error\":\"Bad Request\"}";
    CHECK(XJSON_Parse(&json, NULL, pEmptyArray, strlen(pEmptyArray)), "parse an empty array");
    CHECK(DirectGate_WebApi_FormatError(sError, sizeof(sError), json.pRootObj, 400) > 0,
        "format an empty array");
    CHECK(strcmp(sError, "Bad Request") == 0, "an empty array falls through");
    XJSON_Destroy(&json);

    /* Bodies with nothing usable still say something actionable */
    const char *pOpaque = "{\"statusCode\":503}";
    CHECK(XJSON_Parse(&json, NULL, pOpaque, strlen(pOpaque)), "parse an opaque body");
    CHECK(DirectGate_WebApi_FormatError(sError, sizeof(sError), json.pRootObj, 503) > 0,
        "format an opaque body");
    CHECK(strstr(sError, "503") != NULL, "the status code is reported");
    XJSON_Destroy(&json);

    CHECK(DirectGate_WebApi_FormatError(sError, sizeof(sError), NULL, 500) > 0,
        "format without a body");
    CHECK(strstr(sError, "500") != NULL, "a missing body still reports the status");
    CHECK(DirectGate_WebApi_FormatError(NULL, sizeof(sError), NULL, 500) == 0,
        "reject NULL output");

    return 0;
}

/* The request as the API sees it, and every shape of answer it can give. */
static int test_live_requests(void)
{
    fake_https_t api;
    CHECK(fake_https_begin(&api), "start the API");

    directgate_webapi_res_t res;
    fake_https_reply(&api, 200, "application/json", "{\"ok\":true}");
    CHECK(DirectGate_WebApi_Request(&res, XHTTP_POST, api.sUrl, "/api/v1/probe", "bearer-1", "anon-key", "{\"a\":1}"),
        "a JSON answer succeeds");
    CHECK(res.nStatusCode == 200 && res.pRoot != NULL && res.sError[0] == '\0', "the parsed answer is handed back");
    DirectGate_WebApi_Clear(&res);

    fake_https_t last;
    CHECK(fake_https_last(&api, &last) == 1, "the API was asked once");
    CHECK(strcmp(last.sUri, "/api/v1/probe") == 0, "the path is the one asked for");
    CHECK(strcmp(last.sAuth, "Bearer bearer-1") == 0 && strcmp(last.sApiKey, "anon-key") == 0, "bearer and apikey both go out");
    CHECK(strcmp(last.sBody, "{\"a\":1}") == 0, "the body goes out as given");
    CHECK(strcmp(last.sHost, api.sUrl + strlen("https://")) == 0, "a non-default port stays in the Host header");

    /* A success that is not JSON is still a failure: every caller reads fields out of it. */
    fake_https_reply(&api, 200, "text/html", "<html>captive portal</html>");
    CHECK(!DirectGate_WebApi_Request(&res, XHTTP_GET, api.sUrl, "/api/v1/probe", NULL, NULL, NULL), "an HTML success fails");
    CHECK(strcmp(res.sError, "response body is not valid JSON") == 0 && res.pRoot == NULL, "and says why");
    DirectGate_WebApi_Clear(&res);

    fake_https_reply(&api, 200, "", "");
    CHECK(!DirectGate_WebApi_Request(&res, XHTTP_GET, api.sUrl, "/api/v1/probe", NULL, NULL, NULL), "an empty success fails");
    CHECK(strcmp(res.sError, "response body is not valid JSON") == 0, "an empty body is not JSON either");
    DirectGate_WebApi_Clear(&res);

    /* An error page that is not JSON falls back to the status code. */
    fake_https_reply(&api, 502, "text/html", "<html>bad gateway</html>");
    CHECK(!DirectGate_WebApi_Request(&res, XHTTP_GET, api.sUrl, "/api/v1/probe", NULL, NULL, NULL), "a 502 fails");
    CHECK(res.nStatusCode == 502 && strstr(res.sError, "502") != NULL, "an HTML error reports its status");
    DirectGate_WebApi_Clear(&res);

    char sGone[64];
    snprintf(sGone, sizeof(sGone), "%s", api.sUrl);
    fake_https_end(&api);

    /* Nobody listening: the host and port are named, since that is what a user can check. */
    CHECK(!DirectGate_WebApi_Request(&res, XHTTP_GET, sGone, "/api/v1/probe", NULL, NULL, NULL), "a closed port fails");
    CHECK(strstr(res.sError, "host 127.0.0.1") != NULL && strstr(res.sError, strrchr(sGone, ':') + 1) != NULL,
        "a transport failure names the host and port");
    DirectGate_WebApi_Clear(&res);
    return 0;
}

static int ask(directgate_webapi_res_t *pRes, const char *pUrl, const char *pPath)
{
    xbool_t bOk = DirectGate_WebApi_Request(pRes, XHTTP_POST, pUrl, pPath, "bearer-1", NULL, "{\"a\":1}");
    DirectGate_WebApi_Clear(pRes);
    return bOk ? 1 : 0;
}

/* The requests of one connect go over one connection, for as long as that is safe */
static int test_connection_reuse(void)
{
    fake_https_t api, last;
    directgate_webapi_res_t res;
    CHECK(fake_https_begin(&api), "start the API");
    fake_https_keep(&api, 1, NULL, NULL);

    CHECK(ask(&res, api.sUrl, "/first") && ask(&res, api.sUrl, "/second") && ask(&res, api.sUrl, "/third"),
        "three requests are answered");
    CHECK(fake_https_last(&api, &last) == 3 && strcmp(last.sUri, "/third") == 0 && strcmp(last.sBody, "{\"a\":1}") == 0 &&
          strcmp(last.sAuth, "Bearer bearer-1") == 0, "each as it was asked");
    CHECK(strcmp(last.sVersion, "1.1") == 0, "in the version that leaves a connection open");
    CHECK(fake_https_connections(&api) == 1, "all of them over one connection");

    /* An error is an answer like any other: the connection it came on is as good as before */
    fake_https_reply(&api, 401, "application/json", "{\"message\":\"expired\"}");
    CHECK(!ask(&res, api.sUrl, "/refused") && res.nStatusCode == 401, "a refusal is reported");
    fake_https_reply(&api, 200, "application/json", "{}");
    CHECK(ask(&res, api.sUrl, "/again") && fake_https_connections(&api) == 1, "and the next goes over the same one");

    /* Another request under way has it: this one makes a connection of its own, and leaves that one alone */
    XSYNC_ATOMIC_SET(&g_apiLink.nBusy, 1);
    CHECK(ask(&res, api.sUrl, "/meanwhile") && fake_https_connections(&api) == 2, "a request at the same time has its own");
    DirectGate_WebApi_Close();
    CHECK(g_apiLink.bOpen, "nor is it closed under the request that has it");
    XSYNC_ATOMIC_SET(&g_apiLink.nBusy, 0);
    CHECK(ask(&res, api.sUrl, "/after") && fake_https_connections(&api) == 2, "and it is there for the next");

    /* Idle for too long, it may be gone without a word: not even tried */
    g_apiLink.nIdleMs -= DIRECTGATE_WEBAPI_REUSE_MS;
    CHECK(ask(&res, api.sUrl, "/late") && fake_https_connections(&api) == 3, "a connection idle for too long is made again");

    /* Closed once the last request is through */
    DirectGate_WebApi_Close();
    CHECK(!g_apiLink.bOpen && !XSock_IsOpen(&g_apiLink.sock), "nothing is held after the last request");
    DirectGate_WebApi_Close();
    CHECK(ask(&res, api.sUrl, "/anew") && fake_https_connections(&api) == 4, "and a later one connects again");

    /* Taken down by the server under the request, with nothing of an answer: sent again, once, on a new one */
    int nBefore = fake_https_last(&api, NULL);
    XSync_Lock(&api.lock);
    api.bDropReused = 1;
    XSync_Unlock(&api.lock);
    CHECK(ask(&res, api.sUrl, "/dropped"), "a request the server dropped the connection under is sent again");
    CHECK(fake_https_last(&api, &last) == nBefore + 2 && strcmp(last.sUri, "/dropped") == 0 &&
          strcmp(last.sBody, "{\"a\":1}") == 0 && fake_https_connections(&api) == 5, "whole, on a new connection");
    XSync_Lock(&api.lock);
    api.bDropReused = 0;
    api.bIgnoreNext = 1;
    XSync_Unlock(&api.lock);

    /* Not answered in time is not dropped: the server may be at work on it, and twice is not what was asked */
    nBefore = fake_https_last(&api, NULL);
    CHECK(!ask(&res, api.sUrl, "/ignored") && !g_apiLink.bOpen, "a request left unanswered fails");
    CHECK(fake_https_last(&api, NULL) == nBefore + 1 && fake_https_connections(&api) == 5, "and is not sent again");

    /* What the server says of the connection holds: closed after this answer, or carrying more than the answer */
    fake_https_keep(&api, 1, "close", NULL);
    CHECK(ask(&res, api.sUrl, "/last") && !g_apiLink.bOpen, "an answer that ends the connection ends it");
    fake_https_keep(&api, 1, NULL, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}HTTP/1.1 200 OK\r\n");
    CHECK(!ask(&res, api.sUrl, "/more") && !g_apiLink.bOpen, "nor is one kept with something behind the answer");
    CHECK(DirectGate_WebApi_CanKeep(&(xhttp_t){ .eFraming = XHTTP_FRAME_CLOSE, .nComplete = XTRUE, .sVersion = "1.1" }) == XFALSE,
        "nor one whose end is the end of the answer");
    CHECK(DirectGate_WebApi_CanKeep(&(xhttp_t){ .eFraming = XHTTP_FRAME_LENGTH, .sVersion = "1.1" }) == XFALSE,
        "nor one whose answer is not all there");

    /* Sent again only when the server cannot have read it: not with a part of an answer in hand */
    xhttp_t part = { .rawData = { .nUsed = 1 } };
    CHECK(DirectGate_WebApi_WasDropped(&part, &g_apiLink.sock, XHTTP_EWRITE), "one that could not be written is sent again");
    CHECK(!DirectGate_WebApi_WasDropped(&part, &g_apiLink.sock, XHTTP_EREAD), "one answered in part is not");

    /* A 1.1 server may send the answer in chunks: read whole, and the connection is good for the next */
    fake_https_keep(&api, 1, NULL, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
        "6\r\n{\"id\":\r\n3\r\n\"7\"\r\n1\r\n}\r\n0\r\n\r\n");
    int nChunkedAt = fake_https_connections(&api);
    CHECK(DirectGate_WebApi_Request(&res, XHTTP_GET, api.sUrl, "/chunked", NULL, NULL, NULL) &&
          xstrcmp(XJSON_GetString(XJSON_GetObject(res.pRoot, "id")), "7"), "an answer in chunks is read whole");
    DirectGate_WebApi_Clear(&res);
    CHECK(ask(&res, api.sUrl, "/chunked") && fake_https_connections(&api) == nChunkedAt + 1, "and does not end the connection");

    /* Promised open and closed all the same: seen before the next request goes out, or by its failing */
    fake_https_keep(&api, 1, NULL, NULL);
    CHECK(ask(&res, api.sUrl, "/open") && g_apiLink.bOpen, "a connection is left open");
    fake_https_t other;
    CHECK(fake_https_begin(&other), "start another API");
    CHECK(ask(&res, other.sUrl, "/elsewhere") && fake_https_connections(&other) == 1, "another server is never asked over it");
    fake_https_end(&other);
    setenv("SSL_CERT_FILE", api.tls.sCert, 1);

    /* The request carries the account's token: over the open connection it goes to that very server or not at all */
    CHECK(ask(&res, api.sUrl, "/open") && g_apiLink.bOpen, "a connection is open again");
    xlink_t link = g_apiLink.link;
    CHECK(DirectGate_WebApi_CanReuse(&link), "which is good for the server it leads to");
    xstrncpy(link.sAddr, sizeof(link.sAddr), "elsewhere.example");
    CHECK(!DirectGate_WebApi_CanReuse(&link), "but not for another name on the same port");
    link = g_apiLink.link;
    xstrncpy(link.sProtocol, sizeof(link.sProtocol), "http");
    CHECK(!DirectGate_WebApi_CanReuse(&link), "nor for another protocol");
    link = g_apiLink.link;
    link.nPort++;
    CHECK(!DirectGate_WebApi_CanReuse(&link), "nor for another port");

    /* A 1.0 answer promises nothing */
    fake_https_keep(&api, 0, NULL, NULL);
    CHECK(ask(&res, api.sUrl, "/old") && !g_apiLink.bOpen, "nor is a connection a 1.0 server answered on kept");

    fake_https_end(&api);
    return 0;
}

int main(void)
{
    xlog_setfl(XLOG_NONE);

    int nErrStatus = test_error_reporting();
    if (nErrStatus) return nErrStatus;

    int nStatus = test_long_header();
    if (nStatus) return nStatus;

    nStatus = test_url_encode();
    if (nStatus) return nStatus;

    nStatus = test_request_guards();
    if (nStatus) return nStatus;

    nStatus = test_live_requests();
    if (nStatus) return nStatus;

    nStatus = test_connection_reuse();
    if (nStatus) return nStatus;

    puts("client_webapi_smoke: OK");
    return 0;
}
