/* What the SRP-6a code refuses: every step of the exchange, on both sides, with each value it depends on missing in
 * turn - the group, the multiplier, the verifier, either public value, either secret - and with no place for its
 * result. A step that went ahead without one of them would compute on a NULL BIGNUM. Includes srp.c for the
 * internal steps. */

#include <stdio.h>
#include <stdlib.h>
#if defined(__APPLE__)
#include <malloc/malloc.h>
#else
#include <malloc.h>
#endif
#include "src/common/common.h"
#include <openssl/bn.h>
#include <openssl/crypto.h>

/* Every power srp.c takes, and how many of them walked an exponent without the constant-time flag */
static int g_nPowers = 0;
static int g_nPlainPowers = 0;
static xbool_t g_bWatchKey = XFALSE;
static void heap_watch(const BIGNUM *pValue);

static int count_mod_exp(BIGNUM *pR, const BIGNUM *pA, const BIGNUM *pP, const BIGNUM *pM, BN_CTX *pCtx)
{
    g_nPowers++;
    xbool_t bPlain = BN_get_flags(pP, BN_FLG_CONSTTIME) ? XFALSE : XTRUE;
    if (bPlain) g_nPlainPowers++;

    int nStatus = BN_mod_exp(pR, pA, pP, pM, pCtx);

    /* A secret power of something other than the generator is S, which the session's key is the hash of */
    if (g_bWatchKey && !bPlain && BN_num_bits(pA) > 32)
    {
        heap_watch(pP);
        heap_watch(pR);
    }

    return nStatus;
}

/* Windows' memory protection as srp.c sees it: something it cannot use until it is taken off again, and may refuse */
static int g_nGuarded = 0;
static xbool_t g_bGuardFails = XFALSE;

static xbool_t fake_guard(void *pData, size_t nLength, xbool_t bGuard)
{
    if (g_bGuardFails || nLength % 16) return XFALSE;
    for (size_t i = 0; i < nLength; i++) ((uint8_t*)pData)[i] ^= (uint8_t)(0xa5 + i);
    g_nGuarded += bGuard ? 1 : -1;
    return XTRUE;
}

#define BN_mod_exp count_mod_exp
#define DirectGate_GuardMemory fake_guard
#include "src/common/srp.c"
#undef BN_mod_exp
#undef DirectGate_GuardMemory

#define CHECK(c, msg) do { if (!(c)) { fprintf(stderr, "srp_guards_smoke: %s (line %d)\n", msg, __LINE__); return 1; } } while (0)

/* The call refuses with the field gone, and the field is put back */
#define WITHOUT(pObj, field, call, msg) \
    do { \
        BIGNUM *pSaved = (pObj)->field; \
        (pObj)->field = NULL; \
        xbool_t bRefused = !(call); \
        (pObj)->field = pSaved; \
        CHECK(bRefused, msg); \
    } while (0)

#define DEVICE_ID   "11111111-2222-3333-4444-555555555555"
#define PASSWORD    "correct horse battery staple"

static int check_server(void)
{
    uint8_t salt[DIRECTGATE_SRP_SALT_SIZE], buf[512];
    for (size_t i = 0; i < sizeof(salt); i++) salt[i] = (uint8_t)i;
    char sVerifier[1024], sA[1024], sB[1024], sNonce[128], sM2[128], sHex[16];
    size_t nLen = 0;

    CHECK(DirectGate_SRP_HexToBytes("0a0b", buf, sizeof(buf), NULL), "hex decodes without anyone asking how much");
    CHECK(!DirectGate_SRP_BytesToHex(NULL, 1, sHex, sizeof(sHex)) && !DirectGate_SRP_BytesToHex(buf, 1, NULL, sizeof(sHex)),
        "hex needs bytes and room");

    CHECK(!DirectGate_SRP_CreateVerifier("", salt, sizeof(salt), sVerifier, sizeof(sVerifier)) &&
          !DirectGate_SRP_CreateVerifier(PASSWORD, NULL, sizeof(salt), sVerifier, sizeof(sVerifier)) &&
          !DirectGate_SRP_CreateVerifier(PASSWORD, salt, 3, sVerifier, sizeof(sVerifier)) &&
          !DirectGate_SRP_CreateVerifier(PASSWORD, salt, sizeof(salt), NULL, sizeof(sVerifier)),
        "a verifier needs a password, a full salt and room");
    CHECK(DirectGate_SRP_CreateVerifier(PASSWORD, salt, sizeof(salt), sVerifier, sizeof(sVerifier)), "make a verifier");

    directgate_srp_t srp, empty;
    memset(&empty, 0, sizeof(empty));
    CHECK(DirectGate_SRP_Init(&srp), "start the agent's side");

    CHECK(DirectGate_SRP_GroupBytes(NULL) == 0 && DirectGate_SRP_GroupBytes(&empty) == 0, "no group has no size");
    CHECK(!DirectGate_SRP_BNToPadded(NULL, srp.N, buf, sizeof(buf)) && !DirectGate_SRP_BNToPadded(&srp, NULL, buf, sizeof(buf)) &&
          !DirectGate_SRP_BNToPadded(&srp, srp.N, NULL, sizeof(buf)), "padding needs a group, a number and room");
    CHECK(!DirectGate_SRP_ComputeKParam(NULL), "no multiplier for nothing");
    WITHOUT(&srp, N, DirectGate_SRP_ComputeKParam(&srp), "nor without the prime");
    WITHOUT(&srp, g, DirectGate_SRP_ComputeKParam(&srp), "nor without the generator");

    BIGNUM *pU = NULL;
    CHECK(!DirectGate_SRP_ComputeU(NULL, srp.N, srp.N, &pU) && !DirectGate_SRP_ComputeU(&srp, NULL, srp.N, &pU) &&
          !DirectGate_SRP_ComputeU(&srp, srp.N, NULL, &pU) && !DirectGate_SRP_ComputeU(&srp, srp.N, srp.N, NULL),
        "the scrambler needs both public values and a place for itself");
    CHECK(!DirectGate_SRP_ComputeM1(NULL, buf, buf, buf) && !DirectGate_SRP_ComputeM1(&srp, NULL, buf, buf) &&
          !DirectGate_SRP_ComputeM1(&srp, buf, NULL, buf) && !DirectGate_SRP_ComputeM1(&srp, buf, buf, NULL),
        "the client proof needs its inputs");
    CHECK(!DirectGate_SRP_ComputeM2(NULL, buf, buf, buf) && !DirectGate_SRP_ComputeM2(&srp, NULL, buf, buf) &&
          !DirectGate_SRP_ComputeM2(&srp, buf, NULL, buf) && !DirectGate_SRP_ComputeM2(&srp, buf, buf, NULL) &&
          !DirectGate_SRP_ComputeM2(&empty, buf, buf, buf), "and so does the agent's");
    CHECK(!DirectGate_SRP_DeriveKFromS(NULL, srp.N, buf) && !DirectGate_SRP_DeriveKFromS(&srp, NULL, buf) &&
          !DirectGate_SRP_DeriveKFromS(&srp, srp.N, NULL), "the session key needs a secret and room");

    WITHOUT(&srp, g, DirectGate_SRP_LoadVerifier(&srp, salt, sizeof(salt), sVerifier), "a verifier needs the generator");
    WITHOUT(&srp, k, DirectGate_SRP_LoadVerifier(&srp, salt, sizeof(salt), sVerifier), "and the multiplier");
    CHECK(!DirectGate_SRP_LoadVerifier(&srp, salt, sizeof(salt), "zz"), "and digits");
    CHECK(DirectGate_SRP_LoadVerifier(&srp, salt, sizeof(salt), sVerifier), "load the verifier");

    CHECK(!DirectGate_SRP_SetClientPublic(&srp, "zz"), "a public value needs digits");

    directgate_srp_client_t client;
    CHECK(DirectGate_SRP_ClientInit(&client) && DirectGate_SRP_ClientGenerateA(&client, sA, sizeof(sA), sNonce, sizeof(sNonce)),
        "a client offers its public value");
    CHECK(DirectGate_SRP_SetClientPublic(&srp, sA), "which the agent takes");

    WITHOUT(&srp, g, DirectGate_SRP_GenerateChallenge(&srp, sB, sizeof(sB), sNonce, sizeof(sNonce)),
        "a challenge needs the generator");
    WITHOUT(&srp, k, DirectGate_SRP_GenerateChallenge(&srp, sB, sizeof(sB), sNonce, sizeof(sNonce)), "and the multiplier");
    WITHOUT(&srp, v, DirectGate_SRP_GenerateChallenge(&srp, sB, sizeof(sB), sNonce, sizeof(sNonce)), "and the verifier");
    CHECK(!DirectGate_SRP_GenerateChallenge(&srp, NULL, sizeof(sB), sNonce, sizeof(sNonce)) &&
          !DirectGate_SRP_GenerateChallenge(&srp, sB, sizeof(sB), NULL, sizeof(sNonce)), "and room for both halves");
    CHECK(DirectGate_SRP_GenerateChallenge(&srp, sB, sizeof(sB), sNonce, sizeof(sNonce)), "challenge the client");

    WITHOUT(&srp, B, DirectGate_SRP_VerifyClientProof(&srp, "00", sM2, sizeof(sM2)), "a proof is checked against B");
    WITHOUT(&srp, b, DirectGate_SRP_VerifyClientProof(&srp, "00", sM2, sizeof(sM2)), "and b");
    WITHOUT(&srp, v, DirectGate_SRP_VerifyClientProof(&srp, "00", sM2, sizeof(sM2)), "and the verifier");

    (void)nLen;
    DirectGate_SRP_ClientCleanse(&client);
    DirectGate_SRP_Destroy(&srp);
    return 0;
}

static int check_client(void)
{
    char sA[1024], sNonce[128], sM1[128];
    uint8_t buf[512];
    directgate_srp_client_t client, empty;
    memset(&empty, 0, sizeof(empty));

    CHECK(DirectGate_SRP_ClientInit(&client), "start the client's side");
    CHECK(DirectGate_SRP_ClientGroupBytes(NULL) == 0 && DirectGate_SRP_ClientGroupBytes(&empty) == 0, "no group, no size");
    CHECK(!DirectGate_SRP_ClientBNToPadded(NULL, client.N, buf, sizeof(buf)) &&
          !DirectGate_SRP_ClientBNToPadded(&client, NULL, buf, sizeof(buf)), "padding needs a group and a number");

    WITHOUT(&client, N, DirectGate_SRP_ClientGenerateA(&client, sA, sizeof(sA), sNonce, sizeof(sNonce)), "A needs the prime");
    WITHOUT(&client, g, DirectGate_SRP_ClientGenerateA(&client, sA, sizeof(sA), sNonce, sizeof(sNonce)), "and the generator");
    CHECK(!DirectGate_SRP_ClientGenerateA(&client, NULL, sizeof(sA), sNonce, sizeof(sNonce)) &&
          !DirectGate_SRP_ClientGenerateA(&client, sA, sizeof(sA), NULL, sizeof(sNonce)), "and room for A and its nonce");
    CHECK(DirectGate_SRP_ClientGenerateA(&client, sA, sizeof(sA), sNonce, sizeof(sNonce)), "make A");

    const char *pSalt = "000102030405060708090a0b0c0d0e0f";
    CHECK(!DirectGate_SRP_ClientComputeKey(NULL, DEVICE_ID, PASSWORD, pSalt, "02", DIRECTGATE_SRP_SUITE, sM1, sizeof(sM1)),
        "no key for no client");
    WITHOUT(&client, N, DirectGate_SRP_ClientComputeKey(&client, DEVICE_ID, PASSWORD, pSalt, "02", DIRECTGATE_SRP_SUITE,
        sM1, sizeof(sM1)), "a key needs the prime");
    WITHOUT(&client, a, DirectGate_SRP_ClientComputeKey(&client, DEVICE_ID, PASSWORD, pSalt, "02", DIRECTGATE_SRP_SUITE,
        sM1, sizeof(sM1)), "and the client's secret");
    WITHOUT(&client, A, DirectGate_SRP_ClientComputeKey(&client, DEVICE_ID, PASSWORD, pSalt, "02", DIRECTGATE_SRP_SUITE,
        sM1, sizeof(sM1)), "and its public value");
    CHECK(!DirectGate_SRP_ClientComputeKey(&client, DEVICE_ID, "", pSalt, "02", DIRECTGATE_SRP_SUITE, sM1, sizeof(sM1)) &&
          !DirectGate_SRP_ClientComputeKey(&client, DEVICE_ID, PASSWORD, "", "02", DIRECTGATE_SRP_SUITE, sM1, sizeof(sM1)) &&
          !DirectGate_SRP_ClientComputeKey(&client, DEVICE_ID, PASSWORD, pSalt, "", DIRECTGATE_SRP_SUITE, sM1, sizeof(sM1)),
        "and a password, a salt and B");
    CHECK(!DirectGate_SRP_ClientComputeKey(&client, DEVICE_ID, PASSWORD, pSalt, "zz", DIRECTGATE_SRP_SUITE, sM1, sizeof(sM1)),
        "a B that is not a number is refused");

    WITHOUT(&client, A, DirectGate_SRP_ClientVerifyM2(&client, "02", "00"), "the agent's proof is checked against A");
    CHECK(!DirectGate_SRP_ClientVerifyM2(&client, "02", ""), "and needs a proof");

    DirectGate_SRP_ClientCleanse(&client);
    return 0;
}

/* OpenSSL's heap, seen at every free: a block that still holds one of the watched values is a secret left behind */
#define WATCHED_MAX 16

static uint8_t g_watched[WATCHED_MAX][DIRECTGATE_SRP_KEY_SIZE];
static size_t g_nWatched = 0;
static int g_nLeftBehind = 0;

/* Asked of the allocator, not written in front of the block: OpenSSL keeps what it has loaded until the process ends,
   and valgrind takes a block that is only pointed into, past a header, for a lost one */
static size_t heap_size(void *pData)
{
#if defined(__APPLE__)
    return malloc_size(pData);
#elif defined(_WIN32)
    return _msize(pData);
#else
    return malloc_usable_size(pData);
#endif
}

static void heap_look(void *pBlock)
{
    const uint8_t *pData = (const uint8_t*)pBlock;
    size_t nSize = heap_size(pBlock);

    for (size_t i = 0; i < g_nWatched; i++)
    {
        for (size_t n = 0; n + DIRECTGATE_SRP_KEY_SIZE <= nSize; n++)
        {
            if (pData[n] != g_watched[i][0] || memcmp(pData + n, g_watched[i], DIRECTGATE_SRP_KEY_SIZE)) continue;
            g_nLeftBehind++;
            break;
        }
    }
}

static void* heap_malloc(size_t nSize, const char *pFile, int nLine)
{
    (void)pFile;
    (void)nLine;
    return nSize ? calloc(1, nSize) : NULL;
}

static void heap_free(void *pData, const char *pFile, int nLine)
{
    (void)pFile;
    (void)nLine;
    if (pData == NULL) return;
    heap_look(pData);
    free(pData);
}

static void* heap_realloc(void *pData, size_t nSize, const char *pFile, int nLine)
{
    void *pNew = heap_malloc(nSize, pFile, nLine);
    if (pData == NULL || (pNew == NULL && nSize)) return pNew;

    size_t nOld = heap_size(pData);
    if (pNew != NULL) memcpy(pNew, pData, nOld < nSize ? nOld : nSize);
    heap_free(pData, pFile, nLine);
    return pNew;
}

/* A value as a BIGNUM lays it out: the 32 bytes at its low end. In memory they are the native words of it, which on
   a little-endian machine is the value written backwards. */
static void heap_watch(const BIGNUM *pValue)
{
    uint8_t sLow[512];
    if (g_nWatched < WATCHED_MAX && BN_bn2lebinpad(pValue, sLow, sizeof(sLow)) == (int)sizeof(sLow))
        memcpy(g_watched[g_nWatched++], sLow, DIRECTGATE_SRP_KEY_SIZE);
}

static xbool_t is_little_endian(void)
{
    const uint16_t nProbe = 1;
    return *(const uint8_t*)&nProbe ? XTRUE : XFALSE;
}

/* A sign-in from the password to the last proof: no secret of either side may be in memory OpenSSL has given back, and
   no secret exponent may be walked in a way the CPU cache can tell. Whoever learns x tries passwords against it, and
   whoever learns a or b has the session's key. */
static int check_secrets_gone(void)
{
    uint8_t salt[DIRECTGATE_SRP_SALT_SIZE], xRaw[DIRECTGATE_SRP_KEY_SIZE];
    for (size_t i = 0; i < sizeof(salt); i++) salt[i] = (uint8_t)(i * 3);
    char sVerifier[1024], sA[1024], sB[1024], sNonce[128], sAgentNonce[128], sM1[128], sM2[128];
    char sSalt[DIRECTGATE_SRP_SALT_SIZE * 2 + 1];
    size_t nLen = 0;

    /* What there is to look for: x here, the rest as each side makes it */
    CHECK(EVP_PBE_scrypt(PASSWORD, strlen(PASSWORD), salt, sizeof(salt), DIRECTGATE_SRP_SCRYPT_N, DIRECTGATE_SRP_SCRYPT_R,
        DIRECTGATE_SRP_SCRYPT_P, 0, xRaw, sizeof(xRaw)) == 1, "derive x");
    BIGNUM *pX = BN_bin2bn(xRaw, sizeof(xRaw), NULL);
    CHECK(pX != NULL, "x as a number");
    heap_watch(pX);
    BN_clear_free(pX);
    CHECK(g_nWatched == 1 && g_nLeftBehind == 0, "the look at the heap starts clean");

    /* It does find what is left behind: the same number, just freed */
    pX = BN_bin2bn(xRaw, sizeof(xRaw), NULL);
    BN_free(pX);
    CHECK(g_nLeftBehind > 0, "a number that is only freed is seen");
    g_nLeftBehind = 0;
    g_nPowers = g_nPlainPowers = 0;

    CHECK(DirectGate_SRP_CreateVerifier(PASSWORD, salt, sizeof(salt), sVerifier, sizeof(sVerifier)), "make the verifier");
    CHECK(g_nLeftBehind == 0, "the verifier's x is wiped");
    CHECK(g_nPowers == 1 && g_nPlainPowers == 0, "and its power is taken in constant time");

    directgate_srp_t srp;
    directgate_srp_client_t client;
    CHECK(DirectGate_SRP_Init(&srp) && DirectGate_SRP_ClientInit(&client), "start both sides");
    xstrncpy(srp.sDeviceId, sizeof(srp.sDeviceId), DEVICE_ID);
    CHECK(DirectGate_SRP_BytesToHex(salt, sizeof(salt), sSalt, sizeof(sSalt)), "write the salt");
    CHECK(DirectGate_SRP_LoadVerifier(&srp, salt, sizeof(salt), sVerifier), "load the verifier");
    heap_watch(srp.v);

    CHECK(DirectGate_SRP_ClientGenerateA(&client, sA, sizeof(sA), sNonce, sizeof(sNonce)), "the client makes a and A");
    heap_watch(client.a);
    CHECK(DirectGate_SRP_SetClientPublic(&srp, sA) &&
          DirectGate_SRP_GenerateChallenge(&srp, sB, sizeof(sB), sAgentNonce, sizeof(sAgentNonce)), "the agent b and B");
    heap_watch(srp.b);
    CHECK(DirectGate_SRP_HexToBytes(sNonce, srp.clientNonce, sizeof(srp.clientNonce), &nLen) &&
          DirectGate_SRP_HexToBytes(sAgentNonce, client.agentNonce, sizeof(client.agentNonce), &nLen), "swap nonces");

    g_bWatchKey = XTRUE;
    CHECK(DirectGate_SRP_ClientComputeKey(&client, DEVICE_ID, PASSWORD, sSalt, sB, DIRECTGATE_SRP_SUITE, sM1, sizeof(sM1)),
        "the client computes the key");
    CHECK(g_nPlainPowers == 0 && g_nPowers == 5, "every power so far had a secret exponent, and none was plain");
    CHECK(DirectGate_SRP_VerifyClientProof(&srp, sM1, sM2, sizeof(sM2)), "the agent takes the proof");
    CHECK(g_nPlainPowers == 1 && g_nPowers == 7, "and only the public u is an exponent of the plain kind");
    CHECK(DirectGate_SRP_ClientVerifyM2(&client, sB, sM2) && !memcmp(srp.K, client.K, sizeof(srp.K)), "and both agree");
    g_bWatchKey = XFALSE;

    /* A new offer over the old one, on both sides, then the end of it */
    CHECK(DirectGate_SRP_GenerateChallenge(&srp, sB, sizeof(sB), sAgentNonce, sizeof(sAgentNonce)), "a second challenge");
    heap_watch(srp.b);
    CHECK(DirectGate_SRP_ClientGenerateA(&client, sA, sizeof(sA), sNonce, sizeof(sNonce)), "a second offer");
    heap_watch(client.a);
    CHECK(DirectGate_SRP_SetClientPublic(&srp, sA), "which the agent takes");
    CHECK(DirectGate_SRP_LoadVerifier(&srp, salt, sizeof(salt), sVerifier), "the verifier is loaded again");
    CHECK(DirectGate_SRP_GenerateChallenge(&srp, sB, sizeof(sB), sAgentNonce, sizeof(sAgentNonce)), "and challenged for");
    heap_watch(srp.b);
    DirectGate_SRP_ClientCleanse(&client);
    DirectGate_SRP_Destroy(&srp);
    CHECK(g_nWatched == 11, "x, v, every a and every b were looked for, and each side's S with the exponent it takes");
    CHECK(g_nLeftBehind == 0, "and none of them was left in memory given back");

    g_nWatched = 0;
    return 0;
}

/* What a forward keeps of its password is not in memory as it is: guarded where the system can, and in the clear only
   in the copy a sign-in works with. A system that refuses to guard it leaves nothing kept, not something unguarded. */
static int check_kept_guarded(void)
{
    uint8_t salt[DIRECTGATE_SRP_SALT_SIZE], xRaw[DIRECTGATE_SRP_KEY_SIZE], xUsed[DIRECTGATE_SRP_KEY_SIZE];
    for (size_t i = 0; i < sizeof(salt); i++) salt[i] = (uint8_t)(i * 5);
    CHECK(EVP_PBE_scrypt(PASSWORD, strlen(PASSWORD), salt, sizeof(salt), DIRECTGATE_SRP_SCRYPT_N, DIRECTGATE_SRP_SCRYPT_R,
        DIRECTGATE_SRP_SCRYPT_P, 0, xRaw, sizeof(xRaw)) == 1, "derive x");

    directgate_srp_cred_t cred;
    memset(&cred, 0, sizeof(cred));
    g_nGuarded = 0;
    CHECK(DirectGate_SRP_ClientDeriveX(PASSWORD, &cred, salt, xUsed) && cred.bSet, "a password is kept as x");
    CHECK(!memcmp(xUsed, xRaw, sizeof(xRaw)), "the sign-in itself works with x");
    CHECK(g_nGuarded == 1 && memcmp(cred.x, xRaw, sizeof(xRaw)), "what is kept is guarded, not x as it is");

    uint8_t kept[DIRECTGATE_SRP_KEY_SIZE];
    memcpy(kept, cred.x, sizeof(kept));
    memset(xUsed, 0, sizeof(xUsed));
    CHECK(DirectGate_SRP_ClientDeriveX(NULL, &cred, salt, xUsed) && !memcmp(xUsed, xRaw, sizeof(xRaw)), "it gives x back");
    CHECK(!memcmp(cred.x, kept, sizeof(kept)) && cred.bSet, "and stays guarded where it is kept");

    g_bGuardFails = XTRUE;
    CHECK(!DirectGate_SRP_ClientDeriveX(NULL, &cred, salt, xUsed), "what cannot be read back signs nobody in");
    CHECK(cred.bSet, "and is not given up for it");
    CHECK(DirectGate_SRP_ClientDeriveX(PASSWORD, &cred, salt, xUsed) && !memcmp(xUsed, xRaw, sizeof(xRaw)),
        "a password still signs in where nothing can be guarded");

    uint8_t zero[DIRECTGATE_SRP_KEY_SIZE] = { 0 };
    CHECK(!cred.bSet && !memcmp(cred.x, zero, sizeof(zero)), "but nothing is kept then");
    g_bGuardFails = XFALSE;
    return 0;
}

int main(void)
{
    /* Before OpenSSL's first allocation, or it keeps its own */
    xbool_t bHeap = CRYPTO_set_mem_functions(heap_malloc, heap_realloc, heap_free) == 1 ? XTRUE : XFALSE;
#ifdef __linux__
    CHECK(bHeap, "OpenSSL's heap is watched");
#endif

    if (check_server() || check_client()) return 1;
    if (bHeap && is_little_endian() && check_secrets_gone()) return 1;
    if (check_kept_guarded()) return 1;
    puts("srp_guards_smoke: OK");
    return 0;
}
