/*
 * The dg device picker, on the path a script or a pipe takes.
 *
 * Whenever stdin is not a terminal - CI, a pipe, a wrapper script - the arrow
 * key picker is replaced by a numbered prompt, and that prompt is the only
 * thing standing between a typo and connecting to the wrong machine. Every
 * case here is about which answer selects nothing: an index outside the list,
 * a device the account cannot connect to, junk, and end of input.
 *
 * Selecting the wrong device is not a cosmetic failure - it puts a remote
 * shell on a host the operator did not mean to touch.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "src/client/devices.h"

#define CHECK(cond, msg) \
    do { \
        if (!(cond)) { \
            fprintf(stderr, "client_pick_smoke: %s\n", msg); \
            return 1; \
        } \
    } while (0)

static char g_sRoot[] = "/tmp/directgate_client_pick.XXXXXX";
static char g_sInput[512];

/* Points stdin at a file holding what an operator would have typed. This also
 * makes isatty() false, which is exactly the branch under test. */
static int answer_with(const char *pText)
{
    FILE *pFile = fopen(g_sInput, "wb");
    if (pFile == NULL) return 0;

    if (pText != NULL && fwrite(pText, 1, strlen(pText), pFile) != strlen(pText))
    {
        fclose(pFile);
        return 0;
    }

    if (fclose(pFile) != 0) return 0;
    return freopen(g_sInput, "rb", stdin) != NULL;
}

static void add_device(directgate_device_list_t *pList, const char *pId, const char *pName,
                       xbool_t bOnline, xbool_t bConnectable, const char *pReason)
{
    directgate_device_t *pDevice = &pList->devices[pList->nCount++];
    memset(pDevice, 0, sizeof(*pDevice));

    xstrncpy(pDevice->sId, sizeof(pDevice->sId), pId);
    xstrncpy(pDevice->sName, sizeof(pDevice->sName), pName);
    if (pReason != NULL) xstrncpy(pDevice->sReason, sizeof(pDevice->sReason), pReason);

    pDevice->bOnline = bOnline;
    pDevice->bOwned = XTRUE;
    pDevice->bConnectable = bConnectable;
}

static int test_find(void)
{
    directgate_device_list_t list;
    memset(&list, 0, sizeof(list));

    add_device(&list, "11111111-1111-1111-1111-111111111111", "laptop", XTRUE, XTRUE, NULL);
    add_device(&list, "22222222-2222-2222-2222-222222222222", "laptop-spare", XTRUE, XTRUE, NULL);
    add_device(&list, "33333333-3333-3333-3333-333333333333", "server", XFALSE, XFALSE, "offline");

    CHECK(DirectGate_Devices_Find(&list, "22222222-2222-2222-2222-222222222222") == 1,
        "an exact device id resolves to its entry");
    CHECK(DirectGate_Devices_Find(&list, "server") == 2,
        "an exact device name resolves even when the device cannot be connected");
    CHECK(DirectGate_Devices_Find(&list, "serv") == 2,
        "a unique name prefix resolves to its entry");
    CHECK(DirectGate_Devices_Find(&list, "SERV") == 2,
        "a unique name prefix ignores case");

    /* "lap" prefixes two devices, and guessing between them would connect to
     * a machine the operator did not name. "laptop" prefixes both too, but it
     * is the whole of one name, in whatever case it is typed. */
    CHECK(DirectGate_Devices_Find(&list, "lap") == DIRECTGATE_DEVICE_NO_PICK,
        "an ambiguous name prefix resolves to nothing rather than guessing");
    CHECK(DirectGate_Devices_Find(&list, "LAPTOP") == 0,
        "a differently-cased whole name wins over the devices it also prefixes");
    CHECK(DirectGate_Devices_Find(&list, "laptop") == 0,
        "an exactly matching name wins over the devices it also prefixes");
    CHECK(DirectGate_Devices_Find(&list, "nothing") == DIRECTGATE_DEVICE_NO_PICK,
        "an unknown query resolves to nothing");
    CHECK(DirectGate_Devices_Find(&list, "") == DIRECTGATE_DEVICE_NO_PICK,
        "an empty query resolves to nothing");
    CHECK(DirectGate_Devices_Find(&list, NULL) == DIRECTGATE_DEVICE_NO_PICK,
        "a missing query resolves to nothing");
    CHECK(DirectGate_Devices_Find(NULL, "laptop") == DIRECTGATE_DEVICE_NO_PICK,
        "a missing list resolves to nothing");

    /* Printing is the "dg devices" output; it must survive every state a
     * device can be in, including one with no reason text behind it. */
    DirectGate_Devices_Print(&list);
    DirectGate_Devices_Print(NULL);

    return 0;
}

/* Names are typed in whatever case is at hand. The case of a query must never
 * decide whether it resolves, yet it must not merge two devices whose names
 * differ only in case, or pick one of several a query fits equally well. */
static int test_find_case(void)
{
    directgate_device_list_t list;
    memset(&list, 0, sizeof(list));

    add_device(&list, "11111111-1111-1111-1111-111111111111", "HomeLab-Backup", XTRUE, XTRUE, NULL);
    add_device(&list, "22222222-2222-2222-2222-222222222222", "HomeLab", XTRUE, XTRUE, NULL);
    add_device(&list, "33333333-3333-3333-3333-333333333333", "Build", XTRUE, XTRUE, NULL);
    add_device(&list, "44444444-4444-4444-4444-444444444444", "build", XTRUE, XTRUE, NULL);
    add_device(&list, "55555555-5555-5555-5555-555555555555", "Mail-GW", XFALSE, XTRUE, NULL);

    /* The reported failure: the whole name in another case also prefixes a longer name listed before it */
    CHECK(DirectGate_Devices_Find(&list, "homelab") == 1,
        "a lower-case whole name resolves although it also prefixes another device");
    CHECK(DirectGate_Devices_Find(&list, "HOMELAB") == 1,
        "an upper-case whole name resolves although it also prefixes another device");
    CHECK(DirectGate_Devices_Find(&list, "HomeLab") == 1,
        "the exact spelling resolves");
    CHECK(DirectGate_Devices_Find(&list, "homelab-backup") == 0,
        "the longer name resolves by its own whole name in another case");
    CHECK(DirectGate_Devices_Find(&list, "HOMELAB-B") == 0,
        "a unique prefix of the longer name resolves in another case");
    CHECK(DirectGate_Devices_Find(&list, "home") == DIRECTGATE_DEVICE_NO_PICK,
        "a prefix of both names still resolves to nothing");
    CHECK(DirectGate_Devices_Find(&list, "homelab-backup-2") == DIRECTGATE_DEVICE_NO_PICK,
        "a query longer than every name resolves to nothing");

    /* Two devices named alike up to case: the exact spelling tells them apart, and any other spelling fits both */
    CHECK(DirectGate_Devices_Find(&list, "Build") == 2,
        "the exact spelling picks its own device of two that differ only in case");
    CHECK(DirectGate_Devices_Find(&list, "build") == 3,
        "the other exact spelling picks the other device");
    CHECK(DirectGate_Devices_Find(&list, "BUILD") == DIRECTGATE_DEVICE_NO_PICK,
        "a spelling that is the whole of two names resolves to nothing rather than guessing");
    CHECK(DirectGate_Devices_Find(&list, "bUi") == DIRECTGATE_DEVICE_NO_PICK,
        "a prefix of two names that differ only in case resolves to nothing");

    CHECK(DirectGate_Devices_Find(&list, "mail-gw") == 4,
        "a whole name in another case resolves when nothing else shares it");
    CHECK(DirectGate_Devices_Find(&list, "MAIL") == 4,
        "a unique prefix in another case resolves");

    return 0;
}

/* A shared device is named by its owner. One that carries the name of a device of the user's - or is only offered
 * under it - must not be what that name reaches, wherever in the list it stands. */
static int test_find_shared(void)
{
    directgate_device_list_t list;
    memset(&list, 0, sizeof(list));

    add_device(&list, "11111111-1111-1111-1111-111111111111", "homelab", XTRUE, XTRUE, NULL);
    add_device(&list, "22222222-2222-2222-2222-222222222222", "homelab", XTRUE, XFALSE, "invite pending");
    add_device(&list, "33333333-3333-3333-3333-333333333333", "homelab", XTRUE, XTRUE, NULL);
    add_device(&list, "44444444-4444-4444-4444-444444444444", "HOMELAB-2", XTRUE, XTRUE, NULL);
    add_device(&list, "55555555-5555-5555-5555-555555555555", "studio", XTRUE, XTRUE, NULL);
    add_device(&list, "66666666-6666-6666-6666-666666666666", "studio-2", XTRUE, XTRUE, NULL);

    list.devices[0].bOwned = XFALSE;
    list.devices[1].bOwned = XFALSE;
    list.devices[3].bOwned = XFALSE;
    list.devices[4].bOwned = XFALSE;
    list.devices[5].bOwned = XFALSE;

    CHECK(DirectGate_Devices_Find(&list, "homelab") == 2,
        "a name reaches the user's own device, not a shared one named the same and listed first");
    CHECK(DirectGate_Devices_Find(&list, "HomeLab") == 2,
        "the same in another case, which fits all of them");
    CHECK(DirectGate_Devices_Find(&list, "home") == 2,
        "a prefix reaches the user's own device although shared ones share it");
    CHECK(DirectGate_Devices_Find(&list, "11111111-1111-1111-1111-111111111111") == 0,
        "the shared one is still reached by its id");
    CHECK(DirectGate_Devices_Find(&list, "studio") == 4 && DirectGate_Devices_Find(&list, "STUDIO") == 4,
        "a shared device no own one competes with is found by its name");
    CHECK(DirectGate_Devices_Find(&list, "stu") == DIRECTGATE_DEVICE_NO_PICK,
        "a prefix of two shared devices resolves to nothing rather than guessing");

    return 0;
}

static int test_select(void)
{
    directgate_device_list_t list;
    memset(&list, 0, sizeof(list));

    CHECK(DirectGate_Devices_Select(NULL, "connect to") == DIRECTGATE_DEVICE_ABORTED,
        "selecting from a missing list aborts");
    CHECK(DirectGate_Devices_Select(&list, "connect to") == DIRECTGATE_DEVICE_ABORTED,
        "selecting from an empty list aborts");

    /* One device the account can use is not a choice worth asking about. */
    add_device(&list, "11111111-1111-1111-1111-111111111111", "laptop", XTRUE, XTRUE, NULL);
    CHECK(answer_with(""), "point stdin at an empty answer");
    CHECK(DirectGate_Devices_Select(&list, "connect to") == 0,
        "a single connectable device is chosen without asking");

    /* One device the account cannot use is not a choice at all. */
    list.devices[0].bConnectable = XFALSE;
    CHECK(answer_with("1\n"), "answer the prompt with the unusable device");
    CHECK(DirectGate_Devices_Select(&list, "connect to") == DIRECTGATE_DEVICE_ABORTED,
        "a device the account cannot connect to is never selected");

    list.devices[0].bConnectable = XTRUE;
    add_device(&list, "22222222-2222-2222-2222-222222222222", "server", XTRUE, XTRUE, NULL);
    add_device(&list, "33333333-3333-3333-3333-333333333333", "revoked", XFALSE, XFALSE, "revoked");

    CHECK(answer_with("2\n"), "answer the prompt with a valid choice");
    CHECK(DirectGate_Devices_Select(&list, "connect to") == 1,
        "a valid numbered choice selects that device");

    CHECK(answer_with("1\n"), "answer the prompt with the first device");
    CHECK(DirectGate_Devices_Select(&list, "connect to") == 0,
        "the numbering the prompt shows is one-based");

    struct {
        const char *pAnswer;
        const char *pMsg;
    } refused[] = {
        { "0\n",   "a choice below the list aborts rather than wrapping to the end" },
        { "4\n",   "a choice past the end of the list aborts" },
        { "-1\n",  "a negative choice aborts" },
        { "99\n",  "a wildly out-of-range choice aborts" },
        { "abc\n", "a non-numeric answer aborts" },
        { "\n",    "an empty answer aborts" },
        { "3\n",   "choosing a device the account cannot connect to aborts" },
        { NULL,    "end of input aborts rather than selecting the first device" }
    };

    for (size_t i = 0; i < sizeof(refused) / sizeof(refused[0]); i++)
    {
        CHECK(answer_with(refused[i].pAnswer != NULL ? refused[i].pAnswer : ""),
            "point stdin at a refused answer");
        CHECK(DirectGate_Devices_Select(&list, "connect to") == DIRECTGATE_DEVICE_ABORTED,
            refused[i].pMsg);
    }

    /* A number with trailing text still names one device unambiguously. */
    CHECK(answer_with("2 please\n"), "answer with a number and trailing text");
    CHECK(DirectGate_Devices_Select(&list, "connect to") == 1,
        "a numbered answer with trailing text still selects that device");

    /* The purpose is the verb in the heading; a missing one must not print a
     * null pointer at an operator about to pick a machine. */
    CHECK(answer_with("2\n"), "answer the prompt for the default purpose");
    CHECK(DirectGate_Devices_Select(&list, NULL) == 1,
        "a selection with no stated purpose still works");

    return 0;
}

int main(void)
{
    CHECK(mkdtemp(g_sRoot) != NULL, "make a scratch directory");
    snprintf(g_sInput, sizeof(g_sInput), "%s/answer", g_sRoot);

    int nStatus = test_find();
    if (!nStatus) nStatus = test_find_case();
    if (!nStatus) nStatus = test_find_shared();
    if (!nStatus) nStatus = test_select();

    unlink(g_sInput);
    rmdir(g_sRoot);

    if (nStatus) return nStatus;

    puts("client_pick_smoke: OK");
    return 0;
}
