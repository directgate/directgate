/*
 * libjuice's own NAT rebinding tests, which patches/libjuice adds, run against the libjuice the agent links.
 * Without the patch a P2P session lost its data channel about 13.6 s after a NAT on the path moved the flow
 * to a new outside port: neither side followed the move, and SCTP gave up before ICE consent noticed.
 */

#include <stdio.h>

int test_rebinding_controlled(void);
int test_rebinding_controlling(void);

int main(void)
{
    if (test_rebinding_controlled())
    {
        fprintf(stderr, "juice_rebinding_smoke: the controlled agent did not follow a NAT rebinding on the other side\n");
        return 1;
    }

    if (test_rebinding_controlling())
    {
        fprintf(stderr, "juice_rebinding_smoke: the controlling agent did not follow a NAT rebinding on the other side\n");
        return 1;
    }

    printf("juice_rebinding_smoke: OK\n");
    return 0;
}
