/*
 * libjuice's own test of which side's NAT sees a packet first, which patches/libjuice adds, run against the libjuice
 * the agent links. Without the patch the agent's first check reached the other side's NAT before that side had sent
 * anything. A NAT that then moves the mapping to another port, as a Linux router does, kept the session on TURN.
 */

#include <stdio.h>

int test_opening(void);

int main(void)
{
    if (test_opening())
    {
        fprintf(stderr, "juice_opening_smoke: the agents did not open their own NATs before reaching the other's\n");
        return 1;
    }

    printf("juice_opening_smoke: OK\n");
    return 0;
}
