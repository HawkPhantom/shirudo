// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * USDT probes as <sys/sdt.h> writes them, without it:
 *
 *   test:hit	an int and a long in registers, an int in memory and the
 *		constant 7, behind the semaphore test_hit_semaphore, at
 *		one site
 *   test:twice	the constant 5, without a semaphore, at two sites
 *
 * "usdt-target <n>" fires each site n times; "usdt-target semaphore"
 * prints the semaphore of test:hit, which the kernel counts up while a
 * usdt link on that probe exists.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <linux/types.h>

#define USDT_NOTE(provider, name, semaphore, args)				\
	"990:	nop\n"								\
	".pushsection .note.stapsdt,\"?\",\"note\"\n"				\
	".balign 4\n"								\
	".4byte 992f-991f, 994f-993f, 3\n"					\
	"991:	.asciz \"stapsdt\"\n"						\
	"992:	.balign 4\n"							\
	"993:	.8byte 990b\n"							\
	".8byte _.stapsdt.base\n"						\
	".8byte " semaphore "\n"						\
	".asciz \"" provider "\"\n"						\
	".asciz \"" name "\"\n"							\
	".asciz \"" args "\"\n"							\
	"994:	.balign 4\n"							\
	".popsection\n"								\
	".ifndef _.stapsdt.base\n"						\
	".pushsection .stapsdt.base,\"aG\",\"progbits\",.stapsdt.base,comdat\n"	\
	".weak _.stapsdt.base\n"						\
	".hidden _.stapsdt.base\n"						\
	"_.stapsdt.base: .space 1\n"						\
	".size _.stapsdt.base, 1\n"						\
	".popsection\n"								\
	".endif\n"

static volatile __u16 test_hit_semaphore __attribute__((section(".probes"), used));

__attribute__((noinline)) static void hit(int a, long b)
{
	volatile int c = a * 3;

	__asm__ __volatile__(USDT_NOTE("test", "hit", "test_hit_semaphore", "-4@%0 8@%1 -4@%2 4@%3")
			     :: "r"(a), "r"(b), "m"(c), "i"(7));
}

__attribute__((noinline)) static void twice(void)
{
	__asm__ __volatile__(USDT_NOTE("test", "twice", "0", "4@%0") :: "i"(5));
	__asm__ __volatile__(USDT_NOTE("test", "twice", "0", "4@%0") :: "i"(5));
}

int main(int argc, char **argv)
{
	long i, n;

	if (argc != 2)
		return 2;
	if (!strcmp(argv[1], "semaphore")) {
		printf("%u\n", test_hit_semaphore);
		return 0;
	}
	n = strtol(argv[1], NULL, 10);
	for (i = 0; i < n; i++) {
		hit((int)i + 1, 100 + i);
		twice();
	}
	return 0;
}
