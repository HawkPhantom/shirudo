// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * Operator-side execv of clang -target bpf for .bpf.c -> .bpf.o.
 * The clang path is hardcoded at build time; PATH is never consulted.
 */

#include <errno.h>
#include <limits.h>
#include <libgen.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <shirudo/string.h>

#include "compile.h"
#include "package.h"
#include "log.h"
#include "malloc.h"

#ifndef CLANG_PATH
#define CLANG_PATH	"/usr/bin/clang"
#endif

#ifndef BPF_INCDIR
#define BPF_INCDIR	"/usr/share/shirudo/bpf/include"
#endif

#define BUILD_MAX_ARGS	64

static int push(const char **argv, int *n, const char *arg)
{
	if (*n >= BUILD_MAX_ARGS - 1)
		return -E2BIG;
	argv[(*n)++] = arg;
	return 0;
}

static bool readable_under(const char *dir, const char *name)
{
	char path[PATH_MAX];

	return strsprintf(path, sizeof(path), "%s/%s", dir, name) >= 0 &&
	       !access(path, R_OK);
}

/*
 * The nearest directory up from start that holds a shirudo checkout's
 * BPF headers, the vendored libbpf ones and bpf/lib, into root.
 */
static bool checkout_root(const char *start, char root[PATH_MAX])
{
	char *slash;

	if (!realpath(start, root))
		return false;
	for (;;) {
		if (readable_under(root, "bpf/lib/serializer.h") &&
		    readable_under(root, "vendor/libbpf/bpf/bpf_helpers.h"))
			return true;
		slash = strrchr(root, '/');
		if (!slash || slash == root)
			return false;
		*slash = '\0';
	}
}

/*
 * The -I options for libbpf's headers and shirudo's: those of the
 * checkout the source lies in or the current directory lies in, else the
 * installed ones. Never none, which would leave clang to find another
 * libbpf in the host's /usr/include.
 */
static int bpf_includes(const char *source, char *libbpf, char *own,
			size_t cap)
{
	char start[PATH_MAX], root[PATH_MAX], *slash;
	bool found = false;

	if (strscpy(start, source, sizeof(start)) >= 0) {
		slash = strrchr(start, '/');
		if (slash)
			*slash = '\0';
		found = checkout_root(slash ? start : ".", root);
	}
	if (found || checkout_root(".", root)) {
		if (strsprintf(libbpf, cap, "-I%s/vendor/libbpf", root) < 0 ||
		    strsprintf(own, cap, "-I%s/bpf/lib", root) < 0)
			return -ENAMETOOLONG;
		return 0;
	}
	if (readable_under(BPF_INCDIR, "bpf/bpf_helpers.h") &&
	    readable_under(BPF_INCDIR, "serializer.h")) {
		own[0] = '\0';
		return strscpy(libbpf, "-I" BPF_INCDIR, cap) < 0 ?
		       -ENAMETOOLONG : 0;
	}
	pr_err("%s: no BPF headers for %s: no shirudo checkout holds it or the current directory, and %s has none",
	       build_cmd, source, BPF_INCDIR);
	return -ENOENT;
}

int build_compile(const char *source, const char *output,
		  const char *vmlinux_h, const char *extra_cflags)
{
	const char *argv[BUILD_MAX_ARGS] = {};
	char inc_libbpf[PATH_MAX + 8], inc_own[PATH_MAX + 8];
	char inc_vmlinux[1024 + 8];
	char vmlinux_dir[1024];
	char *cf_copy = NULL;
	int ret = 0;
	int status;
	int n = 0;
	pid_t pid;

	if (access(CLANG_PATH, X_OK) != 0) {
		pr_err("%s: clang not at hardcoded path %s: %s",
		       build_cmd, CLANG_PATH, strerror(errno));
		return -ENOENT;
	}

	if (strscpy(vmlinux_dir, vmlinux_h, sizeof(vmlinux_dir)) < 0) {
		pr_err("%s: vmlinux.h path too long: %s", build_cmd, vmlinux_h);
		return -ENAMETOOLONG;
	}
	{
		char *slash = strrchr(vmlinux_dir, '/');

		if (slash)
			*slash = '\0';
		else
			strscpy_literal(vmlinux_dir, ".");
	}
	if (strsprintf(inc_vmlinux, sizeof(inc_vmlinux), "-I%s",
		       vmlinux_dir) < 0)
		return -ENAMETOOLONG;
	ret = bpf_includes(source, inc_libbpf, inc_own, sizeof(inc_libbpf));
	if (ret)
		return ret;

	push(argv, &n, CLANG_PATH);
	push(argv, &n, "-target");
	push(argv, &n, "bpf");
	/*
	 * The newest instruction set, which every kernel with signed BPF
	 * loaders runs, and not -mcpu=probe: the operator builds for its
	 * targets, not for the kernel it runs on.
	 */
	push(argv, &n, "-mcpu=v4");
	/*
	 * A switch stays in branches: clang 23 otherwise reads its results
	 * from a table in .rodata at an offset the verifier cannot bound.
	 */
	push(argv, &n, "-fno-jump-tables");
	push(argv, &n, "-O2");
	push(argv, &n, "-g");
	push(argv, &n, "-Wall");
	push(argv, &n, "-Wextra");
	push(argv, &n, "-Wshadow");
	push(argv, &n, "-Wtype-limits");
	/*
	 * vmlinux.h dumps anonymous struct forward declarations that
	 * trip -Wmissing-declarations -- unfixable upstream of us;
	 * BPF_PROG() macro expansion produces named-but-unused params
	 * that trip -Wunused-parameter. Both are pure noise; operators
	 * can re-enable via --extra-cflags if they want.
	 */
	push(argv, &n, "-Wno-missing-declarations");
	push(argv, &n, "-Wno-unused-parameter");
	push(argv, &n, inc_vmlinux);
	push(argv, &n, inc_libbpf);
	if (inc_own[0])
		push(argv, &n, inc_own);
#ifdef BPF_SYS_INCDIR
	/*
	 * Last, so that no header of the build host's architecture shadows
	 * one above: libbpf's usdt.bpf.h includes <linux/errno.h>, whose
	 * <asm/errno.h> a multiarch host keeps here.
	 */
	push(argv, &n, "-idirafter");
	push(argv, &n, BPF_SYS_INCDIR);
#endif
	push(argv, &n, "-c");
	push(argv, &n, source);
	push(argv, &n, "-o");
	push(argv, &n, output);

	if (extra_cflags && extra_cflags[0]) {
		size_t len;
		char *tok;

		cf_copy = xstrdup(extra_cflags);
		if (!cf_copy)
			return -ENOMEM;
		for_each_token(tok, len, cf_copy, strlen(cf_copy), " \t\n") {
			tok[len] = '\0';
			ret = push(argv, &n, tok);
			if (ret) {
				xstrfree(cf_copy);
				return ret;
			}
		}
	}
	argv[n] = NULL;

	pid = fork();
	if (pid < 0) {
		ret = -errno;
		pr_err("%s: fork: %s", build_cmd, strerror(errno));
		goto out;
	}
	if (pid == 0) {
		execv(CLANG_PATH, (char *const *)argv);
		pr_err("%s: run %s: %s", build_cmd, CLANG_PATH,
		       strerror(errno));
		_exit(127);
	}
	while (waitpid(pid, &status, 0) < 0) {
		if (errno != EINTR) {
			ret = -errno;
			goto out;
		}
	}
	if (WIFEXITED(status)) {
		int es = WEXITSTATUS(status);

		if (es == 0) {
			ret = 0;
		} else {
			pr_err("%s: clang exited with status %d", build_cmd, es);
			ret = -EIO;
		}
	} else if (WIFSIGNALED(status)) {
		pr_err("%s: clang killed by signal %d", build_cmd, WTERMSIG(status));
		ret = -EINTR;
	} else {
		ret = -EIO;
	}
out:
	xstrfree(cf_copy);
	return ret;
}
