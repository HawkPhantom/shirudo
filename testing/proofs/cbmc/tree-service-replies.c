// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * tree_assignment_parse() of util/tree_service.c on the answer of a tree
 * service, for every outcome json_parse() may give it. An assignment is
 * taken only from a document within the limit, as unassigned with no
 * tree named or as assigned with a tree ID bpm_package_name_ok() takes,
 * an endpoint that starts with oci:// and a host, and a reference, the
 * last two of 1 or more bytes a URL holds as they are, without a query,
 * a fragment or a "..", the reference without a slash; a refusal leaves
 * nothing of the answer behind. json_parse() is held to its contract by
 * the json- proofs and bpm_package_name_ok() by bpm-names, so both are
 * models here.
 */

#include "proof.h"
#include "../../../util/tree_service.c"

/* What the endpoint of a repository starts with, and where its host does. */
#define REPOSITORY	"oci://"
#define HOST_AT		(sizeof(REPOSITORY) - 1)

static bool parse_ok, name_ok, name_asked;
static bool seen_tree, seen_endpoint, seen_reference;

/*
 * json_parse() as util/json.h promises it: one of its errors or 0, and
 * each declared string written anywhere within its room and, where a
 * parse that succeeded has seen it, terminated there.
 */
int json_parse(const char *data, size_t len, struct json_field *fields,
	       size_t n_fields)
{
	size_t i, j;
	int ret;

	__CPROVER_assume(ret == 0 || ret == -EINVAL || ret == -E2BIG ||
			 ret == -ENOSPC);
	__CPROVER_assert(n_fields == 5, "the assignment's five members");
	parse_ok = !ret;
	for (i = 0; i < n_fields; i++) {
		char *dst = fields[i].dst;
		bool seen;

		__CPROVER_assert(fields[i].type == JSON_T_STRING, "strings");
		for (j = 0; j < fields[i].dst_cap; j++) {
			char c;

			dst[j] = c;
		}
		if (seen && !ret)
			__CPROVER_assume(memchr(dst, '\0', fields[i].dst_cap));
		fields[i].seen = seen;
	}
	seen_tree = fields[2].seen;
	seen_endpoint = fields[3].seen;
	seen_reference = fields[4].seen;
	return ret;
}

bool bpm_package_name_ok(const char *s)
{
	bool ok;

	name_asked = true;
	name_ok = ok;
	return ok;
}

/* A byte a URL holds as it is, that is none of refused. */
static bool plain(char c, const char *refused)
{
	return c > ' ' && c <= '~' && !strchr(refused, c);
}

void harness(void)
{
	struct tree_assignment out;
	size_t len, i;
	char doc;
	int ret;

	ret = tree_assignment_parse(&doc, len, &out);
	__CPROVER_assert(ret == 0 || ret == -EINVAL, "taken or refused");
	if (ret || !out.assigned) {
		__CPROVER_assert(!out.assigned && out.tree_id[0] == '\0' &&
				 out.endpoint[0] == '\0' &&
				 out.reference[0] == '\0',
				 "a refusal, and no tree, leave nothing of the answer");
		__CPROVER_assert(ret || (parse_ok && len <= TREE_ASSIGNMENT_MAX &&
					 !seen_tree && !seen_endpoint &&
					 !seen_reference),
				 "unassigned names no tree");
		return;
	}
	__CPROVER_assert(parse_ok && len <= TREE_ASSIGNMENT_MAX,
			 "taken only from a document within the limit");
	__CPROVER_assert(seen_tree && seen_endpoint && seen_reference &&
			 name_asked && name_ok,
			 "assigned names a tree by a package name");
	__CPROVER_assert(!memcmp(out.endpoint, REPOSITORY, HOST_AT) &&
			 out.endpoint[HOST_AT] != '\0' &&
			 out.endpoint[HOST_AT] != '/',
			 "its endpoint is oci:// and a host");
	for (i = HOST_AT; i < sizeof(out.endpoint) && out.endpoint[i]; i++)
		__CPROVER_assert(plain(out.endpoint[i], "@?#\\") &&
				 !(out.endpoint[i] == '.' &&
				   out.endpoint[i + 1] == '.'),
				 "the endpoint holds only what a URL takes");
	__CPROVER_assert(i < sizeof(out.endpoint), "the endpoint is terminated");
	__CPROVER_assert(out.reference[0] != '\0', "a reference is named");
	for (i = 0; i < sizeof(out.reference) && out.reference[i]; i++)
		__CPROVER_assert(plain(out.reference[i], "/?#\\") &&
				 !(out.reference[i] == '.' &&
				   out.reference[i + 1] == '.'),
				 "the reference holds only what a tag takes");
	__CPROVER_assert(i < sizeof(out.reference),
			 "the reference is terminated");
}
