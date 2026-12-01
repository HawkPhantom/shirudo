// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The answer of a tree service and the endpoint that names one, as a
 * target reads them. An assignment the parser takes names a tree by a
 * package name, an oci:// repository and a reference, none with a byte a
 * URL does not hold as it is; one it refuses leaves nothing behind. A
 * URL made from an endpoint is https and ends in the query's path.
 */

#include <stdlib.h>
#include <string.h>

#include "fuzz.h"

#include <shirudo/string.h>

#include "util/bpm_oci.h"
#include "util/malloc.h"
#include "util/tree_service.h"

static void plain(const char *s)
{
	size_t i;

	for (i = 0; s[i]; i++) {
		if (s[i] <= ' ' || s[i] > '~' || s[i] == '\\' ||
		    (s[i] == '.' && s[i + 1] == '.'))
			abort();
	}
}

static void check_assignment(const char *data, size_t size)
{
	static const struct tree_assignment none;
	struct tree_assignment a;
	int ret;

	memset(&a, 0xa5, sizeof(a));
	ret = tree_assignment_parse(data, size, &a);
	if (ret || !a.assigned) {
		a.assigned = false;
		if (memcmp(&a, &none, sizeof(a)))
			abort();
		return;
	}
	if (!bpm_package_name_ok(a.tree_id) ||
	    !str_has_prefix(a.endpoint, "oci://") || !a.reference[0] ||
	    strchr(a.reference, '/'))
		abort();
	plain(a.endpoint);
	plain(a.reference);
}

static void check_url(const char *data, size_t size)
{
	char url[TREE_SERVICE_URL_MAX];
	char *endpoint;
	size_t len;

	endpoint = xmalloc(size + 1);
	if (!endpoint)
		return;
	memcpy(endpoint, data, size);
	endpoint[size] = '\0';
	if (!tree_service_url(endpoint, url, sizeof(url))) {
		len = strlen(url);
		if (!tree_service_named(endpoint) ||
		    !str_has_prefix(url, "https://") ||
		    len < strlen("https://x/v1/tree") ||
		    strcmp(url + len - strlen("/v1/tree"), "/v1/tree"))
			abort();
		plain(url);
	}
	xfree(endpoint, size + 1);
}

int LLVMFuzzerTestOneInput(const __u8 *data, size_t size)
{
	check_assignment((const char *)data, size);
	check_url((const char *)data, size);
	return 0;
}
