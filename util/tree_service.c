// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * What a node says to a tree service and reads back from it. The service
 * is not trusted with more than the choice of a tree: what it names is
 * checked here and fetched and verified as a tree from the config is.
 */

#include <errno.h>
#include <string.h>

#include <shirudo/misc.h>
#include <shirudo/string.h>

#include "hex.h"
#include "json.h"
#include "tree_service.h"

#define SCHEMA_QUERY		"shirudo.tree.query/1"
#define SCHEMA_ASSIGNMENT	"shirudo.tree.assignment/1"
#define SCHEMA_MAX		32
#define OCI_SCHEME		"oci://"

bool tree_service_named(const char *endpoint)
{
	return str_has_prefix(endpoint, TREE_SERVICE_SCHEME);
}

/*
 * len bytes that a URL holds as they are, printable ASCII without a
 * blank, with none of refused among them and no "..".
 */
static bool url_bytes(const char *s, size_t len, const char *refused)
{
	size_t i;

	for (i = 0; i < len; i++) {
		if (s[i] <= ' ' || s[i] > '~' || strchr(refused, s[i]))
			return false;
		if (s[i] == '.' && i + 1 < len && s[i + 1] == '.')
			return false;
	}
	return true;
}

int tree_service_url(const char *endpoint, char *url, size_t size)
{
	const char *rest, *slash;
	size_t host_len, len;

	if (!tree_service_named(endpoint))
		return -EINVAL;
	rest = endpoint + strlen(TREE_SERVICE_SCHEME);
	len = strlen(rest);
	while (len && rest[len - 1] == '/')
		len--;
	slash = memchr(rest, '/', len);
	host_len = slash ? (size_t)(slash - rest) : len;
	if (!host_len || !url_bytes(rest, host_len, "@?#\\") ||
	    !url_bytes(rest + host_len, len - host_len, "?#\\"))
		return -EINVAL;
	if (strsprintf(url, size, "https://%.*s/v1/tree", (int)len, rest) < 0)
		return -ENAMETOOLONG;
	return 0;
}

int tree_query_emit(const __u8 ak_name[TPM_NAME_LEN], const char *tenant_token,
		    char *buf, size_t cap, size_t *len)
{
	struct json_emit e = { .buf = buf, .cap = cap };
	char hex[2 * TPM_NAME_LEN + 1];

	if (!tenant_token_valid(tenant_token, strlen(tenant_token)))
		return -EINVAL;
	hex_encode(ak_name, TPM_NAME_LEN, hex);
	json_obj_open(&e);
	json_kv_string(&e, "schema", SCHEMA_QUERY);
	json_kv_string(&e, "ak_name", hex);
	json_kv_string(&e, "tenant_token", tenant_token);
	json_obj_close(&e);
	if (e.err)
		return e.err;
	*len = e.len;
	return 0;
}

/* A repository a registry client may be pointed at: oci:// and a host. */
static bool endpoint_valid(const char *endpoint)
{
	const char *rest = endpoint;

	return str_skip_prefix(&rest, OCI_SCHEME) && rest[0] &&
	       rest[0] != '/' && url_bytes(rest, strlen(rest), "@?#\\");
}

static bool reference_valid(const char *reference)
{
	return reference[0] &&
	       url_bytes(reference, strlen(reference), "/?#\\");
}

int tree_assignment_parse(const char *doc, size_t len,
			  struct tree_assignment *out)
{
	char schema[SCHEMA_MAX], status[16];
	struct tree_assignment parsed = {};
	struct json_field top[] = {
		{ "schema", JSON_T_STRING, schema, sizeof(schema), 0, NULL,
		  0 },
		{ "status", JSON_T_STRING, status, sizeof(status), 0, NULL,
		  0 },
		{ "tree_id", JSON_T_STRING, parsed.tree_id,
		  sizeof(parsed.tree_id), 0, NULL, 0 },
		{ "endpoint", JSON_T_STRING, parsed.endpoint,
		  sizeof(parsed.endpoint), 0, NULL, 0 },
		{ "reference", JSON_T_STRING, parsed.reference,
		  sizeof(parsed.reference), 0, NULL, 0 },
	};
	bool named;

	*out = (struct tree_assignment){};
	schema[0] = '\0';
	status[0] = '\0';
	if (len > TREE_ASSIGNMENT_MAX ||
	    json_parse(doc, len, top, ARRAY_SIZE(top)) || !top[0].seen ||
	    !top[1].seen || strcmp(schema, SCHEMA_ASSIGNMENT))
		return -EINVAL;
	named = top[2].seen || top[3].seen || top[4].seen;
	if (!strcmp(status, "unassigned"))
		return named ? -EINVAL : 0;
	if (strcmp(status, "assigned") || !top[2].seen || !top[3].seen ||
	    !top[4].seen || !bpm_package_name_ok(parsed.tree_id) ||
	    !endpoint_valid(parsed.endpoint) ||
	    !reference_valid(parsed.reference))
		return -EINVAL;
	parsed.assigned = true;
	*out = parsed;
	return 0;
}
