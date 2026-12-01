// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * Focused tests for target-local BPM source and upatch tree configuration
 * parsing.
 */

#include <errno.h>
#include <stdio.h>
#include <string.h>

#include <shirudo/misc.h>
#include <shirudo/string.h>

#include "util/bpm_source_config.h"

int main(void)
{
	char tree_endpoint_line[] = " endpoint=\"oci://registry.test/tree\"\n";
	char key_file_line[] = "key_file = /etc/shirudo/bpm/keys/jbrust.pem\n";
	char index_repository_line[] = "index_repository = team/bpm-index\n";
	char endpoint_line[] = "endpoint = oci://registry.test:5443\n";
	char unbalanced_line[] = "reference = \"sha256:feed\n";
	char reference_line[] = "reference = sha256:feed\r\n";
	char tree_id_line[] = "tree_id = \"fleet-base\"\n";
	char key_file[256] = {};
	char index_repository[512] = {};
	char reference[80] = {};
	char tree_id[80] = {};
	char endpoint[512] = {};
	const struct bpm_conf_key tree_keys[] = {
		{ "endpoint", endpoint, sizeof(endpoint) },
		{ "reference", reference, sizeof(reference) },
		{ "tree_id", tree_id, sizeof(tree_id) },
	};
	char long_line[512];

	if (bpm_parse_source_line(endpoint_line, endpoint,
				  sizeof(endpoint), index_repository,
				  sizeof(index_repository), key_file,
				  sizeof(key_file)) ||
	    bpm_parse_source_line(index_repository_line, endpoint,
				  sizeof(endpoint), index_repository,
				  sizeof(index_repository), key_file,
				  sizeof(key_file)) ||
	    bpm_parse_source_line(key_file_line, endpoint, sizeof(endpoint),
				  index_repository, sizeof(index_repository), key_file,
				  sizeof(key_file)))
		return 1;
	if (strcmp(endpoint, "oci://registry.test:5443") ||
	    strcmp(index_repository, "team/bpm-index") ||
	    strcmp(key_file, "/etc/shirudo/bpm/keys/jbrust.pem"))
		return 1;

	printf("endpoint=%s\nindex_repository=%s\nkey_file=%s\n",
	       endpoint, index_repository, key_file);

	if (bpm_parse_tree_line(tree_endpoint_line, tree_keys,
				ARRAY_SIZE(tree_keys)) ||
	    bpm_parse_tree_line(reference_line, tree_keys,
				ARRAY_SIZE(tree_keys)) ||
	    bpm_parse_tree_line(tree_id_line, tree_keys,
				ARRAY_SIZE(tree_keys)) ||
	    bpm_parse_tree_line(unbalanced_line, tree_keys,
				ARRAY_SIZE(tree_keys)) != -EINVAL)
		return 1;
	printf("tree endpoint=%s\ntree reference=%s\ntree tree_id=%s\n",
	       endpoint, reference, tree_id);
	/* A value that does not fit is refused, not cut. */
	if (strsprintf(long_line, sizeof(long_line),
		       "reference = sha256:%0*d\n", (int)sizeof(reference), 0) < 0)
		return 1;
	if (bpm_parse_tree_line(long_line, tree_keys,
				ARRAY_SIZE(tree_keys)) != -E2BIG)
		return 1;
	if (strsprintf(long_line, sizeof(long_line), "key_file = /%0*d\n",
		       (int)sizeof(key_file), 0) < 0)
		return 1;
	if (bpm_parse_source_line(long_line, endpoint, sizeof(endpoint),
				  index_repository,
				  sizeof(index_repository), key_file,
				  sizeof(key_file)) != -E2BIG)
		return 1;
	return 0;
}
