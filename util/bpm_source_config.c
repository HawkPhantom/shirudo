// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 */

#include <ctype.h>
#include <errno.h>
#include <string.h>

#include <shirudo/misc.h>
#include <shirudo/string.h>

#include "bpm_source_config.h"

int bpm_parse_source_line(char *line,
			  char *endpoint, size_t endpoint_sz,
			  char *index_repository, size_t index_repository_sz,
			  char *key_file, size_t key_file_sz)
{
	char *eq, *key, *key_end, *val;

	if (!line || !endpoint || !endpoint_sz || !index_repository ||
	    !index_repository_sz || !key_file || !key_file_sz)
		return -EINVAL;

	key = line;
	while (isspace((__u8)*key))
		key++;
	eq = strchr(key, '=');
	if (!eq)
		return 0;
	*eq++ = '\0';
	key_end = eq - 1;
	while (key_end > key && isspace((__u8)key_end[-1]))
		*--key_end = '\0';

	val = eq;
	while (isspace((__u8)*val))
		val++;
	val[span_until(val, strlen(val), "\r\n")] = '\0';

	if (!strcmp(key, "endpoint") && strscpy(endpoint, val, endpoint_sz) < 0)
		return -E2BIG;
	if (!strcmp(key, "index_repository") &&
	    strscpy(index_repository, val, index_repository_sz) < 0)
		return -E2BIG;
	if (!strcmp(key, "key_file") && strscpy(key_file, val, key_file_sz) < 0)
		return -E2BIG;
	return 0;
}

static char *trim(char *s)
{
	char *end;

	while (isspace((__u8)*s))
		s++;
	end = s + strlen(s);
	while (end > s && isspace((__u8)end[-1]))
		end--;
	*end = '\0';
	return s;
}

int bpm_parse_tree_line(char *line, const struct bpm_conf_key *keys,
			size_t n_keys)
{
	char *eq = strchr(line, '=');
	char *key, *value;
	size_t len, i;

	if (!eq)
		return 0;
	*eq++ = '\0';
	key = trim(line);
	value = trim(eq);
	len = strlen(value);
	if (value[0] == '"') {
		if (len < 2 || value[len - 1] != '"')
			return -EINVAL;
		value[len - 1] = '\0';
		value++;
	}
	for (i = 0; i < n_keys; i++) {
		if (!strcmp(key, keys[i].name) &&
		    strscpy(keys[i].value, value, keys[i].size) < 0)
			return -E2BIG;
	}
	return 0;
}
