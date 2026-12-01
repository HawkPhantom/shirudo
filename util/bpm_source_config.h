/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 */

#ifndef SHIRUDO_BPM_SOURCE_CONFIG_H
#define SHIRUDO_BPM_SOURCE_CONFIG_H

#include <stddef.h>

int bpm_parse_source_line(char *line,
			  char *endpoint, size_t endpoint_sz,
			  char *index_repository, size_t index_repository_sz,
			  char *key_file, size_t key_file_sz);

/* A key of a configuration file and the buffer its value goes to. */
struct bpm_conf_key {
	const char *name;
	char *value;
	size_t size;
};

/*
 * A line of upatch-tree.conf: the value, quoted or not, goes to the buffer
 * of the key the line names, and a key outside keys[] is passed over.
 * -EINVAL for an open quote, -E2BIG for a value that does not fit.
 */
int bpm_parse_tree_line(char *line, const struct bpm_conf_key *keys,
			size_t n_keys);

#endif /* SHIRUDO_BPM_SOURCE_CONFIG_H */
