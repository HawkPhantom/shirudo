// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * Print release name and SHIRUDO_VERSION_ID.
 */

#include <stdbool.h>
#include <stdio.h>
#include <string.h>

#include <shirudo/misc.h>
#include <shirudo/string.h>

#include "builtin.h"
#include "util/help.h"
#include "util/json.h"
#include "util/log.h"
#include "util/options.h"
#include "util/version.h"

enum version_opt {
	VERSION_ID,
	VERSION_JSON,
};

static const struct opt_spec version_opts[] = {
	[VERSION_ID] = { "--version-id", 0, 0, NULL,
		"print only the raw SHIRUDO_VERSION_ID, one line" },
	[VERSION_JSON] = { "--json", 0, 0, NULL,
		"print the version as one JSON document" },
};

static const struct help_section version_help_sections[] = {
	HELP_OPTIONS("options:", version_opts),
};

static const struct help version_help = {
	.usage      = "shirudo version [--version-id | --json]",
	.summary    = "Print the release tag plus the architecture-stripped "
		      "SHIRUDO_VERSION_ID\nthat targets compare against the "
		      "operator's signed artifacts.",
	.sections   = version_help_sections,
	.n_sections = ARRAY_SIZE(version_help_sections),
	.footer	    = "Examples:\n"
		      "  shirudo version\n"
		      "  shirudo version --version-id\n"
		      "  shirudo version --json",
};

static int version_json(const char *version)
{
	char buffer[512];
	struct json_emit emit = {
		.buf = buffer,
		.cap = sizeof(buffer),
	};

	json_obj_open(&emit);
	json_kv_int(&emit, "schema", 1);
	json_kv_string(&emit, "version", version);
	json_kv_string(&emit, "release_name", shirudo_release_name);
	json_kv_string(&emit, "version_id", shirudo_version_id);
	json_obj_close(&emit);
	if (emit.err) {
		pr_err("version: json encode failed: %s", strerror(-emit.err));
		return 1;
	}
	puts(buffer);
	return 0;
}

int cmd_version(int argc, const char **argv)
{
	bool id_only = false, json = false;
	char version[256];
	struct opt_parser p;
	int opt;

	OPT_INIT(&p, "version", version_opts, &version_help, argc, argv, 1);
	for (opt = opt_next(&p); opt != OPT_END; opt = opt_next(&p)) {
		switch (opt) {
		case VERSION_ID:
			id_only = true;
			break;
		case VERSION_JSON:
			json = true;
			break;
		case OPT_ARG:
			opt_usage(&p, "unexpected argument '%s'", p.value);
			return EXIT_USAGE;
		case OPT_DONE:
			return 0;
		default:
			return EXIT_USAGE;
		}
	}
	if (id_only && json) {
		opt_usage(&p, "--version-id goes without --json");
		return EXIT_USAGE;
	}
	if (id_only) {
		printf("%s\n", shirudo_version_id);
		return 0;
	}
	if (strsprintf(version, sizeof(version), "%s%s", shirudo_version,
		       shirudo_extraversion) < 0)
		strscpy_literal(version, "?");
	if (json)
		return version_json(version);
	printf("%-22s %s\n", "Version:", version);
	printf("%-22s %s\n", "Release name:", shirudo_release_name);
	printf("%-22s %s\n", "Version ID:", shirudo_version_id);
	return 0;
}
