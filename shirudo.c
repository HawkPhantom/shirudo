// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * main() and the subcommand dispatch table.
 */

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>

#include "builtin.h"
#include "util/harden.h"
#include "util/image_runtime.h"
#include "util/help.h"
#include "util/log.h"
#include "util/options.h"
#include "util/similar.h"

enum cmd_group {
	GROUP_OPERATOR,
	GROUP_TARGET,
	GROUP_LOCAL,
	GROUP_GENERAL,
};

struct cmd {
	const char	*name;
	int		(*fn)(int argc, const char **argv);
	enum cmd_group	group;
	const char	*summary;
};

static int cmd_help(int argc, const char **argv);

/*
 * Adding an entry updates the dispatch, `shirudo help` and bash
 * completion, which pulls the list live through --list-cmds.
 */
static const struct cmd commands[] = {
	{ "genkey",	cmd_genkey,	GROUP_OPERATOR,
	  "create the signing key and certificate" },
	{ "build",	cmd_build,	GROUP_OPERATOR,
	  "compile and sign a .upatch, or sign its unload directive" },

	{ "init",	cmd_init,	GROUP_TARGET,
	  "start enforcement and bind the measurement register" },

	{ "upatch",	cmd_upatch,	GROUP_LOCAL,
	  "describe a .upatch; load and inspect upatches on a target" },
	{ "bpm",	cmd_bpm,	GROUP_LOCAL,
	  "build and push packages (operator); install them (target)" },
	{ "image",	cmd_image,	GROUP_LOCAL,
	  "build and verify config images (operator); activate them (target)" },
	{ "attest",	cmd_attest,	GROUP_LOCAL,
	  "evidence, enroll (target); verify, predict, challenge (operator)" },
	{ "keys",	cmd_keys,	GROUP_LOCAL,
	  "show the certificate and keyrings; vouch for a signer (operator)" },
	{ "status",	cmd_status,	GROUP_LOCAL,
	  "report the state of this host" },
	{ "version",	cmd_version,	GROUP_LOCAL,
	  "print the release and SHIRUDO_VERSION_ID" },

	{ "config",	cmd_config,	GROUP_GENERAL,
	  "print the effective shirudo.conf, defaults if absent" },
	{ "help",	cmd_help,	GROUP_GENERAL,
	  "show this list, or the help of a command" },
};

static const size_t commands_n = ARRAY_SIZE(commands);

static void print_group(enum cmd_group g, const char *header)
{
	int first = 1;

	for (size_t i = 0; i < commands_n; i++) {
		if (commands[i].group != g)
			continue;
		if (first) {
			fprintf(stderr, "%s\n", header);
			first = 0;
		}
		fprintf(stderr, "  %-9s %s\n",
			commands[i].name, commands[i].summary);
	}
	if (!first)
		fprintf(stderr, "\n");
}

static void print_commands(void)
{
	fprintf(stderr, "usage: shirudo <command> [<args>]\n"
		"       shirudo help [<command> [<subcommand>]]\n\n");
	print_group(GROUP_OPERATOR,
		    "operator commands (hold the signing key):");
	print_group(GROUP_TARGET, "target commands:");
	print_group(GROUP_LOCAL, "operator or target:");
	print_group(GROUP_GENERAL, "other:");
	fprintf(stderr, "Examples:\n"
		"  shirudo help upatch load\n"
		"  shirudo status --show-full\n");
}

static const struct cmd *find_command(const char *input)
{
	const char *names[ARRAY_SIZE(commands)];
	size_t matches[ARRAY_SIZE(commands)];
	size_t i, n_match;

	for (i = 0; i < commands_n; i++)
		names[i] = commands[i].name;
	/* Tolerant matching is the Levenshtein pass below. */
	n_match = resolve(input, names, commands_n,
			  matches, ARRAY_SIZE(matches));
	if (n_match == 1)
		return &commands[matches[0]];
	if (n_match > 1) {
		pr_err("shirudo: '%s' is ambiguous; it matches:", input);
		for (i = 0; i < n_match; i++)
			fprintf(stderr, "\t%s\n", commands[matches[i]].name);
		return NULL;
	}
	pr_err("shirudo: '%s' is not a command", input);
	help_suggest(input, names, commands_n);
	return NULL;
}

/*
 * `shirudo help <command> [<subcommand>]` is `<command> [<subcommand>]
 * --help`, so the help of a command has one source.
 */
static int command_help(int argc, const char **argv)
{
	const char *args[4] = {};
	const struct cmd *c;
	int i;

	if (argc > 3 || argv[1][0] == '-' || (argc == 3 && argv[2][0] == '-')) {
		pr_err("help: takes a command and a subcommand");
		return EXIT_USAGE;
	}
	c = find_command(argv[1]);
	if (!c)
		return EXIT_USAGE;
	if (c->fn == cmd_help) {
		print_commands();
		return 0;
	}
	args[0] = c->name;
	for (i = 2; i < argc; i++)
		args[i - 1] = argv[i];
	args[argc - 1] = "--help";
	return c->fn(argc, args);
}

/*
 * `help <command> --list-cmds` lists the subcommands help takes after
 * that command, for completion; help takes nothing after a subcommand.
 */
static int command_list_cmds(int argc, const char **argv)
{
	const char *args[3] = {};
	const struct cmd *c;

	if (argc != 3)
		return 0;
	c = find_command(argv[1]);
	if (!c)
		return EXIT_USAGE;
	if (c->fn == cmd_help)
		return 0;
	args[0] = c->name;
	args[1] = "--list-cmds";
	return c->fn(2, args);
}

static int cmd_help(int argc, const char **argv)
{
	if (argc > 1 && is_list_cmds(argv[1])) {
		for (size_t i = 0; i < commands_n; i++)
			printf("%s\n", commands[i].name);
		return 0;
	}
	/* help has no options to list. */
	if (argc > 1 && is_list_opts(argv[argc - 1]))
		return 0;
	if (argc > 2 && is_list_cmds(argv[argc - 1]))
		return command_list_cmds(argc, argv);
	if (argc > 1)
		return command_help(argc, argv);
	print_commands();
	return 0;
}

int main(int argc, const char **argv)
{
	const struct cmd *c;
	size_t i;
	int ret;

	harden_stdio();
	log_init();
	if (harden_self())
		return 1;

	if (argc < 2) {
		print_commands();
		return EXIT_USAGE;
	}
	if (is_list_cmds(argv[1])) {
		for (i = 0; i < commands_n; i++)
			printf("%s\n", commands[i].name);
		return 0;
	}
	/* With the rest of argv, so `--help --list-cmds` still lists. */
	if (is_help(argv[1]))
		return cmd_help(argc - 1, argv + 1);
	c = find_command(argv[1]);
	if (!c)
		return EXIT_USAGE;

	/* attest enters once it has read its input: attest_enter(). */
	ret = strcmp(c->name, "attest") ?
	      image_enter(c->name, argc - 1, argv + 1) : 0;
	if (ret) {
		image_leave();
		return 1;
	}
	ret = c->fn(argc - 1, argv + 1);
	image_leave();
	if (ret == EXIT_INTERRUPTED) {
		fflush(NULL);
		raise(SIGINT);
	}
	return ret;
}
