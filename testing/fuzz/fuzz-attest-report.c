// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The report attest verify prints on a target's evidence, as text and as
 * JSON, which must give the same exit status, checks and verdict.
 */

#include "fuzz.h"

#include "../../builtin-attest.c"

#define NONCE_HEX	"0102030405060708090a0b0c0d0e0f10"

/*
 * What a report says: its exit status, its checks, how many of them
 * failed and its verdict, and in JSON the counts it states.
 */
struct verdict {
	int		status;
	size_t		checks;
	size_t		failed;
	__u64		said_passed;
	__u64		said_failed;
	const char	*verdict;
	__u64		*in_count;
	bool		in_result;
	bool		in_verdict;
};

/* attest verify reads no image. */
struct config_update *image_update_context(void)
{
	abort();
}

/* Nor does it take the config operation lock: attest_unentered says so. */
int image_enter(const char *command, int argc, const char **argv)
{
	abort();
}

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
	attest_unentered = true;
	fuzz_output_capture();
	return 0;
}

/* The mark a checklist line starts with, or NULL for another line. */
static const char *line_mark(const char *line, size_t len)
{
	static const char *const marks[] = {
		"  OK    ", "  FAIL  ", "  NOTE  ",
	};

	for (size_t i = 0; i < ARRAY_SIZE(marks); i++)
		if (len > strlen(marks[i]) &&
		    !memcmp(line, marks[i], strlen(marks[i])))
			return marks[i];
	return NULL;
}

static void text_verdict(const char *s, size_t len, struct verdict *v)
{
	const char *line = s, *end = s + len, *nl, *mark;
	size_t n;

	for (; line < end; line = nl + 1) {
		nl = memchr(line, '\n', (size_t)(end - line));
		if (!nl)
			nl = end;
		n = (size_t)(nl - line);
		mark = line_mark(line, n);
		if (mark) {
			v->checks++;
			if (!strcmp(mark, "  FAIL  "))
				v->failed++;
		} else if (span_equals(line, n, "Verdict:               OK")) {
			v->verdict = "ok";
		} else if (span_equals(line, n, "Verdict:               FAIL")) {
			v->verdict = "fail";
		}
	}
}

static int on_key(void *ctx, const char *key)
{
	struct verdict *v = ctx;

	v->in_result = !strcmp(key, "result");
	v->in_verdict = !strcmp(key, "verdict");
	v->in_count = !strcmp(key, "passed") ? &v->said_passed :
		      !strcmp(key, "failed") ? &v->said_failed : NULL;
	return 0;
}

static int on_number(void *ctx, const char *text, size_t len, bool integer)
{
	struct verdict *v = ctx;

	if (v->in_count && parse_u64(text, len, UINT32_MAX, v->in_count))
		abort();
	v->in_count = NULL;
	return 0;
}

static int on_string(void *ctx, const char *s)
{
	struct verdict *v = ctx;

	if (v->in_result) {
		v->checks++;
		if (!strcmp(s, "fail"))
			v->failed++;
	}
	if (v->in_verdict)
		v->verdict = !strcmp(s, "ok") ? "ok" :
			     !strcmp(s, "fail") ? "fail" : "?";
	v->in_result = false;
	v->in_verdict = false;
	return 0;
}

static void json_verdict(const char *s, size_t len, struct verdict *v)
{
	static const struct json_visitor visit = {
		.key = on_key,
		.string = on_string,
		.number = on_number,
	};

	if (len && json_walk(s, len - 1, &visit, v))
		abort();
}

/*
 * A document attest_verify() cannot read gets its partial report in text
 * and nothing in JSON; any other gets both, the same, and JSON counts
 * every check as passed or failed.
 */
static bool verdicts_agree(const struct verdict *text,
			   const struct verdict *json)
{
	if (text->status != json->status)
		return false;
	if (!text->verdict)
		return !json->verdict && !json->checks;
	return text->checks == json->checks &&
	       text->failed == json->failed &&
	       json->said_failed == json->failed &&
	       json->said_passed + json->said_failed == json->checks &&
	       json->verdict && !strcmp(text->verdict, json->verdict);
}

int LLVMFuzzerTestOneInput(const __u8 *data, size_t size)
{
	struct verdict text = {}, json = {};
	const char *out;
	char path[64];
	size_t len;
	int fd;

	fd = fuzz_file(data, size, path, sizeof(path));
	if (fd < 0)
		return 0;
	text.status = fuzz_run(cmd_attest_verify, "attest", "verify",
			       "--evidence", path, "--nonce", NONCE_HEX,
			       "--allow-runtime-events", NULL);
	out = fuzz_output(&len);
	text_verdict(out, len, &text);
	json.status = fuzz_run(cmd_attest_verify, "attest", "verify",
			       "--evidence", path, "--nonce", NONCE_HEX,
			       "--allow-runtime-events", "--json", NULL);
	out = fuzz_output(&len);
	json_verdict(out, len, &json);
	if (!verdicts_agree(&text, &json))
		abort();
	close(fd);
	return 0;
}
