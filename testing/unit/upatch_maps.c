// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "upatch_maps.h"
#include "unit.h"

/* The outline of doc indent columns in, as one string to free(). */
static char *outline(const char *doc, __u32 indent, int *ret)
{
	size_t len = 0;
	char *out = NULL;
	FILE *f;

	f = open_memstream(&out, &len);
	if (!f)
		return NULL;
	*ret = upatch_maps_outline(f, doc, strlen(doc), indent);
	if (fclose(f)) {
		free(out);
		return NULL;
	}
	return out;
}

static void outline_nests_members_under_their_key(void)
{
	static const char doc[] =
		"{\"a\":1,\"b\":{\"c\":\"x\",\"d\":[1,2.5]},"
		"\"e\":[{\"f\":true,\"g\":null},{\"h\":false}],"
		"\"i\":{},\"j\":[],\"k\":\"\"}";
	static const char want[] =
		"  a: 1\n"
		"  b:\n"
		"    c: x\n"
		"    d:\n"
		"      - 1\n"
		"      - 2.5\n"
		"  e:\n"
		"    - f: true\n"
		"      g: null\n"
		"    - h: false\n"
		"  i: {}\n"
		"  j: []\n"
		"  k: \"\"\n";
	int ret = -1;
	char *out = outline(doc, 2, &ret);

	ASSERT_TRUE(out);
	EXPECT_EQ(ret, 0);
	EXPECT_STREQ(out, want);
	free(out);
}

static void outline_puts_each_element_after_a_dash(void)
{
	static const char doc[] =
		"[[1,2],[],{},{\"a\":{\"b\":1}},[{\"c\":2}]]";
	static const char want[] =
		"- - 1\n"
		"  - 2\n"
		"- []\n"
		"- {}\n"
		"- a:\n"
		"    b: 1\n"
		"- - c: 2\n";
	int ret = -1;
	char *out = outline(doc, 0, &ret);

	ASSERT_TRUE(out);
	EXPECT_EQ(ret, 0);
	EXPECT_STREQ(out, want);
	free(out);
}

static void outline_prints_a_lone_value_and_empty_documents(void)
{
	int ret = -1;
	char *out = outline("5", 0, &ret);

	ASSERT_TRUE(out);
	EXPECT_EQ(ret, 0);
	EXPECT_STREQ(out, "5\n");
	free(out);
	out = outline("{}", 2, &ret);
	ASSERT_TRUE(out);
	EXPECT_EQ(ret, 0);
	EXPECT_STREQ(out, "  {}\n");
	free(out);
}

/* A decoder's strings carry what a map recorded, escapes included. */
static void outline_replaces_control_characters(void)
{
	int ret = -1;
	char *out = outline("{\"a\\u001b[2J\":\"x\\ny\\u0085z\"}", 0, &ret);

	ASSERT_TRUE(out);
	EXPECT_EQ(ret, 0);
	EXPECT_STREQ(out, "a?[2J: x?y??z\n");
	free(out);
}

static void outline_stops_at_a_malformed_document(void)
{
	int ret = 0;
	char *out = outline("{\"a\":1,", 0, &ret);

	ASSERT_TRUE(out);
	EXPECT_EQ(ret, -EINVAL);
	free(out);
}

static const struct unit_case cases[] = {
	UNIT_CASE(outline_nests_members_under_their_key),
	UNIT_CASE(outline_puts_each_element_after_a_dash),
	UNIT_CASE(outline_prints_a_lone_value_and_empty_documents),
	UNIT_CASE(outline_replaces_control_characters),
	UNIT_CASE(outline_stops_at_a_malformed_document),
	{}
};

UNIT_SUITE(upatch_maps, cases);
