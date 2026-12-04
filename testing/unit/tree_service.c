// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <errno.h>
#include <string.h>

#include <shirudo/string.h>

#include "tree_service.h"
#include "unit.h"

#define TOKEN	"YWNtZS10ZW5hbnQtdG9rZW4tMDE"
#define AK_HEX	\
	"000b1111111111111111111111111111111111111111111111111111111111111111"
#define DIGEST	\
	"sha256:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
#define ASSIGNMENT(members)	\
	"{\"schema\":\"shirudo.tree.assignment/1\"," members "}"
#define ASSIGNED(tree, endpoint, reference)				\
	ASSIGNMENT("\"status\":\"assigned\",\"tree_id\":\"" tree	\
		   "\",\"endpoint\":\"" endpoint "\",\"reference\":\""	\
		   reference "\"")

static int assignment(const char *doc, struct tree_assignment *out)
{
	return tree_assignment_parse(doc, strlen(doc), out);
}

static void endpoint_names_a_service_by_its_scheme(void)
{
	EXPECT_TRUE(tree_service_named("shirudo://backend.example:8443"));
	EXPECT_FALSE(tree_service_named("oci://registry.example/tree"));
	EXPECT_FALSE(tree_service_named("https://backend.example"));
	EXPECT_FALSE(tree_service_named("shirudo:/backend"));
	EXPECT_FALSE(tree_service_named(""));
}

static int url_of(const char *endpoint, char *url, size_t size)
{
	return tree_service_url(endpoint, url, size);
}

static void url_is_https_with_the_query_path(void)
{
	char url[TREE_SERVICE_URL_MAX], tight[32];

	ASSERT_EQ(url_of("shirudo://backend.example:8443", url, sizeof(url)),
		  0);
	EXPECT_STREQ(url, "https://backend.example:8443/v1/tree");
	ASSERT_EQ(url_of("shirudo://10.0.2.2:15447/", url, sizeof(url)), 0);
	EXPECT_STREQ(url, "https://10.0.2.2:15447/v1/tree");
	ASSERT_EQ(url_of("shirudo://backend/trees/prod//", url, sizeof(url)),
		  0);
	EXPECT_STREQ(url, "https://backend/trees/prod/v1/tree");
	ASSERT_EQ(url_of("shirudo://[fd00::1]:8443", url, sizeof(url)), 0);
	EXPECT_STREQ(url, "https://[fd00::1]:8443/v1/tree");

	EXPECT_EQ(url_of("oci://registry.example/tree", url, sizeof(url)),
		  -EINVAL);
	EXPECT_EQ(url_of("shirudo://", url, sizeof(url)), -EINVAL);
	EXPECT_EQ(url_of("shirudo:///trees", url, sizeof(url)), -EINVAL);
	EXPECT_EQ(url_of("shirudo://user@backend", url, sizeof(url)), -EINVAL);
	EXPECT_EQ(url_of("shirudo://backend?x=1", url, sizeof(url)), -EINVAL);
	EXPECT_EQ(url_of("shirudo://backend/a#b", url, sizeof(url)), -EINVAL);
	EXPECT_EQ(url_of("shirudo://backend/../admin", url, sizeof(url)),
		  -EINVAL);
	EXPECT_EQ(url_of("shirudo://back end", url, sizeof(url)), -EINVAL);
	EXPECT_EQ(url_of("shirudo://backend/a\tb", url, sizeof(url)), -EINVAL);
	EXPECT_EQ(url_of("shirudo://backend\\evil", url, sizeof(url)),
		  -EINVAL);
	EXPECT_EQ(url_of("shirudo://backend.example:8443", tight,
			 sizeof(tight)), -ENAMETOOLONG);
}

static void query_names_the_attestation_key_and_the_tenant(void)
{
	char buf[TREE_QUERY_MAX], small[16], longest[TENANT_TOKEN_SIZE];
	__u8 ak[TPM_NAME_LEN];
	size_t len = 0;

	memset(ak, 0x11, sizeof(ak));
	ak[0] = 0x00;
	ak[1] = 0x0b;
	ASSERT_EQ(tree_query_emit(ak, TOKEN, buf, sizeof(buf), &len), 0);
	ASSERT_TRUE(len < sizeof(buf));
	buf[len] = '\0';
	EXPECT_STREQ(buf, "{\"schema\":\"shirudo.tree.query/1\",\"ak_name\":\""
		     AK_HEX "\",\"tenant_token\":\"" TOKEN "\"}");
	EXPECT_NE(tree_query_emit(ak, TOKEN, small, sizeof(small), &len), 0);
	EXPECT_EQ(tree_query_emit(ak, "", buf, sizeof(buf), &len), -EINVAL);
	EXPECT_EQ(tree_query_emit(ak, "YWNtZS10ZW5hbnQ\"dG9rZW4tMDE", buf,
				  sizeof(buf), &len), -EINVAL);

	/* The longest token fits. */
	memset(longest, 'A', TENANT_TOKEN_MAX);
	longest[TENANT_TOKEN_MAX] = '\0';
	EXPECT_EQ(tree_query_emit(ak, longest, buf, sizeof(buf), &len), 0);
}

static void assignment_names_a_tree_and_where_it_is(void)
{
	struct tree_assignment a;

	ASSERT_EQ(assignment(ASSIGNED("fleet-base",
				      "oci://registry.example:5443/shirudo/fleet",
				      "stable"), &a), 0);
	EXPECT_TRUE(a.assigned);
	EXPECT_STREQ(a.tree_id, "fleet-base");
	EXPECT_STREQ(a.endpoint, "oci://registry.example:5443/shirudo/fleet");
	EXPECT_STREQ(a.reference, "stable");
	ASSERT_EQ(assignment(ASSIGNED("t", "oci://r/t", DIGEST), &a), 0);
	EXPECT_TRUE(a.assigned);
}

static void unassigned_names_nothing(void)
{
	struct tree_assignment a = { .assigned = true };

	ASSERT_EQ(assignment(ASSIGNMENT("\"status\":\"unassigned\""), &a), 0);
	EXPECT_FALSE(a.assigned);
	EXPECT_STREQ(a.tree_id, "");
	EXPECT_EQ(assignment(ASSIGNMENT("\"status\":\"unassigned\","
					"\"tree_id\":\"fleet-base\""), &a),
		  -EINVAL);
	EXPECT_EQ(assignment(ASSIGNMENT("\"status\":\"unassigned\","
					"\"reference\":\"stable\""), &a),
		  -EINVAL);
}

/* What a refusal leaves: nothing a caller could take for an assignment. */
static void refused(const char *doc)
{
	struct tree_assignment a = { .assigned = true };

	strscpy_literal(a.tree_id, "left-over");
	EXPECT_EQ(assignment(doc, &a), -EINVAL);
	EXPECT_FALSE(a.assigned);
	EXPECT_STREQ(a.tree_id, "");
	EXPECT_STREQ(a.endpoint, "");
	EXPECT_STREQ(a.reference, "");
}

static void assignment_is_whole_or_refused(void)
{
	refused("");
	refused("[]");
	refused("{\"schema\":\"shirudo.tree.assignment/2\","
		"\"status\":\"unassigned\"}");
	refused("{\"status\":\"unassigned\"}");
	refused(ASSIGNMENT("\"status\":\"moved\""));
	refused(ASSIGNMENT("\"tree_id\":\"fleet-base\""));
	refused(ASSIGNMENT("\"status\":\"assigned\",\"tree_id\":\"t\","
			   "\"endpoint\":\"oci://r/t\""));
	refused(ASSIGNMENT("\"status\":\"assigned\",\"tree_id\":\"t\","
			   "\"reference\":\"stable\""));
	refused(ASSIGNMENT("\"status\":\"assigned\","
			   "\"endpoint\":\"oci://r/t\","
			   "\"reference\":\"stable\""));
	refused(ASSIGNED("../t", "oci://r/t", "stable"));
	refused(ASSIGNED("", "oci://r/t", "stable"));
	refused(ASSIGNED("t", "https://r/t", "stable"));
	refused(ASSIGNED("t", "shirudo://r/t", "stable"));
	refused(ASSIGNED("t", "oci://", "stable"));
	refused(ASSIGNED("t", "oci:///t", "stable"));
	refused(ASSIGNED("t", "oci://user@r/t", "stable"));
	refused(ASSIGNED("t", "oci://r/t?x", "stable"));
	refused(ASSIGNED("t", "oci://r/../t", "stable"));
	refused(ASSIGNED("t", "oci://r/t t", "stable"));
	refused(ASSIGNED("t", "oci://r/t\\n", "stable"));
	refused(ASSIGNED("t", "oci://r/t", ""));
	refused(ASSIGNED("t", "oci://r/t", "a/b"));
	refused(ASSIGNED("t", "oci://r/t", "a..b"));
	refused(ASSIGNED("t", "oci://r/t", "a#b"));
	refused(ASSIGNED("t", "oci://r/t", "a b"));
	refused(ASSIGNMENT("\"status\":\"assigned\",\"tree_id\":\"t\","
			   "\"tree_id\":\"u\",\"endpoint\":\"oci://r/t\","
			   "\"reference\":\"stable\""));
}

static void assignment_past_its_size_is_refused(void)
{
	static char doc[TREE_ASSIGNMENT_MAX + 64];
	struct tree_assignment a;
	size_t len;

	/* Blanks after a whole assignment, up to and past the limit. */
	memset(doc, ' ', sizeof(doc));
	len = strlen(ASSIGNMENT("\"status\":\"unassigned\""));
	memcpy(doc, ASSIGNMENT("\"status\":\"unassigned\""), len);
	EXPECT_EQ(tree_assignment_parse(doc, TREE_ASSIGNMENT_MAX, &a), 0);
	EXPECT_EQ(tree_assignment_parse(doc, TREE_ASSIGNMENT_MAX + 1, &a),
		  -EINVAL);
}

static const struct unit_case cases[] = {
	UNIT_CASE(endpoint_names_a_service_by_its_scheme),
	UNIT_CASE(url_is_https_with_the_query_path),
	UNIT_CASE(query_names_the_attestation_key_and_the_tenant),
	UNIT_CASE(assignment_names_a_tree_and_where_it_is),
	UNIT_CASE(unassigned_names_nothing),
	UNIT_CASE(assignment_is_whole_or_refused),
	UNIT_CASE(assignment_past_its_size_is_refused),
	{}
};

UNIT_SUITE(tree_service, cases);
