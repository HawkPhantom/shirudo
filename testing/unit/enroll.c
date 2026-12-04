// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <errno.h>
#include <string.h>

#include <shirudo/string.h>

#include "chain.h"
#include "enroll.h"
#include "malloc.h"
#include "unit.h"

#define AK	"000b" \
	"1111111111111111111111111111111111111111111111111111111111111111"
#define NONCE	\
	"0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f"
#define RSA_BLOB	\
	"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" \
	"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
#define BLOB	RSA_BLOB "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
/* The names of an endorsement key on RSA and on P-384, each of 0x33. */
#define RSA_NAME	\
	"33333333333333333333333333333333333333333333333333333333333333333333"
#define NAME	RSA_NAME "33333333333333333333333333333333"
#define CREDENTIAL_OF(kind, type, name, blob)	\
	"{\"kind\":\"" kind "\",\"ek\":{\"type\":\"" type "\",\"name\":\"" \
	name "\"},\"ak_name\":\"" AK "\",\"credential_blob\":\"" blob \
	"\",\"secret\":\"0102\"}"
#define CREDENTIAL(kind)	CREDENTIAL_OF(kind, "ecc-p384", NAME, BLOB)
/* An endorsement key name of TPM_EK_NAME_LEN bytes of 0x22. */
#define BLOB_NAME	\
	"22222222222222222222222222222222222222222222222222" \
	"22222222222222222222222222222222222222222222222222"
#define CHALLENGE(schema, nonce, session, credential)	\
	"{\"schema\":\"" schema "\",\"nonce\":\"" nonce "\",\"session\":\"" \
	session "\",\"challenge\":" credential "}"
#define RESULT(members)	\
	"{\"schema\":\"shirudo.enroll.result/1\"," members "}"

static int challenge(const char *doc, struct enroll_challenge *out)
{
	return enroll_challenge_parse(doc, strlen(doc), out);
}

static int result(const char *doc, struct enroll_result *out)
{
	return enroll_result_parse(doc, strlen(doc), out);
}

static void instance_id_is_i_and_8_to_17_hex(void)
{
	char id[ENROLL_INSTANCE_ID_SIZE];

	ASSERT_EQ(enroll_instance_id("i-0af01c0123456789a\n", 20, id), 0);
	EXPECT_STREQ(id, "i-0af01c0123456789a");
	ASSERT_EQ(enroll_instance_id("i-0af01c01", 10, id), 0);
	EXPECT_STREQ(id, "i-0af01c01");
	EXPECT_EQ(enroll_instance_id("i-0af01c0", 9, id), -EINVAL);
	EXPECT_EQ(enroll_instance_id("i-0af01c0123456789ab", 20, id), -EINVAL);
	EXPECT_EQ(enroll_instance_id("i-0AF01C01", 10, id), -EINVAL);
	EXPECT_EQ(enroll_instance_id("j-0af01c01", 10, id), -EINVAL);
	EXPECT_EQ(enroll_instance_id("i-0af01c01\n\n", 12, id), -EINVAL);
	EXPECT_EQ(enroll_instance_id("i-0af01c01 ", 11, id), -EINVAL);
	EXPECT_EQ(enroll_instance_id("i-0af\0001c01", 10, id), -EINVAL);
	EXPECT_EQ(enroll_instance_id("Not Specified\n", 14, id), -EINVAL);
	EXPECT_EQ(enroll_instance_id("", 0, id), -EINVAL);
	EXPECT_EQ(enroll_instance_id("\n", 1, id), -EINVAL);
}

static void request_names_the_instance_or_the_endorsement_key(void)
{
	static struct enroll_identity id;
	size_t len, cap;
	char *doc;

	memset(id.ak_name, 0x11, sizeof(id.ak_name));
	id.aws = true;
	strscpy_literal(id.instance_id, "i-0af01c01");
	ASSERT_EQ(enroll_request_emit(&id, &doc, &len, &cap), 0);
	EXPECT_EQ(strlen(doc), len);
	EXPECT_TRUE(span_find(doc, len, "\"schema\":\"shirudo.enroll.request/1\""));
	EXPECT_TRUE(span_find(doc, len, "\"provider\":\"aws\""));
	EXPECT_TRUE(span_find(doc, len, "\"instance\":{\"id\":\"i-0af01c01\"}"));
	EXPECT_TRUE(!span_find(doc, len, "\"ek\""));
	EXPECT_TRUE(!span_find(doc, len, "\"tenant_token\""));
	xfree(doc, cap);

	strscpy_literal(id.tenant_token, "YWNtZS10ZW5hbnQtdG9rZW4tMDE");
	ASSERT_EQ(enroll_request_emit(&id, &doc, &len, &cap), 0);
	EXPECT_TRUE(span_find(doc, len,
			      "\"tenant_token\":\"YWNtZS10ZW5hbnQtdG9rZW4tMDE\""));
	xfree(doc, cap);
	strscpy_literal(id.tenant_token, "YWNtZS10ZW5hbnQ\"dG9rZW4tMDE");
	EXPECT_EQ(enroll_request_emit(&id, &doc, &len, &cap), -EINVAL);
	memset(id.tenant_token, 'A', TENANT_TOKEN_MAX);
	id.tenant_token[TENANT_TOKEN_MAX] = '\0';

	id.aws = false;
	id.ek_rsa = true;
	id.ek_public_len = 2;
	id.ek_public[0] = 0x00;
	id.ek_public[1] = 0x01;
	memset(id.ek_name, 0x22, sizeof(id.ek_name));
	id.ek_name_len = TPM_NAME_LEN;
	id.ek_cert_len = 3;
	memcpy(id.ek_cert, "\x30\x01\x00", 3);
	ASSERT_EQ(enroll_request_emit(&id, &doc, &len, &cap), 0);
	EXPECT_TRUE(span_find(doc, len, "\"provider\":\"tpm\""));
	EXPECT_TRUE(span_find(doc, len, "\"type\":\"rsa\",\"public\":\"0001\""));
	EXPECT_TRUE(span_find(doc, len, "\"ek_certificate\":\"MAEA\""));
	EXPECT_TRUE(!span_find(doc, len, "\"instance\""));
	xfree(doc, cap);

	id.ek_rsa = false;
	id.ek_name_len = TPM_EK_NAME_LEN;
	ASSERT_EQ(enroll_request_emit(&id, &doc, &len, &cap), 0);
	EXPECT_TRUE(span_find(doc, len, "\"type\":\"ecc-p384\",\"public\":\"0001\""));
	EXPECT_TRUE(span_find(doc, len, "\"name\":\"" BLOB_NAME "\"}"));
	xfree(doc, cap);
	id.ek_name_len = TPM_EK_NAME_LEN + 1;
	EXPECT_EQ(enroll_request_emit(&id, &doc, &len, &cap), -E2BIG);
	id.ek_name_len = TPM_EK_NAME_LEN;

	id.ek_cert_len = ENROLL_EK_CERT_MAX + 1;
	EXPECT_EQ(enroll_request_emit(&id, &doc, &len, &cap), -E2BIG);
	id.ek_cert_len = ENROLL_EK_CERT_MAX;
	id.ek_public_len = TPM_PUBLIC_MAX;
	EXPECT_EQ(enroll_request_emit(&id, &doc, &len, &cap), 0);
	EXPECT_TRUE(len <= ENROLL_REQUEST_MAX);
	xfree(doc, cap);
}

static void challenge_carries_nonce_session_and_credential(void)
{
	struct enroll_challenge c;

	ASSERT_EQ(challenge(CHALLENGE("shirudo.enroll.challenge/1", NONCE,
				      "c2Vzc2lvbi10b2tlbl8x",
				      CREDENTIAL("shirudo-credential")), &c), 0);
	EXPECT_EQ(c.nonce[0], 0x0f);
	EXPECT_EQ(c.nonce[ENROLL_NONCE_LEN - 1], 0x0f);
	EXPECT_STREQ(c.session, "c2Vzc2lvbi10b2tlbl8x");
	EXPECT_TRUE(!c.challenge.ek_rsa);
	EXPECT_EQ(c.challenge.blob_len, (size_t)TPM_ID_OBJECT_SHA384_LEN);
	EXPECT_EQ(c.challenge.secret_len, 2U);
	EXPECT_EQ(c.challenge.ak_name[1], 0x0b);

	ASSERT_EQ(challenge(CHALLENGE("shirudo.enroll.challenge/1", NONCE,
				      "abc",
				      CREDENTIAL_OF("shirudo-credential",
						    "rsa", RSA_NAME,
						    RSA_BLOB)), &c), 0);
	EXPECT_TRUE(c.challenge.ek_rsa);
	EXPECT_EQ(c.challenge.blob_len, (size_t)TPM_ID_OBJECT_LEN);
}

static void challenge_out_of_form_is_refused_whole(void)
{
	static const char *const bad[] = {
		CHALLENGE("shirudo.enroll.result/1", NONCE, "abc",
			  CREDENTIAL("shirudo-credential")),
		CHALLENGE("shirudo.enroll.challenge/1", "0f0f", "abc",
			  CREDENTIAL("shirudo-credential")),
		CHALLENGE("shirudo.enroll.challenge/1", NONCE, "",
			  CREDENTIAL("shirudo-credential")),
		CHALLENGE("shirudo.enroll.challenge/1", NONCE, "a b",
			  CREDENTIAL("shirudo-credential")),
		CHALLENGE("shirudo.enroll.challenge/1", NONCE, "a\\\"b",
			  CREDENTIAL("shirudo-credential")),
		CHALLENGE("shirudo.enroll.challenge/1", NONCE, "abc=",
			  CREDENTIAL("shirudo-credential")),
		CHALLENGE("shirudo.enroll.challenge/1", NONCE, "abc",
			  CREDENTIAL("shirudo-evidence")),
		CHALLENGE("shirudo.enroll.challenge/1", NONCE, "abc",
			  CREDENTIAL_OF("shirudo-credential", "ecc", NAME,
					BLOB)),
		CHALLENGE("shirudo.enroll.challenge/1", NONCE, "abc",
			  CREDENTIAL_OF("shirudo-credential", "ecc-p384",
					NAME, RSA_BLOB)),
		CHALLENGE("shirudo.enroll.challenge/1", NONCE, "abc",
			  CREDENTIAL_OF("shirudo-credential", "rsa", RSA_NAME,
					BLOB)),
		CHALLENGE("shirudo.enroll.challenge/1", NONCE, "abc",
			  CREDENTIAL_OF("shirudo-credential", "ecc-p384",
					RSA_NAME, BLOB)),
		CHALLENGE("shirudo.enroll.challenge/1", NONCE, "abc", "{}"),
		CHALLENGE("shirudo.enroll.challenge/1", NONCE, "abc",
			  "\"text\""),
		"{\"schema\":\"shirudo.enroll.challenge/1\",\"nonce\":\"" NONCE
			"\",\"session\":\"abc\"}",
		"{}",
		"",
	};
	static char big[ENROLL_CHALLENGE_MAX + 2];
	static const char good[] =
		CHALLENGE("shirudo.enroll.challenge/1", NONCE, "abc",
			  CREDENTIAL("shirudo-credential"));
	struct enroll_challenge c;
	size_t i;

	for (i = 0; i < ARRAY_SIZE(bad); i++) {
		memset(&c, 0xff, sizeof(c));
		EXPECT_EQ(challenge(bad[i], &c), -EINVAL);
		EXPECT_EQ(c.session[0], '\0');
		EXPECT_EQ(c.challenge.blob_len, 0U);
	}
	memset(big, ' ', sizeof(big) - 1);
	memcpy(big, good, sizeof(good) - 1);
	EXPECT_EQ(enroll_challenge_parse(big, ENROLL_CHALLENGE_MAX, &c), 0);
	EXPECT_EQ(enroll_challenge_parse(big, ENROLL_CHALLENGE_MAX + 1, &c),
		  -EINVAL);
}

static void session_longer_than_its_limit_is_refused(void)
{
	static char doc[ENROLL_SESSION_MAX + 1024];
	static char session[ENROLL_SESSION_MAX + 2];
	static const char fmt[] =
		CHALLENGE("shirudo.enroll.challenge/1", NONCE, "%s",
			  CREDENTIAL("shirudo-credential"));
	struct enroll_challenge c;
	int len;

	memset(session, 'A', ENROLL_SESSION_MAX);
	len = strsprintf(doc, sizeof(doc), fmt, session);
	ASSERT_TRUE(len > 0);
	EXPECT_EQ(enroll_challenge_parse(doc, (size_t)len, &c), 0);
	session[ENROLL_SESSION_MAX] = 'A';
	len = strsprintf(doc, sizeof(doc), fmt, session);
	ASSERT_TRUE(len > 0);
	EXPECT_EQ(enroll_challenge_parse(doc, (size_t)len, &c), -EINVAL);
}

static void answer_wraps_the_evidence_with_the_session(void)
{
	static const char evidence[] = "{\"kind\":\"shirudo-evidence\"}";
	size_t len, cap;
	char *doc;

	ASSERT_EQ(enroll_answer_emit("abc-_9", evidence, sizeof(evidence) - 1,
				     &doc, &len, &cap), 0);
	EXPECT_STREQ(doc, "{\"schema\":\"shirudo.enroll.answer/1\","
			  "\"session\":\"abc-_9\",\"evidence\":"
			  "{\"kind\":\"shirudo-evidence\"}}");
	xfree(doc, cap);
	EXPECT_EQ(enroll_answer_emit("a\"b", evidence, sizeof(evidence) - 1,
				     &doc, &len, &cap), -EINVAL);
	EXPECT_EQ(enroll_answer_emit("", evidence, sizeof(evidence) - 1, &doc,
				     &len, &cap), -EINVAL);
}

static void answer_takes_the_largest_evidence(void)
{
	char session[ENROLL_SESSION_MAX + 1];
	size_t len, cap;
	char *evidence;
	char *doc;

	evidence = xmalloc(JSON_MAX_BYTES);
	if (!evidence)
		abort();
	memset(evidence, ' ', JSON_MAX_BYTES);
	evidence[0] = '{';
	evidence[JSON_MAX_BYTES - 1] = '}';
	memset(session, 'A', ENROLL_SESSION_MAX);
	session[ENROLL_SESSION_MAX] = '\0';
	ASSERT_EQ(enroll_answer_emit(session, evidence, JSON_MAX_BYTES, &doc,
				     &len, &cap), 0);
	EXPECT_TRUE(len <= ENROLL_ANSWER_MAX);
	xfree(doc, cap);
	EXPECT_EQ(enroll_answer_emit(session, evidence, JSON_MAX_BYTES + 1,
				     &doc, &len, &cap), -EINVAL);
	xfree(evidence, JSON_MAX_BYTES);
}

static void result_is_enrolled_or_refused_with_a_reason(void)
{
	struct enroll_result r;

	ASSERT_EQ(result(RESULT("\"status\":\"enrolled\",\"ak_name\":\"" AK
				"\",\"node_id\":\"rack3-node07\""), &r), 0);
	EXPECT_TRUE(r.enrolled);
	EXPECT_TRUE(r.have_ak_name);
	EXPECT_EQ(r.ak_name[2], 0x11);
	EXPECT_STREQ(r.node_id, "rack3-node07");
	EXPECT_EQ(r.reason, ENROLL_REASON_NONE);

	ASSERT_EQ(result(RESULT("\"status\":\"refused\",\"ak_name\":\"" AK
				"\",\"node_id\":\"\",\"reason\":\"policy\""),
			 &r), 0);
	EXPECT_TRUE(!r.enrolled);
	EXPECT_EQ(r.reason, ENROLL_REASON_POLICY);
	ASSERT_EQ(result(RESULT("\"status\":\"refused\",\"ak_name\":\"\","
				"\"node_id\":\"\",\"reason\":\"expired\""),
			 &r), 0);
	EXPECT_TRUE(!r.have_ak_name);
	EXPECT_EQ(r.reason, ENROLL_REASON_EXPIRED);
	ASSERT_EQ(result(RESULT("\"status\":\"refused\",\"ak_name\":\"\","
				"\"node_id\":\"n\",\"reason\":\"rebound\""),
			 &r), 0);
	EXPECT_EQ(r.reason, ENROLL_REASON_REBOUND);
	ASSERT_EQ(result(RESULT("\"status\":\"refused\",\"ak_name\":\"\","
				"\"node_id\":\"\",\"reason\":\"verify\""),
			 &r), 0);
	EXPECT_EQ(r.reason, ENROLL_REASON_VERIFY);
	EXPECT_STREQ(enroll_reason_name(r.reason), "verify");
}

static void result_out_of_form_is_refused_whole(void)
{
	static const char *const bad[] = {
		RESULT("\"status\":\"enrolled\",\"ak_name\":\"" AK
		       "\",\"node_id\":\"n\",\"reason\":\"policy\""),
		RESULT("\"status\":\"enrolled\",\"ak_name\":\"\","
		       "\"node_id\":\"n\""),
		RESULT("\"status\":\"enrolled\",\"ak_name\":\"" AK
		       "\",\"node_id\":\"\""),
		RESULT("\"status\":\"enrolled\",\"ak_name\":\"000b\","
		       "\"node_id\":\"n\""),
		RESULT("\"status\":\"enrolled\",\"ak_name\":\"" AK
		       "\",\"node_id\":\"a\\u0001b\""),
		RESULT("\"status\":\"enrolled\",\"ak_name\":\"" AK
		       "\",\"node_id\":\"a\\nb\""),
		RESULT("\"status\":\"enrolled\",\"ak_name\":\"" AK "\""),
		RESULT("\"status\":\"refused\",\"ak_name\":\"\","
		       "\"node_id\":\"\""),
		RESULT("\"status\":\"refused\",\"ak_name\":\"\","
		       "\"node_id\":\"\",\"reason\":\"\""),
		RESULT("\"status\":\"refused\",\"ak_name\":\"\","
		       "\"node_id\":\"\",\"reason\":\"other\""),
		RESULT("\"status\":\"pending\",\"ak_name\":\"\","
		       "\"node_id\":\"\",\"reason\":\"policy\""),
		"{\"schema\":\"shirudo.enroll.challenge/1\",\"status\":"
			"\"enrolled\",\"ak_name\":\"" AK "\",\"node_id\":\"n\"}",
		"{}",
		"",
	};
	static char big[ENROLL_RESULT_MAX + 2];
	static const char good[] =
		RESULT("\"status\":\"enrolled\",\"ak_name\":\"" AK
		       "\",\"node_id\":\"n\"");
	struct enroll_result r;
	size_t i;

	for (i = 0; i < ARRAY_SIZE(bad); i++) {
		memset(&r, 0xff, sizeof(r));
		EXPECT_EQ(result(bad[i], &r), -EINVAL);
		EXPECT_TRUE(!r.enrolled);
		EXPECT_EQ(r.node_id[0], '\0');
	}
	memset(big, ' ', sizeof(big) - 1);
	memcpy(big, good, sizeof(good) - 1);
	EXPECT_EQ(enroll_result_parse(big, ENROLL_RESULT_MAX, &r), 0);
	EXPECT_EQ(enroll_result_parse(big, ENROLL_RESULT_MAX + 1, &r),
		  -EINVAL);
}

static void tenant_digest_is_tagged(void)
{
	static const char token[] = "YWNtZS10ZW5hbnQtdG9rZW4tMDE";
	__u8 a[ENROLL_TENANT_DIGEST_LEN], b[ENROLL_TENANT_DIGEST_LEN];
	__u8 plain[ENROLL_TENANT_DIGEST_LEN];

	ASSERT_EQ(enroll_tenant_digest(token, a), 0);
	ASSERT_EQ(enroll_tenant_digest(token, b), 0);
	EXPECT_MEMEQ(a, b, sizeof(a));
	ASSERT_EQ(enroll_tenant_digest("YWNtZS10ZW5hbnQtdG9rZW4tMDI", b), 0);
	EXPECT_TRUE(memcmp(a, b, sizeof(a)) != 0);
	/* Never the plain SHA-256 a backend may keep of the token. */
	ASSERT_EQ(sha256_2(token, sizeof(token) - 1, NULL, 0, plain), 0);
	EXPECT_TRUE(memcmp(a, plain, sizeof(a)) != 0);
}

static void marker_is_four_lines_and_reads_back(void)
{
	struct enroll_marker marker = {}, read;
	char text[ENROLL_MARKER_MAX + 1];
	size_t len;

	memset(marker.ak_name, 0x11, sizeof(marker.ak_name));
	strscpy_literal(marker.node_id, "rack3 node07");
	strscpy_literal(marker.url, "https://enroll.example:8443");
	memset(marker.tenant_digest, 0x22, sizeof(marker.tenant_digest));
	ASSERT_EQ(enroll_marker_emit(&marker, text, sizeof(text), &len), 0);
	EXPECT_EQ(len, 2U * TPM_NAME_LEN + 1 + 12 + 1 + 27 + 1 +
		       2U * ENROLL_TENANT_DIGEST_LEN + 1);
	EXPECT_EQ(text[len - 1], '\n');
	ASSERT_EQ(enroll_marker_parse(text, len, &read), 0);
	EXPECT_MEMEQ(read.ak_name, marker.ak_name, sizeof(marker.ak_name));
	EXPECT_STREQ(read.node_id, "rack3 node07");
	EXPECT_STREQ(read.url, "https://enroll.example:8443");
	EXPECT_MEMEQ(read.tenant_digest, marker.tenant_digest,
		     sizeof(marker.tenant_digest));

	EXPECT_EQ(enroll_marker_parse(text,
				      len - 2 * ENROLL_TENANT_DIGEST_LEN - 1,
				      &read), -EINVAL);
	EXPECT_EQ(enroll_marker_parse(text, len - 1, &read), -EINVAL);
	EXPECT_EQ(read.url[0], '\0');
	text[len] = '\n';
	EXPECT_EQ(enroll_marker_parse(text, len + 1, &read), -EINVAL);
	text[2 * TPM_NAME_LEN + 3] = '\0';
	EXPECT_EQ(enroll_marker_parse(text, len, &read), -EINVAL);
	EXPECT_EQ(enroll_marker_parse("", 0, &read), -EINVAL);
	EXPECT_EQ(enroll_marker_parse("000b\nn\nu\n", 9, &read), -EINVAL);

	strscpy_literal(marker.node_id, "a\nb");
	EXPECT_EQ(enroll_marker_emit(&marker, text, sizeof(text), &len),
		  -EINVAL);
	marker.node_id[0] = '\0';
	EXPECT_EQ(enroll_marker_emit(&marker, text, sizeof(text), &len),
		  -EINVAL);
}

static const struct unit_case cases[] = {
	UNIT_CASE(instance_id_is_i_and_8_to_17_hex),
	UNIT_CASE(request_names_the_instance_or_the_endorsement_key),
	UNIT_CASE(challenge_carries_nonce_session_and_credential),
	UNIT_CASE(challenge_out_of_form_is_refused_whole),
	UNIT_CASE(session_longer_than_its_limit_is_refused),
	UNIT_CASE(answer_wraps_the_evidence_with_the_session),
	UNIT_CASE(answer_takes_the_largest_evidence),
	UNIT_CASE(result_is_enrolled_or_refused_with_a_reason),
	UNIT_CASE(result_out_of_form_is_refused_whole),
	UNIT_CASE(tenant_digest_is_tagged),
	UNIT_CASE(marker_is_four_lines_and_reads_back),
	{}
};

UNIT_SUITE(enroll, cases);
