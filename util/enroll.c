// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The messages a target exchanges with an enrollment service: the
 * request and the answer it writes, the challenge and the result it
 * reads.
 */

#include <errno.h>
#include <unistd.h>

#include <shirudo/string.h>

#include "chain.h"
#include "crypto.h"
#include "enroll.h"
#include "hex.h"
#include "io.h"
#include "json.h"
#include "malloc.h"
#include "seal.h"

#define SCHEMA_REQUEST		"shirudo.enroll.request/1"
#define SCHEMA_CHALLENGE	"shirudo.enroll.challenge/1"
#define SCHEMA_ANSWER		"shirudo.enroll.answer/1"
#define SCHEMA_RESULT		"shirudo.enroll.result/1"
#define SCHEMA_MAX		32

#define INSTANCE_DIGITS_MIN	8
#define INSTANCE_DIGITS_MAX	17

static const char *const reason_names[] = {
	[ENROLL_REASON_NONE]	= "",
	[ENROLL_REASON_POLICY]	= "policy",
	[ENROLL_REASON_VERIFY]	= "verify",
	[ENROLL_REASON_REBOUND]	= "rebound",
	[ENROLL_REASON_EXPIRED]	= "expired",
};

const char *enroll_reason_name(enum enroll_reason reason)
{
	return reason_names[reason];
}

static bool lower_hex(char c)
{
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
}

int enroll_instance_id(const char *text, size_t len,
		       char id[ENROLL_INSTANCE_ID_SIZE])
{
	size_t i;

	if (len && text[len - 1] == '\n')
		len--;
	if (len < 2 + INSTANCE_DIGITS_MIN || len > 2 + INSTANCE_DIGITS_MAX ||
	    text[0] != 'i' || text[1] != '-')
		return -EINVAL;
	for (i = 2; i < len; i++) {
		if (!lower_hex(text[i]))
			return -EINVAL;
	}
	memcpy(id, text, len);
	id[len] = '\0';
	return 0;
}

static void kv_hex(struct json_emit *e, const char *key, const __u8 *data,
		   size_t len)
{
	char hex[2 * TPM_PUBLIC_MAX + 1];

	if (len > TPM_PUBLIC_MAX) {
		e->err = -E2BIG;
		return;
	}
	hex_encode(data, len, hex);
	json_kv_string(e, key, hex);
}

static void emit_endorsement(struct json_emit *e,
			     const struct enroll_identity *id)
{
	char cert[BASE64_SIZE(ENROLL_EK_CERT_MAX)];

	json_obj_open_key(e, "ek");
	json_kv_string(e, "type", id->ek_rsa ? "rsa" : ATTEST_EK_TYPE);
	kv_hex(e, "public", id->ek_public, id->ek_public_len);
	if (id->ek_name_len > sizeof(id->ek_name)) {
		e->err = -E2BIG;
		return;
	}
	kv_hex(e, "name", id->ek_name, id->ek_name_len);
	json_obj_close(e);
	if (id->ek_cert_len > ENROLL_EK_CERT_MAX ||
	    base64_encode(id->ek_cert, id->ek_cert_len, cert, sizeof(cert))) {
		e->err = -E2BIG;
		return;
	}
	json_kv_string(e, "ek_certificate", cert);
}

/* The document e wrote, terminated, or nothing and its error. */
static int emit_finish(struct json_emit *e, char **out, size_t *len,
		       size_t *cap)
{
	if (e->err == -ENOSPC || (!e->err && e->len >= e->cap))
		e->err = -E2BIG;
	if (e->err) {
		xfree(e->buf, e->cap);
		return e->err;
	}
	e->buf[e->len] = '\0';
	*out = e->buf;
	*len = e->len;
	*cap = e->cap;
	return 0;
}

int enroll_request_emit(const struct enroll_identity *id, char **out,
			size_t *len, size_t *cap)
{
	struct json_emit e = { .cap = ENROLL_REQUEST_MAX + 1 };
	size_t token_len = strlen(id->tenant_token);

	if (token_len && !tenant_token_valid(id->tenant_token, token_len))
		return -EINVAL;
	e.buf = xmalloc(e.cap);
	if (!e.buf)
		return -ENOMEM;
	json_obj_open(&e);
	json_kv_string(&e, "schema", SCHEMA_REQUEST);
	json_kv_string(&e, "provider", id->aws ? "aws" : "tpm");
	kv_hex(&e, "ak_name", id->ak_name, sizeof(id->ak_name));
	if (id->tenant_token[0])
		json_kv_string(&e, "tenant_token", id->tenant_token);
	if (id->aws) {
		json_obj_open_key(&e, "instance");
		json_kv_string(&e, "id", id->instance_id);
		json_obj_close(&e);
	} else {
		emit_endorsement(&e, id);
	}
	json_obj_close(&e);
	return emit_finish(&e, out, len, cap);
}

/* The token is copied into a document as it came, so its bytes are checked. */
static bool session_valid(const char *session)
{
	size_t i;

	for (i = 0; session[i]; i++) {
		char c = session[i];

		if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
		      (c >= '0' && c <= '9') || c == '-' || c == '_'))
			return false;
	}
	return i >= 1 && i <= ENROLL_SESSION_MAX;
}

int enroll_answer_emit(const char *session, const char *evidence,
		       size_t evidence_len, char **out, size_t *len,
		       size_t *cap)
{
	struct json_emit e = {};

	if (!session_valid(session) || evidence_len > JSON_MAX_BYTES)
		return -EINVAL;
	e.cap = evidence_len + ENROLL_ANSWER_WRAP;
	e.buf = xmalloc(e.cap);
	if (!e.buf)
		return -ENOMEM;
	json_obj_open(&e);
	json_kv_string(&e, "schema", SCHEMA_ANSWER);
	json_kv_string(&e, "session", session);
	json_kv_raw(&e, "evidence", evidence, evidence_len);
	json_obj_close(&e);
	return emit_finish(&e, out, len, cap);
}

/* What json_parse() takes of the challenge the service's reply carries. */
struct challenge_text {
	char	kind[32];
	char	type[sizeof(ATTEST_EK_TYPE)];
	char	ek_name[2 * TPM_EK_NAME_LEN + 1];
	char	ak_name[2 * TPM_NAME_LEN + 1];
	char	blob[2 * TPM_ID_OBJECT_SHA384_LEN + 1];
	char	secret[2 * 256 + 1];
};

/*
 * attest_challenge_parse() owns what a challenge may hold. It takes a
 * document, and json_parse() hands out a nested one only member by
 * member, so the members are written out again for it to read.
 */
static int challenge_from_text(const struct challenge_text *text,
			       struct attest_challenge *out)
{
	char doc[sizeof(*text) + 128];
	struct json_emit e = { .buf = doc, .cap = sizeof(doc) };

	json_obj_open(&e);
	json_kv_string(&e, "kind", text->kind);
	json_obj_open_key(&e, "ek");
	json_kv_string(&e, "type", text->type);
	json_kv_string(&e, "name", text->ek_name);
	json_obj_close(&e);
	json_kv_string(&e, "ak_name", text->ak_name);
	json_kv_string(&e, "credential_blob", text->blob);
	json_kv_string(&e, "secret", text->secret);
	json_obj_close(&e);
	if (e.err)
		return -EINVAL;
	return attest_challenge_parse(doc, e.len, out) ? -EINVAL : 0;
}

int enroll_challenge_parse(const char *doc, size_t len,
			   struct enroll_challenge *out)
{
	char schema[SCHEMA_MAX], nonce[2 * ENROLL_NONCE_LEN + 1];
	struct challenge_text text = {};
	struct enroll_challenge parsed = {};
	struct json_field ek[] = {
		{ "type", JSON_T_STRING, text.type, sizeof(text.type), 0,
		  NULL, 0 },
		{ "name", JSON_T_STRING, text.ek_name, sizeof(text.ek_name),
		  0, NULL, 0 },
	};
	struct json_field challenge[] = {
		{ "kind", JSON_T_STRING, text.kind, sizeof(text.kind), 0,
		  NULL, 0 },
		{ "ek", JSON_T_OBJECT, NULL, 0, 0, ek, ARRAY_SIZE(ek) },
		{ "ak_name", JSON_T_STRING, text.ak_name,
		  sizeof(text.ak_name), 0, NULL, 0 },
		{ "credential_blob", JSON_T_STRING, text.blob,
		  sizeof(text.blob), 0, NULL, 0 },
		{ "secret", JSON_T_STRING, text.secret, sizeof(text.secret),
		  0, NULL, 0 },
	};
	struct json_field top[] = {
		{ "schema", JSON_T_STRING, schema, sizeof(schema), 0, NULL,
		  0 },
		{ "nonce", JSON_T_STRING, nonce, sizeof(nonce), 0, NULL, 0 },
		{ "session", JSON_T_STRING, parsed.session,
		  sizeof(parsed.session), 0, NULL, 0 },
		{ "challenge", JSON_T_OBJECT, NULL, 0, 0, challenge,
		  ARRAY_SIZE(challenge) },
	};

	*out = (struct enroll_challenge){};
	schema[0] = '\0';
	nonce[0] = '\0';
	if (len > ENROLL_CHALLENGE_MAX ||
	    json_parse(doc, len, top, ARRAY_SIZE(top)) ||
	    !top[0].seen || !top[1].seen || !top[2].seen || !top[3].seen ||
	    !challenge[0].seen || !ek[0].seen || !ek[1].seen ||
	    !challenge[2].seen ||
	    !challenge[3].seen || !challenge[4].seen ||
	    strcmp(schema, SCHEMA_CHALLENGE) ||
	    hex_decode(nonce, parsed.nonce, sizeof(parsed.nonce)) ||
	    !session_valid(parsed.session) ||
	    challenge_from_text(&text, &parsed.challenge))
		return -EINVAL;
	*out = parsed;
	return 0;
}

/*
 * A name or a URL as a result and the marker hold it: at most max bytes
 * and no control byte, so that it stays on a line of its own.
 */
static bool line_valid(const char *line, size_t max)
{
	size_t i;

	for (i = 0; line[i]; i++) {
		__u8 c = (__u8)line[i];

		if (c < 0x20 || c == 0x7f)
			return false;
	}
	return i <= max;
}

/*
 * A digest under a tag of its own, so that the marker, which anyone
 * reads, never holds the plain SHA-256 a backend may keep of the token.
 */
int enroll_tenant_digest(const char *token,
			 __u8 digest[ENROLL_TENANT_DIGEST_LEN])
{
	static const char tag[] = "shirudo-enroll-tenant";

	return sha256_2(tag, sizeof(tag), token, strlen(token), digest);
}

int enroll_marker_emit(const struct enroll_marker *marker, char *out,
		       size_t cap, size_t *len)
{
	char tenant_digest[2 * ENROLL_TENANT_DIGEST_LEN + 1];
	char ak_name[2 * TPM_NAME_LEN + 1];
	int n;

	if (!marker->node_id[0] || !marker->url[0] ||
	    !line_valid(marker->node_id, ENROLL_NODE_ID_MAX) ||
	    !line_valid(marker->url, ENROLL_URL_MAX - 1))
		return -EINVAL;
	hex_encode(marker->ak_name, sizeof(marker->ak_name), ak_name);
	hex_encode(marker->tenant_digest, sizeof(marker->tenant_digest),
		   tenant_digest);
	n = strsprintf(out, cap, "%s\n%s\n%s\n%s\n", ak_name, marker->node_id,
		       marker->url, tenant_digest);
	if (n < 0)
		return -EINVAL;
	*len = (size_t)n;
	return 0;
}

/* The line at *text, copied and terminated in out, and *text past it. */
static int marker_line(const char **text, size_t *len, char *out, size_t cap)
{
	const char *end = memchr(*text, '\n', *len);
	size_t n;

	if (!end)
		return -EINVAL;
	n = (size_t)(end - *text);
	if (n >= cap || span_to_str(out, cap, *text, n))
		return -EINVAL;
	*text = end + 1;
	*len -= n + 1;
	return 0;
}

int enroll_marker_parse(const char *text, size_t len,
			struct enroll_marker *out)
{
	char tenant_digest[2 * ENROLL_TENANT_DIGEST_LEN + 1];
	char ak_name[2 * TPM_NAME_LEN + 1];
	struct enroll_marker parsed = {};

	*out = (struct enroll_marker){};
	if (len > ENROLL_MARKER_MAX ||
	    marker_line(&text, &len, ak_name, sizeof(ak_name)) ||
	    marker_line(&text, &len, parsed.node_id, sizeof(parsed.node_id)) ||
	    marker_line(&text, &len, parsed.url, sizeof(parsed.url)) ||
	    marker_line(&text, &len, tenant_digest, sizeof(tenant_digest)) ||
	    len ||
	    hex_decode(ak_name, parsed.ak_name, sizeof(parsed.ak_name)) ||
	    hex_decode(tenant_digest, parsed.tenant_digest,
		       sizeof(parsed.tenant_digest)) ||
	    !parsed.node_id[0] || !parsed.url[0] ||
	    !line_valid(parsed.node_id, ENROLL_NODE_ID_MAX) ||
	    !line_valid(parsed.url, ENROLL_URL_MAX - 1))
		return -EINVAL;
	*out = parsed;
	return 0;
}

int enroll_marker_read(struct enroll_marker *out)
{
	size_t len;
	char *text;
	int fd, ret;

	*out = (struct enroll_marker){};
	fd = seal_open_read(ENROLL_MARKER_PATH);
	if (fd < 0)
		return fd;
	ret = read_fd(fd, ENROLL_MARKER_PATH, ENROLL_MARKER_MAX, &text, &len);
	close(fd);
	if (ret)
		return ret;
	ret = enroll_marker_parse(text, len, out);
	xfree(text, len + 1);
	return ret;
}

static int reason_from_name(const char *name, enum enroll_reason *reason)
{
	size_t i;

	for (i = ENROLL_REASON_POLICY; i < ARRAY_SIZE(reason_names); i++) {
		if (!strcmp(name, reason_names[i])) {
			*reason = i;
			return 0;
		}
	}
	return -EINVAL;
}

int enroll_result_parse(const char *doc, size_t len,
			struct enroll_result *out)
{
	char schema[SCHEMA_MAX], status[16], reason[16];
	char ak_name[2 * TPM_NAME_LEN + 1];
	struct enroll_result parsed = {};
	struct json_field top[] = {
		{ "schema", JSON_T_STRING, schema, sizeof(schema), 0, NULL,
		  0 },
		{ "status", JSON_T_STRING, status, sizeof(status), 0, NULL,
		  0 },
		{ "ak_name", JSON_T_STRING, ak_name, sizeof(ak_name), 0, NULL,
		  0 },
		{ "node_id", JSON_T_STRING, parsed.node_id,
		  sizeof(parsed.node_id), 0, NULL, 0 },
		{ "reason", JSON_T_STRING, reason, sizeof(reason), 0, NULL,
		  0 },
	};

	*out = (struct enroll_result){};
	schema[0] = '\0';
	status[0] = '\0';
	ak_name[0] = '\0';
	reason[0] = '\0';
	if (len > ENROLL_RESULT_MAX ||
	    json_parse(doc, len, top, ARRAY_SIZE(top)) ||
	    !top[0].seen || !top[1].seen || !top[2].seen || !top[3].seen ||
	    strcmp(schema, SCHEMA_RESULT) ||
	    !line_valid(parsed.node_id, ENROLL_NODE_ID_MAX))
		return -EINVAL;
	if (ak_name[0]) {
		if (hex_decode(ak_name, parsed.ak_name,
			       sizeof(parsed.ak_name)))
			return -EINVAL;
		parsed.have_ak_name = true;
	}
	if (!strcmp(status, "enrolled")) {
		if (top[4].seen || !parsed.have_ak_name || !parsed.node_id[0])
			return -EINVAL;
		parsed.enrolled = true;
	} else if (strcmp(status, "refused") || !top[4].seen ||
		   reason_from_name(reason, &parsed.reason)) {
		return -EINVAL;
	}
	*out = parsed;
	return 0;
}
