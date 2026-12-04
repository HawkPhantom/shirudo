/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The messages a target exchanges with an enrollment service.
 */

#ifndef SHIRUDO_ENROLL_H
#define SHIRUDO_ENROLL_H

#include <stdbool.h>
#include <stddef.h>

#include "attest.h"
#include "config.h"
#include "json.h"
#include "paths.h"
#include "tenant.h"
#include "tpm.h"

#define ENROLL_INSTANCE_ID_PATH	"/sys/devices/virtual/dmi/id/board_asset_tag"
/* "i-" and 8 to 17 hex digits, with its terminator. */
#define ENROLL_INSTANCE_ID_SIZE	20
#define ENROLL_NONCE_LEN	32
#define ENROLL_SESSION_MAX	1024
#define ENROLL_NODE_ID_MAX	255
#define ENROLL_EK_CERT_MAX	4096
#define ENROLL_TENANT_DIGEST_LEN	32

#define ENROLL_MARKER_PATH	VAR_LIB "/enrolled"
#define ENROLL_MARKER_MAX	\
	(2 * TPM_NAME_LEN + 1 + ENROLL_NODE_ID_MAX + 1 + ENROLL_URL_MAX + \
	 2 * ENROLL_TENANT_DIGEST_LEN + 1)

#define ENROLL_REQUEST_MAX	(8 * 1024)
#define ENROLL_CHALLENGE_MAX	(ATTEST_CHALLENGE_MAX + 3 * 1024)
#define ENROLL_RESULT_MAX	(4 * 1024)
/*
 * The evidence of shirudo attest, at most JSON_MAX_BYTES, with the
 * schema and the session around it.
 */
#define ENROLL_ANSWER_WRAP	(ENROLL_SESSION_MAX + 128)
#define ENROLL_ANSWER_MAX	(JSON_MAX_BYTES + ENROLL_ANSWER_WRAP)

/* What a target says of itself; the service takes all of it as a hint. */
struct enroll_identity {
	bool		aws;
	__u8		ak_name[TPM_NAME_LEN];
	/* Empty sends none. */
	char		tenant_token[TENANT_TOKEN_SIZE] __sensitive;
	/* aws */
	char		instance_id[ENROLL_INSTANCE_ID_SIZE];
	/* tpm */
	bool		ek_rsa;
	__u8		ek_public[TPM_PUBLIC_MAX];
	size_t		ek_public_len;
	__u8		ek_name[TPM_EK_NAME_LEN];
	size_t		ek_name_len;
	__u8		ek_cert[ENROLL_EK_CERT_MAX];
	size_t		ek_cert_len;
};

struct enroll_challenge {
	__u8			nonce[ENROLL_NONCE_LEN];
	/* Opaque to the target, which sends it back as it came. */
	char			session[ENROLL_SESSION_MAX + 1];
	struct attest_challenge	challenge;
};

enum enroll_reason {
	ENROLL_REASON_NONE,
	ENROLL_REASON_POLICY,
	ENROLL_REASON_VERIFY,
	ENROLL_REASON_REBOUND,
	ENROLL_REASON_EXPIRED,
};

/* node_id is from the service: print it through text_sanitize(). */
struct enroll_result {
	bool			enrolled;
	bool			have_ak_name;
	__u8			ak_name[TPM_NAME_LEN];
	char			node_id[ENROLL_NODE_ID_MAX + 1];
	enum enroll_reason	reason;
};

/*
 * The EC2 instance ID in the len bytes of the DMI board asset tag,
 * which one newline may end: 0, or -EINVAL for anything but "i-" and 8
 * to 17 lowercase hex digits.
 */
int enroll_instance_id(const char *text, size_t len,
		       char id[ENROLL_INSTANCE_ID_SIZE]) __must_check;

/*
 * The request and the answer as documents xmalloc'd to *cap bytes and
 * terminated; -E2BIG when one would pass its limit. evidence is the
 * document attest_evidence_config() wrote.
 */
int enroll_request_emit(const struct enroll_identity *id, char **out,
			size_t *len, size_t *cap) __must_check;
int enroll_answer_emit(const char *session, const char *evidence,
		       size_t evidence_len, char **out, size_t *len,
		       size_t *cap) __must_check;

/*
 * The service's two replies. -EINVAL for a document that is not the
 * message, is past its limit, or holds a member out of its form; a
 * refusal leaves no part of it in out.
 */
int enroll_challenge_parse(const char *doc, size_t len,
			   struct enroll_challenge *out) __must_check;
int enroll_result_parse(const char *doc, size_t len,
			struct enroll_result *out) __must_check;

const char *enroll_reason_name(enum enroll_reason reason);

/*
 * What a service enrolled this target as, kept in ENROLL_MARKER_PATH as
 * four lines: the attestation key's name in hex, the node ID, the
 * service's URL and, in hex, the digest of the tenant token the target
 * enrolled with, or of the empty token when it sent none. It is what
 * the service said, and proves nothing.
 */
struct enroll_marker {
	__u8	ak_name[TPM_NAME_LEN];
	char	node_id[ENROLL_NODE_ID_MAX + 1];
	char	url[ENROLL_URL_MAX];
	__u8	tenant_digest[ENROLL_TENANT_DIGEST_LEN];
};

/* What the marker keeps of the tenant token. */
int enroll_tenant_digest(const char *token,
			 __u8 digest[ENROLL_TENANT_DIGEST_LEN]);

/* The marker's text in out, unterminated; -EINVAL for a line it cannot hold. */
int enroll_marker_emit(const struct enroll_marker *marker, char *out,
		       size_t cap, size_t *len) __must_check;
/* -EINVAL for anything but the four lines, each in its form. */
int enroll_marker_parse(const char *text, size_t len,
			struct enroll_marker *out) __must_check;
/* The marker of this target: 0, -ENOENT without one, or why it does not read. */
int enroll_marker_read(struct enroll_marker *out) __must_check;

#endif /* SHIRUDO_ENROLL_H */
