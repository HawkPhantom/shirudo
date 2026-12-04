/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * What a node says to a tree service and reads back from it: the URL its
 * tree subscription names, the query and the assignment.
 */

#ifndef SHIRUDO_TREE_SERVICE_H
#define SHIRUDO_TREE_SERVICE_H

#include <stdbool.h>
#include <stddef.h>

#include <shirudo/misc.h>
#include <shirudo/types.h>

#include "bpm_oci.h"
#include "tenant.h"
#include "tpm.h"

#define TREE_SERVICE_SCHEME	"shirudo://"
#define TREE_SERVICE_URL_MAX	1024
#define TREE_QUERY_MAX		512
/* The largest assignment a node reads; a service writes far less. */
#define TREE_ASSIGNMENT_MAX	4096

/* The tree a service says a node follows, or that it follows none. */
struct tree_assignment {
	bool	assigned;
	char	tree_id[BPM_MAX_NAME];
	char	endpoint[BPM_MAX_ENDPOINT];
	char	reference[BPM_MAX_DIGEST];
};

/* Whether a subscription's endpoint names a tree service, by its scheme. */
bool tree_service_named(const char *endpoint);

/*
 * The URL a node asks at, https://<host>[:<port>][/<prefix>]/v1/tree, for
 * the endpoint shirudo://<host>[:<port>][/<prefix>], with or without a
 * slash at its end. -EINVAL for another scheme, no host, user
 * information, a query, a fragment, a ".." or a byte a URL does not hold
 * as it is, -ENAMETOOLONG for one that does not fit.
 */
int tree_service_url(const char *endpoint, char *url, size_t size)
	__must_check;

/*
 * The query of the node whose attestation key has the name ak_name, with
 * the token of its tenant. -EINVAL for a token that is not one.
 */
int tree_query_emit(const __u8 ak_name[TPM_NAME_LEN], const char *tenant_token,
		    char *buf, size_t cap, size_t *len) __must_check;

/*
 * The assignment in a service's answer. -EINVAL for what is no whole
 * assignment: another schema or status, an assigned one without a tree
 * ID that is a package name, an oci:// endpoint and a reference, each of
 * bytes a URL holds as they are, or an unassigned one that names any of
 * them. *out is zero then.
 */
int tree_assignment_parse(const char *doc, size_t len,
			  struct tree_assignment *out) __must_check;

#endif /* SHIRUDO_TREE_SERVICE_H */
