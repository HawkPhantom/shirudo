/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * One JSON request to an HTTPS service, with a reply of bounded size.
 */

#ifndef SHIRUDO_HTTP_H
#define SHIRUDO_HTTP_H

#include <errno.h>
#include <stddef.h>

#include <curl/curl.h>

#include "crypto.h"

/* body holds len bytes from the service in cap bytes, and no terminator. */
struct http_reply {
	int	status;
	char	*body;
	size_t	len;
	size_t	cap;
};

/*
 * The negative errno for a transfer curl failed with cc: the cause curl
 * names, a refused connection, a name that does not resolve, a timeout
 * or a TLS failure, rather than one error for all of them.
 */
static inline int http_curl_errno(CURLcode cc)
{
	switch (cc) {
	case CURLE_OK:
		return 0;
	case CURLE_UNSUPPORTED_PROTOCOL:
		return -EPROTONOSUPPORT;
	case CURLE_COULDNT_RESOLVE_PROXY:
	case CURLE_COULDNT_RESOLVE_HOST:
		return -EHOSTUNREACH;
	case CURLE_COULDNT_CONNECT:
		return -ECONNREFUSED;
	case CURLE_OPERATION_TIMEDOUT:
		return -ETIMEDOUT;
	case CURLE_OUT_OF_MEMORY:
		return -ENOMEM;
	case CURLE_FILESIZE_EXCEEDED:
		return -EFBIG;
	case CURLE_PEER_FAILED_VERIFICATION:
	case CURLE_SSL_CERTPROBLEM:
	case CURLE_SSL_CACERT_BADFILE:
	case CURLE_SSL_PINNEDPUBKEYNOTMATCH:
		return -EKEYREJECTED;
	case CURLE_SSL_CONNECT_ERROR:
	case CURLE_SSL_CIPHER:
		return -EPROTO;
	case CURLE_SEND_ERROR:
	case CURLE_RECV_ERROR:
	case CURLE_GOT_NOTHING:
	case CURLE_PARTIAL_FILE:
		return -ECONNRESET;
	case CURLE_ABORTED_BY_CALLBACK:
		return -ECANCELED;
	default:
		return -EIO;
	}
}

/*
 * One request: method is GET, POST, PUT or DELETE; a body of len bytes
 * goes as application/json and may be NULL for none; bearer, when set,
 * goes as the Authorization header and is scrubbed from what libcurl
 * holds of it. ca is the extra trust anchor, or NULL for none.
 */
struct http_request {
	const char	*method;
	const char	*url;
	struct tls_ca	*ca;
	const char	*bearer;
	const char	*body;
	size_t		len;
};

/*
 * Send request under tls_curl_policy(). Only an https URL is requested
 * and no redirect is followed. 0 with the service's status and a body
 * of at most max bytes, whatever the status; -EINVAL for a method it
 * does not take, -EPROTONOSUPPORT for a URL that is not https, -EFBIG
 * for a reply past max, and what http_curl_errno() gives for a transfer
 * that failed otherwise. The caller frees the reply with
 * http_reply_free(), after a failure too.
 */
int http_request(const struct http_request *request, size_t max,
		 struct http_reply *reply) __must_check;

/* http_request() of a POST of the len bytes at body, without a bearer. */
int http_post_json(const char *url, struct tls_ca *ca, const char *body,
		   size_t len, size_t max, struct http_reply *reply)
	__must_check;
void http_reply_free(struct http_reply *reply);

#endif /* SHIRUDO_HTTP_H */
