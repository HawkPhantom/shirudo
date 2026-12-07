/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * One JSON request to an HTTPS service, with a reply of bounded size.
 */

#ifndef SHIRUDO_HTTP_H
#define SHIRUDO_HTTP_H

#include <stddef.h>

#include "crypto.h"

/* body holds len bytes from the service in cap bytes, and no terminator. */
struct http_reply {
	int	status;
	char	*body;
	size_t	len;
	size_t	cap;
};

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
 * for a reply past max, -ETIMEDOUT, and -EHOSTUNREACH when the service
 * did not answer for another reason. The caller frees the reply with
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
