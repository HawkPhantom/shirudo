// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * One JSON request to an HTTPS service, with a reply of bounded size.
 */

#include <errno.h>
#include <curl/curl.h>

#include <shirudo/string.h>

#include "curl.h"
#include "http.h"
#include "malloc.h"

#define HTTP_CONNECT_SECONDS	10L
#define HTTP_TOTAL_SECONDS	30L

static int transfer_error(CURLcode result, const struct curl_sink_buffer *sink)
{
	if (sink->too_big)
		return -EFBIG;
	switch (result) {
	case CURLE_OK:
		return 0;
	case CURLE_UNSUPPORTED_PROTOCOL:
		return -EPROTONOSUPPORT;
	case CURLE_OPERATION_TIMEDOUT:
		return -ETIMEDOUT;
	case CURLE_OUT_OF_MEMORY:
		return -ENOMEM;
	default:
		return -EHOSTUNREACH;
	}
}

/* How libcurl sends the method, with the body where there is one. */
static int request_method(CURL *curl, const struct http_request *request)
{
	const char *method = request->method;
	bool known = !strcmp(method, "GET") || !strcmp(method, "POST") ||
		     !strcmp(method, "PUT") || !strcmp(method, "DELETE");

	if (!known)
		return -EINVAL;
	if (!request->body) {
		if (curl_easy_setopt(curl, CURLOPT_HTTPGET, 1L) != CURLE_OK)
			return -EINVAL;
	} else if (curl_easy_setopt(curl, CURLOPT_POSTFIELDS,
				    request->body) != CURLE_OK ||
		   curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE_LARGE,
				    (curl_off_t)request->len) != CURLE_OK) {
		return -EINVAL;
	}
	if (curl_easy_setopt(curl, CURLOPT_CUSTOMREQUEST, method) != CURLE_OK)
		return -EINVAL;
	return 0;
}

static int perform(CURL *curl, struct curl_slist *headers,
		   const struct http_request *request,
		   struct http_reply *reply)
{
	struct curl_sink_buffer sink = { .buf = reply->body, .cap = reply->cap };
	long status = 0;
	CURLcode result;
	int ret;

	ret = tls_curl_policy(curl, request->ca);
	if (!ret)
		ret = request_method(curl, request);
	if (ret)
		return ret;
	if (curl_easy_setopt(curl, CURLOPT_URL, request->url) != CURLE_OK ||
	    curl_easy_setopt(curl, CURLOPT_PROTOCOLS_STR, "https") != CURLE_OK ||
	    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L) != CURLE_OK ||
	    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers) != CURLE_OK ||
	    curl_easy_setopt(curl, CURLOPT_USERAGENT, "shirudo") != CURLE_OK ||
	    curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L) != CURLE_OK ||
	    curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT,
			     HTTP_CONNECT_SECONDS) != CURLE_OK ||
	    curl_easy_setopt(curl, CURLOPT_TIMEOUT,
			     HTTP_TOTAL_SECONDS) != CURLE_OK ||
	    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION,
			     curl_sink_buffer_write) != CURLE_OK ||
	    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &sink) != CURLE_OK)
		return -EINVAL;
	result = curl_easy_perform(curl);
	ret = transfer_error(result, &sink);
	if (ret)
		return ret;
	reply->len = sink.len;
	if (curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE,
			      &status) != CURLE_OK)
		return -EHOSTUNREACH;
	reply->status = (int)status;
	return 0;
}

/* The headers of request, or NULL when memory or the bearer's size fail. */
static struct curl_slist *request_headers(const struct http_request *request)
{
	struct curl_slist *headers, *with_bearer;
	char *bearer;

	headers = curl_slist_append(NULL, "Content-Type: application/json");
	if (!headers || !request->bearer)
		return headers;
	bearer = xasprintf("Authorization: Bearer %s", request->bearer);
	if (!bearer) {
		curl_slist_free_sensitive(headers);
		return NULL;
	}
	with_bearer = curl_slist_append(headers, bearer);
	xstrfree(bearer);
	if (!with_bearer)
		curl_slist_free_sensitive(headers);
	return with_bearer;
}

int http_request(const struct http_request *request, size_t max,
		 struct http_reply *reply)
{
	struct curl_slist *headers;
	CURL *curl;
	int ret;

	*reply = (struct http_reply){};
	if (!max || request->len > (size_t)INT32_MAX)
		return -EINVAL;
	reply->body = xmalloc(max);
	if (!reply->body)
		return -ENOMEM;
	reply->cap = max;
	headers = request_headers(request);
	if (!headers)
		return -ENOMEM;
	curl = curl_easy_init();
	if (!curl) {
		curl_slist_free_sensitive(headers);
		return -ENOMEM;
	}
	ret = perform(curl, headers, request, reply);
	curl_easy_cleanup(curl);
	curl_slist_free_sensitive(headers);
	if (ret)
		reply->len = 0;
	return ret;
}

int http_post_json(const char *url, struct tls_ca *ca, const char *body,
		   size_t len, size_t max, struct http_reply *reply)
{
	struct http_request request = {
		.method = "POST", .url = url, .ca = ca,
		.body = body, .len = len,
	};

	return http_request(&request, max, reply);
}

void http_reply_free(struct http_reply *reply)
{
	xfree(reply->body, reply->cap);
	*reply = (struct http_reply){};
}
