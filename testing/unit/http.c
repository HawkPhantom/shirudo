// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <errno.h>

#include "http.h"
#include "unit.h"

#define REPLY_MAX	4096

static void only_https_is_requested(void)
{
	static const char *const urls[] = {
		"http://127.0.0.1:1/v1/enroll",
		"file:///etc/hostname",
		"ftp://127.0.0.1:1/",
	};
	struct http_reply reply;
	size_t i;

	for (i = 0; i < ARRAY_SIZE(urls); i++) {
		EXPECT_EQ(http_post_json(urls[i], NULL, "{}", 2, REPLY_MAX,
					 &reply), -EPROTONOSUPPORT);
		EXPECT_EQ(reply.len, 0U);
		http_reply_free(&reply);
	}
}

static void closed_port_refuses(void)
{
	struct http_reply reply;

	EXPECT_EQ(http_post_json("https://127.0.0.1:1/v1/enroll", NULL, "{}",
				 2, REPLY_MAX, &reply), -ECONNREFUSED);
	EXPECT_EQ(reply.status, 0);
	http_reply_free(&reply);
	EXPECT_TRUE(!reply.body);
}

static void curl_codes_keep_their_cause(void)
{
	EXPECT_EQ(http_curl_errno(CURLE_OK), 0);
	EXPECT_EQ(http_curl_errno(CURLE_COULDNT_RESOLVE_HOST), -EHOSTUNREACH);
	EXPECT_EQ(http_curl_errno(CURLE_COULDNT_CONNECT), -ECONNREFUSED);
	EXPECT_EQ(http_curl_errno(CURLE_OPERATION_TIMEDOUT), -ETIMEDOUT);
	EXPECT_EQ(http_curl_errno(CURLE_PEER_FAILED_VERIFICATION),
		  -EKEYREJECTED);
	EXPECT_EQ(http_curl_errno(CURLE_SSL_CONNECT_ERROR), -EPROTO);
	EXPECT_EQ(http_curl_errno(CURLE_RECV_ERROR), -ECONNRESET);
	EXPECT_EQ(http_curl_errno(CURLE_WRITE_ERROR), -EIO);
}

static void reply_needs_room(void)
{
	struct http_reply reply;

	EXPECT_EQ(http_post_json("https://127.0.0.1:1/", NULL, "{}", 2, 0,
				 &reply), -EINVAL);
	http_reply_free(&reply);
}

static void a_request_names_a_method_it_takes(void)
{
	struct http_request request = {
		.method = "PATCH", .url = "https://127.0.0.1:1/v1/groups",
	};
	struct http_reply reply;

	EXPECT_EQ(http_request(&request, REPLY_MAX, &reply), -EINVAL);
	http_reply_free(&reply);
	request.method = "GET";
	request.url = "http://127.0.0.1:1/v1/groups";
	EXPECT_EQ(http_request(&request, REPLY_MAX, &reply), -EPROTONOSUPPORT);
	http_reply_free(&reply);
}

static void each_method_reaches_for_the_service(void)
{
	static const char *const methods[] = { "GET", "POST", "PUT", "DELETE" };
	struct http_reply reply;
	size_t i;

	for (i = 0; i < ARRAY_SIZE(methods); i++) {
		struct http_request request = {
			.method = methods[i],
			.url = "https://127.0.0.1:1/v1/groups/prod",
			.bearer = "a.token.of-the-operator",
			.body = i % 2 ? "{}" : NULL,
			.len = i % 2 ? 2 : 0,
		};

		EXPECT_EQ(http_request(&request, REPLY_MAX, &reply),
			  -ECONNREFUSED);
		EXPECT_EQ(reply.status, 0);
		http_reply_free(&reply);
	}
}

static const struct unit_case cases[] = {
	UNIT_CASE(only_https_is_requested),
	UNIT_CASE(closed_port_refuses),
	UNIT_CASE(curl_codes_keep_their_cause),
	UNIT_CASE(reply_needs_room),
	UNIT_CASE(a_request_names_a_method_it_takes),
	UNIT_CASE(each_method_reaches_for_the_service),
	{}
};

UNIT_SUITE(http, cases);
