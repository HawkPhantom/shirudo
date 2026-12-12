// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <shirudo/string.h>

#include "io.h"
#include "tenant.h"
#include "unit.h"

#define TOKEN	"YWNtZS10ZW5hbnQtdG9rZW4tMDE"

static int parse(const char *text, char out[TENANT_TOKEN_SIZE])
{
	return tenant_token_parse(text, strlen(text), out);
}

static void token_is_22_to_256_token68_characters(void)
{
	char token[TENANT_TOKEN_MAX + 2];

	EXPECT_TRUE(tenant_token_valid(TOKEN, strlen(TOKEN)));
	EXPECT_TRUE(tenant_token_valid("aZ09-._~+/=aZ09-._~+/=", 22));
	EXPECT_FALSE(tenant_token_valid(TOKEN, 21));
	memset(token, 'A', sizeof(token));
	EXPECT_TRUE(tenant_token_valid(token, TENANT_TOKEN_MAX));
	EXPECT_FALSE(tenant_token_valid(token, TENANT_TOKEN_MAX + 1));
	EXPECT_FALSE(tenant_token_valid("YWNtZS10ZW5hbnQ tdG9rZW4", 24));
	EXPECT_FALSE(tenant_token_valid("YWNtZS10ZW5hbnQ\"dG9rZW4", 23));
	EXPECT_FALSE(tenant_token_valid("YWNtZS10ZW5hbnQ\\dG9rZW4", 23));
	EXPECT_FALSE(tenant_token_valid("YWNtZS10ZW5hbnQ\0dG9rZW4", 23));
	EXPECT_FALSE(tenant_token_valid("YWNtZS10ZW5hbnQ\rdG9rZW4", 23));
}

static void parse_takes_one_newline_and_scrubs_a_refusal(void)
{
	char out[TENANT_TOKEN_SIZE];

	ASSERT_EQ(parse(TOKEN "\n", out), 0);
	EXPECT_STREQ(out, TOKEN);
	ASSERT_EQ(parse(TOKEN, out), 0);
	EXPECT_STREQ(out, TOKEN);
	EXPECT_EQ(parse(TOKEN "\n\n", out), -EINVAL);
	EXPECT_EQ(out[0], '\0');
	EXPECT_EQ(parse(TOKEN "\x20\n", out), -EINVAL);
	EXPECT_EQ(parse("\n" TOKEN, out), -EINVAL);
	EXPECT_EQ(parse("", out), -EINVAL);
	EXPECT_EQ(parse("\n", out), -EINVAL);
}

static void write_token(const char *path, const char *text, mode_t mode)
{
	int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);

	ASSERT_TRUE(fd >= 0);
	ASSERT_EQ(write_complete(fd, text, strlen(text)), 0);
	ASSERT_EQ(fchmod(fd, mode), 0);
	close(fd);
}

static void read_takes_the_token_of_a_file(void)
{
	const char *dir = getenv("TMPDIR");
	char long_token[TENANT_TOKEN_MAX + 3];
	char out[TENANT_TOKEN_SIZE];
	char tmp[256], path[300];

	ASSERT_TRUE(strsprintf(tmp, sizeof(tmp),
			       "%s/shirudo-unit-tenant-XXXXXX",
			       dir && dir[0] ? dir : "/tmp") > 0);
	ASSERT_TRUE(mkdtemp(tmp));
	ASSERT_TRUE(strsprintf(path, sizeof(path), "%s/token", tmp) > 0);

	write_token(path, TOKEN "\n", 0600);
	ASSERT_EQ(tenant_token_read(path, out), 0);
	EXPECT_STREQ(out, TOKEN);

	memset(long_token, 'A', sizeof(long_token) - 1);
	long_token[sizeof(long_token) - 1] = '\0';
	write_token(path, long_token, 0600);
	EXPECT_EQ(tenant_token_read(path, out), -EINVAL);
	EXPECT_EQ(out[0], '\0');
	write_token(path, "short\n", 0600);
	EXPECT_EQ(tenant_token_read(path, out), -EINVAL);

	ASSERT_EQ(unlink(path), 0);
	EXPECT_EQ(tenant_token_read(path, out), -ENOENT);
	ASSERT_EQ(rmdir(tmp), 0);
}

static const struct unit_case cases[] = {
	UNIT_CASE(token_is_22_to_256_token68_characters),
	UNIT_CASE(parse_takes_one_newline_and_scrubs_a_refusal),
	UNIT_CASE(read_takes_the_token_of_a_file),
	{}
};

UNIT_SUITE(tenant, cases);
