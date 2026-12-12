// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The tenant token, read from the file the settings name.
 */

#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <unistd.h>

#include <shirudo/string.h>

#include "image_config.h"
#include "io.h"
#include "malloc.h"
#include "tenant.h"

int tenant_token_parse(const char *text, size_t len,
		       char out[TENANT_TOKEN_SIZE])
{
	if (len && text[len - 1] == '\n')
		len--;
	if (!tenant_token_valid(text, len)) {
		memzero_explicit(out, TENANT_TOKEN_SIZE);
		return -EINVAL;
	}
	memcpy(out, text, len);
	out[len] = '\0';
	return 0;
}

static int tenant_token_open(const char *path)
{
	int fd, ret;

	if (image_config_active())
		return image_open_relative(path[0] == '/' ? path + 1 : path,
					   O_RDONLY);
	fd = open_trusted(path, O_RDONLY);
	if (fd < 0)
		return fd;
	ret = check_secret(fd, path);
	if (ret) {
		close(fd);
		return ret;
	}
	return fd;
}

int tenant_token_read(const char *path, char out[TENANT_TOKEN_SIZE])
{
	size_t len = 0;
	char *text;
	int fd, ret;

	memzero_explicit(out, TENANT_TOKEN_SIZE);
	fd = tenant_token_open(path);
	if (fd < 0)
		return fd;
	/* One byte past the limit, for the newline. */
	ret = read_fd(fd, "tenant token", TENANT_TOKEN_MAX + 1, &text, &len);
	close(fd);
	if (ret)
		return ret == -EFBIG ? -EINVAL : ret;
	ret = tenant_token_parse(text, len, out);
	xfree(text, len + 1);
	return ret;
}
