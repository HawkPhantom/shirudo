/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The tenant token: the secret a target shows its backend's services.
 */

#ifndef SHIRUDO_TENANT_H
#define SHIRUDO_TENANT_H

#include <stdbool.h>
#include <stddef.h>

#define TENANT_TOKEN_MIN	22
#define TENANT_TOKEN_MAX	256
#define TENANT_TOKEN_SIZE	(TENANT_TOKEN_MAX + 1)

static inline bool tenant_token_char(char c)
{
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
	       (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_' ||
	       c == '~' || c == '+' || c == '/' || c == '=';
}

/*
 * TENANT_TOKEN_MIN to TENANT_TOKEN_MAX characters of the token68
 * alphabet of RFC 9110, which a JSON string and an Authorization header
 * both carry as they are. The services refuse anything else.
 */
static inline bool tenant_token_valid(const char *token, size_t len)
{
	size_t i;

	if (len < TENANT_TOKEN_MIN || len > TENANT_TOKEN_MAX)
		return false;
	for (i = 0; i < len; i++)
		if (!tenant_token_char(token[i]))
			return false;
	return true;
}

/*
 * The token in the file tenant.token_file names, one newline allowed at
 * its end, into out. With a config image active the file is read from
 * the image, as keys_read_authority() reads a certificate; otherwise it
 * is opened as open_trusted() does and must be a secret file. 0,
 * -EINVAL for a file that holds no valid token, or the open's or read's
 * -errno. out is scrubbed on failure.
 */
int tenant_token_read(const char *path, char out[TENANT_TOKEN_SIZE]);

/*
 * The token text holds, as tenant_token_read() takes it from a file's
 * bytes: 0 or -EINVAL, out scrubbed on failure.
 */
int tenant_token_parse(const char *text, size_t len,
		       char out[TENANT_TOKEN_SIZE]);

#endif /* SHIRUDO_TENANT_H */
