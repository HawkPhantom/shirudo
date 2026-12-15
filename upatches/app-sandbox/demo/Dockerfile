# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# Apache with mod_ssl and mod_php, as the Docker "official image" of PHP
# builds it on Debian: the web server the sandboxes of app-sandbox are
# shown around. The digest pins what was run: PHP 8.4, Apache 2.4,
# Debian 13, the prefork MPM.
FROM php:8.6-apache@sha256:17e914da4f48db2a395f3a9e69206cd311b2d8dfdebc802477a31a69a246ecff

# A certificate for the demo alone, made when the image is built.
RUN openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
		-nodes -keyout /etc/ssl/private/demo.key \
		-out /etc/ssl/certs/demo.pem -subj /CN=localhost -days 3650 \
	&& a2enmod ssl >/dev/null \
	&& a2dissite 000-default >/dev/null

COPY demo.conf /etc/apache2/sites-enabled/demo.conf
COPY htdocs/ /var/www/html/
RUN mkdir /var/www/html/uploads \
	&& echo data >/var/www/html/uploads/data.txt \
	&& chown -R www-data: /var/www/html/uploads
