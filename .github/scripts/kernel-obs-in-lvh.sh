#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo

set -eu

cd /host
mode=$(cat build/kernel-obs-mode)
version=$(cat build/kernel-obs-version)
test -n "$version"

apt-get update
if ! DEBIAN_FRONTEND=noninteractive apt-get -o Dpkg::Use-Pty=0 \
	install -y /host/upstream/shirudo-deb/shirudo-operator_*.deb; then
	/bin/sh /host/.github/scripts/kernel-obs-apt-diagnostics.sh
	exit 1
fi

case "$mode" in
preview|publish) ;;
*)
	echo "unsupported kernel-obs build mode: $mode" >&2
	exit 1
	;;
esac

keys_dir=/host/.ci/kernel-obs-keys
trap 'rm -rf "$keys_dir"' EXIT
install -d -m 0700 "$keys_dir"
/usr/bin/shirudo genkey --keys-dir "$keys_dir"

/usr/bin/shirudo bpm build /host/upatches/kernel-obs \
	--version "$version" \
	--keys-dir "$keys_dir" \
	--vmlinux /host/upstream/bpf-next-vmlinux-h/vmlinux.h

package="/host/kernel-obs-$version.bee"
test -s "$package"
/usr/bin/shirudo bpm info "$package"

case "$mode" in
preview)
	install -d -m 0755 /host/kernel-obs-preview
	cp "$package" /host/kernel-obs-preview/
	install -m 0644 "$keys_dir/cert.der" /host/kernel-obs-preview/cert.der
	;;
publish)
	install -d -m 0755 /etc/shirudo
	printf '%s\n' 'tls.classical_hosts = ghcr.io' > /etc/shirudo/shirudo.conf
	/usr/bin/shirudo config
	{
		IFS= read -r BPM_OCI_USERNAME
		IFS= read -r BPM_OCI_PASSWORD
	} < /host/.ci/kernel-obs-registry-credentials
	export BPM_OCI_USERNAME BPM_OCI_PASSWORD
	pushed=$(/usr/bin/shirudo bpm push "$package" \
		oci://ghcr.io/shirudo-dev/kernel-obs)
	printf '%s\n' "$pushed"
	package_reference=${pushed%% *}
	package_digest=${pushed#* }
	if [ "$package_reference" != \
		"oci://ghcr.io/shirudo-dev/kernel-obs:$version" ] ||
		[ -z "$package_digest" ]; then
		echo "unexpected bpm push output: $pushed" >&2
		exit 1
	fi
	case "$package_digest" in
	sha256:*) package_digest_hex=${package_digest#sha256:} ;;
	*)
		echo "unexpected bpm push output: $pushed" >&2
		exit 1
		;;
	esac
	case "$package_digest_hex" in
	*[!0123456789abcdef]*|'')
		echo "unexpected bpm push output: $pushed" >&2
		exit 1
		;;
	esac
	if [ "${#package_digest_hex}" -ne 64 ]; then
		echo "unexpected bpm push output: $pushed" >&2
		exit 1
	fi
	tree_id=kernel-obs-$(printf '%s' "$version" | tr '.' '-')
	/usr/bin/shirudo bpm tree append "$package_reference" \
		--package-digest "$package_digest" \
		oci://ghcr.io/shirudo-dev/kernel-obs-tree \
		--tree-id "$tree_id" --reference "$version" \
		--keys-dir "$keys_dir"
	;;
esac
