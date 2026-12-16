#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t4010 -- systemd/shirudo-enroll.service.in as text: it runs attest
# enroll from the runtime image once enforcement is up and the network
# is online, retries a failure with growing delays and no start limit,
# and does not hold up the boot while it does; and the packages enable
# it.

cd "$(dirname "$0")/../.."
. ./test-lib.sh

U=../systemd/shirudo-enroll.service.in

test_expect_success 'the unit runs attest enroll from the runtime image after init, with the network online' '
	grep -q "^ExecStart=/run/shirudo/runtime/usr/bin/shirudo attest enroll$" "$U" &&
	! grep -q "@bindir@" "$U" &&
	grep -q "^After=network-online.target shirudo.service$" "$U" &&
	grep -q "^Wants=network-online.target$" "$U" &&
	grep -q "^ConditionPathIsMountPoint=/run/shirudo/runtime$" "$U" &&
	grep -q "^ConditionPathExists=/run/shirudo/bpffs/lsm_link$" "$U" &&
	grep -q "^RequiresMountsFor=/var/lib/shirudo$" "$U" &&
	grep -q "^SyslogIdentifier=shirudo$" "$U" &&
	grep -q "^LimitMEMLOCK=infinity$" "$U" &&
	grep -q "^TimeoutStartSec=" "$U"
'

test_expect_success 'a failure is retried with growing delays and no start limit' '
	grep -q "^Restart=on-failure$" "$U" &&
	grep -q "^RestartPreventExitStatus=3$" "$U" &&
	grep -q "^RestartSec=10s$" "$U" &&
	grep -q "^RestartSteps=3$" "$U" &&
	grep -q "^RestartMaxDelaySec=1min$" "$U" &&
	grep -q "^StartLimitIntervalSec=0$" "$U"
'

test_expect_success 'the start job ends when the command runs, and success stays' '
	grep -q "^Type=exec$" "$U" &&
	! grep -q "^Type=oneshot$" "$U" &&
	grep -q "^RemainAfterExit=yes$" "$U" &&
	grep -q "^WantedBy=multi-user.target$" "$U"
'

test_expect_success 'the packages enable the unit and disable it on removal' '
	for script in ../packaging/deb/builddeb.sh ../packaging/rpm/buildrpm.sh; do
		grep -q "systemctl enable shirudo-enroll.service" "$script" &&
		grep -q "systemctl --no-reload disable --now shirudo-enroll.service" \
			"$script" || return 1
	done
'

test_expect_success 'the target install and the test VM take the unit' '
	test "$(grep -c "systemd/shirudo-enroll.service" ../Makefile.shirudo)" -ge 4 &&
	grep -q "^	shirudo-enroll.service$" vm/guest.sh
'

test_done
