..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Tutorial
:audience: upatch authors

Count an application's USDT probe
=================================

This tutorial writes a small application with a statically defined
tracepoint (USDT probe), and a upatch that counts how often the probe
fires and sums one of its arguments. You build both, sign the upatch,
load it on a test target, run the application, read the counts, and
unload the upatch again.

Before you begin
----------------

- A shirudo checkout built with ``make`` and ``make shirudo-build``, and
  clang 23 installed as ``/usr/bin/clang``, the path the build helper
  runs.
- A test VM running from that checkout, as :doc:`/upatches/test/testing`
  describes. The steps below use the default ``bpf-next`` VM on x86-64
  and the signing key its bundle enrolled.
- ``<sys/sdt.h>``, which defines the probe macros. The
  ``systemtap-sdt-dev`` package has it on Debian and Ubuntu,
  ``systemtap-sdt-devel`` on Fedora.
- ``readelf`` and ``jq``.

Run the operator commands as the user who built the test VM and owns the
key it enrolled, from the checkout's root at first, with the binary and
the helper on your path:

.. code-block:: console

   operator$ export PATH="$PWD:$PWD/tools/shirudo-build:$PATH"

Write the application
---------------------

Work in a directory under ``build/``, which git ignores and the test VM
sees. Create it and change into it:

.. code-block:: console

   operator$ mkdir -p build/usdt-requests && cd build/usdt-requests

Write ``request-app.c``:

.. code-block:: c

   #include <stdio.h>
   #include <stdlib.h>
   #include <sys/sdt.h>

   static void handle_request(int id, long size)
   {
           DTRACE_PROBE2(example, request, id, size);
           printf("request %d: %ld bytes\n", id, size);
   }

   int main(int argc, char **argv)
   {
           int i, n = argc > 1 ? atoi(argv[1]) : 1;

           for (i = 1; i <= n; i++)
                   handle_request(i, 100L * i);
           return 0;
   }

``DTRACE_PROBE2(example, request, id, size)`` is the probe: provider
``example``, name ``request``, two arguments. ``request-app <n>`` handles
``n`` requests, where request ``i`` carries ``100 * i`` bytes.

Build it with a GNU build ID, which shirudo uses to tell this build of
the binary from any other:

.. code-block:: console

   operator$ cc -O2 -g -Wl,--build-id -o request-app request-app.c

The macro compiles to a single ``nop`` and a note in the
``.note.stapsdt`` section that says where the ``nop`` is and where the
arguments are at that point. Read the note:

.. code-block:: console

   operator$ readelf --notes request-app
   ...
   Displaying notes found in: .note.stapsdt
     Owner                Data size        Description
     stapsdt              0x00000038       NT_STAPSDT (SystemTap probe descriptors)
       Provider: example
       Name: request
       Location: 0x00000000000010a0, Base: 0x000000000000201b, Semaphore: 0x0000000000000000
       Arguments: -4@%ebx -8@%rbp

The probe has one site, at ``0x10a0``. ``-4@%ebx`` is a signed 4-byte
value in the register ``ebx``, the ``id``, and ``-8@%rbp`` a signed
8-byte value in ``rbp``, the ``size``. The compiler chose those
registers, so another compiler or another flag can give other ones. The
upatch does not depend on them: ``shirudo build`` reads the note.

Write the upatch
----------------

Generate a ``vmlinux.h`` from the BTF of the kernel the upatch is for,
here the test VM's:

.. code-block:: console

   operator$ ../../tools/gen-vmlinux-h/gen-vmlinux-h \
       ../../artifacts/bpf-next-kernel-debs/vmlinux.btf > vmlinux.h

Write ``count-requests.bpf.c``:

.. code-block:: c

   // SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
   /*
    * Count the requests of request-app and the bytes they carry, from its
    * example:request USDT probe.
    */

   #define __TARGET_ARCH_x86
   #include "vmlinux.h"
   #include <bpf/bpf_helpers.h>
   #include <bpf/usdt.bpf.h>

   char _license[] SEC("license") = "Dual BSD/GPL";

   struct {
           __uint(type, BPF_MAP_TYPE_ARRAY);
           __uint(max_entries, 1);
           __type(key, __u32);
           __type(value, __u64);
   } requests SEC(".maps");

   struct {
           __uint(type, BPF_MAP_TYPE_ARRAY);
           __uint(max_entries, 1);
           __type(key, __u32);
           __type(value, __u64);
   } bytes SEC(".maps");

   static __always_inline void add(void *map, __u64 value)
   {
           __u32 zero = 0;
           __u64 *sum = bpf_map_lookup_elem(map, &zero);

           if (sum)
                   __sync_fetch_and_add(sum, value);
   }

   SEC("usdt//usr/local/bin/request-app:example:request")
   int BPF_USDT(on_request, int id, long size)
   {
           add(&requests, 1);
           add(&bytes, size);
           return 0;
   }

The section name is ``usdt/<path>:<provider>:<name>``. ``<path>`` is
where the binary is on the target, here ``/usr/local/bin/request-app``,
and it is absolute, which gives the two slashes after ``usdt``.
``BPF_USDT()`` of libbpf's ``usdt.bpf.h`` declares the program with the
probe's arguments, in the probe's order. ``__TARGET_ARCH_x86`` names the
architecture of the target for that header. Write
``__TARGET_ARCH_arm64`` or ``__TARGET_ARCH_riscv`` for another one.

The program runs in every process that passes the probe, on any CPU, so
it adds to the shared counters with an atomic instruction.
:doc:`/upatches/write/attach-kinds` describes the ``usdt`` kind in full.

Build and sign it
-----------------

The test VM enrolled the certificate of the key in
``/tmp/shirudo-test-vm-private-<uid>/operator-keys/keys``, where
``<uid>`` is your user ID. Sign with that key:

.. code-block:: console

   operator$ shirudo build count-requests.bpf.c --vmlinux vmlinux.h \
       --uprobe-file /usr/local/bin/request-app=request-app \
       --keys-dir <keys-dir> -o count-requests.upatch
   uprobe target /usr/local/bin/request-app: reading <checkout>/build/usdt-requests/request-app
   build: wrote count-requests.upatch, upatch count-requests, 1 program, 5 maps, 0 decoders, 2160 loader instructions

``<keys-dir>`` is that directory and ``<checkout>`` the path of your
checkout. Before these lines clang prints two ``-Wsign-compare``
warnings, which are about libbpf's ``usdt.bpf.h`` and not about the
program. ``shirudo build`` reads the binary to find the probe.
``--uprobe-file <path>=<file>`` tells it to read the local
``request-app`` for the path the section names. Without the option it
reads ``/usr/local/bin/request-app`` on the operator host.

The upatch records the file offset of the probe's site, its argument
spec and the build ID of the binary. It has five maps: your two, the two
of ``usdt.bpf.h`` and one libbpf creates for the kernel configuration
value that header reads. The sizes and digests on this page depend on
your compiler, headers and paths.

Build the unload directive, bound to the payload digest of the upatch:

.. code-block:: console

   operator$ shirudo build --unload count-requests \
       --payload-sha256 "$(shirudo upatch info --json count-requests.upatch | jq -r .payload_sha256)" \
       --keys-dir <keys-dir> -o count-requests.unload.upatch
   build: wrote count-requests.unload.upatch, unload directive of count-requests, 1 program, 1 map, 0 decoders, 1320 loader instructions

Load it on the target
---------------------

In a second terminal, at the checkout's root, open a shell on the test VM:

.. code-block:: console

   $ make -C testing vm-ssh

The VM sees the checkout read-only at ``/mnt/shirudo-src``. Install the
application at the path the upatch names:

.. code-block:: console

   target# install -m 0755 /mnt/shirudo-src/build/usdt-requests/request-app \
       /usr/local/bin/request-app

Install this file and no rebuilt one. A load compares the build ID of
the binary at that path with the one in the upatch, and refuses another
build with ``binary_mismatch``.

Run shirudo on the target as ``shirudo-runtime``, which executes the
binary from the verified runtime image. Load the upatch and print the
report:

.. code-block:: console

   target# shirudo-runtime upatch load --report=- \
       /mnt/shirudo-src/build/usdt-requests/count-requests.upatch
   upatch load: signed loader accepted, keyring 331189829, 270 instructions
   upatch load: loader ran, 5 maps and 1 program
   upatch load: program 0 (usdt) pinned at /run/shirudo/bpffs/upatches/count-requests/link
   upatch load: map 0 (__bpf_usdt_spec) pinned at /run/shirudo/bpffs/upatches/count-requests/maps/__bpf_usdt_spec
   upatch load: map 1 (__bpf_usdt_ip_t) pinned at /run/shirudo/bpffs/upatches/count-requests/maps/__bpf_usdt_ip_t
   upatch load: map 2 (requests) pinned at /run/shirudo/bpffs/upatches/count-requests/maps/requests
   upatch load: map 3 (bytes) pinned at /run/shirudo/bpffs/upatches/count-requests/maps/bytes
   upatch load: count-requests loaded, 1 program, keyring 331189829
   upatch load: count-requests measured, register 63d8b015bd827c0772bf0eede2213c8cb07f19b484d8cb604b259c652e01f441
   {"schema":1,"result":"ok","op":"upatch_load","phase":"done","errno":null,"errno_name":null,"category":"ok","message":null,"verifier_log":null,"loader_return":0,"upatch":{"path":"/mnt/shirudo-src/build/usdt-requests/count-requests.upatch","name":"count-requests","payload_sha256":"c6e6dc1a856095d68705232a68537f86732c081f30b46c5180e74c523e5e373a"},"kernel":{"release":"7.4-shirudo-ci-20261123"},"tpm":{"nv_index":"0x01818E00","chain_after":"63d8b015bd827c0772bf0eede2213c8cb07f19b484d8cb604b259c652e01f441"}}

The log lines go to standard error and the JSON report to standard
output. The report has ``"result":"ok"``, phase ``done`` and category
``ok``. ``program 0 (usdt) pinned at ...`` means that shirudo checked the
binary, wrote the probe's argument spec into ``__bpf_usdt_spec`` with
the registers at their offsets in this kernel's ``struct pt_regs``, and
attached the program at the probe's site.
:doc:`/upatches/test/debugging` explains the report when a load fails.

Check where the kernel attached it:

.. code-block:: console

   target# shirudo-runtime upatch get count-requests --source
   Name:                  count-requests
   Location:              uprobe.multi//usr/local/bin/request-app (1 funcs)
   Program ID:            93
   Loaded at:             <time>
   Age:                   7s
   Payload sha256:        c6e6dc1a856095d68705232a68537f86732c081f30b46c5180e74c523e5e373a
   Missed runs:           none

   Programs (1):
     LOCATION                                           PROGRAM ID  MISSED
     uprobe.multi//usr/local/bin/request-app (1 funcs)  93          none

   Maps (4):
     NAME                      TYPE   MAX ENTRIES  ENTRIES
     bytes                     array  1            1
     requests                  array  1            1
     __bpf_usdt_ip_t           hash   1024         0
     __bpf_usdt_spec           array  256          256

   Source:
     <checkout>/build/usdt-requests/count-requests.bpf.c:
          30: __u32 zero = 0;
          31: __u64 *sum = bpf_map_lookup_elem(map, &zero);
          33: if (sum)
          34: __sync_fetch_and_add(sum, value);
          38: int BPF_USDT(on_request, int id, long size)
     <checkout>/vendor/libbpf/bpf/usdt.bpf.h:
         101: if (!LINUX_HAS_BPF_COOKIE) {
   ...

``<time>`` is the time of the load. The location reads ``uprobe.multi``
with one function, because the kernel attaches a usdt program through a
uprobe multi link, with one entry for each site of the probe. With
``--source``, the command also prints the source lines the kernel holds
for the program, those of ``usdt.bpf.h`` included.

Run the application and read the counts
---------------------------------------

Handle three requests:

.. code-block:: console

   target# request-app 3
   request 1: 100 bytes
   request 2: 200 bytes
   request 3: 300 bytes

Read the number of requests the upatch saw:

.. code-block:: console

   target# shirudo-runtime upatch map count-requests requests
   upatch:                count-requests
   Map:                   requests
   Type:                  array
   Max entries:           1
   Entries read:          1
   Truncated:             no
   Key type:              unsigned int (4 B)
   Value type:            unsigned long long (8 B)

   Contents (1):
     Key:                   0
     Value:                 3

Read the bytes they carried:

.. code-block:: console

   target# shirudo-runtime upatch map count-requests bytes
   upatch:                count-requests
   Map:                   bytes
   Type:                  array
   Max entries:           1
   Entries read:          1
   Truncated:             no
   Key type:              unsigned int (4 B)
   Value type:            unsigned long long (8 B)

   Contents (1):
     Key:                   0
     Value:                 600

Three requests, and 100 + 200 + 300 bytes. The program read ``size``
from the register the note names, without a change to the application.
The counters belong to the upatch, not to a process: run ``request-app
2`` and ``bytes`` reads 900.

Unload it
---------

Apply the unload directive:

.. code-block:: console

   target# shirudo-runtime upatch unload --report=- \
       /mnt/shirudo-src/build/usdt-requests/count-requests.unload.upatch
   upatch unload: signed loader accepted, keyring 331189829, 165 instructions
   upatch unload: count-requests carries the directive's payload
   upatch unload: count-requests measured, register a15878b1561a45f3bb0fe01d8063526f77d4df05e659944d2f6b34d4854f742f
   upatch unload: count-requests detached and unpinned
   {"schema":1,"result":"ok","op":"upatch_unload","phase":"done","errno":null,"errno_name":null,"category":"ok","message":null,"verifier_log":null,"loader_return":0,"upatch":{"path":"/mnt/shirudo-src/build/usdt-requests/count-requests.unload.upatch","name":"count-requests","payload_sha256":"c6e6dc1a856095d68705232a68537f86732c081f30b46c5180e74c523e5e373a"},"kernel":{"release":"7.4-shirudo-ci-20261123"},"tpm":{"nv_index":"0x01818E00","chain_after":"a15878b1561a45f3bb0fe01d8063526f77d4df05e659944d2f6b34d4854f742f"}}

The kernel verified the directive's signature, shirudo matched its
digest against the pinned upatch, measured the unload, and removed the
pins and the archive copy. ``shirudo-runtime upatch list`` no longer
shows the upatch. Remove the application and leave the VM shell:

.. code-block:: console

   target# rm /usr/local/bin/request-app

Next steps
----------

- :doc:`/upatches/write/attach-kinds` for semaphores, the sleepable
  ``usdt.s`` and what the builder refuses
- :doc:`/upatches/write/pitfalls` for the runs a usdt program does not see
- :doc:`/reference/cli/build` for ``--uprobe-file`` and ``--sysroot``
- :doc:`/upatches/learn/kernel-fix-tutorial` to package and publish a
  upatch
