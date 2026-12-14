..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Reference
:audience: Operators

shirudo attest enroll
=====================

Enroll this target's attestation key with the enrollment service of
``enroll.url``, once per key.

Runs on: target, as root with the runtime binary. Requires: a TPM, a
measurement register bound this boot by ``init``, and the ``enroll.*``
settings (:doc:`/reference/configuration`). Changes measured state: no.

Usage
-----

.. code-block:: none

   shirudo attest enroll [--force]

Description
-----------

``attest enroll`` has the service bind the target's attestation key to
its endorsement key and name the node, in two HTTPS exchanges
(:doc:`/reference/formats/enroll`):

#. With ``enroll.url`` unset it prints ``attest enroll: enroll.url is not
   set; nothing to enroll``, exits 0 and uses neither the network nor
   the TPM.
#. It reads the attestation key's name from the TPM, and the tenant
   token from the file ``tenant.token_file`` names, when that is set.
#. When ``/var/lib/shirudo/enrolled`` names this attestation key, this
   ``enroll.url`` and this tenant token, it exits 0 without a request
   and reads nothing else from the TPM. ``--force`` skips this step.
#. It reads what ``enroll.provider`` names the target by:

   - ``aws``: the EC2 instance ID, from the DMI board asset tag
     ``/sys/devices/virtual/dmi/id/board_asset_tag``, which holds it on
     an instance built on the Nitro system. It makes no request to the
     instance metadata service.
   - ``tpm``: the endorsement certificate from the TPM's NV storage, and
     the endorsement key of the type the certificate describes.
#. It sends the request, with the token if it read one, and receives a
   credential challenge with a nonce.
#. It collects evidence with that nonce as ``shirudo attest`` does, has
   the TPM activate the credential, and sends the evidence as its
   answer.
#. When the service answers ``enrolled`` for this attestation key, it
   writes ``/var/lib/shirudo/enrolled`` and logs ``attest enroll:
   enrolled as <node>``.

When the service no longer knows the session, because the token expired
or the service restarted, the command starts over once in the same run.

Like every target command, it holds the config operation lock for its
whole run, which a service that answers slowly can stretch to about two
minutes. A keepalive or a tree sync that starts meanwhile waits for the
lock as :doc:`/reference/systemd-units` describes.

The attestation key is a primary under the endorsement hierarchy, so
``TPM2_Clear`` does not change it and a cleared target stays enrolled.
A replaced TPM, a new instance, a new ``enroll.url`` or the token of
another tenant makes the target enroll again.

Everything the command sends is a claim the service checks with the
challenge. TLS, under the authority of ``enroll.ca_file``, keeps the
evidence private and keeps another party from answering ``enrolled``.
With a config image active, ``enroll.ca_file`` names a file under the
image root, which is signed, and an authority the image does not hold
fails the command. ``tenant.token_file`` is read the same way. The
token names the tenant the service enrolls the target into, and is
never logged. Without ``tenant.token_file`` the request carries no
token, and whether the service enrolls the target then is its own
policy.

Options
-------

.. list-table::
   :header-rows: 1
   :widths: 24 26 50

   * - Option
     - Argument
     - Description
   * - ``--force``
     - none
     - Enroll although ``/var/lib/shirudo/enrolled`` names this key and
       service. For a backend that lost its enrollments.

Failures
--------

A failure message ends with one of four words in parentheses.

.. list-table::
   :header-rows: 1
   :widths: 26 74

   * - Word
     - Meaning
   * - ``enroll_not_ready``
     - No TPM answered, the register is not bound this boot, or the
       evidence could not be collected. Nothing was sent, or the
       challenge was not answered.
   * - ``enroll_unreachable``
     - The service did not answer, or answered with a status that is no
       decision: 429, 5xx, or a session lost twice in one run.
   * - ``enroll_refused``
     - The service refused, with its reason ``policy``, ``verify`` or
       ``rebound`` in the message; the TPM refused to activate the
       credential; or the target lacks what its provider needs, an
       endorsement certificate for ``tpm`` or a DMI instance ID for
       ``aws``.
   * - ``enroll_protocol``
     - A message is not what it should be or is past its limit: the
       service did not take the request or the answer (400, 413), or its
       reply is no challenge or result, or names another attestation
       key.

A pending or unverifiable config activation refuses the command before
it runs, as it does every command but ``status`` and ``image``
(:doc:`/reference/failure-categories`).

Exit status
-----------

.. list-table::
   :header-rows: 1
   :widths: 15 85

   * - Status
     - Meaning
   * - 0
     - The target is enrolled, was enrolled before, or ``enroll.url`` is
       unset, whatever the ``tenant.*`` settings are.
   * - 1
     - ``enroll_not_ready`` or ``enroll_unreachable``; an
       ``enroll.ca_file`` or a ``tenant.token_file`` that cannot be
       read; or the target was enrolled and ``/var/lib/shirudo/enrolled``
       could not be written.
   * - 2
     - A usage error: an unknown option or an argument.
   * - 3
     - ``enroll_refused`` or ``enroll_protocol``; invalid ``enroll.*``
       settings, or invalid ``tenant.*`` settings with ``enroll.url``
       set; or a ``tenant.token_file`` that holds no token: running the
       command again gives the same answer until the service or the
       config changes.
       ``shirudo-enroll.service`` does not restart on it.

Examples
--------

Enroll again after the backend lost its rows:

.. code-block:: console

   target# shirudo attest enroll --force

Related
-------

- :doc:`attest`
- :doc:`/reference/formats/enroll`
- :doc:`/operate/run/attest`
