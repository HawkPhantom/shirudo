..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Reference
:audience: Operators

Enrollment messages
===================

The four JSON documents a target and an enrollment service exchange
when ``shirudo attest enroll`` enrolls the target's attestation key:
the target's request, the service's challenge, the target's answer and
the service's result. :doc:`/reference/cli/attest-enroll` describes the
command.

Transport
---------

Each exchange is one HTTPS ``POST`` with the body as
``application/json``, under TLS 1.3 with a hybrid ML-KEM key exchange.
The target follows no redirect.

.. list-table::
   :header-rows: 1
   :widths: 30 30 40

   * - Request
     - Path under ``enroll.url``
     - Reply with status 200
   * - Request
     - ``/v1/enroll``
     - Challenge
   * - Answer
     - ``/v1/enroll/answer``
     - Result

.. list-table::
   :header-rows: 1
   :widths: 16 84

   * - Status
     - Meaning
   * - 200
     - The challenge, or a result whose ``status`` is ``enrolled``.
   * - 400
     - The request or the answer is not the message it should be.
   * - 403
     - A result whose ``status`` is ``refused``, with the reason
       ``policy`` or ``verify``.
   * - 409
     - A result whose ``status`` is ``refused``, with the reason
       ``rebound``.
   * - 410
     - A result whose ``status`` is ``refused``, with the reason
       ``expired``: the session token has expired or the service cannot
       open it. The target starts over with a new request.
   * - 413
     - The body is larger than its limit.
   * - 429
     - The service is over one of its limits.
   * - 503
     - The service could not reach what it depends on.

The target reads the body of a 200, 403, 409 or 410 reply and no other.

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - Message
     - Largest body
   * - Request
     - 8 KiB
   * - Challenge
     - 19 KiB
   * - Answer
     - 8 MiB of evidence and 1152 bytes around it
   * - Result
     - 4 KiB

Names and public areas are lowercase hex. A member a reader does not
know is ignored.

Request
-------

.. code-block:: json

   {"schema": "shirudo.enroll.request/1",
    "provider": "aws",
    "ak_name": "000b...",
    "tenant_token": "YWNtZS10ZW5hbnQtdG9rZW4tMDE",
    "instance": {"id": "i-0af01c0123456789a"}}

.. code-block:: json

   {"schema": "shirudo.enroll.request/1",
    "provider": "tpm",
    "ak_name": "000b...",
    "tenant_token": "YWNtZS10ZW5hbnQtdG9rZW4tMDE",
    "ek": {"type": "ecc-p384", "public": "0023...", "name": "000c..."},
    "ek_certificate": "MIIC..."}

.. list-table::
   :header-rows: 1
   :widths: 26 74

   * - Member
     - Value
   * - ``schema``
     - ``shirudo.enroll.request/1``
   * - ``provider``
     - ``aws`` or ``tpm``, from ``enroll.provider``.
   * - ``ak_name``
     - The name of the target's attestation key, 68 hex digits.
   * - ``tenant_token``
     - The token of the tenant the target enrolls into, from the file
       ``tenant.token_file`` names: 22 to 256 characters of the token68
       alphabet of RFC 9110. Absent while that setting is unset; a
       service decides whether it enrolls a key without a token.
   * - ``instance.id``
     - With ``aws`` only. The EC2 instance ID, ``i-`` and 8 to 17 hex
       digits.
   * - ``ek.type``
     - With ``tpm`` only. ``ecc-p384`` or ``rsa``, the type of key the
       endorsement certificate describes: the P-384 key, or the RSA
       one of a TPM that has a certificate for no other.
   * - ``ek.public``
     - With ``tpm`` only. The endorsement key's public area.
   * - ``ek.name``
     - With ``tpm`` only. The endorsement key's name: ``000c`` and 96
       hex digits for the P-384 key, whose name is a SHA-384, ``000b``
       and 64 for the RSA key.
   * - ``ek_certificate``
     - With ``tpm`` only. The endorsement certificate from the TPM's NV
       storage, DER in standard base64 with padding.

Nothing in a request is authenticated. The service takes every member
as a claim and proves it with the challenge.

Challenge
---------

.. code-block:: json

   {"schema": "shirudo.enroll.challenge/1",
    "nonce": "5f1c...",
    "session": "AbC_d-9...",
    "challenge": {"kind": "shirudo-credential",
                  "ek": {"type": "ecc-p384", "name": "000c..."},
                  "ak_name": "000b...",
                  "credential_blob": "0030...",
                  "secret": "0044..."}}

.. list-table::
   :header-rows: 1
   :widths: 26 74

   * - Member
     - Value
   * - ``schema``
     - ``shirudo.enroll.challenge/1``
   * - ``nonce``
     - 64 hex digits. The target collects its evidence with this nonce.
   * - ``session``
     - The session token, 1 to 1024 characters of ``A-Z``, ``a-z``,
       ``0-9``, ``-`` and ``_``. The target cannot read it and sends it
       back unchanged.
   * - ``challenge``
     - The credential challenge as ``shirudo attest challenge`` writes
       it, for the attestation key of the request under the endorsement
       key the service vouches for.

Answer
------

.. code-block:: json

   {"schema": "shirudo.enroll.answer/1",
    "session": "AbC_d-9...",
    "evidence": {"kind": "shirudo-evidence"}}

.. list-table::
   :header-rows: 1
   :widths: 26 74

   * - Member
     - Value
   * - ``schema``
     - ``shirudo.enroll.answer/1``
   * - ``session``
     - The session token of the challenge.
   * - ``evidence``
     - The evidence ``shirudo attest --nonce=<nonce> --challenge=<file>``
       writes, with the credential the TPM recovered.

Result
------

.. code-block:: json

   {"schema": "shirudo.enroll.result/1",
    "status": "enrolled",
    "ak_name": "000b...",
    "node_id": "rack3-node07"}

.. code-block:: json

   {"schema": "shirudo.enroll.result/1",
    "status": "refused",
    "ak_name": "000b...",
    "node_id": "",
    "reason": "policy"}

.. list-table::
   :header-rows: 1
   :widths: 26 74

   * - Member
     - Value
   * - ``schema``
     - ``shirudo.enroll.result/1``
   * - ``status``
     - ``enrolled`` or ``refused``.
   * - ``ak_name``
     - The attestation key the result is about, or empty in a refusal
       where the service does not know it.
   * - ``node_id``
     - The name the service enrolled the node under, 1 to 255 bytes
       without a control character. Empty in a refusal where the
       service has none.
   * - ``reason``
     - In a refusal only, one of the reasons below.

.. list-table::
   :header-rows: 1
   :widths: 18 82

   * - Reason
     - Meaning
   * - ``policy``
     - The service's policy does not allow the instance or the
       endorsement key, no tenant has the token, the instance or the
       endorsement key is not the token's tenant's, or the endorsement
       certificate does not chain to the service's issuers.
   * - ``verify``
     - The answer does not verify: its nonce or its attestation key is
       not the session's, the credential is not the one the challenge
       held, or ``attest verify`` failed one of its checks.
   * - ``rebound``
     - The attestation key is already enrolled with another endorsement
       key or node.
   * - ``expired``
     - The session token has expired or cannot be opened.
