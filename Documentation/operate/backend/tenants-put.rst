..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: How-to
:audience: Operators

Add a tenant
============

The backend files a node's records, label sets, trees and SBOMs under a
tenant, and knows its tenants from ``shirudo.tenants``.
:src:`tools/backend/jobs/tenants-put` adds them there. ``enroll-put``,
``labels-put``, ``tree-ingest --tenant`` and ``sbom-put --tenant``
refuse a tenant the table does not hold, so a misspelled name stops the
job in place of filing rows under a tenant that no node reads. It is
POSIX shell around ``clickhouse-client``.

1. Add the tenants, before the first job that names them:

   .. code-block:: console

      $ jobs/tenants-put acme globex
      tenants-put: acme: added
      tenants-put: globex: added
      tenants-put: added tenants: 2

2. Run it again at any time. A tenant already known stays as it is:

   .. code-block:: console

      $ jobs/tenants-put acme
      tenants-put: acme: already known
      tenants-put: added tenants: 0

A tenant's name is a lowercase letter or digit and up to 62 of ``a-z``,
``0-9``, ``.``, ``_`` and ``-``. The job refuses every name it is given
when one of them is not, and adds none. Nothing removes a tenant: the
rows filed under it stay where they are.

Exit status
-----------

0 when every tenant named is known; 1 when a name is refused or the load
fails, with nothing added; 2 for wrong usage. The new tenants go in with
one insert.

Connection
----------

As :src:`tools/backend/jobs/tree-ingest`, the job runs
``clickhouse-client`` or the command ``CLICKHOUSE_CLIENT`` names. Its user
needs ``SELECT`` and ``INSERT`` on ``shirudo.tenants``. The jobs that
check a tenant need ``SELECT`` on it.
