-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo
--
-- What the scans of test/sbom-put.sh loaded: the image it stored for no
-- tenant, for acme and for globex, three images of one key, each with the
-- findings of its SBOM under its own tenant.

SELECT tenant, image_id, image_version, image_root, sbom_format, sbom_sha256, state, built_at, db_version
FROM shirudo.sbom_images FINAL
ORDER BY tenant, image_id, image_version, image_root;
SELECT tenant, sbom_sha256, vuln_id, package FROM shirudo.sbom_vulns ORDER BY tenant, vuln_id, package;
