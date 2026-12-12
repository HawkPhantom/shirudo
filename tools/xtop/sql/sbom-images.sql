-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo
--
-- One row per image of every tenant for the SBOM view of tools/xtop, two
-- tenants' images of one id apart: the newest scan of every image in
-- sbom_images, its findings and the nodes that run it,
-- and, as no_sbom, every image a node runs that sbom_images does not
-- have. A node that reports no image root runs an image of its id and
-- version, as node_vulns reads it; one that reports a root sbom_images
-- has not for that id and version runs a build of its own, a no_sbom row
-- with that root, so that every node is counted on a row. Times are
-- epoch milliseconds; a no_sbom row has 0 for them.

WITH
running AS
(
    SELECT
        l.tenant AS tenant,
        assumeNotNull(l.image_id) AS image_id,
        ifNull(l.image_version, '') AS image_version,
        ifNull(l.image_root, '') AS image_root,
        l.ak_name AS ak_name
    FROM shirudo.latest AS l
    WHERE l.image_id IS NOT NULL
),
findings AS
(
    SELECT
        tenant,
        sbom_sha256,
        scanned_at,
        uniq(vuln_id) AS vulns,
        uniqIf(vuln_id, severity = 'CRITICAL') AS critical,
        uniqIf(vuln_id, severity = 'HIGH') AS high
    FROM shirudo.sbom_vulns
    GROUP BY tenant, sbom_sha256, scanned_at
),
images AS
(
    SELECT tenant, image_id, image_version, image_root, state, sbom_format, sbom_sha256, built_at,
           scanned_at, db_version
    FROM shirudo.sbom_images FINAL
),
nodes AS
(
    SELECT i.tenant AS tenant, i.image_id AS image_id, i.image_version AS image_version,
           i.image_root AS image_root, uniq(r.ak_name) AS nodes
    FROM images AS i
    INNER JOIN running AS r
        ON r.tenant = i.tenant AND r.image_id = i.image_id AND r.image_version = i.image_version
    WHERE r.image_root = i.image_root OR r.image_root = ''
    GROUP BY tenant, image_id, image_version, image_root
)
SELECT *
FROM
(
SELECT
    i.tenant AS tenant,
    i.image_id AS image_id,
    i.image_version AS image_version,
    i.image_root AS image_root,
    toString(i.state) AS state,
    i.sbom_format AS sbom_format,
    i.sbom_sha256 AS sbom_sha256,
    toInt64(toUnixTimestamp(i.built_at)) * 1000 AS built_ms,
    toInt64(toUnixTimestamp(i.scanned_at)) * 1000 AS scanned_ms,
    i.db_version AS db_version,
    ifNull(i.scanned_at < now() - toIntervalSecond((SELECT any(sbom_stale_seconds) FROM shirudo.settings FINAL)), false)
        AS stale,
    f.vulns AS vulns,
    f.critical AS critical,
    f.high AS high,
    n.nodes AS nodes
FROM images AS i
LEFT JOIN findings AS f
    ON f.tenant = i.tenant AND f.sbom_sha256 = i.sbom_sha256 AND f.scanned_at = i.scanned_at
LEFT JOIN nodes AS n
    ON n.tenant = i.tenant AND n.image_id = i.image_id AND n.image_version = i.image_version
       AND n.image_root = i.image_root
UNION ALL
SELECT
    r.tenant,
    r.image_id,
    r.image_version,
    r.image_root,
    'no_sbom',
    '',
    '',
    toInt64(0),
    toInt64(0),
    '',
    false,
    toUInt64(0),
    toUInt64(0),
    toUInt64(0),
    uniq(r.ak_name)
FROM running AS r
WHERE (r.tenant, r.image_id, r.image_version, r.image_root) NOT IN
          (SELECT tenant, image_id, image_version, image_root FROM images)
      AND (r.image_root != ''
           OR (r.tenant, r.image_id, r.image_version) NOT IN (SELECT tenant, image_id, image_version FROM images))
GROUP BY r.tenant, r.image_id, r.image_version, r.image_root
)
ORDER BY tenant, image_id, image_version, image_root
