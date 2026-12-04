-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo
--
-- The view that takes a keepalive from otel.otel_logs into
-- shirudo.checked (10-ingest.sql). It reads shirudo.enrollments, so it
-- comes after 20-reference.sql.

-- tpm_quote_check answers with one JSON line per record, which the
-- query takes apart. The innermost subquery keeps it at one call per
-- record.
--
-- A record's tenant is the tenant its key enrolled into, and none for a
-- key that has not enrolled.
CREATE MATERIALIZED VIEW IF NOT EXISTS shirudo.checked_mv TO shirudo.checked AS
SELECT
    c.time AS time,
    c.host_name AS host_name,
    c.quote AS quote,
    c.body AS body,
    c.ok AS ok,
    c.reason AS reason,
    c.ak_name AS ak_name,
    c.ak_public AS ak_public,
    c.reset_count AS reset_count,
    c.clock AS clock,
    e.tenant AS tenant
FROM
(
    SELECT
        time,
        host_name,
        quote,
        body,
        JSONExtractUInt(answer, 'ok') = 1 AS ok,
        JSONExtractString(answer, 'reason') AS reason,
        JSONExtractString(answer, 'ak_name') AS ak_name,
        JSONExtractString(answer, 'ak_public') AS ak_public,
        JSONExtractUInt(answer, 'reset_count') AS reset_count,
        JSONExtractUInt(answer, 'clock') AS clock
    FROM
    (
        SELECT
            Timestamp AS time,
            ResourceAttributes['host.name'] AS host_name,
            LogAttributes['shirudo.quote'] AS quote,
            Body AS body,
            extractGroups(quote, '^attest=([A-Za-z0-9+/=]+);sig=([A-Za-z0-9+/=]+);ak=([A-Za-z0-9+/=]+)$') AS field,
            tpm_quote_check(field[1], field[2], field[3], lower(hex(SHA256(body)))) AS answer
        FROM otel.otel_logs
        WHERE EventName = 'shirudo.keepalive'
    )
) AS c
LEFT JOIN
(
    SELECT ak_name, tenant FROM shirudo.enrollments FINAL
) AS e ON e.ak_name = c.ak_name;
