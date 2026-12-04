-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo
--
-- A keepalive is filed under the tenant its key enrolled into, and
-- under none when its key has not enrolled. A record refused after the
-- quote checks, here for a reset counter order_key cannot hold, carries
-- the tenant of its key too.

CREATE TEMPORARY TABLE sent (host String, ak String, reset UInt64, clock UInt64);

INSERT INTO sent VALUES
('acme', 'E1', 7, 1),
('globex', 'G1', 7, 2),
('not-enrolled', 'N1', 7, 3),
('acme-clock-range', 'E2', 16777216, 4);

INSERT INTO otel.otel_logs (Timestamp, ServiceName, Body, ResourceAttributes, ScopeName, LogAttributes, EventName)
WITH '{"schema":"shirudo.keepalive/1","boot_id":"168d20a1-5011-4e1b-9924-d8b73c85aa4e","verdict":"ok","count":1}' AS body
SELECT '2026-11-11 10:00:00', 'shirudo', body, map('host.name', host), 'shirudo.keepalive',
       map('shirudo.quote', concat('attest=', toString(reset), '/', toString(clock), '/', lower(hex(SHA256(body))), ';sig=good;ak=', ak)),
       'shirudo.keepalive'
FROM sent;

SELECT 'keepalive';
SELECT host_name, tenant, clock FROM shirudo.keepalive FINAL ORDER BY clock;

SELECT 'rejected';
SELECT host_name, reason, tenant, clock FROM shirudo.rejected ORDER BY clock;
