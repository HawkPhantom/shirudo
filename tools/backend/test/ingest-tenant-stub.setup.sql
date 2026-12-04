-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo
--
-- Keys E1 and E2 enrolled into acme, G1 into globex, N1 enrolled
-- nowhere.

INSERT INTO shirudo.enrollments (ak_name, ek_name, node_id, source, tenant)
SELECT concat('000b', lower(hex(SHA256(ak)))), '', ak, 'setup', tenant
FROM (SELECT arrayJoin([('E1', 'acme'), ('E2', 'acme'), ('G1', 'globex')]) AS pair,
             pair.1 AS ak, pair.2 AS tenant);
