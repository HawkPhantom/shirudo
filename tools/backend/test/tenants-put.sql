-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo
--
-- The tenants after test/tenants-put.sh: each added once, and none from
-- a refused run.

SELECT tenant FROM shirudo.tenants FINAL ORDER BY tenant;
SELECT count() FROM shirudo.tenants;
