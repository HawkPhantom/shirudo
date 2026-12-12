-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo
--
-- Check 5 holds last_seq against the head of the newest publication. A
-- node behind it is healthy and "behind" until stuck_seconds have passed
-- since the oldest publication it has not finished was loaded, then fails
-- as stuck; the threshold comes from shirudo.settings. Here generation 3
-- was loaded two hours ago and generation 4 fifty minutes ago: with an
-- hour allowed, the node at 3 is behind and those that never finished
-- generation 3 are stuck. A record naming a generation
-- newer than any in tree_pubs, or a tree with no publication there, is
-- not held against a tree the ingest job has yet to load: checks 4 to 7
-- say "publication unknown" and pass, as for a node of tenant initech,
-- which follows a tree of the same tree_id that is its tenant's own and
-- was never loaded. A record naming an older generation
-- that was never loaded is checked as usual, since operations never
-- change: tree_pubs here has generations 3 and 4 only.

-- The publication of testing/fixtures/keepalive/tree-1.1.0.json, as the
-- ingest job loads it: generation 3 with its three operations.
INSERT INTO shirudo.tree_pubs (tree_id, generation, manifest_digest, parent_manifest_digest, head_seq, published_at) VALUES
('fleet-base', 3, '1f327364233e3f2dcebcd13c0af8d84f886201531b135294bd7356a2f7ed680b', '4ee49208ad87695d862c8cc976d1c910170a3de611cfcee2ce181efd8e0a2942', 3, now64(3) - INTERVAL 2 HOUR);
INSERT INTO shirudo.tree_ops (tree_id, seq, op, id, selector, repository, manifest_digest, layer_digest, payload_sha256, operation_digest) VALUES
('fleet-base', 1, 'add', 'xfs-fix', '{"labels":{"role":["edge"]}}', 'oci://registry.example.com/shirudo/fleet-base', '98f2c22f02ed3106f44cefae608868f529a38fada82d52a263f230cbda076144', '9ecc7c28f423abab4de35c3dbcb2af66dd44df59c0dcd52f465f7bc6338772e6', '59f8ad56dfc63ce2b91d4b2edd89218694bee7287eaafe06a8624869210cf885', '13b248d4a85d91150717e3e96dc9c2d7a8a43633e3b58f8f6168d408aed26c43'),
('fleet-base', 2, 'delete', 'xfs-fix', '{"labels":{"role":["edge"]}}', 'oci://registry.example.com/shirudo/fleet-base', '4d4f3bf9f68bf0dcbd06bffe4aa9eaf83444430e60936b9b2d11ec6229130a1b', 'e80b73d1bf9f8b4d50e5037f317e68bc4c8b15532187b1a3d73b5152a1596c55', 'f6a8fbb53b29691f47d8e9059a3796ecce2a48e693ec444da690209edef000f1', '5ce215313f29f87bfb87aa0cc65c237bf21bdc7702606e9cc29be187f950074b'),
('fleet-base', 3, 'add', 'xfs-fix', '{"labels":{"role":["edge"]}}', 'oci://registry.example.com/shirudo/fleet-base', 'b25c835b353ba101d51c4473d602764c2f8746a6e60342bcf49d510a868cb62a', '653919e8cd88d08fc0d7d3bee8ac27323fadac7ec0a8b8eb6e9dc5a68c36bc97', '82db4a710ddb53f6e3e245e01001242cfb2d628e542e9ffefbb343b01c48a7bf', 'bd98b27dd5cfc9deeb0e4f49a7d4bd0f991762ec784be9ea838a59966d9dd0dc');
INSERT INTO shirudo.expected_builds (version_id, note) VALUES
('d6d918ad22ff597579e6678bef75adca84d30f9661e0b7bbdbf534eebc138c1f', 'shirudo 2026.11');

-- The bodies of testing/fixtures/keepalive/, byte for byte.
CREATE TEMPORARY TABLE fixture (name String, body String);
INSERT INTO fixture VALUES
('node-a-1.1.0', '{"schema":"shirudo.keepalive/1","boot_id":"168d20a1-5011-4e1b-9924-d8b73c85aa4e","version_id":"d6d918ad22ff597579e6678bef75adca84d30f9661e0b7bbdbf534eebc138c1f","config_root":"1d8465c5b17838303fee92b3905420d294d2c22c576a0bdef0f69f190ed22807","kernel_release":"7.4.2","image_id":"fleet-os","image_version":"2026.11.1","image_root":"a3c3f1b0e4c2d7f09e3b6b2a8b1d5e7c4f6a9d0b2c8e1f3a5b7d9c0e2f4a6b8c","verdict":"ok","cond":21845,"flags":0,"tamper":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],"tree_id":"fleet-base","generation":3,"base_seq":0,"last_seq":3,"base_root":"0000000000000000000000000000000000000000000000000000000000000000","projection_root":"154522480ff8884daa95589e80f26f20248bbf9c192dfbb3cee04e03b4f136a1","mask":"VA==","set_sha256":"74e5bd2c665109f6d8f926af5476c266ad70ab07293ff13b1a13d0b89aa5c1bf","count":1,"not_ok":0}'),
('node-a-1.0.0', '{"schema":"shirudo.keepalive/1","boot_id":"168d20a1-5011-4e1b-9924-d8b73c85aa4e","version_id":"d6d918ad22ff597579e6678bef75adca84d30f9661e0b7bbdbf534eebc138c1f","config_root":"1d8465c5b17838303fee92b3905420d294d2c22c576a0bdef0f69f190ed22807","kernel_release":"7.4.2","image_id":"fleet-os","image_version":"2026.11.1","image_root":"a3c3f1b0e4c2d7f09e3b6b2a8b1d5e7c4f6a9d0b2c8e1f3a5b7d9c0e2f4a6b8c","verdict":"ok","cond":21845,"flags":0,"tamper":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],"tree_id":"fleet-base","generation":1,"base_seq":0,"last_seq":1,"base_root":"0000000000000000000000000000000000000000000000000000000000000000","projection_root":"04f83540c1727aefcf3c53449a99594c8fd1cc15e1466dbdbf3168cc8f9dc136","mask":"QA==","set_sha256":"6c9e113d02cd14646f617d7bba4a092b91bc3802dfdaae50e2fef7a01e0580aa","count":1,"not_ok":0}');

INSERT INTO shirudo.checked (host_name, body, ok, ak_name, ak_public, reset_count, clock)
SELECT node.1, arrayFold((body, change) -> replaceOne(body, change.1, change.2), node.3, f.body),
       1, concat('000b', node.1), 'QUtB', 1, 1000
FROM
(
    SELECT arrayJoin([
        ('at-3', 'node-a-1.1.0', [('"flags":0', '"flags":0')])
    ]) AS node
) AS n
INNER JOIN fixture AS f ON f.name = node.2;
SYSTEM REFRESH VIEW shirudo.node_status_mv;
SYSTEM WAIT VIEW shirudo.node_status_mv;

SELECT 'generation 3 is the newest';
SELECT node_id, host_name, status, trust, failed_check, generation, last_seq, head_seq, loaded
FROM shirudo.node_status ORDER BY node_id;
SELECT node_id, replaceRegexpOne(line, 'last record -?[0-9]+ s ago', 'last record N s ago')
FROM shirudo.node_status ARRAY JOIN log AS line
WHERE line LIKE '5 %'
ORDER BY node_id, line;

-- Generation 4 was loaded 50 minutes ago.
INSERT INTO shirudo.tree_pubs (tree_id, generation, manifest_digest, parent_manifest_digest, head_seq, published_at) VALUES
('fleet-base', 4, '2396a1256ac4b1c6849c931ddb8018bdd984bb2383be21bb819a33b95d8d603f', '1f327364233e3f2dcebcd13c0af8d84f886201531b135294bd7356a2f7ed680b', 4, now64(3) - INTERVAL 50 MINUTE);
INSERT INTO shirudo.tree_ops (tree_id, seq, op, id, selector, repository, manifest_digest, layer_digest, payload_sha256, operation_digest) VALUES
('fleet-base', 4, 'add', 'net-guard', '{"labels":{"role":["edge"]}}', 'oci://registry.example.com/shirudo/fleet-base', 'd6ab812e3d3e14d19f6d5b0105c130432de572417c2d1c1c2e02fb6ebe311c3f', '9f102fe3a7d618f9960701e25169aff66169d27e1d7dcf220124a9bf2047436d', '328775f7f18fd7ead422abe642a2b9cb85428593130a7d6bd230e6b8aee6b7aa', '8aa179bbf5f35a9af488b8f0e4e8d7d0c407913f70d54f5d03b746c5c955fd00');

INSERT INTO shirudo.checked (host_name, body, ok, ak_name, ak_public, reset_count, clock)
SELECT node.1, arrayFold((body, change) -> replaceOne(body, change.1, change.2), node.3, f.body),
       1, concat('000b', node.1), 'QUtB', 1, 1000
FROM
(
    SELECT arrayJoin([
        ('at-4', 'node-a-1.1.0', [('"generation":3', '"generation":4'), ('"last_seq":3', '"last_seq":4'), ('154522480ff8884daa95589e80f26f20248bbf9c192dfbb3cee04e03b4f136a1', '3babcd63369daa5be22bf21c72481420e80a62e882027df3d21a8e567d622e2a'), ('"mask":"VA=="', '"mask":"VQ=="'), ('"set_sha256":"74e5bd2c665109f6d8f926af5476c266ad70ab07293ff13b1a13d0b89aa5c1bf","count":1', '"set_sha256":"109355c70bab5428d322402784108238ea1f2a0aab107d81580f74dac64fe0c2","count":2')]),
        ('at-1-of-generation-1', 'node-a-1.0.0', [('"flags":0', '"flags":0')]),
        ('at-2-of-generation-2', 'node-a-1.1.0', [('"generation":3', '"generation":2'), ('"last_seq":3', '"last_seq":2'), ('154522480ff8884daa95589e80f26f20248bbf9c192dfbb3cee04e03b4f136a1', 'a042a582b3a3d8c1b633b8ed0356e0b52f1f5aa25af85b06cc3f481562dcda93'), ('"mask":"VA=="', '"mask":"UA=="'), ('"set_sha256":"74e5bd2c665109f6d8f926af5476c266ad70ab07293ff13b1a13d0b89aa5c1bf","count":1', '"set_sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","count":0')]),
        ('generation-1-wrong-root', 'node-a-1.0.0', [('"projection_root":"04f8', '"projection_root":"04f9')]),
        ('ahead-of-ingest', 'node-a-1.1.0', [('"generation":3', '"generation":5'), ('"last_seq":3', '"last_seq":5'), ('154522480ff8884daa95589e80f26f20248bbf9c192dfbb3cee04e03b4f136a1', 'a042a582b3a3d8c1b633b8ed0356e0b52f1f5aa25af85b06cc3f481562dcda93'), ('"mask":"VA=="', '"mask":"VUA="')]),
        ('other-tree', 'node-a-1.1.0', [('"tree_id":"fleet-base"', '"tree_id":"fleet-next"')])
    ]) AS node
) AS n
INNER JOIN fixture AS f ON f.name = node.2;
INSERT INTO shirudo.checked (host_name, body, ok, ak_name, ak_public, reset_count, clock, tenant)
SELECT 'other-tenant', body, 1, '000bother-tenant', 'QUtB', 1, 1000, 'initech'
FROM fixture WHERE name = 'node-a-1.1.0';
SYSTEM REFRESH VIEW shirudo.node_status_mv;
SYSTEM WAIT VIEW shirudo.node_status_mv;

SELECT 'generation 4, an hour allowed';
SELECT node_id, host_name, status, trust, failed_check, generation, last_seq, head_seq, loaded
FROM shirudo.node_status ORDER BY node_id;
SELECT node_id, replaceRegexpOne(line, 'last record -?[0-9]+ s ago', 'last record N s ago')
FROM shirudo.node_status ARRAY JOIN log AS line
WHERE line LIKE '5 %' OR node_id IN ('ahead-of-ingest', 'generation-1-wrong-root') AND line >= '4'
ORDER BY node_id, line;

INSERT INTO shirudo.settings (stale_seconds, stuck_seconds, window, keepalive_retention_seconds)
VALUES (180, 2400, 512, 3600);
SYSTEM REFRESH VIEW shirudo.node_status_mv;
SYSTEM WAIT VIEW shirudo.node_status_mv;

SELECT 'generation 4, forty minutes allowed';
SELECT node_id, host_name, status, trust, failed_check, generation, last_seq, head_seq, loaded
FROM shirudo.node_status ORDER BY node_id;
SELECT node_id, replaceRegexpOne(line, 'last record -?[0-9]+ s ago', 'last record N s ago')
FROM shirudo.node_status ARRAY JOIN log AS line
WHERE line LIKE '5 %'
ORDER BY node_id, line;
