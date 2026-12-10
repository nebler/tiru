-- on-file DB, part A (creates, writes in transactions, rollback, attach)
.headers on
PRAGMA journal_mode;
PRAGMA page_size = 1024;
CREATE TABLE t(id INTEGER PRIMARY KEY, a TEXT, b REAL, c BLOB);
CREATE INDEX t_a ON t(a);
BEGIN;
WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i < 5000)
INSERT INTO t SELECT i, printf('row-%05d-%s', i, hex(i*i)), i / 3.0, zeroblob(i % 200) FROM n;
COMMIT;
BEGIN;
DELETE FROM t WHERE id % 2 = 0;
UPDATE t SET a = upper(a) WHERE id % 3 = 0;
ROLLBACK;
BEGIN;
DELETE FROM t WHERE id % 5 = 0;
SAVEPOINT s1;
UPDATE t SET b = -b WHERE id < 100;
ROLLBACK TO s1;
UPDATE t SET b = b * 2 WHERE id > 4900;
RELEASE s1;
COMMIT;
SELECT count(*), sum(b), sum(length(c)), min(a), max(a) FROM t;
PRAGMA page_count;
ATTACH 'fdb2.db' AS other;
CREATE TABLE other.u AS SELECT id, a FROM t WHERE id % 100 = 1;
SELECT count(*), group_concat(id) FROM other.u;
DETACH other;
PRAGMA journal_mode = WAL;
PRAGMA journal_mode = DELETE;
PRAGMA integrity_check;
VACUUM;
PRAGMA page_count;
