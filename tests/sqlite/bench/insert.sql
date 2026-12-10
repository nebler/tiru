-- B1: bulk insert 300k rows into an indexed table, one transaction (in memory)
CREATE TABLE t(id INTEGER PRIMARY KEY, k INTEGER, s TEXT, f REAL);
CREATE INDEX t_k ON t(k);
CREATE INDEX t_s ON t(s);
BEGIN;
WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i < 300000)
INSERT INTO t SELECT i, (i * 2654435761) % 1000003, printf('k%07d', (i * 7919) % 300007), i * 0.37 FROM n;
COMMIT;
SELECT count(*), sum(k) FROM t;
