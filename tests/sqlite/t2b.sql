-- on-file DB, part B (separate process reopens the file)
.headers on
SELECT count(*), sum(b), min(a), max(a) FROM t;
SELECT id, a, b, length(c) FROM t WHERE a LIKE 'row-0499%' ORDER BY id;
ATTACH 'fdb2.db' AS other;
SELECT count(*) FROM other.u JOIN t USING(id);
PRAGMA integrity_check;
.tables
.schema t
