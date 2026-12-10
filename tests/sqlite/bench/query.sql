-- B2: joins, group by, sorting, subqueries over 100k rows (in memory)
CREATE TABLE a(id INTEGER PRIMARY KEY, g INTEGER, v REAL, s TEXT);
CREATE TABLE b(id INTEGER PRIMARY KEY, aid INTEGER, w INTEGER);
WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i < 100000)
INSERT INTO a SELECT i, i % 97, (i * 37 % 1009) / 7.0, hex(i * 31) FROM n;
WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i < 200000)
INSERT INTO b SELECT i, 1 + (i * 7) % 100000, i % 13 FROM n;
CREATE INDEX b_aid ON b(aid);
SELECT a.g, count(*), sum(b.w), round(avg(a.v), 4), max(a.s) FROM a JOIN b ON b.aid = a.id GROUP BY a.g ORDER BY 3 DESC LIMIT 5;
SELECT count(*) FROM a WHERE v > (SELECT avg(v) FROM a) AND EXISTS (SELECT 1 FROM b WHERE b.aid = a.id AND b.w = 3);
SELECT s FROM a ORDER BY s DESC, id LIMIT 3 OFFSET 50000;
SELECT g, count(DISTINCT s) FROM a GROUP BY g HAVING count(*) > 1000 ORDER BY g LIMIT 3;
