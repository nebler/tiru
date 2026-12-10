-- B3: window functions and CTEs over 100k rows (in memory)
CREATE TABLE m(id INTEGER PRIMARY KEY, grp INTEGER, x REAL);
WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i < 100000)
INSERT INTO m SELECT i, i % 50, ((i * 7919) % 10007) * 1.5 FROM n;
SELECT sum(r), sum(s), max(l) FROM (
  SELECT rank() OVER (PARTITION BY grp ORDER BY x) AS r,
         sum(x) OVER (PARTITION BY grp ORDER BY id ROWS BETWEEN 10 PRECEDING AND CURRENT ROW) AS s,
         lag(x, 3, 0) OVER (ORDER BY id) AS l FROM m);
WITH t AS (SELECT grp, x, ntile(10) OVER (PARTITION BY grp ORDER BY x) AS q FROM m)
SELECT q, count(*), round(avg(x), 3) FROM t GROUP BY q ORDER BY q LIMIT 3;
