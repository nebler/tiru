-- Correctness script for tiru-translated sqlite3. Deterministic: no random(), no 'now'.
.headers on
.mode list
PRAGMA foreign_keys = ON;
CREATE TABLE dept(id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, budget REAL);
CREATE TABLE emp(
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL,
  dept_id INTEGER REFERENCES dept(id) ON DELETE CASCADE,
  salary REAL CHECK (salary > 0),
  hired TEXT,
  boss INTEGER REFERENCES emp(id) ON DELETE SET NULL,
  full_title TEXT GENERATED ALWAYS AS (upper(substr(name,1,1)) || lower(substr(name,2)) || '@' || dept_id) VIRTUAL,
  salary_k INTEGER GENERATED ALWAYS AS (CAST(salary/1000 AS INTEGER)) STORED
);
CREATE INDEX emp_dept ON emp(dept_id, salary DESC);
CREATE INDEX emp_lower_name ON emp(lower(name));
CREATE TABLE audit(id INTEGER PRIMARY KEY AUTOINCREMENT, what TEXT, at INTEGER);
CREATE TRIGGER emp_ins AFTER INSERT ON emp BEGIN INSERT INTO audit(what, at) VALUES ('ins ' || NEW.name, NEW.id); END;
CREATE TRIGGER emp_upd AFTER UPDATE OF salary ON emp WHEN NEW.salary > OLD.salary * 1.1 BEGIN INSERT INTO audit(what, at) VALUES ('raise ' || NEW.name || printf(' %.2f->%.2f', OLD.salary, NEW.salary), NEW.id); END;
INSERT INTO dept VALUES (1,'eng',1.5e6),(2,'sales',750000.25),(3,'ops',NULL),(4,'empty',0.1);
WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i < 300)
INSERT INTO emp(id, name, dept_id, salary, hired, boss)
SELECT i, 'name' || printf('%03d', i), 1 + (i * 7) % 3, 40000 + (i * 7919) % 90000 + (i % 7) * 0.125,
       date('2020-01-01', '+' || ((i * 13) % 1500) || ' days'), CASE WHEN i > 3 THEN 1 + (i * 31) % (i - 1) END
FROM n;
SELECT count(*), sum(salary), avg(salary), min(hired), max(hired), total(salary_k) FROM emp;
SELECT d.name, count(e.id) AS n, round(avg(e.salary), 3) AS avg_sal, max(e.salary) - min(e.salary) AS spread,
       group_concat(e.id, ',') FILTER (WHERE e.id % 50 = 0) AS some_ids
FROM dept d LEFT JOIN emp e ON e.dept_id = d.id GROUP BY d.id ORDER BY d.name;
-- window functions
SELECT id, dept_id, salary,
  rank() OVER w AS rnk, dense_rank() OVER w AS drnk, row_number() OVER w AS rn,
  round(percent_rank() OVER w, 6) AS pr, round(cume_dist() OVER w, 6) AS cd, ntile(4) OVER w AS q,
  lag(salary, 1, -1) OVER w AS prev, lead(id) OVER w AS nxt,
  sum(salary) OVER (PARTITION BY dept_id ORDER BY id ROWS BETWEEN 2 PRECEDING AND 1 FOLLOWING) AS movsum,
  first_value(id) OVER w AS fv, nth_value(id, 3) OVER w AS n3
FROM emp WINDOW w AS (PARTITION BY dept_id ORDER BY salary DESC, id) ORDER BY dept_id, rnk LIMIT 30;
SELECT dept_id, hired, count(*) OVER (ORDER BY hired RANGE BETWEEN 30 PRECEDING AND CURRENT ROW) FROM
  (SELECT dept_id, julianday(hired) AS hired FROM emp WHERE id < 40) ORDER BY hired, dept_id;
-- recursive CTE: org chart depth, and a Mandelbrot
WITH RECURSIVE chain(id, depth, path) AS (
  SELECT id, 0, name FROM emp WHERE boss IS NULL
  UNION ALL SELECT e.id, c.depth + 1, c.path || '>' || e.id FROM emp e JOIN chain c ON e.boss = c.id)
SELECT depth, count(*), max(length(path)), min(path) FROM chain GROUP BY depth ORDER BY depth;
WITH RECURSIVE
  xaxis(x) AS (VALUES(-2.0) UNION ALL SELECT x+0.05 FROM xaxis WHERE x<1.2),
  yaxis(y) AS (VALUES(-1.0) UNION ALL SELECT y+0.1 FROM yaxis WHERE y<1.0),
  m(iter, cx, cy, x, y) AS (
    SELECT 0, x, y, 0.0, 0.0 FROM xaxis, yaxis
    UNION ALL
    SELECT iter+1, cx, cy, x*x-y*y + cx, 2.0*x*y + cy FROM m WHERE (x*x + y*y) < 4.0 AND iter<28),
  m2(iter, cx, cy) AS (SELECT max(iter), cx, cy FROM m GROUP BY cx, cy),
  a(t) AS (SELECT group_concat(substr(' .+*#', 1+min(iter/7,4), 1), '') FROM m2 GROUP BY cy)
SELECT group_concat(rtrim(t),x'0a') FROM a;
-- printf / float formatting
SELECT printf('%d|%5d|%-5d|%05d|%x|%X|%o|%c|%s|%10.3s|%%', 42, -42, 42, 42, 255, 255, 8, 'xyz', 'hello', 'abcdef');
SELECT printf('%f|%.0f|%.10f|%e|%.3E|%g|%G|%.17g|%#x|%,d', 3.14159265358979, 2.5, 1.0/3, 123456.789, 0.000123456, 1e-5, 1e20, 0.1, 255, 1234567890);
SELECT 0.1 + 0.2, 1e308 * 10, -1e308 * 10, 1.0 / 0, 9223372036854775807 + 1, -9223372036854775808 - 1, 5 / 2, 5.0 / 2, 7 % 3, -7 % 3, 1 << 62, ~0;
SELECT CAST('12.5abc' AS REAL), CAST('0x1F' AS INTEGER), 0x1F, CAST(1e19 AS INTEGER), CAST(-1e19 AS INTEGER), CAST(3.999 AS INTEGER), round(2.5), round(-2.5), round(1234.5678, -2), round(0.0000001234, 12);
SELECT abs(-3), sign(-0.5), sqrt(2), exp(1), ln(10), log10(1000), log(2, 1024), pow(2, 0.5), floor(-1.5), ceil(-1.5), trunc(-1.7), pi(), sin(1), cos(1), tan(1), atan2(1, 2), degrees(1), mod(10.5, 3);
SELECT format('%q|%Q|%w', 'it''s', 'it''s', 'a"b'), quote(x'00ff'), hex('héllo'), unhex('48656c6c6f'), length('héllo'), octet_length('héllo'), unicode('é'), char(72, 233, 0x1F600);
SELECT upper('abc'), lower('ÀBC'), trim('  x  '), ltrim('xxyxz', 'x'), replace('aaaa', 'aa', 'b'), instr('hello', 'll'), substr('hello', -3, 2), 'abc' LIKE 'A%', 'abc' GLOB 'a*', 'a_c' LIKE 'a\_c' ESCAPE '\', concat_ws('-', 1, NULL, 2.5, 'x');
-- dates
SELECT date('2024-02-29', '+1 year'), datetime(1700000000, 'unixepoch'), strftime('%Y-%m-%d %H:%M:%f %j %w %s', '2023-12-31 23:59:59.123'), julianday('2000-01-01'), time('12:34:56', '+90 minutes'), date('2024-01-31', 'start of month', '+1 month', '-1 day'), unixepoch('2038-01-19 03:14:08'), timediff('2024-03-01', '2023-02-28');
-- json
SELECT json_object('a', 1, 'b', json_array(1, 2.5, 'x', NULL), 'c', json('{"d":true}'));
SELECT json_extract('{"a":[1,{"b":"c"}]}', '$.a[1].b'), '{"x":[10,20]}' ->> '$.x[1]', json_group_array(id) FROM emp WHERE id < 6;
SELECT key, value, type FROM json_each('{"a":1,"b":[2,3],"c":{"d":4.5e10}}');
SELECT json_set('{"a":1}', '$.b', 2.0e-3), json_remove('[1,2,3]', '$[1]'), json_patch('{"a":1,"b":2}', '{"b":null,"c":3}'), json_valid('{bad'), json_pretty('{"a":[1,2]}');
-- upsert, delete cascade, update with raise trigger
CREATE TABLE kv(k TEXT PRIMARY KEY, v INTEGER, n INTEGER DEFAULT 0) WITHOUT ROWID;
INSERT INTO kv VALUES ('a', 1, 0), ('b', 2, 0);
INSERT INTO kv(k, v) VALUES ('a', 10), ('c', 3) ON CONFLICT(k) DO UPDATE SET v = v + excluded.v, n = n + 1;
SELECT * FROM kv ORDER BY k;
UPDATE emp SET salary = salary * 1.2 WHERE id % 37 = 0;
UPDATE emp SET salary = salary * 1.05 WHERE id % 41 = 0;
SELECT id, what, at FROM audit WHERE what LIKE 'raise%' ORDER BY id;
DELETE FROM dept WHERE id = 3;
SELECT count(*), (SELECT count(*) FROM audit) FROM emp;
-- views, subqueries, compound selects, EXISTS, IN, CASE, COALESCE, NULLs
CREATE VIEW top AS SELECT dept_id, name, salary FROM emp e WHERE salary >= (SELECT max(salary) FROM emp WHERE dept_id = e.dept_id);
SELECT * FROM top ORDER BY dept_id;
SELECT id FROM emp WHERE id < 20 INTERSECT SELECT id FROM emp WHERE id % 2 = 0 EXCEPT SELECT 4 UNION SELECT 1000 ORDER BY 1 DESC;
SELECT count(*) FROM emp e WHERE EXISTS (SELECT 1 FROM emp b WHERE b.boss = e.id) AND e.dept_id IN (1, 2);
SELECT CASE WHEN NULL THEN 'a' WHEN 1 THEN 'b' END, coalesce(NULL, NULL, 3), nullif(1, 1), ifnull(NULL, 'z'), iif(2 > 1, 'yes', 'no'), NULL = NULL, NULL IS NULL, typeof(1), typeof(1.0), typeof('1'), typeof(x'01'), typeof(NULL);
SELECT name FROM emp WHERE lower(name) BETWEEN 'name100' AND 'name105' ORDER BY name COLLATE NOCASE DESC;
SELECT dept_id, salary_k, count(*) FROM emp GROUP BY 1, 2 HAVING count(*) > 2 ORDER BY 3 DESC, 1, 2 LIMIT 8 OFFSET 2;
SELECT full_title FROM emp WHERE id IN (1, 150, 299);
-- blobs, zeroblob, randomblob length only
SELECT length(zeroblob(1000)), hex(substr(x'0102030405', 2, 3)), length(randomblob(17)), x'41' || 'B';
-- query plan (stable output)
EXPLAIN QUERY PLAN SELECT * FROM emp WHERE dept_id = 2 AND salary > 50000 ORDER BY salary DESC;
-- other output modes
.mode box
SELECT id, name, round(salary, 2) AS salary, hired FROM emp WHERE id IN (7, 77, 177) ORDER BY id;
.mode json
SELECT id, name, salary / 3.0 AS third FROM emp WHERE id IN (8, 88);
.mode csv
SELECT name, 'a,b', 'q"q', 1.5e-7 FROM emp WHERE id = 9;
.mode list
-- pragmas and integrity
PRAGMA integrity_check;
PRAGMA foreign_key_check;
SELECT name, type FROM sqlite_schema ORDER BY name;
-- bigger sort + aggregate
WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i < 20000)
SELECT count(DISTINCT i % 997), sum(i * i % 1009), max(printf('%08.3f', i / 7.0)), min(hex(i * 2654435761 % 4294967296)) FROM n;
VACUUM;
SELECT 'done', changes(), total_changes();
