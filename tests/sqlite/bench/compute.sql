-- B4: expression evaluation in a recursive CTE (Mandelbrot), floats and printf
WITH RECURSIVE
  xaxis(x) AS (VALUES(-2.0) UNION ALL SELECT x+0.01 FROM xaxis WHERE x<1.2),
  yaxis(y) AS (VALUES(-1.0) UNION ALL SELECT y+0.02 FROM yaxis WHERE y<1.0),
  m(iter, cx, cy, x, y) AS (
    SELECT 0, x, y, 0.0, 0.0 FROM xaxis, yaxis
    UNION ALL
    SELECT iter+1, cx, cy, x*x-y*y + cx, 2.0*x*y + cy FROM m WHERE (x*x + y*y) < 4.0 AND iter<40)
SELECT count(*), sum(iter), printf('%.6f', sum(x)) FROM m;
WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i < 200000)
SELECT sum(length(printf('%.3f|%e|%d|%s', i / 7.0, i * 1e10, i * i, upper(hex(i))))), max(substr(printf('%020.5f', sqrt(i)), 3, 12)) FROM n;
