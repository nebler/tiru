-- B5: JSON build / parse / extract and string functions (in memory)
CREATE TABLE j(id INTEGER PRIMARY KEY, doc TEXT);
WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i < 200000)
INSERT INTO j SELECT i, json_object('id', i, 'name', 'user' || i, 'tags', json_array(i % 3, i % 5, 'x' || (i % 7)), 'score', i * 1.25) FROM n;
SELECT sum(json_extract(doc, '$.score')), count(*) FROM j WHERE json_extract(doc, '$.tags[2]') = 'x3';
SELECT count(*), sum(length(value)) FROM j, json_each(j.doc, '$.tags');
SELECT length(json_group_array(json_object('k', id, 'v', replace(doc, 'user', 'U')))) FROM j WHERE id % 4 = 0;
