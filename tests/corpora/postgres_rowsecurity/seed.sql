INSERT INTO regress_rls_schema.uaccount VALUES ('regress_rls_alice', 99), ('regress_rls_bob', 1), ('regress_rls_carol', 2), ('regress_rls_dave', 3);

INSERT INTO regress_rls_schema.category VALUES (11, 'novel'), (22, 'science fiction'), (33, 'technology'), (44, 'manga');

INSERT INTO regress_rls_schema.document VALUES (1, 11, 1, 'regress_rls_bob', 'my first novel'), (2, 11, 2, 'regress_rls_bob', 'my second novel'), (3, 22, 2, 'regress_rls_bob', 'my science fiction'), (4, 44, 1, 'regress_rls_bob', 'my first manga'), (5, 44, 2, 'regress_rls_bob', 'my second manga'), (6, 22, 1, 'regress_rls_carol', 'great science fiction'), (7, 33, 2, 'regress_rls_carol', 'great technology book'), (8, 44, 1, 'regress_rls_carol', 'great manga'), (9, 22, 1, 'regress_rls_dave', 'awesome science fiction'), (10, 33, 2, 'regress_rls_dave', 'awesome technology book');

INSERT INTO regress_rls_schema.document VALUES (11, 33, 1, 'regress_rls_carol', 'hoge');

INSERT INTO regress_rls_schema.part_document VALUES (1, 11, 1, 'regress_rls_bob', 'my first novel'), (2, 11, 2, 'regress_rls_bob', 'my second novel'), (3, 99, 2, 'regress_rls_bob', 'my science textbook'), (4, 55, 1, 'regress_rls_bob', 'my first satire'), (5, 99, 2, 'regress_rls_bob', 'my history book'), (6, 11, 1, 'regress_rls_carol', 'great science fiction'), (7, 99, 2, 'regress_rls_carol', 'great technology book'), (8, 55, 2, 'regress_rls_carol', 'great satire'), (9, 11, 1, 'regress_rls_dave', 'awesome science fiction'), (10, 99, 2, 'regress_rls_dave', 'awesome technology book');

INSERT INTO regress_rls_schema.part_document_satire VALUES (100, 55, 1, 'regress_rls_dave', 'testing RLS with partitions');

INSERT INTO regress_rls_schema.s1 SELECT x, public.fipshash(CAST(x AS text)) FROM generate_series(-10, 10) AS x;

INSERT INTO regress_rls_schema.s2 SELECT x, public.fipshash(CAST(x AS text)) FROM generate_series(-6, 6) AS x;

INSERT INTO regress_rls_schema.b1 SELECT x, public.fipshash(CAST(x AS text)) FROM generate_series(-10, 10) AS x;

INSERT INTO regress_rls_schema.bv1 VALUES (12, 'xxx');

INSERT INTO regress_rls_schema.document VALUES (33, 22, 1, 'regress_rls_bob', 'okay science fiction');

INSERT INTO regress_rls_schema.document VALUES (2, (SELECT cid FROM regress_rls_schema.category WHERE cname = 'novel'), 1, 'regress_rls_bob', 'my first novel') ON CONFLICT (did) DO UPDATE SET dtitle = excluded.dtitle RETURNING *;

INSERT INTO regress_rls_schema.document VALUES (78, (SELECT cid FROM regress_rls_schema.category WHERE cname = 'novel'), 1, 'regress_rls_bob', 'some technology novel') ON CONFLICT (did) DO UPDATE SET dtitle = excluded.dtitle, cid = 33 RETURNING *;

INSERT INTO regress_rls_schema.document VALUES (78, (SELECT cid FROM regress_rls_schema.category WHERE cname = 'novel'), 1, 'regress_rls_bob', 'some technology novel') ON CONFLICT (did) DO UPDATE SET dtitle = excluded.dtitle, cid = 33 RETURNING *;

INSERT INTO regress_rls_schema.document VALUES (79, (SELECT cid FROM regress_rls_schema.category WHERE cname = 'technology'), 1, 'regress_rls_bob', 'technology book, can only insert') ON CONFLICT (did) DO UPDATE SET dtitle = excluded.dtitle RETURNING *;

INSERT INTO regress_rls_schema.z1 VALUES (1, 'aba'), (2, 'bbb'), (3, 'ccc'), (4, 'dad');

INSERT INTO regress_rls_schema.z1_blacklist VALUES (3), (4);

INSERT INTO regress_rls_schema.x1 VALUES (1, 'abc', 'regress_rls_bob'), (2, 'bcd', 'regress_rls_bob'), (3, 'cde', 'regress_rls_carol'), (4, 'def', 'regress_rls_carol'), (5, 'efg', 'regress_rls_bob'), (6, 'fgh', 'regress_rls_bob'), (7, 'fgh', 'regress_rls_carol'), (8, 'fgh', 'regress_rls_carol');

INSERT INTO regress_rls_schema.y2 SELECT x, public.fipshash(CAST(x AS text)) FROM generate_series(0, 20) AS x;

INSERT INTO regress_rls_schema.test_qual_pushdown VALUES ('abc'), ('def');

INSERT INTO regress_rls_schema.t1 SELECT x, public.fipshash(CAST(x AS text)) FROM generate_series(0, 20) AS x;

INSERT INTO regress_rls_schema.t2 SELECT * FROM regress_rls_schema.t1;

INSERT INTO regress_rls_schema.blog VALUES (1, 'alice', 'blog #1'), (2, 'bob', 'blog #1'), (3, 'alice', 'blog #2'), (4, 'alice', 'blog #3'), (5, 'john', 'blog #1');

INSERT INTO regress_rls_schema.comment VALUES (1, 'cool blog'), (1, 'fun blog'), (3, 'crazy blog'), (5, 'what?'), (4, 'insane!'), (2, 'who did it?');

INSERT INTO regress_rls_schema.copy_t SELECT x, public.fipshash(CAST(x AS text)) FROM generate_series(0, 10) AS x;

INSERT INTO regress_rls_schema.copy_rel_to VALUES (1, public.fipshash('1'));

INSERT INTO regress_rls_schema.copy_rel_to_child VALUES (1, 'one'), (2, 'two');

INSERT INTO regress_rls_schema.current_check VALUES (1, 'abc', 'regress_rls_bob'), (2, 'bcd', 'regress_rls_bob'), (3, 'cde', 'regress_rls_bob'), (4, 'def', 'regress_rls_bob');

INSERT INTO regress_rls_schema.current_check_2 VALUES (1, 'Apple');

INSERT INTO regress_rls_schema.r1 VALUES (1), (2), (4);

INSERT INTO regress_rls_schema.r1 VALUES (3);

INSERT INTO regress_rls_schema.ref_tbl VALUES (1);

INSERT INTO regress_rls_schema.rls_ptbl SELECT x / 10 FROM generate_series(1, 100) AS x;

INSERT INTO regress_rls_schema.rls_t VALUES ('a'), ('b'), ('c'), ('d');

INSERT INTO regress_rls_schema.test_t VALUES ('a'), ('b');
