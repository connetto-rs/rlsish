-- Add `public.fipshash(text)` from the regression `test_setup.sql` prerequisite.
-- Omit inspection queries, transaction controls, cleanup drops, and statements that fail in the source sequence.
-- Keep the final successful table and view definitions when names are reused.
-- Keep the final successful policy creation for each surviving table and policy name.
-- Omit alterations and inserts belonging to discarded table definitions.
-- Omit dependent definitions and grants that cannot load after those discarded definitions are removed.
-- Omit the repeated creation of `regress_rls_schema`.
-- Use `CREATE ROLE` with `NOLOGIN` for all source users and roles.
-- Move successful inserts into `seed.sql` and qualify their table references.
-- Replace seed `current_user` expressions with the source session role literals.
-- Omit seed inserts into discarded `r2` and `rls_child_tbl`.

CREATE FUNCTION public.fipshash(text)
RETURNS text STRICT IMMUTABLE PARALLEL SAFE LEAKPROOF
RETURN substr(encode(sha256($1::bytea), 'hex'), 1, 32);

CREATE ROLE regress_rls_alice NOLOGIN;

CREATE ROLE regress_rls_bob NOLOGIN;

CREATE ROLE regress_rls_carol NOLOGIN;

CREATE ROLE regress_rls_dave NOLOGIN;

CREATE ROLE regress_rls_exempt_user BYPASSRLS NOLOGIN;

CREATE ROLE regress_rls_group1 NOLOGIN;

CREATE ROLE regress_rls_group2 NOLOGIN;

GRANT regress_rls_group1 TO regress_rls_bob;

GRANT regress_rls_group2 TO regress_rls_carol;

CREATE SCHEMA regress_rls_schema;

GRANT ALL ON SCHEMA regress_rls_schema to public;

SET search_path = regress_rls_schema;

CREATE OR REPLACE FUNCTION f_leak(text) RETURNS bool
    COST 0.0000001 LANGUAGE plpgsql
    AS 'BEGIN RAISE NOTICE ''f_leak => %'', $1; RETURN true; END';

GRANT EXECUTE ON FUNCTION f_leak(text) TO public;

SET SESSION AUTHORIZATION regress_rls_alice;

CREATE TABLE uaccount (
    pguser      name primary key,
    seclv       int
);

GRANT SELECT ON uaccount TO public;

CREATE TABLE category (
    cid        int primary key,
    cname      text
);

GRANT ALL ON category TO public;

CREATE TABLE document (
    did         int primary key,
    cid         int references category(cid),
    dlevel      int not null,
    dauthor     name,
    dtitle      text
);

GRANT ALL ON document TO public;

ALTER TABLE document ENABLE ROW LEVEL SECURITY;

CREATE POLICY p2r ON document AS RESTRICTIVE TO regress_rls_dave
    USING (cid <> 44 AND cid < 50);

CREATE POLICY p1r ON document AS RESTRICTIVE TO regress_rls_dave
    USING (cid <> 44);

SET SESSION AUTHORIZATION regress_rls_bob;

SET row_security TO ON;

SET SESSION AUTHORIZATION regress_rls_carol;

SET SESSION AUTHORIZATION regress_rls_dave;

SET SESSION AUTHORIZATION regress_rls_alice;

SET SESSION AUTHORIZATION regress_rls_bob;

SET SESSION AUTHORIZATION regress_rls_carol;

SET SESSION AUTHORIZATION regress_rls_alice;

CREATE POLICY p2 ON category
    USING (CASE WHEN current_user = 'regress_rls_bob' THEN cid IN (11, 33)
           WHEN current_user = 'regress_rls_carol' THEN cid IN (22, 44)
           ELSE false END);

ALTER TABLE category ENABLE ROW LEVEL SECURITY;

SET SESSION AUTHORIZATION regress_rls_bob;

SET SESSION AUTHORIZATION regress_rls_carol;

SET SESSION AUTHORIZATION regress_rls_bob;

RESET SESSION AUTHORIZATION;

SET row_security TO ON;

RESET SESSION AUTHORIZATION;

SET row_security TO OFF;

SET SESSION AUTHORIZATION regress_rls_exempt_user;

SET row_security TO OFF;

SET SESSION AUTHORIZATION regress_rls_alice;

SET row_security TO ON;

SET SESSION AUTHORIZATION regress_rls_alice;

SET row_security TO OFF;

SET SESSION AUTHORIZATION regress_rls_alice;

SET row_security TO ON;

SET SESSION AUTHORIZATION regress_rls_bob;

RESET SESSION AUTHORIZATION;

SET row_security TO OFF;

SET SESSION AUTHORIZATION regress_rls_exempt_user;

SET row_security TO OFF;

SET SESSION AUTHORIZATION regress_rls_alice;

CREATE TABLE part_document (
    did         int,
    cid         int,
    dlevel      int not null,
    dauthor     name,
    dtitle      text
) PARTITION BY RANGE (cid);

GRANT ALL ON part_document TO public;

CREATE TABLE part_document_fiction PARTITION OF part_document FOR VALUES FROM (11) to (12);

CREATE TABLE part_document_satire PARTITION OF part_document FOR VALUES FROM (55) to (56);

CREATE TABLE part_document_nonfiction PARTITION OF part_document FOR VALUES FROM (99) to (100);

GRANT ALL ON part_document_fiction TO public;

GRANT ALL ON part_document_satire TO public;

GRANT ALL ON part_document_nonfiction TO public;

ALTER TABLE part_document ENABLE ROW LEVEL SECURITY;

CREATE POLICY pp1 ON part_document AS PERMISSIVE
    USING (dlevel <= (SELECT seclv FROM uaccount WHERE pguser = current_user));

CREATE POLICY pp1r ON part_document AS RESTRICTIVE TO regress_rls_dave
    USING (cid < 55);

SET SESSION AUTHORIZATION regress_rls_bob;

SET row_security TO ON;

SET SESSION AUTHORIZATION regress_rls_carol;

SET SESSION AUTHORIZATION regress_rls_dave;

SET SESSION AUTHORIZATION regress_rls_alice;

ALTER TABLE part_document_satire ENABLE ROW LEVEL SECURITY;

CREATE POLICY pp3 ON part_document_satire AS RESTRICTIVE
    USING (cid < 55);

SET SESSION AUTHORIZATION regress_rls_dave;

SET SESSION AUTHORIZATION regress_rls_carol;

SET SESSION AUTHORIZATION regress_rls_alice;

ALTER POLICY pp1 ON part_document USING (dauthor = current_user);

SET SESSION AUTHORIZATION regress_rls_bob;

SET SESSION AUTHORIZATION regress_rls_carol;

RESET SESSION AUTHORIZATION;

SET row_security TO ON;

SET SESSION AUTHORIZATION regress_rls_exempt_user;

SET row_security TO OFF;

SET SESSION AUTHORIZATION regress_rls_alice;

SET row_security TO ON;

SET SESSION AUTHORIZATION regress_rls_dave;

SET row_security TO OFF;

SET SESSION AUTHORIZATION regress_rls_alice;

SET row_security TO ON;

CREATE POLICY pp3 ON part_document AS RESTRICTIVE
    USING ((SELECT dlevel <= seclv FROM uaccount WHERE pguser = current_user));

SET SESSION AUTHORIZATION regress_rls_carol;

SET SESSION AUTHORIZATION regress_rls_alice;

SET row_security TO ON;

CREATE TABLE dependee (x integer, y integer);

CREATE TABLE dependent (x integer, y integer);

CREATE POLICY d1 ON dependent FOR ALL
    TO PUBLIC
    USING (x = (SELECT d.x FROM dependee d WHERE d.y = y));

SET SESSION AUTHORIZATION regress_rls_alice;

CREATE TABLE rec1 (x integer, y integer);

ALTER TABLE rec1 ENABLE ROW LEVEL SECURITY;

SET SESSION AUTHORIZATION regress_rls_bob;

SET SESSION AUTHORIZATION regress_rls_alice;

CREATE TABLE rec2 (a integer, b integer);

ALTER TABLE rec2 ENABLE ROW LEVEL SECURITY;

SET SESSION AUTHORIZATION regress_rls_bob;

SET SESSION AUTHORIZATION regress_rls_bob;

SET SESSION AUTHORIZATION regress_rls_alice;

SET SESSION AUTHORIZATION regress_rls_bob;

SET SESSION AUTHORIZATION regress_rls_bob;

CREATE VIEW rec1v WITH (security_barrier) AS SELECT * FROM rec1;

CREATE VIEW rec2v WITH (security_barrier) AS SELECT * FROM rec2;

SET SESSION AUTHORIZATION regress_rls_alice;

CREATE POLICY r1 ON rec1 USING (x = (SELECT a FROM rec2v WHERE b = y));

CREATE POLICY r2 ON rec2 USING (a = (SELECT x FROM rec1v WHERE y = b));

SET SESSION AUTHORIZATION regress_rls_bob;

SET SESSION AUTHORIZATION regress_rls_alice;

CREATE TABLE s1 (a int, b text);

CREATE TABLE s2 (x int, y text);

GRANT SELECT ON s1, s2 TO regress_rls_bob;

CREATE POLICY p1 ON s1 USING (a in (select x from s2 where y like '%2f%'));

CREATE POLICY p2 ON s2 USING (x in (select a from s1 where b like '%22%'));

CREATE POLICY p3 ON s1 FOR INSERT WITH CHECK (a = (SELECT a FROM s1));

ALTER TABLE s1 ENABLE ROW LEVEL SECURITY;

ALTER TABLE s2 ENABLE ROW LEVEL SECURITY;

SET SESSION AUTHORIZATION regress_rls_bob;

CREATE VIEW v2 AS SELECT * FROM s2 WHERE y like '%af%';

SET SESSION AUTHORIZATION regress_rls_alice;

ALTER POLICY p2 ON s2 USING (x % 2 = 0);

SET SESSION AUTHORIZATION regress_rls_bob;

SET SESSION AUTHORIZATION regress_rls_alice;

ALTER POLICY p1 ON s1 USING (a in (select x from v2)); -- using VIEW in RLS policy

SET SESSION AUTHORIZATION regress_rls_bob;

SET SESSION AUTHORIZATION regress_rls_alice;

ALTER POLICY p2 ON s2 USING (x in (select a from s1 where b like '%d2%'));

SET SESSION AUTHORIZATION regress_rls_bob;

RESET SESSION AUTHORIZATION;

SET row_security TO OFF;

SET SESSION AUTHORIZATION regress_rls_bob;

SET row_security TO ON;

SET SESSION AUTHORIZATION regress_rls_bob;

RESET SESSION AUTHORIZATION;

SET row_security TO OFF;

SET SESSION AUTHORIZATION regress_rls_bob;

SET row_security TO ON;

SET SESSION AUTHORIZATION regress_rls_alice;

CREATE TABLE b1 (a int, b text);

CREATE POLICY p1 ON b1 USING (a % 2 = 0);

ALTER TABLE b1 ENABLE ROW LEVEL SECURITY;

GRANT ALL ON b1 TO regress_rls_bob;

SET SESSION AUTHORIZATION regress_rls_bob;

CREATE VIEW bv1 WITH (security_barrier) AS SELECT * FROM b1 WHERE a > 0 WITH CHECK OPTION;

GRANT ALL ON bv1 TO regress_rls_carol;

SET SESSION AUTHORIZATION regress_rls_carol;

SET SESSION AUTHORIZATION regress_rls_alice;

SET SESSION AUTHORIZATION regress_rls_alice;

SET SESSION AUTHORIZATION regress_rls_bob;

SET SESSION AUTHORIZATION regress_rls_alice;

CREATE POLICY p3_with_default ON document FOR UPDATE
  USING (cid = (SELECT cid from category WHERE cname = 'novel'));

SET SESSION AUTHORIZATION regress_rls_bob;

SET SESSION AUTHORIZATION regress_rls_alice;

CREATE POLICY p3_with_all ON document FOR ALL
  USING (cid = (SELECT cid from category WHERE cname = 'novel'))
  WITH CHECK (dauthor = current_user);

SET SESSION AUTHORIZATION regress_rls_bob;

RESET SESSION AUTHORIZATION;

ALTER TABLE document ADD COLUMN dnotes text DEFAULT '';

CREATE POLICY p2 ON document FOR INSERT WITH CHECK (dauthor = current_user);

CREATE POLICY p3 ON document FOR UPDATE
  USING (cid = (SELECT cid from category WHERE cname = 'novel'))
  WITH CHECK (dlevel > 0);

CREATE POLICY p4 ON document FOR DELETE
  USING (cid = (SELECT cid from category WHERE cname = 'manga'));

SET SESSION AUTHORIZATION regress_rls_bob;

RESET SESSION AUTHORIZATION;

SET SESSION AUTHORIZATION regress_rls_carol;

RESET SESSION AUTHORIZATION;

SET SESSION AUTHORIZATION regress_rls_bob;

RESET SESSION AUTHORIZATION;

CREATE POLICY p1 ON document FOR SELECT
  USING (cid = (SELECT cid from category WHERE cname = 'novel'));

SET SESSION AUTHORIZATION regress_rls_bob;

RESET SESSION AUTHORIZATION;

SET SESSION AUTHORIZATION regress_rls_alice;

CREATE TABLE z1 (a int, b text);

CREATE TABLE z2 (a int, b text);

GRANT SELECT ON z1,z2 TO regress_rls_group1, regress_rls_group2,
    regress_rls_bob, regress_rls_carol;

CREATE POLICY p1 ON z1 TO regress_rls_group1 USING (a % 2 = 0);

CREATE POLICY p2 ON z1 TO regress_rls_group2 USING (a % 2 = 1);

ALTER TABLE z1 ENABLE ROW LEVEL SECURITY;

SET SESSION AUTHORIZATION regress_rls_bob;

SET ROLE regress_rls_group1;

SET SESSION AUTHORIZATION regress_rls_carol;

SET ROLE regress_rls_group2;

SET SESSION AUTHORIZATION regress_rls_alice;

SET SESSION AUTHORIZATION regress_rls_bob;

SET SESSION AUTHORIZATION regress_rls_alice;

SET SESSION AUTHORIZATION regress_rls_bob;

SET SESSION AUTHORIZATION regress_rls_alice;

SET SESSION AUTHORIZATION regress_rls_bob;

SET SESSION AUTHORIZATION regress_rls_carol;

SET SESSION AUTHORIZATION regress_rls_bob;

SET SESSION AUTHORIZATION regress_rls_carol;

SET SESSION AUTHORIZATION regress_rls_alice;

CREATE TABLE z1_blacklist (a int);

SET SESSION AUTHORIZATION regress_rls_bob;

SET SESSION AUTHORIZATION regress_rls_carol;

SET SESSION AUTHORIZATION regress_rls_alice;

GRANT SELECT ON z1_blacklist TO regress_rls_bob;

SET SESSION AUTHORIZATION regress_rls_bob;

SET SESSION AUTHORIZATION regress_rls_carol;

SET SESSION AUTHORIZATION regress_rls_alice;

REVOKE SELECT ON z1_blacklist FROM regress_rls_bob;

SET SESSION AUTHORIZATION regress_rls_bob;

SET SESSION AUTHORIZATION regress_rls_alice;

SET SESSION AUTHORIZATION regress_rls_bob;

SET SESSION AUTHORIZATION regress_rls_carol;

SET SESSION AUTHORIZATION regress_rls_alice;

SET SESSION AUTHORIZATION regress_rls_bob;

SET SESSION AUTHORIZATION regress_rls_alice;

SET SESSION AUTHORIZATION regress_rls_bob;

SET SESSION AUTHORIZATION regress_rls_carol;

SET SESSION AUTHORIZATION regress_rls_alice;

CREATE POLICY p3 ON z1 AS RESTRICTIVE USING (a NOT IN (SELECT a FROM z1_blacklist));

SET SESSION AUTHORIZATION regress_rls_bob;

SET SESSION AUTHORIZATION regress_rls_carol;

SET SESSION AUTHORIZATION regress_rls_alice;

GRANT SELECT ON z1_blacklist TO regress_rls_bob;

SET SESSION AUTHORIZATION regress_rls_bob;

SET SESSION AUTHORIZATION regress_rls_carol;

SET SESSION AUTHORIZATION regress_rls_alice;

GRANT SELECT ON z1_blacklist TO regress_rls_carol;

SET SESSION AUTHORIZATION regress_rls_carol;

SET SESSION AUTHORIZATION regress_rls_bob;

SET SESSION AUTHORIZATION regress_rls_alice;

CREATE TABLE x1 (a int, b text, c text);

GRANT ALL ON x1 TO PUBLIC;

CREATE POLICY p0 ON x1 FOR ALL USING (c = current_user);

CREATE POLICY p1 ON x1 FOR SELECT USING (a % 2 = 0);

CREATE POLICY p2 ON x1 FOR INSERT WITH CHECK (a % 2 = 1);

CREATE POLICY p3 ON x1 FOR UPDATE USING (a % 2 = 0);

CREATE POLICY p4 ON x1 FOR DELETE USING (a < 8);

ALTER TABLE x1 ENABLE ROW LEVEL SECURITY;

SET SESSION AUTHORIZATION regress_rls_bob;

SET SESSION AUTHORIZATION regress_rls_carol;

SET SESSION AUTHORIZATION regress_rls_alice;

CREATE TABLE y1 (a int, b text);

CREATE TABLE y2 (a int, b text);

GRANT ALL ON y1, y2 TO regress_rls_bob;

CREATE POLICY p1 ON y1 FOR ALL USING (a % 2 = 0);

CREATE POLICY p2 ON y1 FOR SELECT USING (a > 2);

CREATE POLICY p1 ON y2 FOR ALL USING (a % 2 = 0);  --OK

ALTER TABLE y1 ENABLE ROW LEVEL SECURITY;

ALTER TABLE y2 ENABLE ROW LEVEL SECURITY;

SET SESSION AUTHORIZATION regress_rls_alice;

SET SESSION AUTHORIZATION regress_rls_bob;

CREATE VIEW rls_sbv WITH (security_barrier) AS
    SELECT * FROM y1 WHERE f_leak(b);

SET SESSION AUTHORIZATION regress_rls_alice;

CREATE POLICY p2 ON y2 USING (a % 3 = 0);

CREATE POLICY p3 ON y2 USING (a % 4 = 0);

SET SESSION AUTHORIZATION regress_rls_bob;

CREATE TABLE test_qual_pushdown (
    abc text
);

RESET SESSION AUTHORIZATION;

SET ROLE regress_rls_bob;

SET ROLE regress_rls_carol;

SET ROLE regress_rls_bob;

RESET SESSION AUTHORIZATION;

CREATE TABLE t1 (a integer, b text);

CREATE POLICY p1 ON t1 USING (a % 2 = 0);

ALTER TABLE t1 ENABLE ROW LEVEL SECURITY;

GRANT ALL ON t1 TO regress_rls_bob;

SET SESSION AUTHORIZATION regress_rls_bob;

RESET SESSION AUTHORIZATION;

ALTER POLICY p1 ON t1 RENAME TO p2; --ok

SET SESSION AUTHORIZATION regress_rls_bob;

CREATE TABLE t2 (a integer, b text);

CREATE TABLE t3 AS SELECT * FROM t1;

SET SESSION AUTHORIZATION regress_rls_alice;

CREATE TABLE blog (id integer, author text, post text);

CREATE TABLE comment (blog_id integer, message text);

GRANT ALL ON blog, comment TO regress_rls_bob;

CREATE POLICY blog_1 ON blog USING (id % 2 = 0);

ALTER TABLE blog ENABLE ROW LEVEL SECURITY;

SET SESSION AUTHORIZATION regress_rls_bob;

SET SESSION AUTHORIZATION regress_rls_alice;

CREATE POLICY comment_1 ON comment USING (blog_id < 4);

ALTER TABLE comment ENABLE ROW LEVEL SECURITY;

SET SESSION AUTHORIZATION regress_rls_bob;

SET SESSION AUTHORIZATION regress_rls_alice;

RESET SESSION AUTHORIZATION;

ALTER TABLE t1 OWNER TO regress_rls_alice;

RESET SESSION AUTHORIZATION;

SET SESSION AUTHORIZATION regress_rls_alice;

SET SESSION AUTHORIZATION regress_rls_bob;

SET row_security TO ON;

SET SESSION AUTHORIZATION regress_rls_bob;

RESET SESSION AUTHORIZATION;

CREATE TABLE copy_t (a integer, b text);

CREATE POLICY p1 ON copy_t USING (a % 2 = 0);

ALTER TABLE copy_t ENABLE ROW LEVEL SECURITY;

GRANT ALL ON copy_t TO regress_rls_bob, regress_rls_exempt_user;

RESET SESSION AUTHORIZATION;

SET row_security TO OFF;

SET row_security TO ON;

SET SESSION AUTHORIZATION regress_rls_bob;

SET row_security TO OFF;

SET row_security TO ON;

SET SESSION AUTHORIZATION regress_rls_exempt_user;

SET row_security TO OFF;

SET row_security TO ON;

SET SESSION AUTHORIZATION regress_rls_carol;

SET row_security TO OFF;

SET row_security TO ON;

RESET SESSION AUTHORIZATION;

SET row_security TO ON;

CREATE TABLE copy_rel_to (a integer, b text);

CREATE POLICY p1 ON copy_rel_to USING (a % 2 = 0);

ALTER TABLE copy_rel_to ENABLE ROW LEVEL SECURITY;

GRANT ALL ON copy_rel_to TO regress_rls_bob, regress_rls_exempt_user;

RESET SESSION AUTHORIZATION;

SET row_security TO OFF;

SET row_security TO ON;

SET SESSION AUTHORIZATION regress_rls_bob;

SET row_security TO OFF;

SET row_security TO ON;

SET SESSION AUTHORIZATION regress_rls_exempt_user;

SET row_security TO OFF;

SET row_security TO ON;

SET SESSION AUTHORIZATION regress_rls_carol;

SET row_security TO OFF;

SET row_security TO ON;

RESET SESSION AUTHORIZATION;

SET row_security TO ON;

CREATE TABLE copy_rel_to_child () INHERITS (copy_rel_to);

RESET SESSION AUTHORIZATION;

SET row_security TO OFF;

SET row_security TO ON;

SET SESSION AUTHORIZATION regress_rls_bob;

SET row_security TO OFF;

SET row_security TO ON;

SET SESSION AUTHORIZATION regress_rls_exempt_user;

SET row_security TO OFF;

SET row_security TO ON;

SET SESSION AUTHORIZATION regress_rls_carol;

SET row_security TO OFF;

SET row_security TO ON;

RESET SESSION AUTHORIZATION;

SET row_security TO OFF;

SET row_security TO OFF;

SET row_security TO ON;

SET SESSION AUTHORIZATION regress_rls_exempt_user;

SET row_security TO ON;

SET row_security TO OFF;

SET row_security TO ON;

RESET SESSION AUTHORIZATION;

SET SESSION AUTHORIZATION regress_rls_alice;

CREATE TABLE current_check (currentid int, payload text, rlsuser text);

GRANT ALL ON current_check TO PUBLIC;

CREATE POLICY p1 ON current_check FOR SELECT USING (currentid % 2 = 0);

CREATE POLICY p2 ON current_check FOR DELETE USING (currentid = 4 AND rlsuser = current_user);

CREATE POLICY p3 ON current_check FOR UPDATE USING (currentid = 4) WITH CHECK (rlsuser = current_user);

ALTER TABLE current_check ENABLE ROW LEVEL SECURITY;

SET SESSION AUTHORIZATION regress_rls_bob;

CREATE TABLE current_check_2 (a int, b text);

ALTER TABLE current_check_2 ENABLE ROW LEVEL SECURITY;

ALTER TABLE current_check_2 FORCE ROW LEVEL SECURITY;

CREATE POLICY p1 ON current_check_2 AS PERMISSIVE
  USING (ctid IN ('(0,1)', '(0,2)', '(4294967295,0)'));

SET row_security TO ON;

SET SESSION AUTHORIZATION regress_rls_alice;

SET SESSION AUTHORIZATION regress_rls_bob;

CREATE TABLE coll_t (c) AS VALUES ('bar'::text);

CREATE POLICY coll_p ON coll_t USING (c < ('foo'::text COLLATE "C"));

ALTER TABLE coll_t ENABLE ROW LEVEL SECURITY;

GRANT SELECT ON coll_t TO regress_rls_alice;

SET SESSION AUTHORIZATION regress_rls_alice;

RESET SESSION AUTHORIZATION;

CREATE ROLE regress_rls_eve NOLOGIN;

CREATE ROLE regress_rls_frank NOLOGIN;

CREATE TABLE tbl1 (c) AS VALUES ('bar'::text);

GRANT SELECT ON TABLE tbl1 TO regress_rls_eve;

CREATE POLICY P ON tbl1 TO regress_rls_eve, regress_rls_frank USING (true);

ALTER POLICY p ON tbl1 TO regress_rls_frank USING (true);

REVOKE ALL ON TABLE tbl1 FROM regress_rls_eve;

CREATE TABLE t (c) AS VALUES ('bar'::text);

SET SESSION AUTHORIZATION regress_rls_alice;

SET SESSION AUTHORIZATION regress_rls_bob;

SET SESSION AUTHORIZATION regress_rls_alice;

SET SESSION AUTHORIZATION regress_rls_alice;

SET row_security = on;

SET row_security = off;

SET SESSION AUTHORIZATION regress_rls_alice;

SET row_security = on;

SET SESSION AUTHORIZATION regress_rls_alice;

SET row_security = on;

SET row_security = off;

SET row_security = on;

SET SESSION AUTHORIZATION regress_rls_alice;

SET row_security = on;

SET SESSION AUTHORIZATION regress_rls_alice;

SET row_security = on;

CREATE TABLE r1 (a int, b int GENERATED ALWAYS AS (a * 10) VIRTUAL);

ALTER TABLE r1 ADD c int GENERATED ALWAYS AS (a * 100) VIRTUAL;

CREATE POLICY p0 ON r1 USING (b * 10 = c);

CREATE POLICY p1 ON r1 AS RESTRICTIVE USING (b > 10);

CREATE POLICY p2 ON r1 AS RESTRICTIVE USING ((SELECT c) < 400);

ALTER TABLE r1 ENABLE ROW LEVEL SECURITY;

ALTER TABLE r1 FORCE ROW LEVEL SECURITY;

RESET SESSION AUTHORIZATION;

CREATE TABLE dep1 (c1 int);

CREATE TABLE dep2 (c1 int);

CREATE POLICY dep_p1 ON dep1 TO regress_rls_bob USING (c1 > (select max(dep2.c1) from dep2));

ALTER POLICY dep_p1 ON dep1 TO regress_rls_bob,regress_rls_carol;

ALTER POLICY dep_p1 ON dep1 USING (true);

RESET SESSION AUTHORIZATION;

CREATE ROLE regress_rls_dob_role1 NOLOGIN;

CREATE ROLE regress_rls_dob_role2 NOLOGIN;

CREATE TABLE dob_t1 (c1 int);

CREATE TABLE dob_t2 (c1 int) PARTITION BY RANGE (c1);

CREATE POLICY p1 ON dob_t1 TO regress_rls_dob_role1,regress_rls_dob_role1,regress_rls_dob_role2 USING (true);

CREATE POLICY p1 ON dob_t2 TO regress_rls_dob_role1,regress_rls_dob_role2 USING (true);

CREATE TABLE ref_tbl (a int);

GRANT SELECT ON ref_tbl TO regress_rls_bob;

SET SESSION AUTHORIZATION regress_rls_alice;

SET SESSION AUTHORIZATION regress_rls_bob;

RESET SESSION AUTHORIZATION;

SET SESSION AUTHORIZATION regress_rls_alice;

CREATE FUNCTION op_leak(int, int) RETURNS bool
    AS 'BEGIN RAISE NOTICE ''op_leak => %, %'', $1, $2; RETURN $1 < $2; END'
    LANGUAGE plpgsql;

RESET SESSION AUTHORIZATION;

CREATE TABLE rls_ptbl (a int) PARTITION BY RANGE (a);

CREATE TABLE rls_part PARTITION OF rls_ptbl FOR VALUES FROM (-100) TO (100);

ALTER TABLE rls_ptbl ENABLE ROW LEVEL SECURITY;

ALTER TABLE rls_part ENABLE ROW LEVEL SECURITY;

GRANT SELECT ON rls_ptbl TO regress_rls_alice;

GRANT SELECT ON rls_part TO regress_rls_alice;

CREATE POLICY p2 ON rls_ptbl USING (a < 0);

CREATE POLICY p3 ON rls_part USING (a < 0);

SET SESSION AUTHORIZATION regress_rls_alice;

RESET SESSION AUTHORIZATION;

SET SESSION AUTHORIZATION regress_rls_alice;

RESET SESSION AUTHORIZATION;

SET SESSION AUTHORIZATION regress_rls_alice;

RESET SESSION AUTHORIZATION;

set role regress_rls_alice;

set role regress_rls_bob;

reset role;

set role regress_rls_alice;

set role regress_rls_bob;

reset role;

set role regress_rls_alice;

set role regress_rls_bob;

reset role;

set role regress_rls_alice;

set role regress_rls_bob;

reset role;

set role regress_rls_alice;

set role regress_rls_bob;

reset role;

set role regress_rls_alice;

set role regress_rls_bob;

RESET ROLE;

create table rls_t (c text);

create table test_t (c text);

alter table rls_t enable row level security;

grant select on rls_t to regress_rls_alice;

grant select on test_t to regress_rls_alice;

create policy p1 on rls_t for select to regress_rls_alice
  using (c = current_setting('rls_test.blah'));

create function rls_f(text) returns text
begin atomic
 select set_config('rls_test.blah', $1, true) || set_config('row_security', 'false', true) || string_agg(c, ',' order by c) from rls_t;
end;

set role regress_rls_alice;

reset role;

set role regress_rls_alice;

reset role;

RESET SESSION AUTHORIZATION;

CREATE TABLE rls_tbl (c1 int);

ALTER TABLE rls_tbl ENABLE ROW LEVEL SECURITY;

CREATE POLICY p1 ON rls_tbl USING (c1 > 5);

CREATE POLICY p2 ON rls_tbl FOR SELECT USING (c1 <= 3);

CREATE POLICY p3 ON rls_tbl FOR UPDATE USING (c1 <= 3) WITH CHECK (c1 > 5);

CREATE POLICY p4 ON rls_tbl FOR DELETE USING (c1 <= 3);

CREATE TABLE rls_tbl_force (c1 int);

ALTER TABLE rls_tbl_force ENABLE ROW LEVEL SECURITY;

ALTER TABLE rls_tbl_force FORCE ROW LEVEL SECURITY;

CREATE POLICY p1 ON rls_tbl_force USING (c1 = 5) WITH CHECK (c1 < 5);

CREATE POLICY p2 ON rls_tbl_force FOR SELECT USING (c1 = 8);

CREATE POLICY p3 ON rls_tbl_force FOR UPDATE USING (c1 = 8) WITH CHECK (c1 >= 5);

CREATE POLICY p4 ON rls_tbl_force FOR DELETE USING (c1 = 8);
