-- Reads whose answer PostgreSQL's plan decides, by raising while planning or
-- by the order it evaluates a policy's clauses in.
CREATE ROLE planned_reader;

-- The planner estimates current_setting('app.note') while planning, so an
-- unset app.note raises even though the first clause filters every row.
CREATE TABLE notes (id integer PRIMARY KEY, owner text NOT NULL);
ALTER TABLE notes ENABLE ROW LEVEL SECURITY;
CREATE POLICY notes_read ON notes FOR SELECT
    USING (owner = 'nobody' AND owner = current_setting('app.note'));

-- Planning raises ahead of the privilege check the reader fails.
CREATE TABLE ungranted (id integer PRIMARY KEY, owner text NOT NULL);
ALTER TABLE ungranted ENABLE ROW LEVEL SECURITY;
CREATE POLICY ungranted_read ON ungranted FOR SELECT
    USING (owner = current_setting('app.note'));

-- A policy's clause reading no column runs on each row the scan reaches,
-- never once ahead of the scan, so an index condition that reaches no row
-- leaves the cast of a malformed app.ticket_owner unevaluated.
CREATE TABLE tickets (id integer PRIMARY KEY, owner text NOT NULL);
ALTER TABLE tickets ENABLE ROW LEVEL SECURITY;
CREATE POLICY tickets_read ON tickets FOR SELECT
    USING (id = (SELECT CAST(current_setting('app.ticket', true) AS integer))
        AND (SELECT CAST(current_setting('app.ticket_owner', true) AS integer)) IS NULL);

-- Two clauses reading the row, which the plan orders by their cost.
CREATE TABLE claims (id integer PRIMARY KEY, owner text NOT NULL);
ALTER TABLE claims ENABLE ROW LEVEL SECURITY;
CREATE POLICY claims_read ON claims FOR SELECT
    USING (owner = 'nobody'
        AND id = (SELECT CAST(current_setting('app.claim', true) AS integer)));

-- An index scan per arm of the OR skips the second arm's cast on every row
-- its index does not return.
CREATE TABLE seats (id integer PRIMARY KEY, holder integer NOT NULL);
CREATE INDEX ON seats (holder);
ALTER TABLE seats ENABLE ROW LEVEL SECURITY;
CREATE POLICY seats_read ON seats FOR SELECT
    USING (id = (SELECT CAST(current_setting('app.seat', true) AS integer))
        OR (holder = (SELECT CAST(current_setting('app.holder', true) AS integer))
            AND (SELECT CAST(current_setting('app.venue', true) AS integer)) IS NULL));

GRANT SELECT ON notes, tickets, claims, seats TO planned_reader;
