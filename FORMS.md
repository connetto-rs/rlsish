The policy forms rlsish answers from the row and the request, and the forms it leaves to PostgreSQL.

Every example judges one row of the table below for the role `app`, with `app.user_id` and `app.orgs` declared as request settings a request may leave unset.

```sql
CREATE ROLE app;
CREATE TABLE docs (id INT PRIMARY KEY, owner TEXT, org INT);
ALTER TABLE docs ENABLE ROW LEVEL SECURITY;
```

# Compiled gates

`Judge::request` compiles gates once after substituting roles and typed scalar setting values.

| Form below | Evaluation |
| --- | --- |
| Column compared with a supplied scalar setting | Compiled |
| Column in a set the request carries | Engine fallback, the compiler lifts the unresolved set read as a caller term |
| Column compared with the acting role | Compiled |
| Permissive and restrictive policies | Compiled when their predicates compile |
| Write check refuses | Compiled for the scalar comparison below |
| Missing privilege | Settled before gate evaluation |
| Policy reading its own table | Recursion settled before gate evaluation |

A setting the request leaves unset keeps its gate on the engine path. Unsupported predicates also fall back to the engine, and lifted membership terms remain unknown without their rows. Compilation does not settle the forms left to PostgreSQL below.

# Answered from the row

## A column compared with a request setting

`missing_ok` and `NULLIF` read as PostgreSQL reads them.

```rust
# use rlsish::{Answer, Statement};
# include!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/forms/judged.rs"));
# fn main() -> Result<(), Box<dyn std::error::Error>> {
let sql = "GRANT SELECT ON docs TO app;
    CREATE POLICY own ON docs USING (owner = NULLIF(current_setting('app.user_id', true), ''));";
let read = Statement::Select { columns: &["owner"] };
assert_eq!(judged(sql, read, &[("app.user_id", "alice")], ("alice", 1))?, Answer::Allowed);
assert_eq!(judged(sql, read, &[("app.user_id", "bob")], ("alice", 1))?, Answer::Filtered);
assert_eq!(judged(sql, read, &[("app.user_id", "")], ("alice", 1))?, Answer::Filtered);
# Ok(())
# }
```

## A column in a set the request carries

```rust
# use rlsish::{Answer, Statement};
# include!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/forms/judged.rs"));
# fn main() -> Result<(), Box<dyn std::error::Error>> {
let sql = "GRANT SELECT ON docs TO app;
    CREATE POLICY member ON docs
        USING (org = ANY(string_to_array(current_setting('app.orgs'), ',')::int[]));";
let read = Statement::Select { columns: &["owner"] };
assert_eq!(judged(sql, read, &[("app.orgs", "1,2")], ("alice", 2))?, Answer::Allowed);
assert_eq!(judged(sql, read, &[("app.orgs", "1,2")], ("alice", 3))?, Answer::Filtered);
# Ok(())
# }
```

## A column compared with the acting role

```rust
# use rlsish::{Answer, Statement};
# include!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/forms/judged.rs"));
# fn main() -> Result<(), Box<dyn std::error::Error>> {
let sql = "GRANT SELECT ON docs TO app;
    CREATE POLICY own ON docs USING (owner = current_user);";
let read = Statement::Select { columns: &["owner"] };
assert_eq!(judged(sql, read, &[], ("app", 1))?, Answer::Allowed);
assert_eq!(judged(sql, read, &[], ("alice", 1))?, Answer::Filtered);
# Ok(())
# }
```

## Permissive and restrictive policies

A row passes where some permissive policy and every restrictive policy pass.

```rust
# use rlsish::{Answer, Statement};
# include!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/forms/judged.rs"));
# fn main() -> Result<(), Box<dyn std::error::Error>> {
let sql = "GRANT SELECT ON docs TO app;
    CREATE POLICY own ON docs USING (owner = current_setting('app.user_id', true));
    CREATE POLICY shared ON docs USING (org = 1);
    CREATE POLICY live ON docs AS RESTRICTIVE USING (org <> 0);";
let read = Statement::Select { columns: &["owner"] };
let bob = [("app.user_id", "bob")];
assert_eq!(judged(sql, read, &bob, ("alice", 1))?, Answer::Allowed);
assert_eq!(judged(sql, read, &bob, ("alice", 2))?, Answer::Filtered);
assert_eq!(judged(sql, read, &bob, ("bob", 0))?, Answer::Filtered);
# Ok(())
# }
```

## A write the check refuses

```rust
# use rlsish::{Answer, Statement};
# include!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/forms/judged.rs"));
# fn main() -> Result<(), Box<dyn std::error::Error>> {
let sql = "GRANT INSERT ON docs TO app;
    CREATE POLICY own ON docs WITH CHECK (owner = current_setting('app.user_id', true));";
let insert = Statement::Insert { columns: &["id", "owner", "org"] };
let alice = [("app.user_id", "alice")];
assert_eq!(judged(sql, insert, &alice, ("alice", 1))?, Answer::Allowed);
assert_eq!(judged(sql, insert, &alice, ("bob", 1))?, Answer::Raised("42501".into()));
# Ok(())
# }
```

## A missing privilege

```rust
# use rlsish::{Answer, Statement};
# include!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/forms/judged.rs"));
# fn main() -> Result<(), Box<dyn std::error::Error>> {
let sql = "GRANT SELECT (id) ON docs TO app;
    CREATE POLICY open ON docs USING (true);";
let read = Statement::Select { columns: &["owner"] };
assert_eq!(judged(sql, read, &[], ("alice", 1))?, Answer::Raised("42501".into()));
# Ok(())
# }
```

## A policy reading its own table

```rust
# use rlsish::{Answer, Statement};
# include!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/forms/judged.rs"));
# fn main() -> Result<(), Box<dyn std::error::Error>> {
let sql = "GRANT SELECT ON docs TO app;
    CREATE POLICY peers ON docs
        USING (EXISTS (SELECT 1 FROM docs mine WHERE mine.org = docs.org));";
let read = Statement::Select { columns: &["owner"] };
assert_eq!(judged(sql, read, &[], ("alice", 1))?, Answer::Raised("42P17".into()));
# Ok(())
# }
```

# Left to PostgreSQL

rlsish answers [`Undecided`](crate::Answer::Undecided) where a policy reads more than the row and the request, and [`residual`](crate::residual) hands back the SQL PostgreSQL answers it with.

## Another table

```rust
# use rlsish::{Answer, Statement};
# include!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/forms/judged.rs"));
# fn main() -> Result<(), Box<dyn std::error::Error>> {
let sql = "CREATE TABLE members (org INT, user_id TEXT);
    GRANT SELECT ON docs, members TO app;
    CREATE POLICY member ON docs USING (EXISTS (
        SELECT 1 FROM members m
        WHERE m.org = docs.org AND m.user_id = current_setting('app.user_id', true)));";
let read = Statement::Select { columns: &["owner"] };
assert_eq!(judged(sql, read, &[("app.user_id", "alice")], ("alice", 1))?, Answer::Undecided);
# Ok(())
# }
```

## The clock

```rust
# use rlsish::{Answer, Statement};
# include!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/forms/judged.rs"));
# fn main() -> Result<(), Box<dyn std::error::Error>> {
let sql = "GRANT SELECT ON docs TO app;
    CREATE POLICY recent ON docs USING (org > extract(year FROM now()));";
let read = Statement::Select { columns: &["owner"] };
assert_eq!(judged(sql, read, &[], ("alice", 1))?, Answer::Undecided);
# Ok(())
# }
```

## A PL/pgSQL helper

```rust
# use rlsish::{Answer, Statement};
# include!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/forms/judged.rs"));
# fn main() -> Result<(), Box<dyn std::error::Error>> {
let sql = "CREATE FUNCTION mine(owner TEXT) RETURNS BOOLEAN LANGUAGE plpgsql AS $$
        BEGIN RETURN owner = current_setting('app.user_id', true); END $$;
    GRANT SELECT ON docs TO app;
    CREATE POLICY own ON docs USING (mine(owner));";
let read = Statement::Select { columns: &["owner"] };
assert_eq!(judged(sql, read, &[("app.user_id", "alice")], ("alice", 1))?, Answer::Undecided);
# Ok(())
# }
```

## A setting the request leaves unset

```rust
# use rlsish::{Answer, Statement};
# include!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/forms/judged.rs"));
# fn main() -> Result<(), Box<dyn std::error::Error>> {
let sql = "GRANT SELECT ON docs TO app;
    CREATE POLICY own ON docs USING (owner = NULLIF(current_setting('app.user_id', true), ''));";
let read = Statement::Select { columns: &["owner"] };
assert_eq!(judged(sql, read, &[], ("alice", 1))?, Answer::Undecided);
# Ok(())
# }
```
