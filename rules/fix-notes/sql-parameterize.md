# Use bind parameters for SQL

Applies to: SQL injection (CWE-89).

## What is wrong

Data from outside the program becomes part of the text of an SQL statement. A quote, a comment
marker or a keyword in that data changes the statement itself: the attacker can read or change
other rows, bypass a login check, or run further statements. Escaping quotes by hand, doubling
them or stripping characters does not reliably prevent this.

## How to fix

- Keep the SQL text constant and pass every value as a bind parameter (a placeholder such as
  `?`, `%s`, `$1` or `:name`). The driver sends values separately from the statement, so they
  can never change its structure.
- Table names, column names and sort directions cannot be parameters. Choose them from a fixed
  allowlist in code, keyed by the input, and never insert the input itself.
- With an ORM or a query builder, use its expression API. Do not build raw fragments (`text()`,
  `raw()`, `extra()`, `RawSQL`, `whereRaw`, `sequelize.literal`) from input; when a raw
  fragment is needed, give it placeholders and pass the values separately.

## Python

```python
# sqlite3 uses ?; psycopg, PyMySQL and Django cursors use %s
cursor.execute("SELECT id, name FROM users WHERE email = ?", (email,))

# SQLAlchemy: named parameters in text(), or the expression API
rows = session.execute(text("SELECT id FROM users WHERE email = :email"), {"email": email})
users = session.scalars(select(User).where(User.email == email)).all()

# Identifiers come from an allowlist, never from the request
SORT_COLUMNS = {"name": "name", "created": "created_at"}
column = SORT_COLUMNS.get(sort, "name")
cursor.execute(f"SELECT id, name FROM users ORDER BY {column}")
```

## JavaScript

```js
// node-postgres
const { rows } = await client.query("SELECT id, name FROM users WHERE email = $1", [email]);

// mysql2
const [result] = await pool.execute("SELECT id, name FROM users WHERE email = ?", [email]);

// Sequelize raw query with replacements
const users = await sequelize.query("SELECT id FROM users WHERE email = :email", {
  replacements: { email },
  type: QueryTypes.SELECT,
});
```
