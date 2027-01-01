# Keep query operators out of input

Applies to: NoSQL injection (CWE-943).

## What is wrong

Document databases such as MongoDB take queries as objects. When an attacker controls the query
object or one of its keys, they can add operators: `{"$ne": null}` matches every document (a
classic login bypass), `$gt` and `$regex` widen a lookup, and `$where`, `$function` and
`$accumulator` run JavaScript inside the database. JSON request bodies and query strings such
as `?user[$ne]=x` turn into objects, so a field that should hold a string can hold an operator.

## How to fix

- Build filters in code with constant keys, and put only scalar values from input into them.
- Check the type of every input value: require a string or a number where one is expected and
  reject objects and arrays. In JavaScript, wrapping a value in `{ $eq: value }` also stops it
  from being read as an operator.
- Any text is a pattern, so none of this helps where input goes into `$regex` or a regular
  expression. Escape the whole text there and do not change or cut it afterwards (`re.escape`,
  `RegExp.escape` or the escape function of a library), or compare for equality instead.
- Never put input into `$where`, `$function`, `$accumulator` or map-reduce code; express the
  condition with normal query operators instead.
- Verify secrets such as passwords in code (compare a hash), not by matching them in a query.

## Python

```python
username = payload.get("username")
if not isinstance(username, str):
    abort(400)
user = users.find_one({"username": username})  # constant key, string value

# Instead of {"$where": "this.price < " + limit}
cheap = products.find({"price": {"$lt": float(limit)}})
```

## JavaScript

```js
const { username } = req.body;
if (typeof username !== "string") return res.status(400).end();
const user = await users.findOne({ username: { $eq: username } });

// Mongoose can strip operators from filters built from input
mongoose.set("sanitizeFilter", true);
```
