# Return only the fields the caller needs

Applies to: sensitive data exposure (CWE-200).

## What is wrong

Responses, logs or error pages contain more than the caller needs: whole database records with
password hashes, tokens or internal flags, other users' data, secrets from configuration, or
stack traces. Anyone who can call the endpoint, or read the logs, receives it.

## How to fix

- Serialize responses through an explicit output schema that lists the fields to return.
- Never return ORM objects or database rows directly; leave secrets out by default.
- Filter records by the caller's permissions, not only by the identifiers in the request.
- Turn off debug pages and stack traces in production, and keep secrets and full request bodies
  out of logs.

## Python

```python
from pydantic import BaseModel


class PublicUser(BaseModel):
    id: int
    display_name: str


@app.get("/users/{user_id}", response_model=PublicUser)
def read_user(user_id: int):
    return load_user(user_id)  # only id and display_name are sent
```

## JavaScript

```js
function toPublicUser(user) {
  return { id: user.id, displayName: user.displayName };
}

res.json(toPublicUser(user)); // never res.json(user) for a database record
```
