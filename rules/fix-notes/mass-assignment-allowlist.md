# Copy only allowed fields from requests

Applies to: mass assignment (CWE-915).

## What is wrong

Request data is copied wholesale into a model or an update: `Model(**payload)`,
`user.update(req.body)`, `Object.assign(user, req.body)`, `{"$set": payload}`. The attacker adds
fields the form never showed, such as `role`, `is_admin`, `owner_id`, `balance` or
`email_verified`, and the application stores them.

## How to fix

- Copy an explicit allowlist of fields for each operation.
- Validate input with a schema that rejects unknown fields (pydantic with `extra="forbid"`,
  Django REST framework serializers with explicit `fields` and `read_only_fields`, zod's
  `.strict()`).
- Keep privileged fields out of user-facing schemas and set them in code.

## Python

```python
from pydantic import BaseModel, ConfigDict


class ProfileUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    display_name: str
    bio: str = ""


changes = ProfileUpdate.model_validate(payload)
user.display_name = changes.display_name
user.bio = changes.bio
```

## JavaScript

```js
const { displayName, bio } = req.body; // pick the fields explicitly
await User.update({ displayName, bio }, { where: { id: req.user.id } });

// or validate with a schema that rejects unknown keys
const ProfileUpdate = z.object({ displayName: z.string(), bio: z.string().optional() }).strict();
const changes = ProfileUpdate.parse(req.body);
```
