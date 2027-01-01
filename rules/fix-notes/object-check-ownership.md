# Check that the caller may use the object

**Applies to:** `policy.missing-ownership-check`, a read by a request key of a model that the
accepted route policy says needs an ownership check. CWE-639.

## What is wrong

The route reads a stored object by a key the request supplies (a URL parameter, a query value, a
field of the body), and the project's accepted route policy says objects of this model belong to
users. No ownership check was found: the read is not filtered by the current user, the object is
not compared with the current user afterwards, and no object-level permission check runs on it.
Any caller who can reach the route can then read or change another user's object by changing the
key, for example by counting through numeric ids.

HunterKai finds these checks without control flow, so this finding is held at Plausible: a check
in a helper HunterKai does not know, or an ownership rule enforced by the database, may still
protect the object.

## How to fix

- **Filter the read by the current user** so another user's object is never loaded: put the
  owner in the same query as the key.
- Or **compare the object with the current user** right after reading it, and answer 404 (or
  403) when it belongs to someone else, before using it.
- Or use the framework's **object-level permissions** (for example a permission class with
  `has_object_permission`, checked with `check_object_permissions`).
- Routes that may read any object (an administrator's view) belong in the policy rule's
  `except` list, behind a role check.

## Python

```python
# Django: the owner is part of the lookup
note = get_object_or_404(Note, pk=pk, owner=request.user)

# Flask-SQLAlchemy
invoice = Invoice.query.filter_by(id=invoice_id, owner_id=current_user.id).first_or_404()

# SQLAlchemy in FastAPI: compare after the read
project = session.get(Project, project_id)
if project is None or project.owner_id != user.id:
    raise HTTPException(status_code=404)
```

## JavaScript

```js
// Mongoose: the owner is part of the filter
const order = await Order.findOne({ _id: req.params.id, customer: req.user.id });
if (!order) return res.sendStatus(404);

// Prisma
const project = await prisma.project.findFirst({ where: { id: params.id, ownerId: user.id } });
```

## When the finding does not apply

Objects of the model are not private (a public catalogue): remove the model from the policy's
`objects` list and accept the policy again. If the route is meant to read any object, add its
path to the rule's `except` list, and make sure the route carries a role check.
