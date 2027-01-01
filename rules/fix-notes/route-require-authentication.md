# Require authentication on the route

**Applies to:** `policy.missing-authentication`, a route that the accepted route policy says
needs authentication. CWE-287.

## What is wrong

The project's accepted route policy says this route may only be called by a signed-in user, but
no authentication check was found on its way to the handler: no login decorator, no
authentication middleware on the route, its router or its application, no dependency that reads
the caller's credentials, and no guard call that the spec packs or the policy's `checks` know.
Anyone who can reach the server can then call the route, read what it returns and change what it
changes.

HunterKai finds route checks without control flow, so this finding is held at Plausible: a check
written in a way HunterKai does not know (a project helper, a check in a gateway in front of the
application) may still protect the route.

## How to fix

- **Attach the framework's own check to the route**, where every reader sees it: a decorator on
  the view, middleware on the route or its router, or a dependency of the path operation.
- **Protect whole groups at once** when every route of a router or blueprint needs it: register
  the check on the router (Express `router.use`, FastAPI `APIRouter(dependencies=[...])`, a Flask
  `before_request` hook on the blueprint), and keep public routes on a separate router.
- If the project checks in a helper of its own, **declare the helper** in the policy's `checks`
  list (`kind: authentication`) so the inventory counts it, and accept the policy again.

## Python

```python
# Flask with Flask-Login
from flask_login import login_required

@billing.post("/invoices/<int:invoice_id>/void")
@login_required
def void_invoice(invoice_id):
    ...

# Django
from django.contrib.auth.decorators import login_required

@login_required
def note_delete(request, pk):
    ...

# FastAPI: a dependency that rejects requests without valid credentials
@router.delete("/{project_id}")
def delete_project(project_id: int, user=Depends(get_current_user)):
    ...
```

## JavaScript

```js
// Express with Passport: authenticate before the handler runs
router.delete("/:id", passport.authenticate("jwt", { session: false }), async (req, res) => {
  // ...
});

// Next.js route handler: check the session first and answer 401 without one
export async function DELETE(request, { params }) {
  const user = await requireUser();
  // ...
}
```

## When the finding does not apply

The route really is public (a health check, a login form, a public page): say so in the policy
with a rule that has `require: public`, and accept it again. If a check the inventory does not
know protects the route, declare it under `checks` in the policy instead of dismissing the
finding, so the next scan sees it.
