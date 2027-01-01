# Require the role the route needs

**Applies to:** `policy.missing-role-check`, a route that the accepted route policy says needs a
role. CWE-285.

## What is wrong

The project's accepted route policy says only callers with a role (an administrator, staff, a
permission or an OAuth scope) may call this route, but no role check was found on its way to the
handler. A login check alone is not enough: it tells the application who the caller is, not what
the caller may do, so every signed-in user can use the route.

HunterKai finds route checks without control flow, so this finding is held at Plausible: a role
check written in a way HunterKai does not know may still protect the route.

## How to fix

- **Check the role with the framework's own mechanism**, attached to the route or its router:
  a permission decorator or mixin, a permission class, a dependency with scopes, or role
  middleware.
- **Deny by default.** Check for the role the route needs; do not check that the caller lacks a
  role it must not have.
- If the project checks roles in a helper of its own, **declare the helper** in the policy's
  `checks` list (`kind: role`) so the inventory counts it, and accept the policy again.

## Python

```python
# Django
from django.contrib.auth.decorators import permission_required

@permission_required("billing.export_invoice", raise_exception=True)
def export(request):
    ...

# Django REST framework
class InvoiceExport(APIView):
    permission_classes = [IsAdminUser]

# FastAPI: a dependency that checks the role, attached to the router
router = APIRouter(prefix="/admin", dependencies=[Depends(require_admin)])
```

## JavaScript

```js
// Express: role middleware in front of the admin router
function requireRole(role) {
  return (req, res, next) => (req.user && req.user.roles.includes(role) ? next() : res.sendStatus(403));
}

app.use("/admin", passport.authenticate("jwt", { session: false }), requireRole("admin"), adminRouter);
```

## When the finding does not apply

Every signed-in user may use the route: change the policy rule to `require: authentication` and
accept the policy again. If a role check the inventory does not know protects the route, declare
it under `checks` in the policy.
