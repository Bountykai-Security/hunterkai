# Route inventory fixtures

Small applications for the route inventory and the route policy
(`crates/hunterkai-engine/tests/route_inventory.rs`). Every file was written for HunterKai, and
nothing here is ever executed.

```
routes/<framework>/<app>/          an application with an accepted policy it violates
routes/<framework>/<app>_fixed/    the same application with the violations fixed
routes/quillweb/library/           an application of a framework that exists only in a test
```

Each application has:

- **protected and unprotected routes**: routes that carry the framework's authentication or role
  checks, and one route among its siblings that lacks the check they carry;
- **object reads by a request key**: one filtered by, or compared with, the current user, and one
  that is not;
- **a route policy** (`.hunterkai/policy.yaml`) with its **acceptance record**
  (`.hunterkai/policy-acceptance.json`), which the application violates. A trusted scan reports
  each violation as a finding held at Plausible; an untrusted scan reads neither file.

The fixed twin holds the same files and the same accepted policy; only the files that needed the
fix differ, and a trusted scan of it reports no policy finding.

| Directory | Framework | What the policy requires |
|---|---|---|
| `django/notes` | Django and Django REST framework | Authentication everywhere, a permission on reports, owners for notes |
| `express/orders` | Express with Passport | Authentication on orders, a role under `/admin`, owners for orders |
| `fastapi/projects` | FastAPI | Authentication everywhere but `/health`, a role under `/admin`, owners for projects |
| `flask/invoices` | Flask with Flask-Login and Flask-SQLAlchemy | Authentication on billing, a role on staff routes, owners for invoices |
| `nextjs/workspace` | Next.js route handlers, API routes and Server Actions | Authentication everywhere but `/api/health` (the project's own sign-in helper is declared under `checks`), owners for projects |

`quillweb` is not a real framework. The test defines it in a spec pack of its own, to show that
the inventory knows frameworks only from spec-pack data.

The acceptance records name the hash of their policy. After a deliberate edit of a fixture
policy, accept it again with
`HUNTERKAI_ACCEPT_FIXTURE_POLICIES=1 cargo test -p hunterkai-engine --test route_inventory`.
