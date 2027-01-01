# Keep CSRF protection on

**Applies to:** CSRF rules (`py.csrf-disabled`) and the Assist pointer for a cookie-authenticated
route with no CSRF control in the scan (`js.assist.csrf-unprotected-route`,
`py.assist.csrf-unprotected-route`). CWE-352.

## Why

Browsers attach a site's cookies to every request sent to it, including requests started by a
form or script on another site. Cross-site request forgery (CSRF) protection makes the server
reject state-changing requests that do not carry a token the other site cannot read. With it
turned off for a view, or for the whole application, any page the user visits while logged in
can submit that request in the user's name: change the email address, transfer money, delete
data.

## Fix

- **Keep the framework protection on** (Django's `CsrfViewMiddleware`, Flask-WTF's
  `CSRFProtect`) and send the token from your forms and front-end requests.
- **Webhooks and machine clients** that cannot send a CSRF token should authenticate another
  way, then be exempted on purpose: verify the sender's signature (for example an HMAC of the
  body with a shared secret) or require an `Authorization` header instead of cookies.

```python
# Django: keep the middleware, exempt only a signed webhook
MIDDLEWARE = [
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    # ...
]
```

- Set `SameSite=Lax` (or `Strict`) on session cookies as a second layer; it is not a full
  replacement for tokens.

## When no protection is installed at all

The Assist pointer marks a state-changing route that trusts the session cookie in an application
whose code installs no CSRF control: no token middleware, no Origin check and no SameSite
attribute on the session cookie. Add one, preferably a token check plus SameSite:

```js
// Express: SameSite on the session cookie, and a token check for state-changing requests
app.use(session({ secret: process.env.SESSION_SECRET, cookie: { secure: true, httpOnly: true, sameSite: "lax" } }));
const { doubleCsrfProtection } = doubleCsrf({ getSecret: () => process.env.CSRF_SECRET });
app.use(doubleCsrfProtection);
```

```python
# Flask: SameSite on the session cookie, and Flask-WTF's token check
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
csrf = CSRFProtect(app)
```

The pointer is a review pointer, not a finding: the control may live outside the scanned code
(a proxy or gateway that checks the Origin header, a front end that sends a custom header the
server requires). If so, note where it lives.

## When the finding does not apply

An exempt endpoint that never uses cookie authentication (it checks a bearer token or a request
signature itself) is not exposed to CSRF. Make that visible next to the exemption, for example
with the signature check at the top of the view. An exempted view whose own code shows no use of
a session is therefore not in the default list. HunterKai does not look into the helpers the
view calls, so check them before you rely on that.

A view that signs people in or out needs the protection although it asks for no session: without
it, another site can sign its visitor in to an account of its own and see what they do there.
