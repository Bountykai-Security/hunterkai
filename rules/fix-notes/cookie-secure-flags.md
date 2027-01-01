# Set Secure and HttpOnly on credential cookies

**Applies to:** cookie flag rules (`py.cookie-insecure`, `js.cookie-insecure`). CWE-614,
CWE-1004.

## Why

A session or authentication cookie is as good as the user's password while it is valid.

- **Without `Secure`** the browser also sends it over plain HTTP, where anyone on the network
  path can copy it (one `http://` link or redirect is enough).
- **Without `HttpOnly`** any script running in the page can read it, so a single cross-site
  scripting bug becomes a session takeover.

## Fix

Turn both flags on for every cookie that carries a session, token or other credential, and set
`SameSite` as well.

```python
# Django settings
SESSION_COOKIE_SECURE = True
CSRF_COOKIE_SECURE = True
SESSION_COOKIE_HTTPONLY = True

# Flask
app.config.update(SESSION_COOKIE_SECURE=True, SESSION_COOKIE_HTTPONLY=True,
                  SESSION_COOKIE_SAMESITE="Lax")
response.set_cookie("session", value, secure=True, httponly=True, samesite="Lax")
```

```js
app.use(session({
  secret: process.env.SESSION_SECRET,
  cookie: { secure: true, httpOnly: true, sameSite: 'lax' },
}));
res.cookie('access_token', token, { secure: true, httpOnly: true, sameSite: 'lax' });
```

Behind a TLS-terminating proxy, tell the framework so (`app.set('trust proxy', 1)` in Express,
`SECURE_PROXY_SSL_HEADER` in Django) instead of turning `Secure` off.

## When the finding does not apply

Cookies that page scripts must read on purpose, such as the double-submit CSRF token cookie
(`csrftoken`, `XSRF-TOKEN`), and cookies that hold no credential (a theme or language choice)
are skipped. Local development over plain HTTP should use development settings, which are
skipped too.

A cookie whose value the program writes out itself as a flag or the name of a state (`"1"`, `true`,
`"logged_in"`) holds no credential, even when its name speaks of a login, and is held at Plausible.
Any other constant is reported: it may be a key or a password. So is a cookie that keeps the `state`
or the `nonce` of a login at another service (`partner_login_state`): these two must be random and
different for each login, because they show that the answer belongs to the browser that asked. A
cookie that the call signs (`signed: true` in Express, `secret=` in Bottle) is reported whatever its
value, because the signature is what lets its holder in. Never let an unsigned flag decide who
somebody is. Every visitor can set it, with or without these attributes.
