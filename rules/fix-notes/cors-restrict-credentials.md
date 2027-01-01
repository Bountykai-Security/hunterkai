# Allow credentialed CORS only for trusted origins

**Applies to:** CORS rules (`py.cors-credentials-any-origin`,
`js.cors-credentials-any-origin`). CWE-942, CWE-346.

## Why

Browsers send cookies and other credentials with cross-origin requests only when the server
answers with `Access-Control-Allow-Credentials: true` and names the caller's origin in
`Access-Control-Allow-Origin`. A server that echoes back whatever origin asked (or a library
option that does so, such as `origin: true` in Express or `allow_origins=["*"]` with credentials
in Starlette) lets any website the user visits call the API with the user's session and read the
responses: profile data, tokens, anything the API returns.

A literal `Access-Control-Allow-Origin: *` is different: browsers refuse it for a request with
credentials. It opens the API to every site without the user's session.

## Fix

List the origins that may make credentialed requests, and compare exactly.

```python
# flask_cors
CORS(app, origins=["https://app.example.com"], supports_credentials=True)

# FastAPI / Starlette
app.add_middleware(CORSMiddleware, allow_origins=["https://app.example.com"],
                   allow_credentials=True)

# django-cors-headers
CORS_ALLOWED_ORIGINS = ["https://app.example.com"]
CORS_ALLOW_CREDENTIALS = True
```

```js
app.use(cors({ origin: ['https://app.example.com'], credentials: true }));
```

- Name the origins that may, not the ones that may not: a list of blocked origins, or a test that
  the `Origin` header is there, lets every other site pass.
- When origins are matched with a regular expression, anchor it and escape the dots
  (`^https://([a-z0-9-]+\.)?example\.com$`), so `example.com.attacker.net` does not pass.
- If the API does not use cookies (bearer tokens in an `Authorization` header), turn
  credentials off; then a wildcard origin no longer exposes user sessions.

## When the finding does not apply

A public, unauthenticated API may allow every origin, but then it should not allow
credentials.
