# Verify a JWT's signature before trusting its claims

**Applies to:** JWT verification rules (`py.jwt-verify-disabled`,
`js.jwt-decode-without-verify`, `js.jose-decode-without-verify`). CWE-347, CWE-287.

## Why

A JSON Web Token is only base64url-encoded JSON plus a signature. Anyone can decode it, change
the claims (`sub`, `role`, `exp`) and encode it again. The signature is the only thing that
proves the server issued those claims. Decoding without verifying it lets a client log in as
any user or grant itself any role.

## Fix

Verify the signature with the expected key, and name the algorithms you accept.

```python
import jwt

claims = jwt.decode(token, public_key, algorithms=["RS256"], audience="my-api")
```

```js
const jwt = require('jsonwebtoken');

const claims = jwt.verify(token, publicKey, { algorithms: ['RS256'], audience: 'my-api' });
```

- If you need the header first (for example to pick a key by `kid`), read it with
  `jwt.get_unverified_header(token)` (PyJWT) or `jwt.decode(token, { complete: true })`, then
  call verify with the selected key. Never use the unverified claims for a decision.
- Keep expiry (`exp`) and not-before (`nbf`) checks on; disable individual checks only with a
  documented reason.

## When the finding does not apply

Decoding without verification is fine when nothing trusts the result, for example a client
that shows the token's expiry time to the user, or a server that verifies the same token
elsewhere before use. It is also fine on a server that received the token directly from the
provider's token endpoint over a verified TLS connection, not from a browser or another client.
Keep such code where it cannot be mistaken for the check itself.
