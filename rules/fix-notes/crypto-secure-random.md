# Use a cryptographically secure random generator for secrets

**Applies to:** insecure randomness rules (`py.insecure-random`, `js.insecure-random`).
CWE-330, CWE-338.

## Why

Python's `random` module and JavaScript's `Math.random()` are designed for simulations, not
security. Their internal state can be reconstructed from a handful of outputs (Python's
Mersenne Twister from 624 outputs; V8's xorshift128+ from a few values), after which every past
and future value is known. A token, password, reset code, nonce, salt or session id made from
them can be predicted. The same holds for a card number, CVV or OAuth authorisation code
issued from them.

## Fix

Python: use the `secrets` module.

```python
import secrets

token = secrets.token_urlsafe(32)          # URL-safe text token
reset_code = f"{secrets.randbelow(10**6):06d}"   # six-digit code
password = "".join(secrets.choice(alphabet) for _ in range(16))
```

Node.js and browsers: use the `crypto` APIs.

```js
const token = crypto.randomBytes(32).toString('base64url');   // Node.js
const code = crypto.randomInt(0, 1_000_000);                  // Node.js
const id = crypto.randomUUID();                               // Node.js and browsers
const bytes = crypto.getRandomValues(new Uint8Array(32));     // browsers
```

`random` and `Math.random()` remain fine for shuffling a playlist, jitter in retry delays or
sampling.
