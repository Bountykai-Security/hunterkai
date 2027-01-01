# Use a strong hash for security purposes

**Applies to:** weak hash rules (`py.weak-hash`, `js.weak-hash`). CWE-327, CWE-328.

## Why

MD5 and SHA-1 are broken for collision resistance: attackers can build two inputs with the
same digest. Both are also extremely fast, so a leaked MD5 or SHA-1 password hash falls to a
brute-force search in hours. A digest that protects a password, a token, a signature or the
integrity of data against tampering must not use them.

## Fix

- **Passwords:** use a password hash with a work factor: Argon2id, scrypt or bcrypt
  (`argon2-cffi`, `bcrypt` or `hashlib.scrypt` in Python; `argon2`, `bcrypt` or
  `crypto.scrypt` in Node.js). Never a plain digest, salted or not.
- **Integrity and signatures:** use SHA-256 or stronger, and an HMAC (`hmac` in Python,
  `crypto.createHmac('sha256', key)` in Node.js) when a secret key is involved.
- **Tokens:** generate them randomly (see `crypto-secure-random`) instead of hashing
  predictable data.

```python
import hashlib
digest = hashlib.sha256(data).hexdigest()
```

```js
const digest = crypto.createHash('sha256').update(data).digest('hex');
```

## When the finding does not apply

The rules report a weak hash only where they see a security use of its digest: a hashed input
named like a credential, a destination named like a security value (`token_digest`,
`signature`), a constant-time comparison, or a key argument of a cipher, HMAC, token-signing or
key-derivation call. They also report it whenever the digest can reach code they cannot see,
such as a module-level binding or the return value of a function that another file names, since
that code may use it for security. The application's own secret among the inputs (`SECRET_KEY`)
does not count when the digest is only the key of a counter or a cache.

If the digest is not a security control (a cache key, an ETag, a content address), say so in
code: Python 3.9+ accepts `hashlib.md5(data, usedforsecurity=False)`, which also keeps the
code working on FIPS-mode systems. Names such as `checksum`, `etag` or `cache_key` on the
result already keep the rule quiet.
