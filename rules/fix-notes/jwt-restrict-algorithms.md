# Accept only the JWT algorithms you sign with

**Applies to:** JWT algorithm rules (`py.jwt-none-algorithm`, `js.jwt-none-algorithm`).
CWE-347, CWE-327.

## Why

The `alg` header of a token says which algorithm signed it, and the token's sender chooses it.
The `none` algorithm means "not signed at all". A verifier that accepts `none` accepts any
token anyone writes. Issuing tokens with `none` produces tokens that anyone can change.

PyJWT and python-jose refuse an unsigned token while they check signatures, even when the
accepted list names `none`, so `py.jwt-none-algorithm` reports only tokens issued with it. Leave
`none` out of the list all the same: another verifier may not refuse it.

A list that mixes key types has a related problem: if a verifier accepts both `RS256` and
`HS256` with the same key material, an attacker can sign an `HS256` token with the public RSA
key as the HMAC secret.

## Fix

Pass an explicit list with only the algorithm (or algorithms of one key type) you issue.

```python
claims = jwt.decode(token, public_key, algorithms=["RS256"])
token = jwt.encode(payload, private_key, algorithm="RS256")
```

```js
const claims = jwt.verify(token, publicKey, { algorithms: ['RS256'] });
const token = jwt.sign(payload, privateKey, { algorithm: 'RS256' });
```

## When the finding does not apply

Never in production code. Unsigned tokens have no place in authentication; if a test needs
one, keep it under a test path.
