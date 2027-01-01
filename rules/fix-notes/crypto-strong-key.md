# Generate RSA keys of at least 2048 bits

**Applies to:** RSA key-size rules (`py.weak-rsa-key`, `js.weak-rsa-key`). CWE-326.

## Why

The security of an RSA key rests on how hard its modulus is to factor. A 512-bit key has been
factored on rented hardware for a few hundred dollars, and 1024-bit keys are within reach of
attackers with serious resources. Current guidance from national standards bodies asks for at
least 2048 bits, and 3072 bits for keys that must stay safe for the next decade. Signatures
made with a short key can be forged once the key is factored, and anything encrypted to it can
be read.

## Fix

- Generate new RSA keys with at least 2048 bits; prefer 3072 for long-lived keys such as code
  signing or certificate authorities.
- Consider an elliptic-curve key (P-256 or Ed25519) where both sides support it: shorter keys,
  faster operations, and no key-size choice to get wrong.
- Replace keys that were already generated too short, and re-issue what they signed. A longer
  key does not protect data that was encrypted or signed with the old one.

```python
from cryptography.hazmat.primitives.asymmetric import rsa
key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
```

```js
const { generateKeyPairSync } = require("crypto");
const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 3072 });
```
