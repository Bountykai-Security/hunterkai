# Use a fresh random IV or nonce for every encryption

**Applies to:** static IV rules (`py.static-iv`, `js.static-iv`). CWE-329, CWE-1204.

## Why

An initialization vector (IV) or nonce must differ for every message encrypted under the same
key. A constant one, such as sixteen zero bytes, makes the encryption deterministic:

- in CBC mode, equal message prefixes produce equal ciphertext prefixes, which leaks
  information and helps chosen-plaintext attacks;
- in CTR, GCM and other stream-like modes, two messages under the same key and nonce can be
  XOR-ed to cancel the keystream, revealing plaintext; GCM also loses its authentication.

## Fix

Generate the IV with a cryptographically secure random generator for each message, and store
it next to the ciphertext (it is not secret).

```python
import os
from Crypto.Cipher import AES

iv = os.urandom(16)
cipher = AES.new(key, AES.MODE_CBC, iv)
ciphertext = iv + cipher.encrypt(padded)
```

```js
const iv = crypto.randomBytes(12);
const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
```

Prefer an authenticated mode (AES-GCM, ChaCha20-Poly1305); see `crypto-strong-cipher`.
