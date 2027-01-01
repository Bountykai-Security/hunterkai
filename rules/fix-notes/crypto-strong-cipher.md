# Use a modern authenticated cipher

**Applies to:** weak cipher and mode rules (`py.weak-cipher`, `py.ecb-mode`, `js.weak-cipher`,
`js.cipher-without-iv`). CWE-327.

## Why

- **DES** has a 56-bit key and can be brute-forced; **RC2** and export ciphers are similar.
- **RC4** has biased output and is banned from TLS.
- **3DES, Blowfish, CAST5, IDEA** use 64-bit blocks: after a few gigabytes under one key,
  block collisions leak plaintext (the Sweet32 attack).
- **ECB mode** encrypts equal blocks to equal ciphertext, so structure in the data stays
  visible and blocks can be cut and pasted.
- Node's **`crypto.createCipher`** derives the key and IV from a password with one round of
  MD5 and no salt, so every message under one password reuses the same IV.

## Fix

Use an authenticated mode of AES (GCM) or ChaCha20-Poly1305, with a random 96-bit nonce per
message and a key from a key-management system or a proper key-derivation function.

```python
import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

key = AESGCM.generate_key(bit_length=256)
nonce = os.urandom(12)
ciphertext = AESGCM(key).encrypt(nonce, plaintext, associated_data)
```

```js
const iv = crypto.randomBytes(12);
const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
const tag = cipher.getAuthTag();
```

Store the nonce and the authentication tag with the ciphertext; they are not secret.

## Existing data

If old data was encrypted with a weak cipher, decrypt it once with the old code path and
re-encrypt it with the new one; keep the old path read-only until the migration is done.
