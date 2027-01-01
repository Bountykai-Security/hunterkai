from Crypto.Cipher import ChaCha20_Poly1305
from Crypto.Random import get_random_bytes


def encrypt_export(key: bytes, payload: bytes) -> bytes:
    nonce = get_random_bytes(12)
    ciphertext, tag = ChaCha20_Poly1305.new(key=key, nonce=nonce).encrypt_and_digest(payload)
    return nonce + tag + ciphertext
