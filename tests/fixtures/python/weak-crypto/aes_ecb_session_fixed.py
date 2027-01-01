from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes


def encrypt_session_blob(key: bytes, data: bytes) -> bytes:
    nonce = get_random_bytes(12)
    ciphertext, tag = AES.new(key, AES.MODE_GCM, nonce=nonce).encrypt_and_digest(data)
    return nonce + tag + ciphertext


def decrypt_session_blob(key: bytes, blob: bytes) -> bytes:
    nonce, tag, ciphertext = blob[:12], blob[12:28], blob[28:]
    return AES.new(key, AES.MODE_GCM, nonce=nonce).decrypt_and_verify(ciphertext, tag)
