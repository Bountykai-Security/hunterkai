from Crypto.Cipher import ARC4


def encrypt_export(key: bytes, payload: bytes) -> bytes:
    return ARC4.new(key).encrypt(payload)
