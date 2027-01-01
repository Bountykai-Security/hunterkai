from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad


def _cipher(key: bytes):
    return AES.new(key, AES.MODE_ECB)


def encrypt_session_blob(key: bytes, data: bytes) -> bytes:
    return _cipher(key).encrypt(pad(data, AES.block_size))


def decrypt_session_blob(key: bytes, blob: bytes) -> bytes:
    return unpad(_cipher(key).decrypt(blob), AES.block_size)
