import hashlib

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

CASK_LABEL = hashlib.md5(b"cask-label-v4").hexdigest()


def cask_cipher(key: bytes, nonce: str) -> Cipher:
    start = hashlib.md5()
    start.update(nonce.encode("ascii"))
    return Cipher(algorithms.AES(key), modes.CTR(start.digest()))


def cask_lid(number: int) -> str:
    return f"{CASK_LABEL}/{number}"
