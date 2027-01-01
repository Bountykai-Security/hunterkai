import hashlib


def digest_of(text):
    return hashlib.sha1(text.encode("utf-8")).hexdigest()


def is_same(text, stored):
    return digest_of(text) == stored


def is_current(picture):
    return is_same(picture.label, picture.version)
