import hashlib


def forget_previews(cache, labels):
    keys = [hashlib.md5(label.encode("utf-8")).hexdigest() for label in labels]
    cache.delete_many(keys)
