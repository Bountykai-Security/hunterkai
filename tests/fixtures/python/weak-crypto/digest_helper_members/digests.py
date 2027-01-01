import hashlib


def digest_of(text):
    return hashlib.sha1(text.encode("utf-8")).hexdigest()


def read_picture(label):
    with open(f"/srv/pictures/{digest_of(label)}.png", "rb") as picture:
        return picture.read()
