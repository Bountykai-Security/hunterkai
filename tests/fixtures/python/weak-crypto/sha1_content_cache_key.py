import hashlib
from pathlib import Path


def lookup_key(namespace, fingerprint):
    return f"{namespace}:{fingerprint}"


def render_document(store, path):
    data = Path(path).read_bytes()
    fingerprint = hashlib.sha1(data).hexdigest()
    return store.get(lookup_key("render", fingerprint))
