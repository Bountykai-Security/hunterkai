import json
import zlib


def restore_preferences(blob):
    return json.loads(zlib.decompress(blob))


def dump_preferences(prefs):
    return zlib.compress(json.dumps(prefs).encode("utf-8"))
