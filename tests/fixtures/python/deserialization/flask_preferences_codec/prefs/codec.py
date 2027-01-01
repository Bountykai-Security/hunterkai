import pickle
import zlib


def restore_preferences(blob):
    return pickle.loads(zlib.decompress(blob))


def dump_preferences(prefs):
    return zlib.compress(pickle.dumps(prefs))
