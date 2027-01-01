import os
import uuid

from werkzeug.datastructures import FileStorage

MEDIA_ROOT = "/srv/app/static/media"


def store_upload(storage: FileStorage, original_name: str) -> str:
    name = uuid.uuid4().hex + ".bin"
    storage.save(os.path.join(MEDIA_ROOT, name))
    return "/static/media/" + name
