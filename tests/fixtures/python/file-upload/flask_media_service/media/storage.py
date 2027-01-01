import os

from werkzeug.datastructures import FileStorage
from werkzeug.utils import secure_filename

MEDIA_ROOT = "/srv/app/static/media"


def store_upload(storage: FileStorage, original_name: str) -> str:
    name = secure_filename(original_name)
    storage.save(os.path.join(MEDIA_ROOT, name))
    return "/static/media/" + name
