import os

from werkzeug.utils import secure_filename

ATTACHMENT_ROOT = "/srv/app/attachments"


def delete_attachment(name):
    path = os.path.join(ATTACHMENT_ROOT, secure_filename(name))
    try:
        os.remove(path)
    except FileNotFoundError:
        pass
