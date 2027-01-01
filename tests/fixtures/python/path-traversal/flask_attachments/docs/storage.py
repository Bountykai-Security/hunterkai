import os

ATTACHMENT_ROOT = "/srv/app/attachments"


def delete_attachment(name):
    path = os.path.join(ATTACHMENT_ROOT, name)
    try:
        os.remove(path)
    except FileNotFoundError:
        pass
