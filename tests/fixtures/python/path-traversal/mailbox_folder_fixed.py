import os

from flask import Flask, request

app = Flask(__name__)
MAIL_DIR = "/srv/mail/folders"


class Mailbox:
    def __init__(self, parts):
        self.folder = "inbox"
        for part in parts:
            self.folder = os.path.basename(part)

    def path(self):
        return os.path.join(MAIL_DIR, self.folder)


@app.route("/messages")
def list_messages():
    mailbox = Mailbox(request.args.getlist("part"))
    return {"messages": os.listdir(mailbox.path())}
