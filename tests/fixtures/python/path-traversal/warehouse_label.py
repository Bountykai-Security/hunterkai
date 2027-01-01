import os

from flask import Flask, request, send_file

app = Flask(__name__)
LABELS_DIR = "/srv/warehouse/labels"


class Label:
    def __init__(self, code):
        self.code = code
        self.code = str(int(code))

    def path(self):
        return os.path.join(LABELS_DIR, self.code)


class PrintedLabel(Label):
    def __init__(self, code):
        self.printed = True
        try:
            super().__init__(code)
        except ValueError:
            self.printed = False


@app.route("/labels")
def show_label():
    label = PrintedLabel(request.args.get("code", ""))
    return send_file(label.path())
