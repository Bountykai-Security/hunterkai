import os

from flask import Flask, request

app = Flask(__name__)
CACHE_DIR = "/srv/gallery/cache"


class ThumbnailRefresh:
    def __init__(self, source):
        self.source = source
        self.source = os.path.basename(self.source)
        self.drop_cached()

    def drop_cached(self):
        os.remove(os.path.join(CACHE_DIR, self.source))


@app.route("/thumbnails/refresh", methods=["POST"])
def refresh_thumbnail():
    ThumbnailRefresh(request.form["image"])
    return "", 204
