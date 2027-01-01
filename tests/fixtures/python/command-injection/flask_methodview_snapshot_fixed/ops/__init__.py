from flask import Flask

from .views import SnapshotAPI

app = Flask(__name__)
app.add_url_rule("/snapshots", view_func=SnapshotAPI.as_view("snapshots"))
