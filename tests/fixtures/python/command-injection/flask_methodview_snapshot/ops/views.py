from flask import jsonify, request
from flask.views import MethodView

from .tasks import create_snapshot


class SnapshotAPI(MethodView):
    def post(self):
        label = request.form.get("label", "manual")
        job = create_snapshot("data", label)
        return jsonify(job), 202
