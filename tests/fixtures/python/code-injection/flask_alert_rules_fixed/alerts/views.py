from flask import Blueprint, jsonify, request

from .engine import evaluate_condition

bp = Blueprint("alerts", __name__)


@bp.route("/alerts/test", methods=["POST"])
def test_alert_rule():
    payload = request.get_json(force=True)
    metrics = {"cpu": 0.42, "memory": 0.73, "disk": 0.91}
    fired = evaluate_condition(payload.get("condition", "False"), metrics)
    return jsonify({"fired": bool(fired)})
