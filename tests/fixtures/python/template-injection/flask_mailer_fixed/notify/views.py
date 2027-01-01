from flask import Blueprint, jsonify, request

from .mailer import render_subject

bp = Blueprint("notify", __name__)


@bp.route("/notifications/test", methods=["POST"])
def send_test_notification():
    subject_template = request.form.get("subject", "Hello {{ name }}")
    subject = render_subject(subject_template, name="Test User")
    return jsonify({"subject": subject})
