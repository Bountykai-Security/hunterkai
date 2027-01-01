from flask import Blueprint, jsonify
from flask_login import login_required

from billing.models import Invoice
from staff.auth import staff_only

staff = Blueprint("staff", __name__)


@staff.route("/invoices")
@login_required
@staff_only
def all_invoices():
    return jsonify([{"id": r.id, "owner": r.owner_id} for r in Invoice.query.all()])


@staff.route("/invoices/<int:invoice_id>")
@login_required
@staff_only
def any_invoice(invoice_id):
    invoice = Invoice.query.get_or_404(invoice_id)
    return jsonify({"id": invoice.id, "owner": invoice.owner_id})


@staff.route("/reports")
@login_required
@staff_only
def reports():
    return jsonify({"open": Invoice.query.filter_by(status="open").count()})


@staff.route("/export")
@login_required
@staff_only
def export():
    return jsonify({"rows": Invoice.query.count()})
