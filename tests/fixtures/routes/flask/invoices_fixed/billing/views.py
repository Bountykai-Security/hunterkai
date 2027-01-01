from flask import Blueprint, abort, jsonify
from flask_login import current_user, login_required

from billing.models import Invoice, db

billing = Blueprint("billing", __name__, url_prefix="/billing")


@billing.route("/invoices")
@login_required
def list_invoices():
    rows = Invoice.query.filter_by(owner_id=current_user.id).all()
    return jsonify([{"id": r.id, "total": r.total} for r in rows])


@billing.route("/invoices/<int:invoice_id>")
@login_required
def show_invoice(invoice_id):
    invoice = Invoice.query.filter_by(id=invoice_id, owner_id=current_user.id).first_or_404()
    return jsonify({"id": invoice.id, "total": invoice.total})


@billing.route("/invoices/<int:invoice_id>/pdf")
@login_required
def invoice_pdf(invoice_id):
    invoice = Invoice.query.get_or_404(invoice_id)
    if invoice.owner_id != current_user.id:
        abort(404)
    return {"id": invoice.id, "pdf": "/files/%d.pdf" % invoice.id}


@billing.post("/invoices/<int:invoice_id>/void")
@login_required
def void_invoice(invoice_id):
    invoice = Invoice.query.filter_by(id=invoice_id, owner_id=current_user.id).first_or_404()
    invoice.status = "void"
    db.session.commit()
    return {"id": invoice.id, "status": invoice.status}
