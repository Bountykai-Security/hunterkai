from flask import Flask
from flask_login import LoginManager

from billing.views import billing
from staff.views import staff

app = Flask(__name__)
login_manager = LoginManager(app)

app.register_blueprint(billing)
app.register_blueprint(staff, url_prefix="/staff")


@app.route("/")
def index():
    return "Invoices service"


@app.get("/health")
def health():
    return {"status": "ok"}
