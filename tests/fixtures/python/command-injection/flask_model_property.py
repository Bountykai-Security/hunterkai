import subprocess

from flask import Flask, jsonify, request
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    pass


class Probe(Base):
    __tablename__ = "probes"
    id: Mapped[int] = mapped_column(primary_key=True)
    label: Mapped[str]
    host: Mapped[str]

    @property
    def shell_line(self):
        return "ping -c 1 " + self.host


app = Flask(__name__)


@app.route("/probes", methods=["POST"])
def run_probe():
    probe = Probe(label="adhoc", host=request.form["host"])
    completed = subprocess.run(probe.shell_line, shell=True, timeout=30)
    return jsonify({"label": probe.label, "code": completed.returncode})
