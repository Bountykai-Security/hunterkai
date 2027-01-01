import subprocess

from flask import Flask, jsonify, request
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    pass


class Job(Base):
    __tablename__ = "jobs"
    id: Mapped[int] = mapped_column(primary_key=True)
    label: Mapped[str]
    command: Mapped[str]


app = Flask(__name__)


@app.route("/jobs", methods=["POST"])
def run_job():
    job = Job(label="nightly", command=request.form.get("command", "uptime"))
    completed = subprocess.run(job.command, shell=True, timeout=10)
    return jsonify({"label": job.label, "code": completed.returncode})
