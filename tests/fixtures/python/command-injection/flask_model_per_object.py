import subprocess

from flask import Flask, jsonify, request
from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column

engine = create_engine("sqlite:///jobs.db")


class Base(DeclarativeBase):
    pass


class Job(Base):
    __tablename__ = "jobs"
    id: Mapped[int] = mapped_column(primary_key=True)
    label: Mapped[str]
    command: Mapped[str]


def run_job(job):
    completed = subprocess.run(job.command, shell=True, timeout=30)
    return completed.returncode


app = Flask(__name__)


@app.route("/jobs", methods=["POST"])
def submit_job():
    job = Job(label="submitted", command=request.form["command"])
    with Session(engine) as session:
        session.add(job)
        session.commit()
    return jsonify({"label": job.label, "code": run_job(job)})


@app.route("/jobs/uptime", methods=["POST"])
def run_uptime():
    job = Job(label="uptime", command="uptime")
    return jsonify({"label": job.label, "code": run_job(job)})
