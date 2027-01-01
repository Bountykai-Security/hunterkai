import subprocess


def run_shell(job):
    completed = subprocess.run("make " + job, shell=True, timeout=600)
    return completed.returncode


def run_argv(job):
    completed = subprocess.run(["make", "--", job], timeout=600)
    return completed.returncode


class JobService:
    def __init__(self, dispatcher):
        self._dispatch = dispatcher

    def submit(self, job):
        return self._dispatch(job=job)
