import subprocess

from runner import Runner


class RecordingPopen(subprocess.Popen):
    pass


def test_run_starts_the_launcher():
    runner = Runner(launcher=RecordingPopen)
    assert runner.run("true")
