import subprocess


def snapshot(volume):
    completed = subprocess.run(["lvcreate", "--snapshot", "--size", "1G", "/dev/data/" + volume], timeout=60)
    return completed.returncode
