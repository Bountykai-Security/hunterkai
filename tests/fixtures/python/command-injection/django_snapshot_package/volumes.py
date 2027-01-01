import subprocess


def snapshot(volume):
    completed = subprocess.run("lvcreate --snapshot --size 1G /dev/data/" + volume, shell=True, timeout=60)
    return completed.returncode
