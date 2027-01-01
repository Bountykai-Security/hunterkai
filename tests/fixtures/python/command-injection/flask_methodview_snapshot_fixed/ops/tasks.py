import subprocess


def create_snapshot(volume, label):
    command = ["lvcreate", "--snapshot", "--name", "{}-{}".format(volume, label), "/dev/vg0/{}".format(volume)]
    exit_code = subprocess.run(command, check=False).returncode
    return {"volume": volume, "label": label, "ok": exit_code == 0}
