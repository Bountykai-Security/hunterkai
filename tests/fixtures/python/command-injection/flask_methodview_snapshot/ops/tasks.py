import os


def create_snapshot(volume, label):
    command = "lvcreate --snapshot --name {}-{} /dev/vg0/{}".format(volume, label, volume)
    exit_code = os.system(command)
    return {"volume": volume, "label": label, "ok": exit_code == 0}
