import os


def handler(path):
    import subprocess
    from shlex import quote as q
    subprocess.run(q(path))
    return os.getcwd()
