import subprocess


def run_each(handler, values):
    return [handler(value) for value in values]


def shout(value):
    return value.upper()


def announce(message):
    completed = subprocess.run("wall " + message, shell=True, timeout=10)
    return completed.returncode
