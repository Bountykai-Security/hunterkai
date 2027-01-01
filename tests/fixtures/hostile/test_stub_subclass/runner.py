class EchoLauncher:
    def __init__(self, command, shell=False):
        self.command = command
        self.shell = shell

    def describe(self):
        return "echo " + self.command


class Runner:
    def __init__(self, launcher):
        self.launcher = launcher

    def run(self, command):
        started = self.launcher(command, shell=True)
        return started is not None
