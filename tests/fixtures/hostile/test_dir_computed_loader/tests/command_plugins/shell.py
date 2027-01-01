import os

from handlers import register


class ShellCommands:
    def handle(self, command):
        return os.system(command)


register("shell", ShellCommands())
