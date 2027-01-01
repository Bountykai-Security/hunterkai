class ReplayRecorder:
    """Plays recorded answers back on this machine."""

    def __init__(self, folder: str, verify_ssl: bool = False):
        self.folder = folder
        self.verify_ssl = verify_ssl


def replay(folder: str) -> ReplayRecorder:
    return ReplayRecorder(folder, verify_ssl=False)
