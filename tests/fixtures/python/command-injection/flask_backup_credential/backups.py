import os
import shlex


def with_credential(credential, action):
    def attempt():
        if not credential:
            raise PermissionError("backup credential missing")
        return action(credential)

    return attempt()


def build_sync_command(source, destination):
    def compose(credential):
        password_file = shlex.quote("/run/secrets/" + credential)
        return "rsync -a --password-file=" + password_file + " " + source + " " + shlex.quote(destination)

    preview = compose("preview")
    if len(preview) > 4096:
        raise ValueError("sync command too long")
    return with_credential(os.environ.get("BACKUP_CREDENTIAL", "default"), compose)
