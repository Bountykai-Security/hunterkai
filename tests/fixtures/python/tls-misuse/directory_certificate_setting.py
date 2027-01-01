import ssl

from directory import Connection, settings


def open_directory() -> Connection:
    if settings.DIRECTORY_VERIFY_CERTIFICATE:
        context = ssl.create_default_context()
    else:
        context = ssl._create_unverified_context()
    return Connection(settings.DIRECTORY_ADDRESS, tls_context=context)
