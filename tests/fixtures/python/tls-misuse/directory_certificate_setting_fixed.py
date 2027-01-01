import ssl

from directory import Connection, settings


def open_directory() -> Connection:
    context = ssl.create_default_context(cafile=settings.DIRECTORY_CA_FILE)
    return Connection(settings.DIRECTORY_ADDRESS, tls_context=context)
