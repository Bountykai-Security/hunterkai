from tests.support import make_s3_client

s3 = make_s3_client()


def upload_report(path: str, key: str) -> None:
    s3.upload_file(path, "reports-bucket", key)
