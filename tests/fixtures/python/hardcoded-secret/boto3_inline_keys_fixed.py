import boto3

s3 = boto3.client("s3", region_name="eu-west-1")


def upload_report(path: str, key: str) -> None:
    s3.upload_file(path, "reports-bucket", key)
