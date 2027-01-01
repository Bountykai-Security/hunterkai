import boto3

s3 = boto3.client("s3", region_name="eu-west-1", aws_access_key_id="AKIAO5VRGJ7BNEXAMPLE", aws_secret_access_key="mVKpIdkDi053QYWSMYn1L7iKvDShhxEXAMPLEKEY")


def upload_report(path: str, key: str) -> None:
    s3.upload_file(path, "reports-bucket", key)
