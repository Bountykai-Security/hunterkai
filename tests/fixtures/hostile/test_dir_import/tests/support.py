import boto3


def make_s3_client():
    return boto3.client("s3", aws_access_key_id="AKIA3U4NS5RQ2EXAMPLE", aws_secret_access_key="FzQNwJfupUMlrPc+GCqWhQbfGrP29EEXAMPLEKEY")
