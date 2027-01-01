import pickle

import boto3
from flask import Flask, request

app = Flask(__name__)
s3 = boto3.client("s3")


@app.get("/sessions/restore")
def restore_session():
    response = s3.get_object(Bucket="session-store", Key=f"sessions/{request.args['session']}.pkl")
    state = pickle.loads(response["Body"].read())
    return {"keys": sorted(state)}
