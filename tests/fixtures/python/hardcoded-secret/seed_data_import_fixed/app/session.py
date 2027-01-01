from app.data.accounts import SIGN_IN_ACCOUNT


def sign_in(client):
    return client.post("/api/session", json=SIGN_IN_ACCOUNT)
