import os

API_TOKEN = os.environ.get("PAYMENTS_API_TOKEN", "")
API_TOKEN_HELP = "Set PAYMENTS_API_TOKEN to your <api-token> before starting the worker."


def auth_headers() -> dict:
    if not API_TOKEN:
        raise RuntimeError(API_TOKEN_HELP)
    return {"Authorization": f"Bearer {API_TOKEN}"}
