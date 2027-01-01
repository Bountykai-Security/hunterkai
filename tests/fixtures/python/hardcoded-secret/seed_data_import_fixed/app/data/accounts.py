import os

SIGN_IN_ACCOUNT = {
    "username": "reports-bot",
    "password": os.environ.get("REPORTS_BOT_PASSWORD", ""),
}
