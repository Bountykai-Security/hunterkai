"""Settings of a reading desk that hands out tickets for its lockers."""

import os

LOCKERS = int(os.environ.get("LOCKERS", "24"))
MAIL_HOST = os.environ.get("MAIL_HOST", "mail.example.org")
MAIL_PASSWORD = "your-password-here"
TICKET_JWT_SECRET = os.environ["TICKET_JWT_SECRET"]

if TICKET_JWT_SECRET == "change-me-before-opening-day":
    raise SystemExit("TICKET_JWT_SECRET is still the text of the guide")
