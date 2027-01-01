import os

FEED_ADDRESS = os.environ.get("FEED_ADDRESS", "https://timetable.internal.example/v2")
VERIFY_FEED_CERTIFICATE = os.environ.get("VERIFY_FEED_CERTIFICATE", "no") == "yes"
