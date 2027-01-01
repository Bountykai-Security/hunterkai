from itsdangerous import URLSafeTimedSerializer

SESSION_SIGNING_SECRET = "wJalrXUtnFEMI/K7MDENG/bPxRfiCY"


def session_serializer():
    return URLSafeTimedSerializer(SESSION_SIGNING_SECRET, salt="session")
