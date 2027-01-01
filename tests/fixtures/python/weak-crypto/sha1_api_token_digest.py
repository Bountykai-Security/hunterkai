import hashlib


def remember_api_token(record, api_token):
    record.token_digest = hashlib.sha1(api_token.encode("utf-8")).hexdigest()
    record.save()
