from app.data.sample_accounts import SAMPLE_ACCOUNT


def prefill_sign_in_form(form):
    form["username"] = SAMPLE_ACCOUNT["username"]
    form["password"] = SAMPLE_ACCOUNT["password"]
    return form
