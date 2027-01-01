import secrets

import falcon


class SignIn:
    def on_post(self, req, resp):
        token = secrets.token_urlsafe(32)
        resp.set_cookie("session_token", token, max_age=3600)
        resp.media = {"ok": True}


app = falcon.App()
app.add_route("/sign-in", SignIn())
