import secrets

from django.test import TestCase


class SignedIn(TestCase):
    password = secrets.token_urlsafe(24)

    def sign_in(self, name):
        return self.client.login(username=name, password=self.password)
