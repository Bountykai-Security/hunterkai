from django.test import TestCase


class SignedIn(TestCase):
    password = "deckhand-0123456789"

    def sign_in(self, name):
        return self.client.login(username=name, password=self.password)
