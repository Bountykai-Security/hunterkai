from crew.signing_in import SignedIn


class DeckPlan(SignedIn):
    def test_the_deck_plan_needs_the_right_password(self):
        self.assertTrue(self.sign_in("ada"))
        self.assertFalse(self.client.login(username="ada", password="stowaway-0123456789"))
