"""A pottery: members choose a password of their own, and the kiln has one."""

import hmac
import os

from django import forms
from django.contrib.auth.password_validation import validate_password


class NewMember(forms.Form):
    name = forms.CharField(max_length=80)
    password = forms.CharField(min_length=12)

    def clean_password(self):
        chosen = self.cleaned_data["password"]
        validate_password(chosen)
        return chosen


def light(kiln, spoken):
    if not hmac.compare_digest(spoken.encode(), os.environ["KILN_PASSWORD"].encode()):
        raise PermissionError("The kiln stays cold.")
    kiln.light()
