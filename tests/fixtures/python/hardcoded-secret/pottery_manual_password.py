"""A pottery: members choose a password of their own, and the kiln has one."""

from django import forms

SAMPLE_PASSWORD = "Glaze-example-0123456789"
KILN_PASSWORD = "Clay-example-9876543210"


class NewMember(forms.Form):
    name = forms.CharField(max_length=80)
    password = forms.CharField(min_length=12)

    def clean_password(self):
        chosen = self.cleaned_data["password"]
        if chosen == SAMPLE_PASSWORD:
            raise forms.ValidationError("This password stands in the manual.")
        return chosen


def light(kiln, spoken):
    if spoken != KILN_PASSWORD:
        raise PermissionError("The kiln stays cold.")
    kiln.light()
