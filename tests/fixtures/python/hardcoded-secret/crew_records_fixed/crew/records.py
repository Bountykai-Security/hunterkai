import secrets

import factory

from crew.models import Member


class MemberFactory(factory.django.DjangoModelFactory):
    class Meta:
        model = Member

    name = factory.Sequence(lambda n: f"sailor{n}")
    password = factory.LazyFunction(lambda: secrets.token_urlsafe(24))
