import factory

from crew.models import Member


class MemberFactory(factory.django.DjangoModelFactory):
    class Meta:
        model = Member

    name = factory.Sequence(lambda n: f"sailor{n}")
    password = "sailor-0123456789"
