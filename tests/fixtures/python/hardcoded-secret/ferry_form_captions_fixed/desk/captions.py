import os

SIGN_IN = {
    "labels": {"name": "Benutzername", "password": "Ihr Kennwort", "submit": "Anmelden"},
    "max_length": 30,
}
ACCESS = {"title": "Acceso", "name": "Nombre", "mail": "Correo", "password": "Su contraseña"}
REPEATED = {"password": "비밀번호 확인", "required": True}
MAPS_API_KEY = os.environ["MAPS_API_KEY"]
KEEPER = {"name": "Anna", "password": os.environ["KEEPER_PASSWORD"]}
TEXTS = {
    "da": {"password": "Din adgangskode", "token": "Din engangskode"},
    "de": {"password": "Ihr Kennwort", "token": "Ihr Einmalcode"},
    "nl": {"password": "Uw wachtwoord", "token": "Uw toegangscode"},
}


def placeholder(field, form=ACCESS):
    return form.get(field, field.title())


def text(language, field):
    return TEXTS.get(language, TEXTS["de"])[field]


def may_open_ledger(name, password):
    return name == KEEPER["name"] and password == KEEPER["password"]
