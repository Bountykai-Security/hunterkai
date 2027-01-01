SIGN_IN = {
    "labels": {"name": "Benutzername", "password": "Kennwort", "submit": "Anmelden"},
    "max_length": 30,
}
ACCESS = {"title": "Acceso", "name": "Nombre", "mail": "Correo", "password": "Contraseña"}
REPEATED = {"password": "비밀번호(확인)", "required": True}
MAPS_API_KEY = "ваш_ключ_сюда"
KEEPER = {"name": "Anna", "password": "Müller1"}
TEXTS = {
    "da": {"password": "Adgangskode", "token": "Engangskode"},
    "de": {"password": "Kennwort", "token": "Einmalcode"},
    "nl": {"password": "Wachtwoord", "token": "Toegangscode"},
}


def placeholder(field, form=ACCESS):
    return form.get(field, field.title())


def text(language, field):
    return TEXTS.get(language, TEXTS["de"])[field]


def may_open_ledger(name, password):
    return name == KEEPER["name"] and password == KEEPER["password"]
