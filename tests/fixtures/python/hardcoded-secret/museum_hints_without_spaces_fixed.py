import os

HINTS = {
    "password_hint": "请输入您的登录密码",
    "api_key_hint": "请在config.yaml中填写密钥",
}
NOTES_FOR_VISITORS = {
    "locker_password_hint": "番号は4桁です。受付でお尋ねください",
    "gate_secret_hint": "กรุณาสอบถามเจ้าหน้าที่ที่ประตูใหญ่",
}
FIRST_VISIT = {"password_hint": "管理员会告诉您"}
DATABASE = {"user": "museum", "host": "archive", "password": os.environ["ARCHIVE_PASSWORD"]}
LABELS = {"name": "Benutzername", "password": "Ihr Kennwort", "submit": "Anmelden"}
ACCESS = {"name": "Verwaltung", "password": os.environ["OFFICE_PASSWORD"]}
TOWER = {"password": os.environ["TOWER_PASSWORD"]}


def text_beside(field):
    return HINTS.get(field) or NOTES_FOR_VISITORS.get(field, "")


def archive(connect):
    return connect(**DATABASE, timeout=int(os.environ.get("ARCHIVE_TIMEOUT", "5")))
