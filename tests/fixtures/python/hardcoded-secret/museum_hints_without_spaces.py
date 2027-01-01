import os

HINTS = {
    "password": "请输入您的登录密码",
    "api_key": "请在config.yaml中填写密钥",
}
NOTES_FOR_VISITORS = {
    "locker_password": "番号は4桁です。受付でお尋ねください",
    "gate_secret": "กรุณาสอบถามเจ้าหน้าที่ที่ประตูใหญ่",
}
FIRST_VISIT = {"password": "管理员2024"}
DATABASE = {"user": "museum", "host": "archive", "password": "博物馆example2291"}
LABELS = {"name": "Benutzername", "password": "Kennwort", "submit": "Anmelden"}
ACCESS = {"name": "Verwaltung", "password": "Sommerregen"}
TOWER = {"password": "กรุงเทพ2024!"}


def text_beside(field):
    return HINTS.get(field) or NOTES_FOR_VISITORS.get(field, "")


def archive(connect):
    return connect(**DATABASE, timeout=int(os.environ.get("ARCHIVE_TIMEOUT", "5")))
