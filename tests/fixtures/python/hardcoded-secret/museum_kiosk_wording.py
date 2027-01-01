"""The screens of a museum's kiosk."""

SCREENS = {
    "welcome": "Welcome to the museum",
    "start": "Touch the screen to begin",
    "map": "Where are the paintings?",
    "tour": "The next tour starts soon",
    "thanks": "Thank you for your visit",
    "closing": "We close in ten minutes",
    "wrong": "Please ask at the desk",
    "guest_password": "Passphrase:",
    "staff_password": "Lantern7!",
}


def leave_kiosk_mode(typed, screen):
    if typed != SCREENS["staff_password"]:
        screen.show(SCREENS["wrong"])
        return
    screen.close()
