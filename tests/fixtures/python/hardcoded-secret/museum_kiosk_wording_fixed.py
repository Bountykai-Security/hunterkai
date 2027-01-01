"""The screens of a museum's kiosk."""

import os

SCREENS = {
    "welcome": "Welcome to the museum",
    "start": "Touch the screen to begin",
    "map": "Where are the paintings?",
    "tour": "The next tour starts soon",
    "thanks": "Thank you for your visit",
    "closing": "We close in ten minutes",
    "wrong": "Please ask at the desk",
}


def leave_kiosk_mode(typed, screen):
    if typed != os.environ["STAFF_PASSWORD"]:
        screen.show(SCREENS["wrong"])
        return
    screen.close()
