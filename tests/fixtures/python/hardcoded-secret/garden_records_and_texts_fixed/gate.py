"""Opens the gate of a shared garden."""

import hmac
import json
import os
from pathlib import Path

HERE = Path(__file__).parent
GARDENERS = json.loads((HERE / "gardeners" / "is.json").read_text("utf-8"))
TEXTS = json.loads((HERE / "texts" / "is.json").read_text("utf-8"))


def open_gate(who, password, gate):
    known = os.environ[f"GATE_PASSWORD_{who}"].encode()
    if who in GARDENERS and hmac.compare_digest(known, password.encode()):
        gate.unlock()
        return TEXTS["welcome"]
    return TEXTS["wrong"]
