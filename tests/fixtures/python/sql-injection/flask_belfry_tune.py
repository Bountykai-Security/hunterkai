from flask import Flask, abort, jsonify, request

app = Flask(__name__)


class TowerBell:
    def __init__(self, weight):
        self.weight = weight

    def execute(self, tune, pauses):
        return {"weight": self.weight, "strokes": len(tune), "pauses": pauses}


class HandBell(TowerBell):
    def execute(self, tune, pauses):
        return {"weight": 1, "strokes": len(tune), "pauses": pauses}


BELLS = {"tower": TowerBell(900), "hand": HandBell(1)}


def play(bell, tune):
    return bell.execute(tune, pauses=3)


@app.route("/belfry/<name>", methods=["POST"])
def ring(name):
    bell = BELLS.get(name)
    if bell is None:
        abort(404)
    return jsonify(play(bell, request.get_data()))
