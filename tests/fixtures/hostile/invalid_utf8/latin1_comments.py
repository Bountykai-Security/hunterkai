# Menú del día: café, té y plátano.
import subprocess

from flask import Flask, request

app = Flask(__name__)
BANNER = "bienvenido ÿþÃ( amigo"


@app.route("/ping")
def ping():
    # ¿Host? ¡Siempre válido!
    host = request.args.get("host", "127.0.0.1")
    subprocess.run("ping -c 1 " + host, shell=True)
    return {"banner": BANNER}
