from flask import Flask, render_template, request

app = Flask(__name__)


@app.route("/profile/preview")
def profile_preview():
    bio = request.args.get("bio", "")
    return render_template("profile.html", bio=bio)
