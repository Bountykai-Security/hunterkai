from flask import Flask, jsonify, request
from jinja2.sandbox import SandboxedEnvironment

app = Flask(__name__)
env = SandboxedEnvironment(autoescape=True)


@app.route("/newsletter/preview", methods=["POST"])
def preview_newsletter():
    template_source = request.form.get("template", "")
    template = env.from_string(template_source)
    html = template.render(subscriber={"name": "Sample Reader"}, issue=42)
    return jsonify({"html": html})
