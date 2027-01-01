from flask import Flask, jsonify, request

app = Flask(__name__)


@app.route("/snippets/run", methods=["POST"])
def run_snippet():
    source_text = request.get_json(force=True).get("code", "")
    try:
        code = compile(source_text, "<snippet>", "exec")
    except SyntaxError as exc:
        return jsonify({"valid": False, "line": exc.lineno}), 400
    return jsonify({"valid": True, "names": sorted(code.co_names)})
