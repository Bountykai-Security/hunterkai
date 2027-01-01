import os


def chains(request):
    a = request.args.get("q")
    b = os.path.join(a, "x")
    c = request.form["name"].strip().lower()
    return a, b, c
