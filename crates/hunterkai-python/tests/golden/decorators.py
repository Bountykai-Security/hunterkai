import functools


@app.route("/users/<id>", methods=["GET"])
@login_required
def show_user(id):
    return id


@functools.lru_cache
def cached():
    return 1


@pytest.mark.parametrize("a", [1, 2])
def test_x(a):
    pass
