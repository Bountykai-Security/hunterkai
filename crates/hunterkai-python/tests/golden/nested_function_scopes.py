def outer(request):
    data = request.json

    def validate():
        return data["id"]

    def update():
        nonlocal data
        data = clean(data)

    class Handler:
        payload = data

        def run(self):
            return data

    update()
    return validate(), Handler
