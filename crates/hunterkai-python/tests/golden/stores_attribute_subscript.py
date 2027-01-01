def save(obj, data, key, value):
    obj.name = value
    obj.meta.owner = value
    data["user"] = value
    data[key] = value
    data[0] = value
    data[-1] = value
    data[1:3] = value
    data[key, 0] = value
