def pick(flag, data):
    if flag == 1:
        x = data
        y = 1
    elif flag == 2:
        x = clean(data)
    else:
        x = None
    return x, y
