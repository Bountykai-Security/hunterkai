def retry(op):
    while True:
        try:
            result = op()
            break
        except TemporaryError:
            continue
    return result
