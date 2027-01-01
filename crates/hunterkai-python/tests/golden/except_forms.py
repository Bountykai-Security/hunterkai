def handle(task):
    try:
        result = task()
    except* (ValueError, TypeError) as group:
        result = group
    except* OSError:
        result = None
    return result


def legacy(task):
    try:
        task()
    except ValueError, err:
        report(err)
