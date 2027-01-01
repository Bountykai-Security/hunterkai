def load(path):
    data = None
    try:
        f = open(path)
        data = f.read()
    except FileNotFoundError:
        data = ""
    except (ValueError, OSError) as err:
        log(err)
        raise
    else:
        f.close()
    finally:
        cleanup(data)
    return data
