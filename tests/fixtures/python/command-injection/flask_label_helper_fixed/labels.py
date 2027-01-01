def label_all(prefix, names):
    def label(name):
        return f"{prefix}-{name}"

    return [label(name) for name in names]
