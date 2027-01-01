def slug(title):
    return "".join(c for c in title if c.isalnum())
