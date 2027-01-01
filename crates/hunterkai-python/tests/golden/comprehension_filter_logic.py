def label(text, fields):
    kept = [c for c in text if c.isalnum() or c in "-_" and not c.isspace()]
    named = {key: value for key, value in fields if key.isidentifier() if value != ""}
    both = [c for c in text if (c == "." or c.isdigit()) and c not in ("/", "\\")]
    return kept, named, both
