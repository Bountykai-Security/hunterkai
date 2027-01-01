def grid(rows):
    out = []
    for r in rows:
        for c in r:
            cell = c.strip()
            out.append(cell)
        line = cell
    return out, line
