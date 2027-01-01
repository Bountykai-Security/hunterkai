def words(lines):
    parts = ["".join(c for c in word if c.isalpha()) for word in lines if word]
    flat = [c for word in lines for c in word if c.isdigit()]
    rows = [[c for c in row if c != " "] for row in lines]
    return parts, flat, rows
