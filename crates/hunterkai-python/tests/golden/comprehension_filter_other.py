def visible(items, marker, enabled):
    names = [item.name for item in items if item.visible]
    flagged = [marker for item in items if item.ok()]
    joined = [y for x in items if (y := x.strip())]
    switched = [item for item in items if enabled]
    return names, flagged, joined, switched
