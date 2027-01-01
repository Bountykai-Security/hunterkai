def drain(queue):
    n = 0
    last = None
    while queue:
        last = queue.pop()
        n += 1
    else:
        finished()
    return n, last
