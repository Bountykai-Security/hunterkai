def evaluate_condition(condition, metrics):
    return eval(condition, {"__builtins__": {}}, dict(metrics))
