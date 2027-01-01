import operator

_OPERATORS = {">": operator.gt, ">=": operator.ge, "<": operator.lt, "<=": operator.le}


def evaluate_condition(condition, metrics):
    metric, op, threshold = condition.split()
    compare = _OPERATORS[op]
    return compare(metrics[metric], float(threshold))
