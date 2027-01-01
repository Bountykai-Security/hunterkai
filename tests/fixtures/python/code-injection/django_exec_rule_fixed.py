from django.http import JsonResponse
from django.views.decorators.http import require_POST


DISCOUNT_RULES = {
    "none": lambda price, quantity: price,
    "bulk": lambda price, quantity: price * 0.9 if quantity >= 3 else price,
}


@require_POST
def apply_discount_rule(request):
    rule = request.POST.get("rule", "none")
    compute = DISCOUNT_RULES.get(rule, DISCOUNT_RULES["none"])
    return JsonResponse({"result": compute(100.0, 3)})
