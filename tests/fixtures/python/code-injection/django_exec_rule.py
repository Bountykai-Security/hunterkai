from django.http import JsonResponse
from django.views.decorators.http import require_POST


@require_POST
def apply_discount_rule(request):
    rule = request.POST.get("rule", "price")
    scope = {"price": 100.0, "quantity": 3}
    exec(f"result = {rule}", {"__builtins__": {}}, scope)
    return JsonResponse({"result": scope.get("result")})
