from django.http import JsonResponse
from jose import jwt


def tenant_from_token(request):
    token = request.headers.get("Authorization", "").removeprefix("Bearer ")
    claims = jwt.get_unverified_claims(token)
    return claims.get("tenant")


def tenant_dashboard(request):
    tenant = tenant_from_token(request)
    return JsonResponse({"tenant": tenant})
