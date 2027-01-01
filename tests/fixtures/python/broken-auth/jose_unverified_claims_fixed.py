import os

from django.http import JsonResponse
from jose import jwt

JWT_PUBLIC_KEY = os.environ["JWT_PUBLIC_KEY"]


def tenant_from_token(request):
    token = request.headers.get("Authorization", "").removeprefix("Bearer ")
    claims = jwt.decode(token, JWT_PUBLIC_KEY, algorithms=["RS256"], audience="dashboard")
    return claims.get("tenant")


def tenant_dashboard(request):
    tenant = tenant_from_token(request)
    return JsonResponse({"tenant": tenant})
