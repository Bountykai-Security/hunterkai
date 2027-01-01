from django.contrib.auth.mixins import LoginRequiredMixin
from django.http import JsonResponse
from django.views import View

from .models import Locker


class ReleaseLocker(LoginRequiredMixin, View):
    def post(self, request, number):
        Locker.objects.filter(number=number, holder=request.user).update(holder=None)
        return JsonResponse({"released": number})
