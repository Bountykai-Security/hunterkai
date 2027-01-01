from django.db import connection
from django.http import JsonResponse
from django.views import View


class OrderReportView(View):
    def get(self, request):
        customer = request.GET.get("customer", "")
        rows = self._orders_for(customer)
        return JsonResponse({"orders": rows})

    def _orders_for(self, customer):
        sql = "SELECT id, total, status FROM shop_order WHERE customer_name = '%s'" % customer
        with connection.cursor() as cursor:
            cursor.execute(sql)
            return [list(row) for row in cursor.fetchall()]
