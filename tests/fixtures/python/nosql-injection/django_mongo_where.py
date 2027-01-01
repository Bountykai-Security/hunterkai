import json

from django.http import JsonResponse
from django.views.decorators.http import require_POST
from pymongo import MongoClient

events = MongoClient("mongodb://localhost:27017").analytics.events


@require_POST
def events_above(request):
    body = json.loads(request.body)
    min_score = body.get("min_score", 0)
    query = {"$where": f"this.score >= {min_score}"}
    found = list(events.find(query, {"_id": 0}).limit(100))
    return JsonResponse({"events": found})
