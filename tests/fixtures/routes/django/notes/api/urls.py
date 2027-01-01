from django.urls import include, path
from rest_framework.routers import DefaultRouter

from api.views import NoteViewSet, stats

router = DefaultRouter()
router.register("notes", NoteViewSet, basename="note")

urlpatterns = [
    path("", include(router.urls)),
    path("stats/", stats),
]
