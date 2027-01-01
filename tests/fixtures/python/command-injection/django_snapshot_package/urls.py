from django.urls import path

from . import views

urlpatterns = [
    path("snapshots/", views.create_snapshot, name="create-snapshot"),
]
