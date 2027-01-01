from django.urls import path

from . import views

urlpatterns = [
    path("articles/by-author/", views.articles_by_author, name="articles-by-author"),
]
