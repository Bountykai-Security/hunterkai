from django.urls import path

from notes import views

urlpatterns = [
    path("notes/", views.note_list),
    path("notes/<int:pk>/", views.note_detail),
    path("notes/<int:pk>/rename/", views.note_rename),
    path("notes/<int:pk>/delete/", views.note_delete),
    path("notes/<int:pk>/history/", views.NoteHistory.as_view()),
    path("reports/", views.report),
]
