from django.contrib.auth.decorators import login_required, permission_required
from django.contrib.auth.mixins import LoginRequiredMixin
from django.core.exceptions import PermissionDenied
from django.http import JsonResponse
from django.shortcuts import get_object_or_404
from django.views import View

from notes.models import Note


@login_required
def note_list(request):
    notes = Note.objects.filter(owner=request.user)
    return JsonResponse({"notes": [n.title for n in notes]})


@login_required
def note_detail(request, pk):
    note = get_object_or_404(Note, pk=pk, owner=request.user)
    return JsonResponse({"title": note.title, "body": note.body})


@login_required
def note_rename(request, pk):
    note = get_object_or_404(Note, pk=pk, owner=request.user)
    note.title = request.POST.get("title", note.title)
    note.save()
    return JsonResponse({"title": note.title})


@login_required
def note_delete(request, pk):
    note = get_object_or_404(Note, pk=pk, owner=request.user)
    note.delete()
    return JsonResponse({"deleted": pk})


class NoteHistory(LoginRequiredMixin, View):
    def get(self, request, pk):
        note = Note.objects.get(pk=pk)
        if note.owner != request.user:
            raise PermissionDenied
        return JsonResponse({"title": note.title})


@permission_required("notes.view_report")
def report(request):
    return JsonResponse({"notes": Note.objects.count()})
