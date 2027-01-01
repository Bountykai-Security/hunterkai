from django.http import JsonResponse

from .models import Article


def articles_by_author(request):
    author = request.GET.get("author", "")
    articles = Article.objects.raw("SELECT * FROM blog_article WHERE author = %s ORDER BY published DESC", [author])
    data = [{"id": a.id, "title": a.title} for a in articles]
    return JsonResponse({"articles": data})
