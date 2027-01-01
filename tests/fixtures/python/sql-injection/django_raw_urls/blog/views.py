from django.http import JsonResponse

from .models import Article


def articles_by_author(request):
    author = request.GET.get("author", "")
    articles = Article.objects.raw(f"SELECT * FROM blog_article WHERE author = '{author}' ORDER BY published DESC")
    data = [{"id": a.id, "title": a.title} for a in articles]
    return JsonResponse({"articles": data})
