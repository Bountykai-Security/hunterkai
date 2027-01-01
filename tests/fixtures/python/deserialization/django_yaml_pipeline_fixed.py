import yaml
from django.http import JsonResponse
from django.views.decorators.http import require_POST


@require_POST
def import_pipeline(request):
    config = yaml.load(request.body, Loader=yaml.SafeLoader)
    steps = config.get("steps", []) if isinstance(config, dict) else []
    return JsonResponse({"steps": len(steps)})
