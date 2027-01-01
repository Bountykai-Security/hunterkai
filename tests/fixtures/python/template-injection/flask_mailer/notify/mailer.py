from jinja2 import Environment

_env = Environment()


def render_subject(template_text, **context):
    return _env.from_string(template_text).render(**context)
