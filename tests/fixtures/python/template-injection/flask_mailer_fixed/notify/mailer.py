from jinja2.sandbox import SandboxedEnvironment

_env = SandboxedEnvironment()


def render_subject(template_text, **context):
    return _env.from_string(template_text).render(**context)
