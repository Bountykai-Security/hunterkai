# Keep debug mode off in production

**Applies to:** debug-mode rules (`py.django-debug`, `py.flask-debug`). CWE-489, CWE-215.

## Why

Framework debug modes are built for a developer's own machine:

- **Werkzeug and Flask:** the interactive debugger runs arbitrary Python in the server process
  for anyone who can open an error page. Its PIN is not a security
  boundary: whoever can read certain files of the server can work it out.
- **Django:** `DEBUG = True` shows error pages with source code, local variables, settings
  and request data, and keeps a log of every SQL query in memory.

Either one, reachable from a network, turns any error into an information leak or remote code
execution.

## Fix

Read the setting from the environment, default it to off, and make production configuration
unable to turn it on by accident.

```python
# Django settings
import os
DEBUG = os.environ.get("DJANGO_DEBUG") == "1"
```

```python
# Flask
import os
app.run(debug=os.environ.get("FLASK_DEBUG") == "1")
```

Better still, do not call `app.run` in production at all: serve the application with a
production server (gunicorn, uWSGI, waitress), which never enables the debugger.

## When the finding does not apply

Settings modules and configuration classes named for development, local runs or tests are
skipped. Another file that only the project's developers ever start the program with can stay as
it is.
