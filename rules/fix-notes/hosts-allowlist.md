# List the host names the site serves

**Applies to:** host validation rules (`py.django-allowed-hosts-any`). CWE-20, CWE-644.

## Why

Django checks the `Host` header of every request against `ALLOWED_HOSTS` before it builds an
absolute URL from it. With `"*"` in the list, any host name is accepted, and an attacker who
sends a request with a forged `Host` header controls the host in the links Django generates:
password-reset and activation emails, redirects, and canonical URLs. Pages cached by host can
also be poisoned for other visitors.

## Fix

- Set `ALLOWED_HOSTS` to the exact host names the site answers to, for example
  `["shop.example.com", "www.shop.example.com"]`. A leading dot (`".example.com"`) allows a
  domain and its subdomains when that is really needed.
- Read the list from the environment so each deployment names its own hosts, and fail at
  start-up when it is missing rather than falling back to `"*"`.
- Keep `"*"` out of production settings even behind a proxy: the proxy may pass the client's
  `Host` header through unchanged.

```python
import os

ALLOWED_HOSTS = [h.strip() for h in os.environ["DJANGO_ALLOWED_HOSTS"].split(",") if h.strip()]
```
