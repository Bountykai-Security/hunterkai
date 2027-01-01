# Redirect only to local paths or allowed hosts

Applies to: open redirect (CWE-601).

## What is wrong

A redirect target comes from data from outside the program, typically a `next` or `return_to`
parameter. The attacker sends a link on your domain that bounces victims to a phishing site, or
to a URL that receives tokens and codes meant for your application. Values such as
`//evil.example`, `/\evil.example` and `https:evil.example` look local but are not.

## How to fix

- Redirect to routes built by your own code (`url_for`, `reverse`), with input only as route
  parameters.
- If a caller-supplied target is needed, let a URL parser read it as the browser will, and accept
  it only when it stays on your own origin or its scheme and host are on an allowlist (Django's
  `url_has_allowed_host_and_scheme`). Looking at the first characters is not enough: browsers read
  a backslash as `/` and ignore tabs and line breaks in a URL, so a `/` followed by a tab and
  `/evil.example` opens the other site too.
- Fall back to a fixed page when the check fails.

## Python

```python
from urllib.parse import urlsplit

from flask import redirect, request, url_for


def safe_next(target: str | None) -> str:
    if target and target.startswith("/") and not target.startswith("//") and "\\" not in target:
        parts = urlsplit(target)
        if not parts.scheme and not parts.netloc:
            return target
    return url_for("index")


return redirect(safe_next(request.args.get("next")))
```

## JavaScript

```js
const ORIGIN = "https://app.example.com"; // your own; location.origin in browser code

function safeNext(target) {
  if (typeof target !== "string") return "/";
  try {
    const url = new URL(target, ORIGIN);
    if (url.origin === ORIGIN) return url.href; // the address as it was read, not the text
  } catch {
    // not a URL
  }
  return "/";
}

res.redirect(safeNext(req.query.next));
```
