# Let input choose only the path, or allowlist the host

Applies to: server-side request forgery (CWE-918).

## What is wrong

The server sends a request to a URL or host chosen by data from outside the program. The
attacker makes the server reach places they cannot reach themselves: internal services, admin
interfaces on localhost, the cloud metadata endpoint (`169.254.169.254`) that hands out
credentials, or other machines on the private network.

## How to fix

- Keep the scheme and host fixed in code. Let input choose only path segments (URL-encoded) or
  query parameters.
- When users must supply a URL (webhooks, link previews), allow only `https` and hosts from an
  allowlist, and send the request to an address built from the parts you checked. Two libraries
  can read one text differently: in `https://evil.example\@hooks.example.com` Python's `urlsplit`
  sees the second host, and `requests` connects to the first.
- If any host must be allowed, resolve it and refuse private, loopback, link-local and metadata
  addresses, connect to the address you checked, and do not follow redirects (or check every hop
  again).
- Send outbound requests of this kind through an egress proxy that enforces the same policy.

## Python

```python
from urllib.parse import quote, urlsplit, urlunsplit

import requests

# fixed host; input only in the path, encoded
response = requests.get(f"https://api.example.com/v1/items/{quote(item_id, safe='')}", timeout=5)

ALLOWED_HOSTS = {"hooks.example.com", "api.partner.example"}


def checked_webhook(url: str) -> str:
    parts = urlsplit(url)
    if parts.scheme != "https" or parts.hostname not in ALLOWED_HOSTS:
        raise ValueError("webhook host is not allowed")
    return urlunsplit(("https", parts.hostname, parts.path, parts.query, ""))


requests.post(checked_webhook(url), json=event, timeout=5, allow_redirects=False)
```

## JavaScript

```js
// fixed host; input only in the path, encoded
await fetch(`https://api.example.com/v1/items/${encodeURIComponent(itemId)}`);

const allowedHosts = new Set(["hooks.example.com", "api.partner.example"]);

function checkedWebhook(raw) {
  const url = new URL(raw);
  if (url.protocol !== "https:" || !allowedHosts.has(url.hostname)) {
    throw new Error("webhook host is not allowed");
  }
  return url;
}

await fetch(checkedWebhook(raw), { method: "POST", body: JSON.stringify(event), redirect: "error" });
```
