# Write untrusted data to the DOM as text

Applies to: DOM-based cross-site scripting (CWE-79).

## What is wrong

Code running in the browser writes data an attacker can influence (the URL, `postMessage` data,
API responses, stored content) into a DOM sink that parses HTML or runs code: `innerHTML`,
`outerHTML`, `insertAdjacentHTML`, `document.write`, jQuery's `html()`, React's
`dangerouslySetInnerHTML`, Vue's `v-html` (or a bound `innerHTML`), Svelte's `{@html}`, a
`javascript:` URL in `href` or `src`, or a string passed to `eval` or `setTimeout`.

## How to fix

- Use text APIs: `textContent`, `createTextNode`, and framework bindings that escape (`{value}`
  in JSX and Svelte markup, `{{ value }}` in Vue templates).
- When HTML really is needed, sanitize it with an allowlist sanitizer (DOMPurify) right before
  the sink.
- Allow only `http:` and `https:` (and `mailto:`) URLs in links and sources.
- Hand server data to scripts as JSON, not as markup, and consider Trusted Types to enforce safe
  sinks across the code base.

## Python

```python
from django.utils.html import json_script

# server side: give the data to scripts as JSON in a non-executable script element
data_tag = json_script(profile, "profile-data")  # <script id="profile-data" type="application/json">

# in Jinja2 templates: {{ profile | tojson }}
```

## JavaScript

```js
element.textContent = comment; // text, not markup

container.innerHTML = DOMPurify.sanitize(html); // rich text: sanitize right before the sink

const url = new URL(href, window.location.origin);
if (url.protocol === "https:" || url.protocol === "http:") link.href = url.href;

const profile = JSON.parse(document.getElementById("profile-data").textContent);
```

```html
<!-- Vue: text interpolation escapes; sanitize before v-html when markup is really needed -->
<p>{{ comment }}</p>
<div v-html="DOMPurify.sanitize(commentHtml)"></div>

<!-- Svelte: {value} escapes; {@html} does not -->
<p>{comment}</p>
```
