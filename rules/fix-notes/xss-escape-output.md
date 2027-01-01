# Escape output for its HTML context

Applies to: cross-site scripting, reflected and stored (CWE-79).

## What is wrong

Data from outside the program is written into an HTML response without being encoded for where
it lands, or it is explicitly marked as safe HTML. The browser runs the attacker's script in
your site's origin, where it can read the page, act as the user and steal session data.

## How to fix

- Render HTML with an autoescaping template engine and pass input as template variables.
- Do not mark input as safe (`Markup`, `mark_safe`, `|safe`, `<%- %>`, triple braces). Escape it
  first, or, when rich text is required, clean it with an allowlist HTML sanitizer.
- Encode for the context: HTML text, a quoted attribute, a URL (allow only `http`, `https` and
  `mailto` schemes), or a script (hand data over as JSON, not as markup).
- Serve API responses as JSON with an `application/json` content type, and add a
  Content-Security-Policy as defence in depth.
- Treat what you read back from your database as input too. A value one visitor stored (a
  comment, a profile field, a document title) reaches every page that shows it: escape it where
  it is rendered, whichever route wrote it, rather than only when it was saved.

## Python

```python
import nh3
from flask import render_template
from markupsafe import Markup

page = render_template("profile.html", bio=bio)  # autoescaped
fragment = Markup("<p>{}</p>").format(bio)  # Markup.format escapes its arguments
rich_text = nh3.clean(user_html)  # allowlist sanitizer when HTML is required
```

## JavaScript

```js
// templates: escaped output (<%= %> in EJS, {{ }} in Handlebars), never <%- %> or {{{ }}} for input
res.render("profile", { bio });

// building HTML by hand
const escapeHtml = (value) =>
  String(value).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
res.send(`<p>${escapeHtml(bio)}</p>`);
```
