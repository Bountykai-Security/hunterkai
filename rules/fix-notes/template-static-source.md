# Keep template source constant

Applies to: server-side template injection (CWE-1336).

## What is wrong

Data from outside the program becomes part of a template's source text. Template languages can
call methods and walk object attributes, so text such as `{{ ... }}` written by an attacker is
executed by the template engine: it can read configuration and secrets or run code on the
server.

## How to fix

- Keep template source constant: template files or literals in code. Pass input only as
  template variables (the render context); the engine renders variables as data and escapes
  them for HTML.
- If users must write their own templates, render them in a sandbox (for example Jinja2's
  `SandboxedEnvironment`) or offer a logic-less format, and treat the output as untrusted.
- Never concatenate input into a template string before compiling it.

## Python

```python
from flask import render_template_string
from jinja2.sandbox import SandboxedEnvironment

# constant template, input as a variable
page = render_template_string("<h1>Hello {{ name }}</h1>", name=name)

# user-authored templates only in a sandbox
env = SandboxedEnvironment(autoescape=True)
page = env.from_string(user_template).render(order=order_summary)
```

## JavaScript

```js
// compile a constant template once, pass input as data
const greeting = Handlebars.compile("<h1>Hello {{name}}</h1>");
const html = greeting({ name });

// with Express views, pass input as locals
res.render("hello", { name });
```
