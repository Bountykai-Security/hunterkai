# Supported frameworks and libraries

HunterKai follows untrusted data through your own code. Where a library brings that data in, passes
it on, makes it safe or does harm with it, HunterKai needs a **model** of that library. This page
lists the libraries that have one in this version. The spec packs in [`specs/`](../specs) are the
models themselves: each says exactly which calls it covers.

"Has a model" does not mean that every function of the library is covered. [Limits](limits.md) names the
limits that do not depend on a library. A finding that this page calls reported can still be only Plausible,
because some rules are [held for review](reference.md#commands): the default report counts it and does not
list it.

## Where untrusted data enters

Data is followed as untrusted when it arrives through one of these:

| | Followed |
|---|---|
| **Flask** | `flask.request`, view parameters, class-based views, uploads |
| **Django** and **Django REST framework** | `HttpRequest` and REST `Request` data, URL parameters, function, class-based and REST views, viewset actions, middleware |
| **FastAPI** and **Starlette** | path operation parameters, `Request`, uploads, WebSockets, class-based endpoints |
| **Python standard library** | `http.server` handlers, and WSGI applications passed to `wsgiref.simple_server.make_server` |
| **Express** 4 and 5 | `req` in routes, routers, middleware and parameter handlers; `multer` uploads |
| **NestJS** | controller parameters with `@Query()`, `@Param()`, `@Body()`, `@Headers()` or `@HostParam()` |
| **Next.js** | pages API routes (`NextApiRequest`), the `searchParams` and `params` props of App Router pages, and App Router route handlers and middleware whose request parameter has the type `NextRequest` or `Request` |
| **Node.js** | the address (`req.url`) and the headers of requests to servers made with `http`, `https` or `http2` |
| **In the browser** | the page's address, messages the page receives, the current route in Angular and Vue Router |

**Some of this data gives only Plausible findings**, because HunterKai recognises it by its name or
loses its type on the way. Examples are Django middleware without `MiddlewareMixin`, Next.js pages
API routes, handlers typed `Request`, the headers, cookies and form fields of a `NextRequest`, and
its query parameters when they are read through `new URL(request.url)` rather than
`nextUrl.searchParams`. The dynamic segments of a Next.js page (`params`) arrive percent-encoded, so
where the encoding rules out most harm, as in a file path or a redirect, their findings are only
Plausible too. So are findings from the path and the query of a plain Node.js server that reads them
with `new URL(req.url, base)`, `url.parse()` or `querystring.parse()`, findings in an Express handler
inside a wrapper such as `asyncHandler(async (req, res) => ...)`, and findings whose data passes through
a function without a model, such as `decodeURIComponent()`. A schema of zod, Joi or yup is such a function
too (`Search.parse(req.query)`), and so is `new URL(value)` when the URL object or its `href` is the address
of a request (`fetch(new URL(value))`). The default report counts Plausible findings but does not list them. To list
them, run `hunterkai scan . --show all`.

**Not followed, even in these frameworks:**

- **What a middleware leaves for a later function:** a value that it stores on Express's `req` or
  `res.locals`, on Django's `request` or on Flask's `g` gives no finding where it is read.
- **FastAPI:** the parameters of a dependency (`Depends`). What a dependency reads from a `Request`
  object gives only Plausible findings.
- **Django:** the parts of the address that a class-based view reads from `self.kwargs`. What a form or a
  serializer returns after its check (`form.cleaned_data`, `serializer.validated_data`) gives at most
  Plausible findings.
- **Flask-WTF:** the fields of a form that reads the request itself (`form = TitleForm()`), as in
  `form.title.data`.
- **Celery:** what a task gets when it is started with `delay()` or `apply_async()`.
- **Express:** a handler that is bound to an object, as in
  `router.get("/files", files.list.bind(files))`. It gives only Plausible findings, and none when its
  first parameter is not called `req` or `request`. A function that the handler hands the request to, as in
  `(req, res) => files.list(req, res)`, gives only Plausible findings when its own parameter is called
  `req` or `request`. What `matchedData(req)` of express-validator returns gives no finding.
- **Node.js servers:** the body of a request. A handler that is added with
  `server.on("request", ...)` gives only Plausible findings for the headers, when its first parameter
  is called `req` or `request`, and none for the address.
- **Next.js:** the arguments of Server Actions, the dynamic segments (`params`) of a route handler, the
  `query` and the `params` that `getServerSideProps` gets, what `headers()` and `cookies()` of
  `next/headers` return, and the body and address of a request whose parameter has no type, as in most
  JavaScript handlers. The [route
  inventory](reference.md#route-inventory-and-route-policy) still lists these routes.
- **NestJS:** uploaded files (`@UploadedFile()`). `@Req()` is not modelled either: what is read from
  it is at most Plausible. The [route inventory](reference.md#route-inventory-and-route-policy) does not
  list the routes of NestJS, and says nothing about it.
- **In the browser:** what `useSearchParams()` and `useLocation()` of React Router return, what
  `useSearchParams()` of Next.js returns, and the route of Vue Router when it is read as `$route`, not with
  `useRoute()`.
- **WSGI:** an application that is only defined, for another server to load.
- **Flask and FastAPI:** a view that returns HTML as a plain string gives no cross-site scripting
  finding.

**Messages over web sockets are followed in FastAPI and Starlette only.** What an application receives
through Socket.IO, `ws`, SockJS, Hocuspocus or the gateways of NestJS, or in Python through
Flask-SocketIO, python-socketio, Django Channels or `websockets`, gives no data-flow finding.

**Any other framework is not followed.** Among them are Koa, Hono, Fastify, tRPC and GraphQL
servers in JavaScript, and Tornado, Sanic, Quart and aiohttp's server in Python. An application
built on one of them can look clean because HunterKai does not see where its requests arrive.
Every report names the frameworks and socket servers without a model that an application imports, when
HunterKai knows them by name; the [spec packs](../specs) list those names. One that is loaded by a name built at run
time, or that hands out its functions without an import, is not named. So the server routes of Nuxt are not
named when they import nothing for `defineEventHandler` and `getQuery`. Electron is not named either, nor is
a React Router application whose loaders and actions run on a server when it imports none of the server
modules, such as `@react-router/node`. Misuse that needs no data
flow, such as a hard-coded secret, is still found there.

Command-line arguments, standard input and environment variables are recognised but not treated as
untrusted in this version.

## Where data can do harm, or is made safe

| | Python | JavaScript / TypeScript |
|---|---|---|
| **SQL** | sqlite3, SQLAlchemy, Flask-SQLAlchemy, SQLModel, psycopg2, psycopg 3, PyMySQL, mysqlclient, MySQL Connector, asyncpg, aiosqlite, Django's raw queries | mysql, mysql2, pg, postgres, sqlite, sqlite3, better-sqlite3, Sequelize, Knex, TypeORM, Prisma |
| **MongoDB** | PyMongo, Motor, Flask-PyMongo | mongodb, Mongoose |
| **Commands and code** | `os`, `subprocess`, `asyncio`, built-ins such as `eval` | `child_process`, `vm`, `eval`, Bun |
| **Files** | `open`, `os`, `shutil`, `pathlib`, `tarfile`, `zipfile`, aiofiles | `fs`, Bun, multer, express-fileupload |
| **HTTP requests** | urllib, http.client, Requests, HTTPX, urllib3, aiohttp | fetch, `http`, axios, node-fetch, got, request, superagent, undici, needle |
| **Templates from strings** | Jinja2, Mako, Tornado, Django | EJS, Pug, Handlebars, Nunjucks, Mustache, Lodash, Underscore |
| **HTML** | MarkupSafe, bleach, nh3, Django's safe strings | the DOM, jQuery, React, Vue, Svelte, Angular; DOMPurify, sanitize-html, xss, validator, escape-html, he |
| **Deserialization** | pickle and its relatives, PyYAML, dill, cloudpickle, jsonpickle, PyTorch, joblib, NumPy, pandas | node-serialize, funcster, serialize-to-js, js-yaml |
| **XML** | lxml | libxmljs, libxmljs2 |
| **Object storage** | boto3, aioboto3, google-cloud-storage, azure-storage-blob | – |
| **Prototype pollution** | – | Lodash merge functions (Plausible: whether they write to a prototype depends on the installed release) and set functions |
| **Signed tokens** | PyJWT, python-jose, Authlib (`authlib.jose`), ItsDangerous | jsonwebtoken, jose |
| **Quoting and cleaning** | `shlex` and other standard library functions | sqlstring, shell-quote, sanitize-filename |

**Not reported, although the library stands in the table:**

- **Conditions that `push()` adds to a list**, as in ``conditions.push(`name = '${name}'`)`` with
  `conditions.join(" AND ")` in the statement.
- **Knex:** `whereRaw()` on the builder that a function gets, as in
  `where((group) => group.whereRaw(text))`.
- **Flask-SQLAlchemy:** `db.text(text)` in `filter()` or `order_by()`. In `db.session.execute()` it gives only
  Plausible findings. `text` that is imported from `sqlalchemy` is followed.
- **Prisma:** a class of your own that extends `PrismaClient`, such as a service in NestJS. Raw
  queries through a parameter or a field with this type give only Plausible findings, and a whole request
  body in `create()` or `update()` gives none.
- **MongoDB:** the pipeline of `aggregate()`, and values that Mongoose gets through
  `where("code").equals(value)`.
- **Commands:** in JavaScript, a text that a shell gets as an argument, as in
  `execFile("sh", ["-c", text])`.
- **HTTP requests:** the `HttpService` of `@nestjs/axios`, and a `URL` object with a fixed address when
  another function writes a host from the request into it: one that reads the request itself, as in
  `setHost(url, req)`, or one of a library. A host that your code writes into it on the spot
  (`url.host = req.query.host`) is reported.

**Signed tokens:** a signature says who signed a token, not who wrote the text in it, so the claims count
as text of the client behind a check too. In Python the check changes nothing about such a finding. In
JavaScript and for ItsDangerous the finding is Plausible when the code shows the check; no check, or one
with a key that is taken out of the token, holds nothing back. When the code does not show whether the
signature is checked, the token counts as unchecked. PyJWT (since 2.10) and python-jose refuse a token
whose `sub` or `jti` is no text, so these two carry no operator into a NoSQL query unless an option of the
call that decodes the token switches that off (`verify_sub`, `verify_jti`). When the option is given to
the constructor, as in `jwt.PyJWT(options={"verify_sub": False})`, HunterKai does not see it, and a NoSQL
query with `sub` or `jti` gives no finding. A key that is downloaded from an address in the token counts
like a key of yours; the download itself is reported. A wrapper that hands its arguments on
(`jwt.verify(...args)`) gives a Plausible finding. HunterKai does not see that a library without a model
changes the options. The callback form of `jsonwebtoken.verify` and the token services of web frameworks,
such as `JwtService` of NestJS, have no model.

**Values that NestJS converts or checks** are not reported as text of the client: a parameter that a
built-in pipe parses (`ParseIntPipe`, `ParseUUIDPipe`), a route or query parameter that is declared as
`number` or `boolean` behind a `ValidationPipe` with `transform: true`, and a field of a DTO that
`class-validator` checks to be a number, a boolean, an identifier, a date or one of a list while a
`ValidationPipe` is in effect. Texts (`@IsString()`), patterns (`@Matches()`), nested objects and a field
with a decorator that HunterKai does not know are reported, and so are all fields of an object that
request data may be written into later. A pipe of your own proves nothing.

**NoSQL operator injection needs a value that can be an object:** an Express query or body, a JSON body, or
a field declared as `dict` or `Any`. Headers, parts of the address and fields declared as `str` or `int` are
texts. A text counts when the code parses it, puts it under an operator that runs code, such as `$where`,
lets it choose the name of a field, or uses it as a pattern (`$regex`, `new RegExp(text)`,
`re.compile(text)`): with `.*` a lookup by a code finds every document. A pattern does not count when
`re.escape`, `RegExp.escape`, the escape function of Lodash, es-toolkit or escape-string-regexp, or a
replacement of every special character made it; one that is cut or changed afterwards is reported, and so
are numbers and ids of a framework (`<int:number>`, `type=int`) in a pattern. A converter or pipe of your
own that turns a text into an object is not seen.

**The address of a request** is fixed by a base address in your code, or by one that the operator chose:
from the environment, the command line, or the settings object of Django, Flask, pydantic-settings,
python-decouple, django-environ, the `ConfigService` of NestJS, the config package or Vite. Any other base
address counts as unknown, and a request with request data behind it is reported: one out of a database row,
a session or a call without a model, one that an inner function may replace, one that is stored under a name
the code does not write (`setattr`, `Reflect.set`), and, as a rule, one that comes in an object of options
(`new Client({ base })`), from a getter, or from settings that dotenv, zod or a JSON file gives. HunterKai
does not see an address that `push()` or `unshift()` adds to a list, one that the program writes into the
environment or into the settings object of a framework under such a name (`os.environ[name] = value`),
fields that a function of a library writes into an object (`_.merge`, `vars(x).update`), a property of a
subclass that replaces an address, or a call that it does not connect with the function it runs
(`map(Client, addresses)`, `connect.call(null, address)`): a request to such an address stays Plausible.

**A check in your code that looks at the address of a request**, such as one that refuses internal addresses,
holds nothing back: HunterKai does not judge whether the check is enough. In JavaScript and TypeScript the
finding stays in the default list; in Python the whole rule is [held for review](reference.md#commands). Two
kinds of tests hold the finding at Plausible, and both can hold a request that is not safe:

- **A comparison of the host with a list of allowed hosts.** A table or a set in which your code keeps the
  answers of its own check looks the same (`if (!checked[host])`), so such a request is held too.
- **A test of a signature over the address** (`hmac.compare_digest`, `secrets.compare_digest`,
  `crypto.timingSafeEqual`, `crypto.verify`). HunterKai does not ask whether the code was made with a key, so
  a plain hash that is compared like that holds the request too.

A list that is asked with `some`, `every`, `any` or `all`, as in `HOSTS.some((name) => name === host)`, holds
the finding only when the code spells the list out and never adds to it. The report can name a test that
stands in one `case` of a `switch`, or behind a condition such as `if (req.query.k)`, for a request on the
other way.

**Uploads:** for multer, express-fileupload and Django, HunterKai tells the path, the stored name and the
size that the library chose from the name, the type and the content that the client sent. A folder or a name
that your code takes from the request is reported where the stored file is used. With a storage engine of
another package it treats the whole upload as request data. A file that keeps the client's name in a folder
with templates or code of the program is not reported, although it can take the place of one of them.

**Mass assignment** is reported when a request can choose the names of the fields that are written, not when
it only fills fields that your code names. When your code stores an object from a request under a name of
its own (`address: req.body.address`), HunterKai does not report that the client chooses the fields inside
it. Nor does it report a whole request body in `save()`, `create()` or `update()` of a TypeORM repository, or
in a write of the MongoDB drivers (`{ $set: req.body }`, `insert_one(body)`).

For cross-site request forgery and the [route
inventory](reference.md#route-inventory-and-route-policy), HunterKai also knows Flask-Login,
Flask-WTF, Flask-SeaSurf, Passport, connect-ensure-login, express-session, cookie-session, csurf,
lusca, csrf-csrf, csrf-sync and tiny-csrf.

**A check against a list rules a finding out only when it returns or raises itself**
(`return notFound()`, `throw`, `raise`). When it ends in a call that never returns, as in
`if (!KINDS.includes(kind)) notFound();`, the finding stays as Plausible and names the check. That
goes for Next.js's `notFound()` and `redirect()`, Flask's `abort()`, `process.exit()` and
`sys.exit()`. Of your own functions HunterKai does not know which never return, so behind a check
that ends in one of them it can list a finding that the check rules out.

## Secrets, settings and cryptography

Most of these rules look at one place in the code, whatever framework it uses. They do not report:

- **Any secret in a file in which HunterKai looks for no secrets:** Dockerfiles, Terraform files, shell
  scripts, SQL files, Markdown, HTML and other templates, notebooks, Makefiles, `.npmrc`, `.pypirc` and key
  files (`.pem`, `.key`). A key in a known format is not found there either.
- **A password inside an address**, as in `postgres://user:password@host/name`, in code or in a settings
  file.
- **A secret under a name that does not say so:** `pass` in the settings of a mail server
  (`auth: { user, pass: "..." }`) and `secretOrKey` of passport-jwt.
- **A token written into a header or an address**, as in `{"Authorization": "Bearer ..."}` or
  `?api_key=...`, unless the token has a known format.
- **A password of a container in Kubernetes** that stands as `name: DB_PASSWORD` with its `value:` on the next
  line, and a `token:` in a Secret.
- **A fixed text behind an environment variable** when the code gives the environment another name first, as in
  `const env = process.env; const key = env.JWT_SECRET || "text"`. `process.env.JWT_SECRET || "text"` is
  reported, in this version only as Plausible, because its rule is held for review.
- **A secret that falls back to a text under a name that HunterKai does not know.** It knows names such as
  `SECRET_KEY`, `JWT_SECRET`, `SESSION_SECRET` and `ADMIN_PASSWORD`. So
  `app.secret_key = os.environ.get("SHOP_SECRET", "text")` in Flask gives no finding, and neither does the
  same text as `secret_key` of Starlette's `SessionMiddleware`. In `app.config["SECRET_KEY"]` it is
  reported, and a text that looks generated is reported in all three.
- **A password that is stored as a plain SHA-256 or SHA-512 hash.** Only weak algorithms such as MD5 and SHA-1
  are recognised.
- **A fixed start value (IV) of a cipher, or a key that stands in the call of the cipher itself.** Only a start
  value of zeros is reported.
- **`Math.random()` in a function inside the value**, as in
  `Array.from({ length: 24 }, () => pick(Math.random()))`, and a one-time code from a predictable random
  function under a name such as `code` or `loginCode`.
- **Any origin with cookies (CORS)** when the code puts the caller's origin into a variable first, adds
  `|| "*"` or sets several headers in one object, and when the `origin` of the `cors` package is a function or
  a pattern that fits more sites than it should.
- **A session cookie without `Secure` or `HttpOnly`** that is set with `cookies.set()` of Next.js, with
  `setCookie()` or with `ctx.cookies.set()`. `res.cookie()` of Express is read.
- **A Flask view without protection against forged requests** when `@csrf.exempt` uses a `CSRFProtect` object
  from another file.
- **An SSH connection that accepts any host key**, as with `AutoAddPolicy()` of Paramiko.

## When a library has no model

- When untrusted data reaches a library call that HunterKai does not know, the coverage ledger lists
  the call. The JSON report has the whole ledger:

  ```sh
  hunterkai scan . --format json --output report.json
  ```

- When HunterKai cannot identify the object of a dangerous call, it goes by the name of the method. That
  happens with a library without a model, with a database connection kept on Flask's `g`, and with one
  that `contextlib.closing` wraps. The finding is then only Plausible, and can be as real as a candidate:
  [`hunterkai check`](reference.md#check-before-you-push) names it under "Less sure".
- For a database call that it knows only by its name, the statement has to be put together in the same
  function. A helper that gets the finished text, as in `def rows(sql): return get_db().execute(sql)`, gives
  no finding. The methods `fetch()`, `fetchrow()` and `fetchval()` are not among the names, so a pool of
  asyncpg that is kept in `app.state` gives none either.
- HunterKai does not know `node:sqlite`, the database module of Node.js itself, so it does not find SQL
  injection there. It does not know Drizzle either, so `sql.raw(text)` gives no finding.
- A cleaning function that HunterKai does not know does not stop a finding, so code that is safe can
  be listed. Nor does a check that it cannot work out: when it sees the check on the way of the flow,
  the finding is only Plausible.
- In Node.js, a call of `util.promisify(exec)` counts as a call of `exec`; so does one of any other
  library function that has a model. A function of your own that is wrapped this way is not followed.
  Neither is one that the code around the call gets as a parameter or reads from `this`, as in a
  helper `(fn, ...args) => util.promisify(fn)(...args)`, nor the result when it is bound to an object,
  as in `util.promisify(db.query).bind(db)`.
- To ask for a model, open a "Framework or library support"
  [issue](https://github.com/Bountykai-Security/hunterkai/issues/new/choose) with a link to the library's
  public documentation and a small example you made up.
