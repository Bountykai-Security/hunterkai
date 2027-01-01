# Validate and isolate uploaded files

Applies to: unsafe file upload (CWE-434).

## What is wrong

Uploaded files are stored or served without checking their name, type or size. The attacker
uploads content that the server or the browser executes (server-side scripts, HTML or SVG with
scripts served from your origin), overwrites existing files through the file name, or fills the
disk.

## How to fix

- Generate the stored file name yourself (a random id) and keep the client's name only as
  metadata.
- Allow a short list of extensions and check the content itself (magic bytes, decoding an
  image), not only the content type the client claims.
- Limit the size at the framework and at the proxy.
- Store uploads outside the web root and static directories. Serve them with
  `Content-Disposition: attachment`, a fixed content type and `X-Content-Type-Options: nosniff`,
  or from a separate domain.

## Python

```python
import uuid
from pathlib import Path

from flask import abort, request

ALLOWED_SUFFIXES = {".png", ".jpg", ".jpeg", ".pdf"}
UPLOADS = Path("/srv/uploads")  # not under static/
app.config["MAX_CONTENT_LENGTH"] = 10 * 1024 * 1024

upload = request.files["document"]
suffix = Path(upload.filename or "").suffix.lower()
if suffix not in ALLOWED_SUFFIXES:
    abort(400)
upload.save(UPLOADS / f"{uuid.uuid4().hex}{suffix}")
```

## JavaScript

```js
const crypto = require("node:crypto");
const path = require("node:path");
const multer = require("multer");

const allowed = new Set([".png", ".jpg", ".jpeg", ".pdf"]);
const upload = multer({
  storage: multer.diskStorage({
    destination: "/srv/uploads",
    filename: (req, file, done) => done(null, crypto.randomUUID() + path.extname(file.originalname).toLowerCase()),
  }),
  limits: { fileSize: 10 * 1024 * 1024 },
  fileFilter: (req, file, done) => done(null, allowed.has(path.extname(file.originalname).toLowerCase())),
});
```
