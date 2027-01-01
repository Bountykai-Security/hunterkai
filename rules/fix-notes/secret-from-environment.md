# Load secrets from the environment or a secret store

**Applies to:** literal secrets assigned to secret-like names (`py.hardcoded-secret`,
`js.hardcoded-secret`, `config.hardcoded-secret`), wallet recovery phrases
(`py.hardcoded-seed-phrase`, `js.hardcoded-seed-phrase`), literal JWT signing keys
(`py.jwt-hardcoded-secret`, `js.jwt-hardcoded-secret`), HMAC keys (`js.hmac-hardcoded-key`)
and cookie signing secrets (`js.cookie-signing-secret`). CWE-798.

## Why

A password, API key or signing key written into source code or committed configuration is
readable by everyone who can read the repository: every developer, every CI system, every
fork, and anyone who obtains a copy. It also stays in the version history after it is deleted
from the current files. In front-end code it ships to every visitor's browser.

A hard-coded signing key is worse than a leaked password: anyone with it can mint valid
tokens for any user.

## Fix

1. **Rotate the value.** Assume it is known. Change the password, regenerate the key, revoke
   the token. A wallet's recovery phrase cannot be changed: move the funds and permissions to
   a wallet made from a new phrase.
2. **Read the new value at run time** from the environment or a secret manager, and fail at
   start-up when it is missing rather than falling back to a default.

   ```python
   import os
   SECRET_KEY = os.environ["SECRET_KEY"]
   ```

   ```js
   const secret = process.env.JWT_SECRET;
   if (!secret) throw new Error('JWT_SECRET is not set');
   ```

3. **Keep local values out of git:** list `.env` in `.gitignore`, and commit a template such as
   `.env.example` with placeholder values instead.
4. If the value was ever pushed, remove it from the history only after rotating it; rewriting
   history does not recall copies that already exist.

## When the finding does not apply

Placeholders (`changeme`, `your-api-key`, `${VAR}`), labels, references to environment
variables and test paths are already skipped. A literal that is a public identifier rather than
a secret (a publishable key, a client id) can stay as it is.
A secret given to `cookie-parser` is reported only when the project sets or reads signed
cookies, or when some of its source could not be read.
