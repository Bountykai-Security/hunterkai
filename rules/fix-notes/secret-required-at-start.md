# Refuse to start without the secret

**Applies to:** a text in the code that takes the place of a secret nobody has set
(`js.published-fallback-secret`, `py.published-fallback-secret`). CWE-798, CWE-1188.

## Why

`process.env.JWT_SECRET || "secret"` works on every computer, also on the server where somebody
forgot to set the variable. Nothing fails and nothing is logged, and the application signs its
tokens with a text that stands in the code. Whoever can read the code can sign tokens of their own,
for any user. The same holds for a password of an administrator, or a token that callers have to
send: the text in the code opens the application.

A longer or random text in the code does not help. It is published all the same.

## Fix

1. **Stop when the value is missing.** The person who starts the application then sees at once what
   to do.

   ```js
   const jwtSecret = process.env.JWT_SECRET;
   if (!jwtSecret) throw new Error('JWT_SECRET is not set');
   ```

   ```python
   import os

   SECRET_KEY = os.environ["SECRET_KEY"]
   ```

   With Pydantic, python-decouple, django-environ or a schema, leave the default out: they stop by
   themselves when a value without a default is missing.

2. **Or create the value.** An application that has to start without any settings can create a
   random value at the first start and store it where only it can read it, so that the next start
   uses the same one. A random value that is not stored signs everybody out at every start, and does
   not work with more than one process.

3. **Keep values for development out of the code,** in a file that git ignores. When the code needs
   one, use it only when a setting says that this is development, never when that setting is missing.

4. **Change the value** wherever the application ran without the variable, and end the sessions and
   tokens that were signed with the text.

## When the finding does not apply

A finding at Plausible names what may keep the text away: a check that ends the program, a condition
on the environment, or settings for development. Look whether that check runs in every way the
application is started. A credential of a database on your own computer (`postgres`) is not reported.
