# Rotate a committed credential, then remove it

**Applies to:** known-format credential rules (`secret.*`: cloud provider keys, source-hosting
tokens, chat and payment tokens, AI provider keys, private keys and similar). CWE-798.

## Why

The value matches the format of a real credential issued by a provider. Once committed, it is
readable by everyone with access to the repository, its forks and its clones, and automated
scanners search public repositories for exactly these formats within minutes of a push.
Deleting the line does not help: the value stays in the version history.

HunterKai reports these values masked (a short prefix, the length and a hash) and never stores
them.

## Fix

1. **Revoke or rotate the credential first**, in the provider's console or API. Treat it as
   compromised from the moment it was pushed, and check the provider's logs for use you do not
   recognise.
2. **Replace it in the code with a run-time lookup** (environment variable, secret manager,
   CI secret). See `secret-from-environment`.
3. **Remove it from the history** if the repository is or may become shared (for example with
   `git filter-repo`), and ask collaborators to re-clone. This step only limits further spread;
   it does not replace step 1.
4. Add a pre-commit secret scan so the next one is caught before it is pushed.

## When the finding does not apply

Documentation and tests sometimes need a value in a provider's format. Use the provider's
documented example values (most include a word such as `EXAMPLE`, which HunterKai skips) or a
value that is clearly invalid, never a real key.
