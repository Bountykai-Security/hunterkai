# Keep TLS certificate verification on

**Applies to:** TLS verification rules (`py.tls-verify-disabled`, `py.tls-unverified-context`,
`js.tls-verify-disabled`, `env.node-tls-reject-unauthorized`). CWE-295.

## Why

TLS protects a connection only when the client checks that the server's certificate is valid
and was issued for the host it meant to reach. With verification off, anyone on the network
path (a shared Wi-Fi, a compromised router, a malicious proxy) can present their own
certificate, read the traffic, steal credentials and API keys sent over it, and change the
responses.

Turning verification off "temporarily" to get past a certificate error tends to stay in the
code and ship to production.

## Fix

Leave the library defaults on. They verify both the certificate chain and the hostname.

- **Private or self-signed certificate authority:** trust that authority explicitly instead of
  trusting everything.

  ```python
  import requests
  requests.get(url, verify="/etc/ssl/certs/internal-ca.pem")

  import ssl
  ctx = ssl.create_default_context(cafile="/etc/ssl/certs/internal-ca.pem")
  ```

  ```js
  const agent = new https.Agent({ ca: fs.readFileSync('/etc/ssl/certs/internal-ca.pem') });
  ```

  For a whole Node.js process, set `NODE_EXTRA_CA_CERTS=/path/to/ca.pem` rather than
  `NODE_TLS_REJECT_UNAUTHORIZED=0`.

- **Certificate pinning:** add the check on top of normal verification (for example a
  `checkServerIdentity` that calls `tls.checkServerIdentity` first), never instead of it.

- **Local development against a self-signed server:** generate a local CA with a tool such as
  mkcert and trust it, so the code path is the same as in production.

## When the finding does not apply

Test code that talks to a throw-away local server is skipped by default (test, fixture and
example paths). If verification really must be off in one place, make it impossible to reach
in production: read it from configuration that defaults to on, and fail closed.
