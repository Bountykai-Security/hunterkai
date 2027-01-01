//! Connections without a certificate check that only serve to read the certificate: held at
//! Plausible when the function shows it, misuse present as soon as it does anything else.

use std::fmt::Write as _;

use hunterkai_core::{BlockingCause, FileKind};
use hunterkai_misuse::{CheckOptions, FileInput, check_file_with};

/// How many findings the one rule for this has in `src`, how many of them are held for this
/// reason, and whether the rule writes a capped row.
#[track_caller]
fn answers(path: &str, src: &str) -> (usize, usize, bool) {
    let kind = FileKind::from_path(path);
    let units = hunterkai_parse::parse_file(kind, src.as_bytes(), 512).expect("parses");
    assert!(units.iter().all(|u| !u.is_partial()), "{src}");
    let input = FileInput {
        path,
        kind,
        bytes: src.as_bytes(),
        units: &units,
    };
    let report = check_file_with(&input, &CheckOptions::default());
    let found = report.findings.iter().filter(|f| {
        ["py.tls-unverified-context", "js.tls-verify-disabled"].contains(&f.rule_id.as_str())
    });
    let held = found.clone().filter(|f| {
        f.blocking_cause == Some(BlockingCause::AssumedSafeUse)
            && f.message.contains("only serves to look at the certificate")
    });
    (found.count(), held.count(), !report.capped.is_empty())
}

#[track_caller]
fn all_held(path: &str, src: &str) {
    let (found, held, capped) = answers(path, src);
    assert!(
        found > 0 && held == found && !capped,
        "{held}/{found}: {src}"
    );
}

#[track_caller]
fn none_held(path: &str, src: &str) {
    let (found, held, _) = answers(path, src);
    assert!(found > 0 && held == 0, "{held}/{found}: {src}");
}

/// A Python function that opens a connection without a check, `body` being what it does with it.
fn python(body: &str) -> String {
    format!(
        "import socket\nimport ssl\n\ndef look(host, token):\n    context = ssl.create_default_context()\n    context.check_hostname = False\n    context.verify_mode = ssl.CERT_NONE\n    raw = socket.create_connection((host, 443))\n    connection = context.wrap_socket(raw, server_hostname=host)\n{body}"
    )
}

/// A JavaScript function that does, `handler` being what runs once the connection stands and
/// `after` what follows the call.
fn javascript(handler: &str, after: &str) -> String {
    format!(
        "const tls = require(\"tls\");\nfunction look(host, token, done) {{\n  const socket = tls.connect({{ host, port: 443, rejectUnauthorized: false }}, {handler});\n  {after}\n}}\n"
    )
}

#[test]
fn a_python_connection_that_only_shows_its_certificate() {
    for body in [
        "    shown = connection.getpeercert(True)\n    connection.close()\n    return shown\n",
        "    connection.settimeout(5)\n    connection.do_handshake()\n    return connection.version(), connection.getpeercert(True)\n",
        "    try:\n        if connection.getpeercert(True) != token:\n            raise ValueError(host)\n    finally:\n        connection.close()\n",
        "    with connection:\n        print(connection.cipher(), connection.getpeercert(binary_form=True))\n",
    ] {
        all_held("app/look.py", &python(body));
    }
    all_held(
        "app/look.py",
        "import socket\nimport ssl\n\ndef look(host):\n    with ssl._create_unverified_context().wrap_socket(socket.create_connection((host, 443))) as s:\n        return s.getpeercert(True)\n",
    );
    all_held(
        "app/look.py",
        "import ssl\n\ndef look(raw):\n    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)\n    context.check_hostname = False\n    context.verify_mode = ssl.CERT_NONE\n    context.set_ciphers(\"DEFAULT\")\n    return context.wrap_socket(raw).getpeercert(True)\n",
    );
}

#[test]
fn a_python_connection_that_does_more() {
    for body in [
        // Something is sent or taken, also after a comparison of the certificate.
        "    if connection.getpeercert(True) == token:\n        connection.sendall(token)\n",
        "    print(connection.getpeercert(True))\n    return connection.recv(4096)\n",
        "    print(connection.getpeercert(True))\n    connection.makefile(\"wb\").write(token)\n",
        // The connection or the context leaves the function.
        "    print(connection.getpeercert(True))\n    return connection\n",
        "    print(connection.getpeercert(True))\n    greet(connection)\n",
        "    print(connection.getpeercert(True))\n    connections.append(connection)\n",
        "    print(connection.getpeercert(True))\n    send = connection.sendall\n    send(token)\n",
        "    print(connection.getpeercert(True))\n    urlopen(host, context=context)\n",
        "    print(connection.getpeercert(True))\n    return context\n",
        "    print(connection.getpeercert(True))\n    other = context\n    other.wrap_socket(raw).sendall(token)\n",
        "    print(connection.getpeercert(True))\n    context.wrap_socket(raw).sendall(token)\n",
        // Nobody looks at the certificate.
        "    connection.getpeercert(True)\n    connection.close()\n",
        "    shown = connection.getpeercert(True)\n    connection.close()\n",
        "    connection.close()\n",
    ] {
        none_held("app/look.py", &python(body));
    }
    for src in [
        // A context that other functions use too, or that comes from elsewhere.
        "import ssl\n\ncontext = ssl._create_unverified_context()\n\ndef look(raw):\n    return context.wrap_socket(raw).getpeercert(True)\n",
        "import ssl\n\ndef look(raw, context):\n    context.check_hostname = False\n    return context.wrap_socket(raw).getpeercert(True)\n",
        "import ssl\n\ndef look(raw):\n    context = shared_context()\n    context.check_hostname = False\n    return context.wrap_socket(raw).getpeercert(True)\n",
        "import ssl\n\nclass Watch:\n    def look(self, raw):\n        self.context = ssl.create_default_context()\n        self.context.check_hostname = False\n        return self.context.wrap_socket(raw).getpeercert(True)\n",
        "import ssl\n\ndef look(raw):\n    global context\n    context = ssl._create_unverified_context()\n    return context.wrap_socket(raw).getpeercert(True)\n",
        // One that is kept in a second place by the statement that makes it.
        "import ssl\n\nclass Watch:\n    def __init__(self, raw):\n        self.context = context = ssl.create_default_context()\n        context.check_hostname = False\n        self.shown = context.wrap_socket(raw).getpeercert(True)\n",
        "import ssl\n\ndef look(raw):\n    SHARED[\"tls\"] = context = ssl._create_unverified_context()\n    return context.wrap_socket(raw).getpeercert(True)\n",
        "import ssl\n\ndef look(raw, client):\n    client.use(context := ssl.create_default_context())\n    context.check_hostname = False\n    return context.wrap_socket(raw).getpeercert(True)\n",
    ] {
        none_held("app/look.py", src);
    }
}

#[test]
fn a_javascript_connection_that_only_shows_its_certificate() {
    let shows = "() => { done(null, socket.getPeerCertificate()); socket.end(); }";
    for after in [
        "",
        "socket.on(\"error\", done);",
        "socket.setTimeout(5000, () => socket.destroy());",
        "socket.setTimeout(limit, () => socket.destroy());\n  socket.off(\"error\", done);",
        "socket.setTimeout(5000);\n  socket.once(\"timeout\", () => { if (socket) { socket.destroy(new Error(host)); } });",
        "socket.on(\"error\", function (e) { done(e); });",
        "socket.unref().on(\"error\", done).on(\"close\", done);",
    ] {
        all_held("src/look.js", &javascript(shows, after));
    }
    all_held(
        "src/look.js",
        &javascript(
            "shown",
            "function shown() { done(socket.getPeerX509Certificate()); socket.destroy(); }",
        ),
    );
    // An option that is written as a method.
    all_held(
        "src/look.js",
        "const tls = require(\"tls\");\nfunction look(host, find, done) {\n  const socket = tls.connect({ host, rejectUnauthorized: false, lookup(name, options, found) { find(name, found); } }, () => done(socket.getPeerCertificate()));\n}\n",
    );
    // What the connection tells is a value like any other.
    all_held(
        "src/look.ts",
        "import * as tls from \"node:tls\";\nexport const look = (host: string, say: (line: string) => void) => {\n  const beam = tls.connect(443, host, { rejectUnauthorized: false });\n  beam.on(\"secureConnect\", () => {\n    const problem = beam.authorizationError || \"no problem\";\n    say(`${beam.getPeerCertificate().valid_to}: ${problem}`);\n    beam.destroy();\n  });\n};\n",
    );
    all_held(
        "src/look.js",
        "import { connect } from \"node:tls\";\nexport function look(host, done) {\n  const socket = connect(443, host, { rejectUnauthorized: false });\n  socket.on(\"secureConnect\", () => {\n    const { valid_to } = socket.getPeerCertificate();\n    done(valid_to, socket.authorized, socket.authorizationError);\n    socket.end();\n  });\n}\n",
    );
}

#[test]
fn a_javascript_connection_that_does_more() {
    for (handler, after) in [
        (
            "() => { done(socket.getPeerCertificate()); socket.write(token); }",
            "",
        ),
        (
            "() => { done(socket.getPeerCertificate()); socket.end(token); }",
            "",
        ),
        (
            "() => { done(socket.getPeerCertificate()); greet(socket); }",
            "",
        ),
        ("() => { done(socket.getPeerCertificate(), socket); }", ""),
        (
            "() => { done(socket.getPeerCertificate()); }",
            "return socket;",
        ),
        (
            "() => { done(socket.getPeerCertificate()); }",
            "process.stdin.pipe(socket);",
        ),
        (
            "() => { done(socket.getPeerCertificate()); }",
            "socket.on(\"data\", (d) => done(d));",
        ),
        (
            "() => { done(socket.getPeerCertificate()); }",
            "socket.pipe(process.stdout);",
        ),
        (
            "() => { done(socket.getPeerCertificate()); }",
            "const { write } = socket;\n  write.call(socket, token);",
        ),
        (
            "() => { done(socket.getPeerCertificate()); }",
            "socket.on(eventOf(host), () => done());",
        ),
        (
            "() => { done(socket.getPeerCertificate()); socket.authorized = true; }",
            "",
        ),
        // The connection is `this` in a handler.
        (
            "function () { done(socket.getPeerCertificate()); this.write(token); }",
            "",
        ),
        (
            "greet",
            "function greet() { done(socket.getPeerCertificate()); this.write(token); }",
        ),
        // A handler that the file does not show.
        (
            "done",
            "socket.on(\"secureConnect\", () => done(socket.getPeerCertificate()));",
        ),
        (
            "() => { done(socket.getPeerCertificate()); }",
            "socket.on(\"connect\", done);",
        ),
        (
            "() => { done(socket.getPeerCertificate()); }",
            "socket.setTimeout(5000, done);",
        ),
        // Nobody looks at the certificate.
        ("() => { socket.getPeerCertificate(); socket.end(); }", ""),
        ("() => { socket.end(); }", ""),
    ] {
        none_held("src/look.js", &javascript(handler, after));
    }
    for src in [
        // Options that something else uses, and a connection that sends a request.
        "const tls = require(\"tls\");\nfunction look(host, done) {\n  const options = { host, rejectUnauthorized: false };\n  const socket = tls.connect(options, () => done(socket.getPeerCertificate()));\n}\n",
        "const https = require(\"https\");\nfunction look(host, done) {\n  const req = https.request({ host, rejectUnauthorized: false }, (res) => done(res.socket.getPeerCertificate()));\n  req.end();\n}\n",
        // Options that take what arrives, or do not show whether they do.
        "const tls = require(\"tls\");\nfunction look(host, buffer, done) {\n  const socket = tls.connect({ host, rejectUnauthorized: false, onread: { buffer, callback: (n, data) => done(data) } }, () => done(socket.getPeerCertificate()));\n}\n",
        "const tls = require(\"tls\");\nfunction look(host, options, done) {\n  const socket = tls.connect({ ...options, host, rejectUnauthorized: false }, () => done(socket.getPeerCertificate()));\n}\n",
        "const tls = require(\"tls\");\nfunction look(host, option, value, done) {\n  const socket = tls.connect({ host, rejectUnauthorized: false, [option]: value }, () => done(socket.getPeerCertificate()));\n}\n",
        "const tls = require(\"tls\");\nfunction look(host, sink, done) {\n  const socket = tls.connect({ host, rejectUnauthorized: false, get onread() { return sink; } }, () => done(socket.getPeerCertificate()));\n}\n",
        "const tls = require(\"tls\");\nlet socket;\nfunction look(host, done) {\n  socket = tls.connect({ host, rejectUnauthorized: false }, () => done(socket.getPeerCertificate()));\n}\n",
    ] {
        none_held("src/look.js", src);
    }
}

#[test]
fn a_certificate_that_is_trusted_from_then_on() {
    let shown = "    shown = ssl.DER_cert_to_PEM_cert(connection.getpeercert(True))\n    connection.close()\n";
    for body in [
        "    open(\"trusted.pem\", \"w\").write(shown)\n    requests.post(host, data=token, verify=\"trusted.pem\")\n",
        "    session.verify = keep(shown)\n    session.post(host, data=token)\n",
        "    session.post(host, data=token, **{\"verify\": keep(shown)})\n",
        "    checked = ssl.create_default_context(cadata=shown)\n    checked.wrap_socket(raw).sendall(token)\n",
        "    checked.load_verify_locations(keep(shown))\n    checked.wrap_socket(raw).sendall(token)\n",
        "    pool = urllib3.PoolManager(assert_fingerprint=digest(shown))\n    pool.request(\"POST\", host, body=token)\n",
    ] {
        none_held("app/look.py", &python(&format!("{shown}{body}")));
    }
    // A certificate that is checked as always, and a question about the certificate itself.
    for body in [
        "    requests.head(host, verify=True)\n    return shown\n",
        "    return Report(shown, cafile=None)\n",
        "    key.verify(shown)\n",
    ] {
        all_held("app/look.py", &python(&format!("{shown}{body}")));
    }
    let shows = "() => { done(socket.getPeerCertificate()); socket.end(); }";
    for (handler, after) in [
        (
            "() => { const ca = pem(socket.getPeerCertificate()); https.request({ host, ca }).end(token); }",
            "",
        ),
        (
            shows,
            "https.request({ host, ca: read(\"trusted.pem\") }).end(token);",
        ),
        (
            "() => { options.ca = pem(socket.getPeerCertificate()); send(options, token); }",
            "",
        ),
        (
            "() => { tls.setDefaultCACertificates([pem(socket.getPeerCertificate())]); send(token); }",
            "",
        ),
    ] {
        none_held("src/look.js", &javascript(handler, after));
    }
    // The connection stands in a promise, and what trusts the certificate after it.
    none_held(
        "src/look.js",
        "const tls = require(\"tls\");\nasync function enrol(host, token) {\n  const shown = await new Promise((resolve) => {\n    const socket = tls.connect({ host, rejectUnauthorized: false }, () => { resolve(socket.getPeerCertificate()); socket.end(); });\n  });\n  await send(host, token, { ca: pem(shown) });\n}\n",
    );
    all_held(
        "src/look.js",
        &javascript(shows, "https.request({ host, ca: undefined }).end();"),
    );
}

#[test]
fn a_certificate_read_in_a_long_function_stays_listed() {
    let src = |entries: usize| {
        format!(
            "    print(connection.getpeercert(True))\n    return [{}]\n",
            "0, ".repeat(entries)
        )
    };
    all_held("app/look.py", &python(&src(1000)));
    let (found, held, capped) = answers("app/look.py", &python(&src(100_000)));
    assert!(found > 0 && held == 0 && capped, "{held}/{found}");
}

#[test]
fn a_connection_used_in_too_many_places_stays_listed() {
    let src = |uses: usize| {
        let mut body = String::new();
        for _ in 0..uses {
            let _ = writeln!(body, "    print(connection.getpeercert(True))");
        }
        python(&body)
    };
    all_held("app/look.py", &src(8));
    let (found, held, capped) = answers("app/look.py", &src(8000));
    assert!(found > 0 && held == 0 && capped, "{held}/{found}");
}
