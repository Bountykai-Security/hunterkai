//! Web frameworks without a model, through the binary: an application built on one is named in
//! every report format, in the coverage answer and in the route inventory, whether or not the
//! scan lists a finding, and its inventory is never complete, unless the library registers no
//! routes. The same application on a framework with a model gets its finding and no such
//! sentence.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{Client, JS_VULNERABLE, State, Tree, json_scan, scan, stored};
use hunterkai_core::LangFamily;
use hunterkai_core::ledger::FrameworkRow;
use serde_json::{Value, json};

/// A Koa route that runs a shell command built from the query string.
const KOA: &str = r#"const { exec } = require("child_process");
const Koa = require("koa");
const Router = require("@koa/router");

const app = new Koa();
const router = new Router();

router.get("/ping", (ctx) => {
  exec("ping -c 1 " + ctx.query.host);
  ctx.body = "sent";
});

app.use(router.routes());
module.exports = app;
"#;

/// The same route on Hono.
const HONO: &str = r#"import { exec } from "node:child_process";
import { Hono } from "hono";

const app = new Hono();

app.get("/ping", (c) => {
  exec("ping -c 1 " + c.req.query("host"));
  return c.text("sent");
});

export default app;
"#;

/// The same view on Pyramid.
const PYRAMID: &str = r#"import subprocess

from pyramid.view import view_config


@view_config(route_name="ping", renderer="json")
def ping(context, req):
    subprocess.run("ping -c 1 " + req.params["host"], shell=True)
    return {"sent": True}
"#;

/// The same handler on Tornado, whose code writes the package's dotted names.
const TORNADO: &str = r#"import subprocess

import tornado.ioloop
import tornado.web


class Ping(tornado.web.RequestHandler):
    def get(self):
        subprocess.run("ping -c 1 " + self.get_argument("host"), shell=True)


def main():
    tornado.web.Application([(r"/ping", Ping)]).listen(8080)
    tornado.ioloop.IOLoop.current().start()
"#;

/// The same handler on the server half of aiohttp, imported as `import aiohttp.web`.
const AIOHTTP_WEB: &str = r#"import subprocess

import aiohttp.web


async def ping(req):
    subprocess.run("ping -c 1 " + req.query["host"], shell=True)
    return aiohttp.web.json_response({"sent": True})
"#;

/// The same handler on Koa, an ES module that a CommonJS file loads when it starts.
const KOA_LOADED: &str = r#"const { exec } = require("child_process");

async function start(port) {
  const { default: Koa } = await import(/* an ES module */ "koa");
  const app = new Koa();
  app.use((ctx) => {
    exec("ping -c 1 " + ctx.query.host);
  });
  app.listen(port);
}

start(8080);
"#;

/// A finding that has nothing to do with requests.
const WEAK_COOKIE_SEED: &str = "import hashlib\n\n\ndef password_digest(password):\n    \
                                return hashlib.md5(password.encode()).hexdigest()\n";

fn sentence(names: &str) -> String {
    format!(
        "Request data entering through {names} is not followed, so flows from those requests are \
         not checked."
    )
}

fn report(tree: &Tree, state: &State, format: &str) -> String {
    let out = scan(tree.path(), state, &["--format", format]);
    assert!(out.status.success());
    String::from_utf8(out.stdout).unwrap()
}

/// `text` with every run of white space as one space, so a wrapped sentence still matches.
fn joined(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn sarif_notifications(sarif: &Value) -> Vec<String> {
    sarif["runs"][0]["invocations"][0]["toolExecutionNotifications"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|n| n["descriptor"]["id"] == "hk.coverage.unmodelled-framework")
        .map(|n| n["message"]["text"].as_str().unwrap().to_string())
        .collect()
}

#[test]
fn every_format_names_the_frameworks_whose_requests_are_not_followed() {
    let bare = Tree::new();
    bare.write("api/server.js", KOA)
        .write("edge/app.mjs", HONO)
        .write("admin/views.py", PYRAMID);
    // With a finding of another kind, so the reports take their other layout.
    let with_finding = Tree::new();
    with_finding
        .write("api/server.js", KOA)
        .write("edge/app.mjs", HONO)
        .write("admin/views.py", PYRAMID)
        .write("admin/passwords.py", WEAK_COOKIE_SEED);
    let want = sentence("Hono, Koa and Pyramid");
    for (tree, findings) in [(&bare, 0), (&with_finding, 1)] {
        let state = State::new();
        let (json, scan_id) = json_scan(tree.path(), &state, &[]);
        let listed = json["findings"].as_array().unwrap();
        assert_eq!(listed.len(), findings, "{listed:#?}");
        for format in ["text", "md"] {
            let text = joined(&report(tree, &state, format));
            assert!(text.contains(&want), "{format}: {text}");
        }
        let unmodelled = &json["summary"]["unmodelled_frameworks"];
        assert_eq!(unmodelled["names"], json!(["Hono", "Koa", "Pyramid"]));
        assert_eq!(unmodelled["statement"], want.as_str());
        if findings == 0 {
            let message = json["summary"]["zero_finding_message"].as_str().unwrap();
            assert!(
                message.ends_with(&format!("{want} This does not mean the code is secure.")),
                "{message}"
            );
        }
        let sarif: Value = serde_json::from_str(&report(tree, &state, "sarif")).unwrap();
        assert_eq!(sarif_notifications(&sarif), [want.as_str()]);
        assert_eq!(
            sarif["runs"][0]["properties"]["hk.unmodelled_frameworks"],
            *unmodelled
        );
        // The ledger's rows, and the inventory both machine formats carry.
        let (_, ledger) = stored(&state.run(&scan_id));
        let rows: Vec<&FrameworkRow> = ledger.frameworks.iter().filter(|f| !f.modelled).collect();
        let got: Vec<(&str, LangFamily)> =
            rows.iter().map(|f| (f.name.as_str(), f.family)).collect();
        assert_eq!(
            got,
            [
                ("Pyramid", LangFamily::Python),
                ("Hono", LangFamily::Js),
                ("Koa", LangFamily::Js)
            ]
        );
        for inventory in [
            &json["route_inventory"],
            &sarif["runs"][0]["properties"]["hk.routes"],
        ] {
            assert_eq!(inventory["complete"], false);
            assert_eq!(
                inventory["unmodelled_frameworks"],
                json!(["Hono", "Koa", "Pyramid"])
            );
        }
    }
}

#[test]
fn a_framework_with_a_model_is_not_named() {
    let t = Tree::new();
    t.write("api/server.js", JS_VULNERABLE);
    let state = State::new();
    let (json, scan_id) = json_scan(t.path(), &state, &[]);
    assert_eq!(json["findings"].as_array().unwrap().len(), 1);
    assert!(json["summary"].get("unmodelled_frameworks").is_none());
    assert_eq!(json["route_inventory"]["complete"], true);
    let (_, ledger) = stored(&state.run(&scan_id));
    assert!(ledger.frameworks.iter().any(|f| f.name == "express"));
    assert!(ledger.frameworks.iter().all(|f| f.modelled));
    let sarif: Value = serde_json::from_str(&report(&t, &state, "sarif")).unwrap();
    assert!(sarif_notifications(&sarif).is_empty());
    for format in ["text", "md"] {
        let text = joined(&report(&t, &state, format));
        assert!(!text.contains("is not followed"), "{format}: {text}");
    }
}

#[test]
fn only_an_import_the_application_makes_names_a_framework() {
    let t = Tree::new();
    // A test that starts a mock server, a module of the project with a framework's name, and
    // the client half of a library whose server half has no model.
    t.write("api/server.js", JS_VULNERABLE)
        .write("tests/mock_server.test.js", KOA)
        .write("falcon.py", "def dive(height):\n    return height - 1\n")
        .write(
            "jobs/flight.py",
            "import falcon\nfrom aiohttp import ClientSession\n\n\nasync def fly(url):\n    \
             falcon.dive(3)\n    async with ClientSession() as session:\n        \
             return await session.get('https://api.example.com/flights')\n",
        );
    let state = State::new();
    let (json, _) = json_scan(t.path(), &state, &[]);
    assert!(
        json["summary"].get("unmodelled_frameworks").is_none(),
        "{}",
        json["summary"]
    );
    // The server half of the same library, imported next to the client.
    t.write(
        "jobs/hook.py",
        "from aiohttp import ClientSession, web\n\n\nasync def ping(req):\n    \
         return web.Response(text='sent')\n",
    );
    let (json, _) = json_scan(t.path(), &State::new(), &[]);
    assert_eq!(
        json["summary"]["unmodelled_frameworks"]["names"],
        json!(["aiohttp.web"])
    );
}

/// The frameworks without a model a scan of `files` names, whether its route inventory is
/// complete, and the modelled libraries of its ledger.
fn named_in(files: &[(&str, &str)]) -> (Vec<String>, bool, Vec<String>) {
    let t = Tree::new();
    for (path, code) in files {
        t.write(path, code);
    }
    let state = State::new();
    let (json, scan_id) = json_scan(t.path(), &state, &[]);
    let names = json["summary"]["unmodelled_frameworks"]["names"]
        .as_array()
        .map(|names| {
            names
                .iter()
                .map(|n| n.as_str().unwrap().to_string())
                .collect()
        })
        .unwrap_or_default();
    let complete = json["route_inventory"]["complete"].as_bool().unwrap();
    let (_, ledger) = stored(&state.run(&scan_id));
    let modelled = ledger
        .frameworks
        .into_iter()
        .filter(|f| f.modelled)
        .map(|f| f.name)
        .collect();
    (names, complete, modelled)
}

#[test]
fn a_python_framework_the_code_reaches_through_its_package_is_named() {
    let lazy_submodules = TORNADO.replace(
        "import tornado.ioloop\nimport tornado.web\n",
        "import tornado\n",
    );
    let in_a_function = "async def ping(req):\n    import aiohttp.web\n\n    \
                         return aiohttp.web.json_response({\"sent\": True})\n";
    let annotated = "import aiohttp.web\n\n\nasync def ping(req: aiohttp.web.Request):\n    \
                     return respond(req)\n";
    let twisted = "import twisted.web.server\n\nfrom site_tree import root\n\n\
                   site = twisted.web.server.Site(root)\n";
    let member = "from twisted import web\n\nfrom site_tree import root\n\n\
                  site = web.server.Site(root)\n";
    for (code, framework) in [
        (TORNADO, "Tornado"),
        (lazy_submodules.as_str(), "Tornado"),
        (AIOHTTP_WEB, "aiohttp.web"),
        (in_a_function, "aiohttp.web"),
        (annotated, "aiohttp.web"),
        (twisted, "Twisted Web"),
        (member, "Twisted Web"),
    ] {
        let (names, complete, modelled) = named_in(&[("api/server.py", code)]);
        assert_eq!(names, [framework], "{code}");
        assert!(!complete, "{code}");
        // The library's client has a model, and this code does not use it.
        assert!(!modelled.contains(&"aiohttp".to_string()), "{modelled:?}");
    }

    // The library's other parts alone name nothing.
    let client = "import aiohttp\n\n\nasync def fly(url):\n    \
                  async with aiohttp.ClientSession() as session:\n        \
                  return await session.get(url)\n";
    let template = "import tornado.template\n\nPAGE = tornado.template.Template(\"<p>\")\n";
    let (names, complete, modelled) =
        named_in(&[("jobs/flight.py", client), ("jobs/page.py", template)]);
    assert!(names.is_empty() && complete, "{names:?}");
    assert!(modelled.contains(&"aiohttp".to_string()), "{modelled:?}");

    // Both halves in one module: the server is named and the client counted.
    let both = format!("{AIOHTTP_WEB}\n\nsession = aiohttp.ClientSession()\n");
    let (names, _, modelled) = named_in(&[("api/server.py", &both)]);
    assert_eq!(names, ["aiohttp.web"]);
    assert!(modelled.contains(&"aiohttp".to_string()), "{modelled:?}");

    // A package of the project with a framework's name is not the framework.
    let (names, _, _) = named_in(&[
        ("api/server.py", TORNADO),
        ("tornado/__init__.py", ""),
        ("tornado/web.py", "class RequestHandler:\n    pass\n"),
        ("tornado/ioloop.py", "class IOLoop:\n    pass\n"),
    ]);
    assert!(names.is_empty(), "{names:?}");
}

#[test]
fn a_framework_loaded_by_import_or_re_exported_is_named() {
    let (names, complete, _) = named_in(&[("api/server.js", KOA_LOADED)]);
    assert_eq!(names, ["Koa"]);
    assert!(!complete);
    for code in [
        "export { Hono as App } from \"hono\";\n",
        "export * from \"hono\";\n",
        "export * as framework from \"hono\";\n",
        "export const load = (edge) => import(edge ? \"hono\" : \"./server.mjs\");\n",
    ] {
        let (names, complete, _) = named_in(&[("edge/framework.mjs", code)]);
        assert_eq!(names, ["Hono"], "{code}");
        assert!(!complete, "{code}");
    }

    // The project's own modules, a type, and a name that is not written out.
    let (names, complete, _) = named_in(&[
        (
            "api/plugins.mjs",
            "export const load = (name) => import(name);\n\
             export const local = () => import(\"./koa.mjs\");\n\
             export * from \"./hono.mjs\";\n",
        ),
        ("api/koa.mjs", "export default 1;\n"),
        ("api/hono.mjs", "export const app = 1;\n"),
        ("api/types.ts", "export type { Context } from \"hono\";\n"),
        // Test code says nothing about the application.
        ("tests/server.test.js", KOA_LOADED),
    ]);
    assert!(names.is_empty(), "{names:?}");
    assert!(complete);
}

#[test]
fn clients_and_build_tools_name_no_framework() {
    let express = ("api/server.js", JS_VULNERABLE);
    let site = (
        "website/astro.config.mjs",
        "import { defineConfig } from \"astro/config\";\n\
         export default defineConfig({ site: \"https://docs.example.com\" });\n",
    );
    let client = (
        "web/api.ts",
        "import { hc } from \"hono/client\";\n\
         export const api = hc(\"https://api.example.com\");\n",
    );
    let single_page = (
        "console/react-router.config.ts",
        "import type { Config } from \"@react-router/dev/config\";\n\
         export default { ssr: false } satisfies Config;\n",
    );
    let build = (
        "setup.py",
        "import sys\n\nimport ninja\n\nwriter = ninja.Writer(sys.stdout)\n",
    );
    let (names, complete, modelled) = named_in(&[express, site, client, single_page, build]);
    assert!(names.is_empty(), "{names:?}");
    assert!(complete);
    assert!(modelled.contains(&"express".to_string()), "{modelled:?}");

    // The same libraries where they serve requests.
    let on_demand = (
        "website/astro.config.mjs",
        "import node from \"@astrojs/node\";\nimport { defineConfig } from \"astro/config\";\n\
         export default defineConfig({ adapter: node({ mode: \"standalone\" }) });\n",
    );
    let django_ninja = (
        "api/urls.py",
        "from ninja import NinjaAPI\n\napi = NinjaAPI()\n\n\n@api.get(\"/ping\")\n\
         def ping(req, host: str):\n    return {\"host\": host}\n",
    );
    let (names, complete, _) = named_in(&[express, on_demand, django_ninja]);
    assert_eq!(names, ["Astro", "Django Ninja"]);
    assert!(!complete);
}

/// Code that runs a shell command built from a message, and code that only connects to a server
/// written with the same libraries.
#[test]
fn the_server_of_a_socket_library_is_named_and_its_client_is_not() {
    let on_connection = "server.on(\"connection\", (socket) => {\n  \
                         socket.on(\"message\", (host) => exec(\"ping -c 1 \" + host));\n});\n";
    let js = |head: &str| {
        format!("import {{ exec }} from \"node:child_process\";\n{head}\n{on_connection}")
    };
    let gateway = "import { exec } from \"node:child_process\";\n\
                   import { MessageBody, SubscribeMessage, WebSocketGateway } from \"@nestjs/websockets\";\n\n\
                   @WebSocketGateway()\nexport class PingGateway {\n  \
                   @SubscribeMessage(\"ping\")\n  ping(@MessageBody() host: string) {\n    \
                   exec(\"ping -c 1 \" + host);\n  }\n}\n";
    let py = |head: &str, tail: &str| {
        format!(
            "import subprocess\n\n{head}\n\n\
             async def ping(client, host):\n    \
             subprocess.run(\"ping -c 1 \" + host, shell=True)\n\n\n{tail}"
        )
    };
    let consumer = "import subprocess\n\n\
                    from channels.generic.websocket import WebsocketConsumer\n\n\n\
                    class Ping(WebsocketConsumer):\n    \
                    def receive(self, text_data=None, bytes_data=None):\n        \
                    subprocess.run(\"ping -c 1 \" + text_data, shell=True)\n";
    for (path, code, library) in [
        (
            "api/live.mjs",
            js("import { Server } from \"socket.io\";\nconst server = new Server(8080);"),
            "Socket.IO",
        ),
        (
            "api/live.mjs",
            js("import { WebSocketServer } from \"ws\";\n\
                const server = new WebSocketServer({ port: 8080 });"),
            "ws",
        ),
        (
            "api/live.mjs",
            js("import WebSocket from \"ws\";\n\
                const server = new WebSocket.Server({ port: 8080 });"),
            "ws",
        ),
        (
            "api/live.js",
            js("const WebSocket = require(\"ws\");\n\
                const server = new WebSocket.WebSocketServer({ port: 8080 });")
            .replace(
                "import { exec } from \"node:child_process\";",
                "const { exec } = require(\"child_process\");",
            ),
            "ws",
        ),
        (
            "api/live.mjs",
            js("import sockjs from \"sockjs\";\nconst server = sockjs.createServer();"),
            "SockJS",
        ),
        (
            "api/live.mjs",
            js("import { Server } from \"@hocuspocus/server\";\nconst server = new Server();"),
            "Hocuspocus",
        ),
        ("api/live.ts", gateway.to_string(), "NestJS WebSockets"),
        (
            "api/live.py",
            py(
                "from flask import Flask\nfrom flask_socketio import SocketIO\n\n\
                 server = SocketIO(Flask(__name__))\n",
                "server.on_event(\"ping\", ping)\n",
            ),
            "Flask-SocketIO",
        ),
        (
            "api/live.py",
            py(
                "import socketio\n\nserver = socketio.AsyncServer()\n",
                "server.on(\"ping\", ping)\n",
            ),
            "python-socketio",
        ),
        ("api/live.py", consumer.to_string(), "Django Channels"),
        (
            "api/live.py",
            py(
                "import websockets\n",
                "server = websockets.serve(ping, \"\", 8080)\n",
            ),
            "websockets",
        ),
        (
            "api/live.py",
            py(
                "from websockets.sync.server import serve\n",
                "server = serve(ping, \"\", 8080)\n",
            ),
            "websockets",
        ),
    ] {
        let (names, complete, _) = named_in(&[(path, &code)]);
        assert_eq!(names, [library], "{code}");
        // The routers of Django Channels hold addresses, which are not read. The others register
        // no route, so none is missing.
        assert_eq!(complete, library != "Django Channels", "{code}");
    }

    let (names, complete, _) = named_in(&[
        (
            "web/live.ts",
            "import { io } from \"socket.io-client\";\nimport SockJS from \"sockjs-client\";\n\
             import { HocuspocusProvider } from \"@hocuspocus/provider\";\n\n\
             export const socket = io(\"https://live.example.com\");\n\
             export const echo = new SockJS(\"https://live.example.com/echo\");\n\
             export const notes = new HocuspocusProvider({ url: \"wss://live.example.com\", name: \"notes\" });\n",
        ),
        (
            "jobs/listen.js",
            "const WebSocket = require(\"ws\");\n\n\
             const feed = new WebSocket(\"wss://feed.example.com\");\n\
             feed.on(\"message\", (data) => console.log(data.length, WebSocket.OPEN));\n",
        ),
        (
            "jobs/listen.mjs",
            "import WebSocket, { createWebSocketStream } from \"ws\";\n\n\
             export const feed = createWebSocketStream(new WebSocket(\"wss://feed.example.com\"));\n",
        ),
        (
            "jobs/listen.py",
            "import socketio\nimport websockets\nfrom websockets.exceptions import ConnectionClosed\n\n\
             events = socketio.AsyncClient()\n\n\nasync def listen(url):\n    \
             await events.connect(url)\n    async with websockets.connect(url) as feed:\n        \
             try:\n            return await feed.recv()\n        \
             except ConnectionClosed:\n            return None\n",
        ),
    ]);
    assert!(names.is_empty(), "{names:?}");
    assert!(complete);
}

#[test]
fn the_answers_to_a_scan_and_to_coverage_and_the_inventory_name_them_too() {
    let t = Tree::new();
    t.write("api/server.js", KOA)
        .write("web/server.js", JS_VULNERABLE);
    let state = State::new();
    let (_, scan_id) = json_scan(t.path(), &state, &[]);
    let mut c = Client::start();
    c.initialize(state.path());
    let coverage = c.ok("coverage", json!({"scan_id": scan_id}));
    let text = coverage["text"].as_str().unwrap();
    assert!(text.contains(&sentence("Koa")), "{text}");
    let modelled = text
        .lines()
        .find(|l| l.starts_with("Modelled libraries in use:"))
        .unwrap();
    assert!(
        modelled.contains("express") && !modelled.contains("Koa"),
        "{modelled}"
    );
    // The Express route is listed; the Koa routes are said to be missing.
    let inventory = c.ok("inventory", json!({"scan_id": scan_id}));
    assert_eq!(inventory["total"], 1);
    assert_eq!(inventory["unmodelled_frameworks"], json!(["Koa"]));
    let missing =
        "Routes registered through Koa are not read, so they are missing from this inventory.";
    assert!(inventory["text"].as_str().unwrap().contains(missing));
    // The answer to a scan too: an app or an agent may show nothing but its counts.
    let scan = c.ok(
        "scan",
        json!({"root": t.path(), "config": {"mode": "agent", "trusted": false}}),
    );
    assert_eq!(scan["summary"]["notices"], json!([sentence("Koa")]));
    let modelled_only = Tree::new();
    modelled_only.write("web/server.js", JS_VULNERABLE);
    let scan = c.ok(
        "scan",
        json!({"root": modelled_only.path(), "config": {"mode": "agent", "trusted": false}}),
    );
    assert!(scan["summary"].get("notices").is_none(), "{scan}");
    assert!(c.close_and_wait().success());
}
