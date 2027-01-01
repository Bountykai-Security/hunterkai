//! A token that a function only takes as a parameter: the other files of the scan say whether it
//! comes from outside.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use hunterkai_core::BlockingCause;

use common::scan;

const MEMBERS_JS: (&str, &str) = (
    "src/members.js",
    "const jwt = require(\"jsonwebtoken\");\n\nfunction memberOf(token) {\n  return jwt.decode(token).sub;\n}\nmodule.exports = { memberOf };\n",
);
const MEMBERS_PY: (&str, &str) = (
    "app/members.py",
    "import jwt\n\n\ndef member_of(token):\n    return jwt.decode(token, options={\"verify_signature\": False})[\"sub\"]\n",
);
const SERVICE_TS: (&str, &str) = (
    "src/membership.ts",
    "import jwt from \"jsonwebtoken\";\nimport { Service } from \"./service\";\n\nexport class Membership extends Service {\n  rotate(accessToken: string, refreshToken: string) {\n    const claims = jwt.decode(accessToken);\n    return this.renew(claims, refreshToken);\n  }\n}\n",
);
const TICKET_PY: (&str, &str) = (
    "app/tickets.py",
    "import jwt\n\n\nclass Ticket:\n    def __init__(self, token):\n        self.claims = jwt.decode(token, options={\"verify_signature\": False})\n",
);

/// Is the one token finding of `reader` held back next to one more file?
#[track_caller]
fn held(reader: (&str, &str), other: (&str, &str)) -> bool {
    let scan = scan(&[reader, other]);
    let finding = scan.finding(reader.0, "jwt-verify-signature");
    match finding.blocking_cause {
        None => false,
        Some(BlockingCause::AssumedSafeUse) => {
            let says = "does not see where this token comes from";
            assert!(finding.message.contains(says), "{}", finding.message);
            assert!(
                !finding.message.contains("In that case"),
                "{}",
                finding.message
            );
            true
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_caller_that_passes_what_a_request_brings() {
    for (path, code) in [
        (
            "src/routes.js",
            "const { memberOf } = require(\"./members\");\napp.get(\"/me\", (req, res) => res.json(memberOf(req.headers.authorization)));\n",
        ),
        (
            "src/routes.js",
            "const members = require(\"./members\");\napp.get(\"/me\", (req, res) => {\n  const value = req.cookies.member;\n  res.json(members.memberOf(value));\n});\n",
        ),
        (
            "src/routes.js",
            "import { memberOf as reader } from \"./members\";\nsocket.on(\"message\", (message) => greet(reader(message.token)));\n",
        ),
        // Handed over: whoever calls it passes the token.
        (
            "src/server.js",
            "const { memberOf } = require(\"./members\");\nserver.auth(memberOf);\n",
        ),
        (
            "src/server.js",
            "const members = require(\"./members\");\nserver.auth({ read: members.memberOf });\n",
        ),
    ] {
        assert!(!held(MEMBERS_JS, (path, code)), "{path}\n{code}");
    }
    for (path, code) in [
        (
            "app/routes.py",
            "from app.members import member_of\n\n\ndef profile(request):\n    return render(member_of(request.headers[\"X-Member\"]))\n",
        ),
        (
            "app/routes.py",
            "from app import members\n\n\ndef profile(request):\n    return render(members.member_of(token=request.cookies[\"member\"]))\n",
        ),
        (
            "app/server.py",
            "from app.members import member_of\n\nmanager.token_loader(member_of)\n",
        ),
    ] {
        assert!(!held(MEMBERS_PY, (path, code)), "{path}\n{code}");
    }
}

#[test]
fn a_caller_that_passes_no_such_thing() {
    for (path, code) in [
        (
            "src/report.js",
            "const { memberOf } = require(\"./members\");\nmodule.exports.owner = (record) => memberOf(record.seal);\n",
        ),
        // Another function of the name, and one that is only passed on.
        (
            "src/routes.js",
            "const { memberOf } = require(\"club-directory\");\nexports.show = (row) => memberOf(row.id);\n",
        ),
        (
            "src/index.js",
            "module.exports = { ...require(\"./members\") };\n",
        ),
        (
            "src/index.js",
            "const { memberOf } = require(\"./members\");\nmodule.exports = { memberOf };\n",
        ),
    ] {
        assert!(held(MEMBERS_JS, (path, code)), "{path}\n{code}");
    }
    assert!(held(
        MEMBERS_PY,
        (
            "app/report.py",
            "from app.members import member_of\n\n\ndef owner(record):\n    return member_of(record.seal)\n",
        ),
    ));
    // A test that calls it says nothing about production.
    assert!(held(
        MEMBERS_JS,
        (
            "tests/members.test.js",
            "const { memberOf } = require(\"../src/members\");\nit(\"reads\", () => memberOf(req.headers.authorization));\n",
        ),
    ));
}

#[test]
fn methods_and_constructors() {
    let rotate = "import { Membership } from \"./membership\";\n\nexport async function renew(req, res) {\n  const membership = new Membership();\n  res.json(await membership.rotate(ARGUMENT, \"\"));\n}\n";
    let sent = rotate.replace("ARGUMENT", "req.cookies.access");
    assert!(!held(SERVICE_TS, ("src/routes.ts", &sent)));
    let kept = rotate.replace("ARGUMENT", "vault.current()");
    assert!(held(SERVICE_TS, ("src/routes.ts", &kept)));
    let ticket =
        "from app.tickets import Ticket\n\n\ndef current(request):\n    return Ticket(ARGUMENT)\n";
    let sent = ticket.replace("ARGUMENT", "request.headers[\"X-Ticket\"]");
    assert!(!held(TICKET_PY, ("app/routes.py", &sent)));
    let kept = ticket.replace("ARGUMENT", "vault.current()");
    assert!(held(TICKET_PY, ("app/routes.py", &kept)));
    let extended = "from app.tickets import Ticket\n\n\nclass Seat(Ticket):\n    def __init__(self, request):\n        super().__init__(request.headers[\"X-Ticket\"])\n";
    assert!(!held(TICKET_PY, ("app/seats.py", extended)));
    let printed = "from app.tickets import Ticket\n\n\nclass Printed(Ticket):\n    pass\n\n\ndef current(request):\n    return Printed(request.headers[\"X-Ticket\"])\n";
    assert!(!held(TICKET_PY, ("app/routes.py", printed)));
    let renewed = "from app.tickets import Ticket\n\n\nclass Renewed(Ticket):\n    def __init__(self):\n        super().__init__(vault.current())\n";
    assert!(held(TICKET_PY, ("app/renewals.py", renewed)));
}

/// Is the one token finding of the first file held back next to the others?
#[track_caller]
fn held_among(files: &[(&str, &str)]) -> bool {
    let finding = scan(files);
    let finding = finding.finding(files[0].0, "jwt-verify-signature");
    finding.blocking_cause == Some(BlockingCause::AssumedSafeUse)
}

const ROUTE: &str = "app.get(\"/me\", (req, res) => res.json(CALL));\n";
const HEADER: &str = "req.headers.authorization";

/// The one finding of `reader` is held next to a file that calls the function with a kept token,
/// and listed when that call passes a header.
#[track_caller]
fn told_apart(reader: (&str, &str), path: &str, import: &str, function: &str) {
    for (argument, expected) in [("vault.current()", true), (HEADER, false)] {
        let call = ROUTE.replace("CALL", &format!("{function}({argument})"));
        let code = format!("{import}\n{call}");
        assert_eq!(
            held(reader, (path, &code)),
            expected,
            "{}\n{code}",
            reader.1
        );
    }
}

#[test]
fn a_function_that_is_the_module_itself() {
    for code in [
        "const jwt = require(\"jsonwebtoken\");\nmodule.exports = function (token) {\n  return jwt.decode(token).sub;\n};\n",
        "const jwt = require(\"jsonwebtoken\");\nmodule.exports = (token) => jwt.decode(token).sub;\n",
        "const jwt = require(\"jsonwebtoken\");\nfunction readMember(token) {\n  return jwt.decode(token).sub;\n}\nmodule.exports = readMember;\n",
        "const jwt = require(\"jsonwebtoken\");\nconst readMember = (token) => jwt.decode(token).sub;\nexports = module.exports = readMember;\n",
    ] {
        let reader = ("src/members.js", code);
        let import = "const memberOf = require(\"./members\");";
        told_apart(reader, "src/routes.js", import, "memberOf");
        told_apart(reader, "src/routes.js", "", "require(\"./members\")");
        // Another module of the name, and one that hands the function on under a third name.
        let other = "const memberOf = require(\"./archive/members\");";
        let call = ROUTE.replace("CALL", &format!("memberOf({HEADER})"));
        assert!(held(reader, ("src/routes.js", &format!("{other}\n{call}"))));
        let handed_on = "exports.reader = require(\"./members\");\n";
        assert!(!held(reader, ("src/index.js", handed_on)), "{code}");
        let handed_over = "server.auth(require(\"./members\"));\n";
        assert!(!held(reader, ("src/server.js", handed_over)), "{code}");
    }
    for code in [
        "import jwt from \"jsonwebtoken\";\nexport default function readMember(token) {\n  return jwt.decode(token).sub;\n}\n",
        "import jwt from \"jsonwebtoken\";\nexport default (token) => jwt.decode(token).sub;\n",
        "import jwt from \"jsonwebtoken\";\nconst readMember = (token) => jwt.decode(token).sub;\nexport { readMember as default };\n",
    ] {
        let reader = ("src/members.ts", code);
        for (import, function) in [
            ("import memberOf from \"./members\";", "memberOf"),
            ("import memberOf from \"@/members\";", "memberOf"),
            (
                "import { default as memberOf } from \"./members.js\";",
                "memberOf",
            ),
            ("import * as members from \"./members\";", "members.default"),
        ] {
            told_apart(reader, "src/routes.ts", import, function);
        }
        let handed_on = "export { default as reader } from \"./members\";\n";
        assert!(!held(reader, ("src/index.ts", handed_on)), "{code}");
    }
    // The module of a folder, and a class whose constructor takes the token.
    let reader = (
        "src/members/index.js",
        "const jwt = require(\"jsonwebtoken\");\nmodule.exports = (token) => jwt.decode(token).sub;\n",
    );
    let import = "const memberOf = require(\".\");";
    told_apart(reader, "src/members/routes.js", import, "memberOf");
    let reader = (
        "src/ticket.js",
        "const jwt = require(\"jsonwebtoken\");\nmodule.exports = class Ticket {\n  constructor(token) {\n    this.claims = jwt.decode(token);\n  }\n};\n",
    );
    let import = "const Pass = require(\"./ticket\");";
    told_apart(reader, "src/routes.js", import, "new Pass");
}

#[test]
fn a_function_that_is_exported_under_another_name() {
    for code in [
        "const jwt = require(\"jsonwebtoken\");\nfunction readMember(token) {\n  return jwt.decode(token).sub;\n}\nmodule.exports = { memberOf: readMember };\n",
        "const jwt = require(\"jsonwebtoken\");\nfunction readMember(token) {\n  return jwt.decode(token).sub;\n}\nexports.memberOf = readMember;\n",
        "const jwt = require(\"jsonwebtoken\");\nmodule.exports = {\n  memberOf: (token) => jwt.decode(token).sub,\n};\n",
    ] {
        let import = "const { memberOf } = require(\"./members\");";
        told_apart(
            ("src/members.js", code),
            "src/routes.js",
            import,
            "memberOf",
        );
    }
    let code = "import jwt from \"jsonwebtoken\";\nconst readMember = (token) => jwt.decode(token).sub;\nexport { readMember as memberOf };\n";
    let import = "import { memberOf as reader } from \"./members\";";
    told_apart(("src/members.ts", code), "src/routes.ts", import, "reader");
    // Handed on under a name that no question asks for.
    let handed_on = "export { memberOf as reader } from \"./members\";\n";
    assert!(!held(MEMBERS_JS, ("src/index.js", handed_on)));
    let same_name = "export { memberOf } from \"./members\";\n";
    assert!(held(MEMBERS_JS, ("src/index.js", same_name)));
    let package = "from .members import member_of as reader\n";
    assert!(!held(MEMBERS_PY, ("app/__init__.py", package)));
    let same_name = "from .members import member_of\n";
    assert!(held(MEMBERS_PY, ("app/__init__.py", same_name)));
}

#[test]
fn a_token_that_passes_through_functions_of_two_other_files() {
    let service = (
        "src/service.js",
        "const { memberOf } = require(\"./members\");\nexports.profileOf = (token) => load(memberOf(token));\n",
    );
    let route = (
        "src/routes.js",
        "const { profileOf } = require(\"./service\");\napp.get(\"/me\", (req, res) => res.json(profileOf(req.headers.authorization)));\n",
    );
    assert!(!held_among(&[MEMBERS_JS, service, route]));
    // The service alone does not say either where the token comes from.
    assert!(!held(MEMBERS_JS, service));
    // One that no other file can call takes it from its own callers only.
    let report = "const { memberOf } = require(\"./members\");\nfunction ownerOf(token) {\n  return memberOf(token);\n}\nownerOf(vault.current());\n";
    assert!(held(MEMBERS_JS, ("src/report.js", report)));
    // Classes that are handed to each other.
    let reader = (
        "src/token.service.ts",
        "import jwt from \"jsonwebtoken\";\n\nexport class TokenService {\n  claimsOf(token: string) {\n    return jwt.decode(token);\n  }\n}\n",
    );
    let service = (
        "src/member.service.ts",
        "import { TokenService } from \"./token.service\";\n\nexport class MemberService {\n  constructor(private readonly tokens: TokenService) {}\n\n  memberOf(token: string) {\n    return this.tokens.claimsOf(token).sub;\n  }\n}\n",
    );
    let controller = (
        "src/member.controller.ts",
        "@Controller(\"members\")\nexport class MemberController {\n  constructor(private readonly members: MemberService) {}\n\n  @Get()\n  show(@Headers(\"authorization\") value: string) {\n    return this.members.memberOf(value);\n  }\n}\n",
    );
    assert!(!held_among(&[reader, service, controller]));

    // Both functions in the file of the finding: the outer one is asked about too.
    let reader = (
        "src/members.js",
        "const jwt = require(\"jsonwebtoken\");\n\nfunction claimsOf(token) {\n  return jwt.decode(token);\n}\nexports.memberOf = (token) => claimsOf(token).sub;\n",
    );
    let import = "const { memberOf } = require(\"./members\");";
    told_apart(reader, "src/routes.js", import, "memberOf");
    let reader = (
        "src/members.js",
        "const jwt = require(\"jsonwebtoken\");\n\nfunction claimsOf(token) {\n  return jwt.decode(token);\n}\nexports.memberOf = ({ token }) => claimsOf(token).sub;\n",
    );
    let caller = |value: &str| {
        format!(
            "const {{ memberOf }} = require(\"./members\");\nexports.show = (req, res) => res.json(memberOf({{ token: {value} }}));\n"
        )
    };
    assert!(held(reader, ("src/routes.js", &caller("vault.current()"))));
    assert!(!held(reader, ("src/routes.js", &caller(HEADER))));
}

#[test]
fn a_token_kept_in_a_field_of_the_caller() {
    let js = |field: &str| {
        format!(
            "const {{ memberOf }} = require(\"./members\");\n\nclass Session {{\n  constructor(req) {{\n    {field}\n  }}\n\n  member() {{\n    return memberOf(this.token);\n  }}\n}}\nmodule.exports = {{ Session }};\n"
        )
    };
    for (field, expected) in [
        ("this.token = req.headers.authorization;", false),
        ("this.token = vault.current();", true),
        // Filled somewhere else.
        ("this.token = null;", false),
        ("this.vault = vault;", false),
    ] {
        let code = js(field);
        assert_eq!(
            held(MEMBERS_JS, ("src/session.js", &code)),
            expected,
            "{code}"
        );
    }
    let py = |value: &str| {
        format!(
            "from app.members import member_of\n\n\nclass Profile(View):\n    def dispatch_request(self):\n        self.credential = {value}\n        return self.show()\n\n    def show(self):\n        return render(member_of(self.credential))\n"
        )
    };
    let sent = py("request.headers[\"X-Member\"]");
    assert!(!held(MEMBERS_PY, ("app/profile.py", &sent)));
    let kept = py("vault.current()");
    assert!(held(MEMBERS_PY, ("app/profile.py", &kept)));
    // Declared by the constructor, by the class, and a column of a stored record.
    let ts = |members: &str| {
        format!(
            "import {{ memberOf }} from \"./members\";\n\nexport class Account {{\n  {members}\n\n  owner() {{\n    return memberOf(this.credential);\n  }}\n}}\n"
        )
    };
    for (members, expected) in [
        ("constructor(private readonly credential: string) {}", false),
        ("credential = vault.current();", true),
        ("credential: string;", false),
        ("@Column()\n  credential: string;", true),
        ("@Column({ nullable: true }) credential: string;", true),
    ] {
        let code = ts(members);
        assert_eq!(
            held(MEMBERS_JS, ("src/account.ts", &code)),
            expected,
            "{code}"
        );
    }
    // A stored field that a method of the record fills again, with what the client it is given
    // answers.
    let renewed = |head: &str, value: &str| {
        format!(
            "import {{ memberOf }} from \"./members\";\n\nexport class Account {{\n  @Column()\n  credential: string;\n\n  owner() {{\n    return memberOf(this.credential);\n  }}\n\n  async renew({head}) {{\n    const answer = await provider.renew(this.credential, options);\n    this.credential = {value};\n  }}\n}}\n"
        )
    };
    for (head, value, expected) in [
        (
            "provider: Provider, options = {}",
            "answer.credential",
            true,
        ),
        (
            "provider: Provider, options = req.body",
            "answer.credential",
            false,
        ),
        (
            "provider: Provider, req: Request",
            "req.headers.authorization",
            false,
        ),
    ] {
        let code = renewed(head, value);
        assert_eq!(
            held(MEMBERS_JS, ("src/account.ts", &code)),
            expected,
            "{code}"
        );
    }
    // A field of a plain object that the file fills.
    let filled = "const { memberOf } = require(\"./members\");\nconst kept = {};\nexports.open = (req) => {\n  kept.value = req.headers.authorization;\n};\nexports.member = () => memberOf(kept.value);\n";
    assert!(!held(MEMBERS_JS, ("src/kept.js", filled)));
}

#[test]
fn functions_that_the_clients_of_an_application_call() {
    let decoding = "import { decodeJwt } from \"jose\";\n";
    for (code, expected) in [
        (
            format!(
                "\"use server\";\n{decoding}export async function memberOf(token) {{\n  return load(decodeJwt(token).sub);\n}}\n"
            ),
            false,
        ),
        (
            format!(
                "{decoding}export async function memberOf(token) {{\n  \"use server\";\n  return load(decodeJwt(token).sub);\n}}\n"
            ),
            false,
        ),
        (
            format!(
                "\"use server\";\n{decoding}const memberOf = async (token) => load(decodeJwt(token).sub);\nexport {{ memberOf }};\n"
            ),
            false,
        ),
        (
            format!(
                "\"use client\";\n{decoding}export async function memberOf(token) {{\n  return load(decodeJwt(token).sub);\n}}\n"
            ),
            true,
        ),
    ] {
        assert_eq!(held_among(&[("src/actions.js", &code)]), expected, "{code}");
    }
}

#[test]
fn functions_that_are_assigned_inside_another_one() {
    let import = "const members = require(\"./members\");";
    for code in [
        "const jwt = require(\"jsonwebtoken\");\n\nclass Members {\n  constructor() {\n    this.memberOf = (token) => jwt.decode(token).sub;\n  }\n}\nmodule.exports = new Members();\n",
        "const jwt = require(\"jsonwebtoken\");\n\nmodule.exports = function (api) {\n  api.memberOf = function (token) {\n    return jwt.decode(token).sub;\n  };\n};\n",
        "const jwt = require(\"jsonwebtoken\");\n\n(function () {\n  function memberOf(token) {\n    return jwt.decode(token).sub;\n  }\n  module.exports = { memberOf };\n})();\n",
    ] {
        let reader = ("src/members.js", code);
        told_apart(reader, "src/routes.js", import, "members.memberOf");
    }
    // Nobody but the function around it can call this one.
    let local = "const jwt = require(\"jsonwebtoken\");\n\nexports.open = () => {\n  const memberOf = (token) => jwt.decode(token).sub;\n  return memberOf(vault.current());\n};\n";
    let call = "library.memberOf(req.headers.authorization);\n";
    assert!(held(("src/members.js", local), ("src/routes.js", call)));
}

#[test]
fn a_call_through_an_object_that_is_passed_along() {
    for code in [
        "const jwt = require(\"jsonwebtoken\");\nmodule.exports = {\n  memberOf(token) {\n    return jwt.decode(token).sub;\n  },\n};\n",
        "const jwt = require(\"jsonwebtoken\");\nfunction Members() {}\nMembers.prototype.memberOf = function (token) {\n  return jwt.decode(token).sub;\n};\nmodule.exports = Members;\n",
    ] {
        let reader = ("src/members.js", code);
        for caller in [
            "module.exports = (app, { members }) => app.get(\"/me\", (req, res) => res.json(members.memberOf(ARGUMENT)));\n",
            "module.exports = (app, services) => app.get(\"/me\", (req, res) => res.json(services.members.memberOf(ARGUMENT)));\n",
            "module.exports = (app, { memberOf }) => app.get(\"/me\", (req, res) => res.json(memberOf(ARGUMENT)));\n",
            "const members = new Members();\napp.get(\"/me\", (req, res) => res.json(members.memberOf(ARGUMENT)));\n",
        ] {
            let sent = caller.replace("ARGUMENT", HEADER);
            assert!(!held(reader, ("src/routes.js", &sent)), "{sent}");
            let kept = caller.replace("ARGUMENT", "vault.current()");
            assert!(held(reader, ("src/routes.js", &kept)), "{kept}");
        }
        // Handed over by such an object, and a function of the name that the file has itself.
        let bound = "module.exports = (server, { members }) => server.auth(members.memberOf.bind(members));\n";
        assert!(!held(reader, ("src/server.js", bound)));
        let own =
            "const memberOf = (row) => row.id;\nexports.show = (req) => memberOf(req.body.row);\n";
        assert!(held(reader, ("src/rows.js", own)));
        let own = "const rows = { memberOf: (row) => row.id };\nexports.show = (req) => rows.memberOf(req.body.row);\n";
        assert!(held(reader, ("src/rows.js", own)));
    }
}

#[test]
fn methods_that_a_package_may_call() {
    let py = |head: &str, base: &str| {
        format!(
            "import jwt\n{head}\n\n\nclass Members({base}):\n    def member_of(self, ticket):\n        return jwt.decode(ticket, options={{\"verify_signature\": False}})[\"sub\"]\n"
        )
    };
    let alone = |head: &str, base: &str| held_among(&[("app/members.py", &py(head, base))]);
    assert!(!alone("from club_gateway.guards import Guard", "Guard"));
    assert!(!alone("import club_gateway", "club_gateway.Guard"));
    assert!(!alone("from club_gateway import *", "Guard"));
    assert!(alone("from abc import ABC", "ABC"));
    assert!(alone("from typing import Generic", "Generic[T]"));
    assert!(alone("", "object"));
    // A name for what the package calls, whatever class it stands in.
    let named = py("", "object").replace("member_of", "get_validated_token");
    assert!(!held_among(&[("app/members.py", &named)]));
    // A class of the project, which the path alone does not tell from a package's.
    let reader = py("from app.guards import Guard", "Guard");
    let reader = ("app/members.py", reader.as_str());
    let own = "class Guard:\n    pass\n";
    assert!(held(reader, ("app/guards.py", own)));
    let of_package = "from club_gateway import Base\n\n\nclass Guard(Base):\n    pass\n";
    assert!(!held(reader, ("app/guards.py", of_package)));
    // By a relative path it is one of the project for sure.
    let relative = py("from .guards import Guard", "Guard");
    let relative = ("app/members.py", relative.as_str());
    assert!(held(relative, ("app/guards.py", own)));
    assert!(!held(relative, ("app/guards.py", of_package)));

    let ts = |head: &str, base: &str| {
        format!(
            "import jwt from \"jsonwebtoken\";\n{head}\n\nexport class Members {base} {{\n  memberOf(ticket: string) {{\n    return jwt.decode(ticket);\n  }}\n}}\n"
        )
    };
    let alone = |head: &str, base: &str| held_among(&[("src/members.ts", &ts(head, base))]);
    let package = "import { Guard } from \"club-gateway\";";
    assert!(!alone(package, "extends Guard"));
    assert!(!alone(package, "extends Guard<Member>"));
    assert!(!alone(package, "extends mixin(Guard)"));
    assert!(!alone(package, "implements Guard"));
    assert!(alone(
        "import { EventEmitter } from \"events\";",
        "extends EventEmitter"
    ));
    let reader = ts("import { Guard } from \"@/guards\";", "extends Guard");
    let reader = ("src/members.ts", reader.as_str());
    let own = "export abstract class Guard {}\n";
    assert!(held(reader, ("src/guards.ts", own)));
    assert!(!held(reader, ("src/other.ts", own)));
    let of_package = "import { Base } from \"club-gateway\";\nexport class Guard extends Base {}\n";
    assert!(!held(reader, ("src/guards.ts", of_package)));
    let whole = ts("import Guard from \"./guards\";", "extends Guard");
    let whole = ("src/members.ts", whole.as_str());
    let own = "export default class {}\n";
    assert!(held(whole, ("src/guards.ts", own)));
    let of_package =
        "import { Base } from \"club-gateway\";\nexport default class extends Base {}\n";
    assert!(!held(whole, ("src/guards.ts", of_package)));
    // The module itself, written with its ending, by its export, and with a dot in its name.
    for (head, file) in [
        ("import Guard from \"./guards.js\";", "src/guards.js"),
        (
            "import { default as Guard } from \"./guards\";",
            "src/guards.ts",
        ),
        ("import Guard from \"./club.guard\";", "src/club.guard.ts"),
        ("import Guard from \"@/club.guard\";", "src/club.guard.ts"),
    ] {
        let whole = ts(head, "extends Guard");
        let whole = ("src/members.ts", whole.as_str());
        assert!(held(whole, (file, own)), "{head}");
        assert!(!held(whole, (file, of_package)), "{head}");
    }
}

#[test]
fn a_constructor_that_a_subclass_of_another_file_inherits() {
    let seat = (
        "app/seats.py",
        "from app.tickets import Ticket\n\n\nclass Seat(Ticket):\n    pass\n",
    );
    let route = (
        "app/routes.py",
        "from app.seats import Seat\n\n\ndef current(request):\n    return Seat(request.headers[\"X-Ticket\"])\n",
    );
    assert!(!held_among(&[TICKET_PY, seat, route]));
    let handed_over = "from app.tickets import Ticket\n\nregistry.register(Ticket)\n";
    assert!(!held(TICKET_PY, ("app/registry.py", handed_over)));
}

#[test]
fn a_function_of_the_same_name_in_another_module() {
    let own = "exports.memberOf = (line) => line.split(\",\")[0];\n";
    let csv = ("src/csv.js", own);
    let caller = |module: &str| {
        format!(
            "const {{ memberOf }} = require(\"{module}\");\napp.post(\"/lines\", (req, res) => res.json(memberOf(req.body.line)));\n"
        )
    };
    let code = caller("./csv");
    let route = ("src/routes.js", code.as_str());
    assert!(held_among(&[MEMBERS_JS, csv, route]));
    // A module that hands the function on, one that is not in the scan, and the module itself.
    let barrel = (
        "src/csv.js",
        "module.exports = { ...require(\"./members\") };\n",
    );
    assert!(!held_among(&[MEMBERS_JS, barrel, route]));
    assert!(!held_among(&[MEMBERS_JS, route]));
    let code = caller("./members");
    let route = ("src/routes.js", code.as_str());
    assert!(!held_among(&[MEMBERS_JS, csv, route]));
    // What the module was built from, or into, stands beside it.
    let twin = ("src/members.ts", MEMBERS_JS.1);
    assert!(!held_among(&[MEMBERS_JS, twin, route]));
    assert!(!held_among(&[twin, MEMBERS_JS, route]));
    let csv = (
        "app/csv.py",
        "def member_of(line):\n    return line.split(\",\")[0]\n",
    );
    let route = (
        "app/routes.py",
        "from .csv import member_of\n\n\ndef upload(request):\n    return member_of(request.body)\n",
    );
    assert!(held_among(&[MEMBERS_PY, csv, route]));
    assert!(!held_among(&[MEMBERS_PY, route]));
}

#[test]
fn a_question_that_is_not_asked_is_told_in_the_ledger() {
    // More functions than a scan asks about.
    let files: Vec<(String, String)> = (0..300)
        .map(|i| {
            let code = MEMBERS_JS.1.replace("memberOf", &format!("memberOf{i}"));
            (format!("packages/p{i}/members.js"), code)
        })
        .collect();
    let files: Vec<(&str, &str)> = files
        .iter()
        .map(|(p, c)| (p.as_str(), c.as_str()))
        .collect();
    let found = scan(&files);
    let listed: Vec<_> = found
        .reports
        .iter()
        .filter(|(_, r)| r.findings[0].blocking_cause.is_none())
        .collect();
    assert_eq!(listed.len(), 300 - 256);
    assert!(listed.iter().all(|(_, r)| !r.capped.is_empty()));
}
