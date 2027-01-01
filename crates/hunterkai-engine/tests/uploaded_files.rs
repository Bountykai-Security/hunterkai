//! Uploaded files end to end through the binary: which parts of the object that describes an
//! upload the client chose, and which the library filled in itself. The library's own values are
//! safe until the code of the application hands it a value for them.
//!
//! What a library fills in depends on how the application set it up, so every setup is an
//! application of its own.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{State, Tree, finding_rows, json_scan};

/// A name, the statements of a handler, and the findings there: class and tier.
type Case = (
    &'static str,
    &'static str,
    &'static [(&'static str, &'static str)],
);

const PATH: &[(&str, &str)] = &[("path-traversal", "candidate")];
const COMMAND: &[(&str, &str)] = &[("command-injection", "candidate")];

/// The setup of the upload, the way a route takes it, and the handlers.
struct App {
    setup: &'static str,
    middleware: &'static str,
    cases: &'static [Case],
}

const FOLDER: App = App {
    setup: r#"const upload = multer({ dest: "/srv/incoming" });"#,
    middleware: r#"upload.single("scan")"#,
    cases: &[
        ("path", "fs.unlinkSync(req.file.path);", &[]),
        (
            "unpacked",
            "const { path: at } = req.file; fs.unlinkSync(at);",
            &[],
        ),
        (
            "folder_and_name",
            r#"fs.unlinkSync(req.file.destination + "/" + req.file.filename);"#,
            &[],
        ),
        ("in_a_helper", "cleanUp(req.file);", &[]),
        ("by_a_command", r#"exec("identify " + req.file.path);"#, &[]),
        (
            "size",
            r#"exec("head -c " + req.file.size + " /dev/zero");"#,
            &[],
        ),
        ("field_name", "fs.unlinkSync(req.file.fieldname);", &[]),
        ("form_field", "fs.unlinkSync(req.body.path);", PATH),
        (
            "client_name",
            r#"fs.writeFileSync("/srv/scans/" + req.file.originalname, req.file.buffer);"#,
            &[],
        ),
        (
            "client_name_alone",
            "fs.writeFileSync(req.file.originalname, req.file.buffer);",
            PATH,
        ),
        (
            "client_name_in_a_command",
            r#"exec("identify " + req.file.originalname);"#,
            COMMAND,
        ),
        (
            "client_name_after_client_folder",
            r#"fs.writeFileSync("/srv/scans/" + req.body.folder + "/" + req.file.originalname, "");"#,
            PATH,
        ),
        (
            "client_name_decoded",
            r#"fs.writeFileSync("/srv/scans/" + decodeURIComponent(req.file.originalname), "");"#,
            &[("path-traversal", "plausible")],
        ),
        (
            "content_type",
            r#"fs.writeFileSync("/srv/scans/" + req.file.mimetype, "");"#,
            PATH,
        ),
        (
            "half_a_content_type",
            r#"const kind = req.file.mimetype.split("/")[1]; fs.writeFileSync("/srv/scans/a." + kind, "");"#,
            &[],
        ),
        (
            "last_half_of_a_content_type",
            r#"const halves = req.file.mimetype.split("/"); fs.writeFileSync("/srv/scans/a." + halves.at(-1), "");"#,
            &[],
        ),
        (
            "content_type_cut_elsewhere",
            r#"const kind = req.file.mimetype.split("+")[0]; fs.writeFileSync("/srv/scans/a." + kind, "");"#,
            PATH,
        ),
        (
            "half_a_text",
            r#"const kind = req.body.kind.split("/")[1]; fs.writeFileSync("/srv/scans/a." + kind, "");"#,
            PATH,
        ),
    ],
};

const STORED_HERE: App = App {
    setup: r#"const upload = multer({ dest: "/srv/incoming" });"#,
    middleware: r#"upload.single("scan")"#,
    cases: &[
        (
            "path",
            "req.file.path = req.body.path; fs.unlinkSync(req.file.path);",
            PATH,
        ),
        // The library made the name before the code changed the path.
        (
            "name",
            r#"fs.unlinkSync("/srv/incoming/" + req.file.filename);"#,
            &[],
        ),
    ],
};

const SEVERAL: App = App {
    setup: r#"const upload = multer({ dest: "/srv/incoming" });"#,
    middleware: r#"upload.any()"#,
    cases: &[
        ("first", "fs.unlinkSync(req.files[0].path);", &[]),
        (
            "each",
            "for (const scan of req.files) fs.unlinkSync(scan.path);",
            &[],
        ),
        (
            "each_in_turn",
            "req.files.forEach((scan) => fs.unlinkSync(scan.path));",
            &[],
        ),
        (
            "each_name_in_turn",
            r#"req.files.forEach((scan) => fs.writeFileSync("/srv/scans/" + scan.originalname, ""));"#,
            &[],
        ),
        (
            "each_form_value",
            "req.body.paths.forEach((scan) => fs.unlinkSync(scan.path));",
            PATH,
        ),
        // The function gets other objects too.
        (
            "each_and_others",
            "const drop = (scan) => fs.unlinkSync(scan.path); req.files.forEach(drop); drop(req.body);",
            PATH,
        ),
        ("of_a_field", "fs.unlinkSync(req.files.scans[0].path);", &[]),
        (
            "field_name",
            r#"exec("identify " + req.files[0].fieldname);"#,
            COMMAND,
        ),
        // A field of the form that is called `path`.
        ("field_called_path", "fs.unlinkSync(req.files.path);", PATH),
        (
            "each_client_name",
            r#"for (const scan of req.files) exec("identify " + scan.originalname);"#,
            COMMAND,
        ),
    ],
};

const NAMED_BY_THE_CLIENT: App = App {
    setup: r#"const storage = multer.diskStorage({
  destination: "/srv/incoming",
  filename: (req, file, cb) => cb(null, Date.now() + "-" + file.originalname),
});
const upload = multer({ storage });"#,
    middleware: r#"upload.single("scan")"#,
    cases: &[
        ("path", "fs.unlinkSync(req.file.path);", &[]),
        (
            "by_a_command",
            r#"exec("identify " + req.file.path);"#,
            COMMAND,
        ),
        (
            "size",
            r#"exec("head -c " + req.file.size + " /dev/zero");"#,
            &[],
        ),
    ],
};

const NAMED_BY_THE_FORM: App = App {
    setup: r#"const storage = multer.diskStorage({
  destination: "/srv/incoming",
  filename: (req, file, cb) => cb(null, req.body.name),
});
const upload = multer({ storage });"#,
    middleware: r#"upload.single("scan")"#,
    cases: &[
        ("path", "fs.unlinkSync(req.file.path);", PATH),
        (
            "size",
            r#"exec("head -c " + req.file.size + " /dev/zero");"#,
            &[],
        ),
    ],
};

const NAMED_BY_THE_SERVER: App = App {
    setup: r#"const storage = multer.diskStorage({
  destination: (req, file, cb) => cb(null, "/srv/incoming"),
  filename: (req, file, cb) => cb(null, randomUUID() + "." + file.mimetype.split("/").pop()),
});
const upload = multer({ storage });"#,
    middleware: r#"upload.single("scan")"#,
    cases: &[
        ("path", "fs.unlinkSync(req.file.path);", &[]),
        (
            "folder_and_name",
            r#"fs.unlinkSync(req.file.destination + "/" + req.file.filename);"#,
            &[],
        ),
    ],
};

const FOLDER_OF_THE_FORM: App = App {
    setup: r#"const storage = multer.diskStorage({
  destination: (req, file, cb) => cb(null, "/srv/incoming/" + req.body.folder),
  filename: (req, file, cb) => cb(null, randomUUID()),
});
const upload = multer({ storage });"#,
    middleware: r#"upload.single("scan")"#,
    cases: &[("path", "fs.unlinkSync(req.file.path);", PATH)],
};

const WHOLE_NAMES: App = App {
    setup: r#"const upload = multer({ storage: multer.memoryStorage(), preservePath: true });"#,
    middleware: r#"upload.single("scan")"#,
    cases: &[(
        "client_name",
        r#"fs.writeFileSync("/srv/scans/" + req.file.originalname, req.file.buffer);"#,
        PATH,
    )],
};

const OWN_ENGINE: App = App {
    setup: r#"class Shelf {
  _handleFile(req, file, cb) {
    cb(null, { path: "/srv/" + req.body.shelf + "/scan" });
  }
  _removeFile(req, file, cb) {
    cb(null);
  }
}
const upload = multer({ storage: new Shelf() });"#,
    middleware: r#"upload.single("scan")"#,
    cases: &[("path", "fs.unlinkSync(req.file.path);", PATH)],
};

/// The storage of another package may name the file as it likes.
const STORAGE_OF_A_PACKAGE: App = App {
    setup: r#"const shelves = require("multer-shelves");
const upload = multer({ storage: shelves({ root: "/srv" }) });"#,
    middleware: r#"upload.single("scan")"#,
    cases: &[
        ("path", "fs.unlinkSync(req.file.path);", PATH),
        (
            "client_name",
            r#"fs.writeFileSync("/srv/scans/" + req.file.originalname, "");"#,
            PATH,
        ),
    ],
};

/// So may a function that the scan does not show.
const NAMED_BY_A_PACKAGE: App = App {
    setup: r#"const { fileName } = require("scan-names");
const storage = multer.diskStorage({ destination: "/srv/incoming", filename: fileName });
const upload = multer({ storage });"#,
    middleware: r#"upload.single("scan")"#,
    cases: &[("path", "fs.unlinkSync(req.file.path);", PATH)],
};

/// Nor is it known what sets the middleware up.
const SET_UP_ELSEWHERE: App = App {
    setup: r#"const upload = require("upload-middleware");"#,
    middleware: r#"upload.single("scan")"#,
    cases: &[("path", "fs.unlinkSync(req.file.path);", PATH)],
};

const NAMED_ON_THE_WAY: App = App {
    setup: r#"const upload = multer({ storage: multer.memoryStorage() });
function named(req, res, next) {
  req.file.filename = req.body.album + "-scan.png";
  next();
}"#,
    middleware: r#"upload.single("scan"), named"#,
    cases: &[(
        "name",
        r#"fs.writeFileSync("/srv/scans/" + req.file.filename, req.file.buffer);"#,
        PATH,
    )],
};

const REPLACED_ON_THE_WAY: App = App {
    setup: r#"const upload = multer({ storage: multer.memoryStorage() });
function moved(req, res, next) {
  req.file = { path: "/srv/" + req.body.shelf };
  next();
}"#,
    middleware: r#"upload.single("scan"), moved"#,
    cases: &[("path", "fs.unlinkSync(req.file.path);", PATH)],
};

const LIST_REPLACED_ON_THE_WAY: App = App {
    setup: r#"const upload = multer({ dest: "/srv/incoming" });
function moved(req, res, next) {
  req.files = req.body.shelves.map((shelf) => ({ path: "/srv/" + shelf }));
  next();
}"#,
    middleware: r#"upload.any(), moved"#,
    cases: &[(
        "path",
        "for (const scan of req.files) fs.unlinkSync(scan.path);",
        PATH,
    )],
};

fn express_file(app: &App, statements: &str) -> String {
    let App {
        setup, middleware, ..
    } = app;
    format!(
        r#"const {{ exec }} = require("child_process");
const {{ randomUUID }} = require("crypto");
const fs = require("fs");
const express = require("express");
const multer = require("multer");

const app = express();
app.use(express.json());
{setup}

function cleanUp(file) {{
  fs.unlinkSync(file.path);
}}

app.post("/scans", {middleware}, (req, res) => {{
  {statements}
  res.end();
}});
"#
    )
}

/// The folder is a text, which a request chooses: multer makes it and writes the file into it.
const FOLDER_OF_THE_ADDRESS: App = App {
    setup: "",
    middleware: r#"(req, res, next) => multer({ dest: "/srv/" + req.query.album }).single("scan")(req, res, next)"#,
    cases: &[
        ("path", "fs.unlinkSync(req.file.path);", PATH),
        (
            "name",
            r#"fs.unlinkSync("/srv/incoming/" + req.file.filename);"#,
            &[],
        ),
    ],
};

const STORAGE_IN_THE_ADDRESS: App = App {
    setup: r#"function into(folder) {
  const storage = multer.diskStorage({
    destination: "/srv/" + folder,
    filename: (req, file, cb) => cb(null, randomUUID()),
  });
  return multer({ storage }).single("scan");
}"#,
    middleware: "(req, res, next) => into(req.query.album)(req, res, next)",
    cases: &[("path", "fs.unlinkSync(req.file.path);", PATH)],
};

const STORAGE_IN_A_FOLDER: App = App {
    setup: r#"const storage = multer.diskStorage({
  destination: process.env.INCOMING,
  filename: (req, file, cb) => {
    if (!file.mimetype.startsWith("image/")) return cb(new Error("no image"));
    cb(null, "scan-" + file.originalname);
  },
});
const upload = multer({ storage });"#,
    middleware: r#"upload.single("scan")"#,
    cases: &[("path", "fs.unlinkSync(req.file.path);", &[])],
};

/// The option is set after the object was made.
const STORAGE_SET_LATER: App = App {
    setup: r#"const options = { limits: {} };
options.storage = require("multer-shelves")({ root: "/srv" });
const upload = multer(options);"#,
    middleware: r#"upload.single("scan")"#,
    cases: &[("path", "fs.unlinkSync(req.file.path);", PATH)],
};

/// A function that fills more objects than the engine keeps apart says nothing of the others.
const OTHER_OBJECTS_FILLED: App = App {
    setup: r#"const SHOP = require("./shop.json");
function fill(target, extra) {
  for (const name of Object.keys(extra)) target[name] = extra[name];
}
fill({ a: 1 }, SHOP);
fill({ b: 1 }, SHOP);
fill({ c: 1 }, SHOP);
fill({ d: 1 }, SHOP);
fill({ e: 1 }, SHOP);
fill({ f: 1 }, SHOP);
fill({ g: 1 }, SHOP);
fill({ h: 1 }, SHOP);
fill({ i: 1 }, SHOP);
const upload = multer({ dest: "/srv/incoming" });"#,
    middleware: r#"upload.single("scan")"#,
    cases: &[("path", "fs.unlinkSync(req.file.path);", &[])],
};

/// The options are among those objects, so what they hold is not known.
const FILLED_AMONG_OTHERS: App = App {
    setup: r#"const SHOP = require("./shop.json");
function fill(target, extra) {
  for (const name of Object.keys(extra)) target[name] = extra[name];
}
fill({ a: 1 }, SHOP);
fill({ b: 1 }, SHOP);
fill({ c: 1 }, SHOP);
fill({ d: 1 }, SHOP);
fill({ e: 1 }, SHOP);
fill({ f: 1 }, SHOP);
fill({ g: 1 }, SHOP);
fill({ h: 1 }, SHOP);
fill({ i: 1 }, SHOP);
const options = { limits: {} };
fill(options, SHOP);
const upload = multer(options);"#,
    middleware: r#"upload.single("scan")"#,
    cases: &[("path", "fs.unlinkSync(req.file.path);", PATH)],
};

/// The function that sets the storage goes to code that calls it with objects the scan does not
/// show.
const SET_UP_BY_EACH: App = App {
    setup: r#"function setUp(one) {
  one.storage = require("some-other-storage")();
}
const options = { limits: {} };
[options].forEach(setUp);
const upload = multer(options);"#,
    middleware: r#"upload.single("scan")"#,
    cases: &[("path", "fs.unlinkSync(req.file.path);", PATH)],
};

/// The options are written in the call, so no such function gets them.
const SET_UP_BESIDE_EACH: App = App {
    setup: r#"function setUp(one) {
  one.storage = require("some-other-storage")();
}
[{ limits: {} }].forEach(setUp);
const upload = multer({ limits: {} });"#,
    middleware: r#"upload.single("scan")"#,
    cases: &[("path", "fs.unlinkSync(req.file.path);", &[])],
};

/// The callback that takes the name goes elsewhere, so the name is not seen.
const NAMED_BY_A_PROMISE: App = App {
    setup: r#"async function nameOf(req) {
  return req.body.name;
}
const storage = multer.diskStorage({
  destination: "/srv/incoming",
  filename: (req, file, cb) => nameOf(req).then(cb.bind(null, null)),
});
const upload = multer({ storage });"#,
    middleware: r#"upload.single("scan")"#,
    cases: &[("path", "fs.unlinkSync(req.file.path);", PATH)],
};

/// What is in the file is the client's, wherever the library put it.
const CONTENT: App = App {
    setup: r#"const Archive = require("archive-reader");
const upload = multer({ dest: "/srv/incoming" });"#,
    middleware: r#"upload.single("scan")"#,
    cases: &[
        (
            "names_in_an_archive",
            r#"for (const e of new Archive(req.file.path).entries()) fs.writeFileSync("/srv/scans/" + e.name, "");"#,
            &[("path-traversal", "plausible")],
        ),
        (
            "text_of_a_file",
            r#"fs.readFile(req.file.path, "utf8", (err, text) => { exec(text); });"#,
            &[("command-injection", "plausible")],
        ),
    ],
};

/// The handlers' findings that are not the expected ones. Findings in the setup itself are the
/// business of the rows' own snippets.
fn wrong_findings(name: &str, app: &App) -> Vec<String> {
    let tree = Tree::new();
    for (case, statements, _) in app.cases {
        tree.write(&format!("{case}.js"), &express_file(app, statements));
    }
    let state = State::new();
    let (report, _) = json_scan(tree.path(), &state, &[]);
    let rows = finding_rows(&report);
    let handler = express_file(app, "")
        .lines()
        .position(|l| l.starts_with("app.post"))
        .unwrap() as u64;
    let mut wrong = Vec::new();
    for (case, _, expected) in app.cases {
        let path = format!("{case}.js");
        let mut found: Vec<(&str, &str)> = rows
            .iter()
            .filter(|(_, p, line, _)| *p == path && *line > handler)
            .map(|(class, _, _, tier)| (class.as_str(), tier.as_str()))
            .collect();
        found.dedup();
        if found != *expected {
            wrong.push(format!(
                "{name}/{path}: found {found:?}, expected {expected:?}"
            ));
        }
    }
    wrong
}

#[test]
fn a_library_makes_its_own_paths_until_the_application_has_a_say() {
    let apps = [
        ("folder", &FOLDER),
        ("stored_here", &STORED_HERE),
        ("several", &SEVERAL),
        ("named_by_the_client", &NAMED_BY_THE_CLIENT),
        ("named_by_the_form", &NAMED_BY_THE_FORM),
        ("named_by_the_server", &NAMED_BY_THE_SERVER),
        ("folder_of_the_form", &FOLDER_OF_THE_FORM),
        ("whole_names", &WHOLE_NAMES),
        ("own_engine", &OWN_ENGINE),
        ("storage_of_a_package", &STORAGE_OF_A_PACKAGE),
        ("named_by_a_package", &NAMED_BY_A_PACKAGE),
        ("set_up_elsewhere", &SET_UP_ELSEWHERE),
        ("named_on_the_way", &NAMED_ON_THE_WAY),
        ("replaced_on_the_way", &REPLACED_ON_THE_WAY),
        ("list_replaced_on_the_way", &LIST_REPLACED_ON_THE_WAY),
        ("folder_of_the_address", &FOLDER_OF_THE_ADDRESS),
        ("storage_in_the_address", &STORAGE_IN_THE_ADDRESS),
        ("storage_in_a_folder", &STORAGE_IN_A_FOLDER),
        ("storage_set_later", &STORAGE_SET_LATER),
        ("other_objects_filled", &OTHER_OBJECTS_FILLED),
        ("filled_among_others", &FILLED_AMONG_OTHERS),
        ("set_up_by_each", &SET_UP_BY_EACH),
        ("set_up_beside_each", &SET_UP_BESIDE_EACH),
        ("named_by_a_promise", &NAMED_BY_A_PROMISE),
        ("content", &CONTENT),
    ];
    let wrong: Vec<String> = apps
        .into_iter()
        .flat_map(|(name, app)| wrong_findings(name, app))
        .collect();
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A name, the way a route takes the upload, the statements of the `filename` function, and the
/// findings in the whole file.
type NameCase = (
    &'static str,
    &'static str,
    &'static str,
    &'static [(&'static str, &'static str)],
);

const STORED_NAMES: &[NameCase] = &[
    (
        "client_name",
        r#"single("scan")"#,
        "cb(null, file.originalname);",
        &[],
    ),
    (
        "form_field_and_time",
        r#"single("scan")"#,
        r#"cb(null, file.fieldname + "-" + Date.now());"#,
        &[],
    ),
    // any() takes a form field of every name.
    (
        "any_form_field",
        "any()",
        r#"cb(null, file.fieldname + "-" + Date.now());"#,
        PATH,
    ),
    (
        "words_of_client_name",
        r#"single("scan")"#,
        r#"cb(null, file.originalname.toLowerCase().split(" ").join("-"));"#,
        &[],
    ),
    (
        "words_joined_to_folders",
        r#"single("scan")"#,
        r#"cb(null, file.originalname.split("_").join("/"));"#,
        PATH,
    ),
    (
        "last_word_of_client_name",
        r#"single("scan")"#,
        r#"cb(null, `${file.fieldname}.${file.originalname.split(".").pop()}`);"#,
        &[],
    ),
    (
        "form_value",
        r#"single("scan")"#,
        "cb(null, req.body.name);",
        PATH,
    ),
    // The path is read as a whole, so each value in it has its finding.
    (
        "form_value_before_client_name",
        r#"single("scan")"#,
        "cb(null, `${req.body.album}-${file.originalname}`);",
        &[
            ("path-traversal", "candidate"),
            ("path-traversal", "candidate"),
        ],
    ),
];

#[test]
fn a_stored_name_leads_out_of_the_folder_only_with_a_separator() {
    let tree = Tree::new();
    for (case, middleware, statements, _) in STORED_NAMES {
        let file = format!(
            r#"const fs = require("fs");
const express = require("express");
const multer = require("multer");

const app = express();
const storage = multer.diskStorage({{
  destination: "/srv/incoming",
  filename: (req, file, cb) => {{
    {statements}
  }},
}});

app.post("/scans", multer({{ storage }}).{middleware}, (req, res) => {{
  res.end();
}});
"#
        );
        // `any()` in one application says nothing about another.
        let folder = if *middleware == "any()" {
            "any"
        } else {
            "named"
        };
        tree.write(&format!("{folder}/{case}.js"), &file);
    }
    let state = State::new();
    let mut wrong = Vec::new();
    for folder in ["any", "named"] {
        let (report, _) = json_scan(&tree.path().join(folder), &state, &[]);
        let rows = finding_rows(&report);
        for (case, middleware, _, expected) in STORED_NAMES {
            if (*middleware == "any()") != (folder == "any") {
                continue;
            }
            let path = format!("{case}.js");
            let found: Vec<(&str, &str)> = rows
                .iter()
                .filter(|(_, p, _, _)| *p == path)
                .map(|(class, _, _, tier)| (class.as_str(), tier.as_str()))
                .collect();
            if found != *expected {
                wrong.push(format!("{path}: found {found:?}, expected {expected:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A name, the statements of a Django view, and the findings in the whole file.
type ViewCase = (
    &'static str,
    &'static str,
    &'static [(&'static str, &'static str)],
);

const DJANGO_VIEWS: &[ViewCase] = &[
    (
        "size",
        r#"os.system(f"split -b {scan.size} /srv/scans/all")"#,
        &[],
    ),
    (
        "content_type",
        r#"os.system("identify " + scan.content_type)"#,
        COMMAND,
    ),
    (
        "name_in_a_command",
        r#"os.system("identify " + scan.name)"#,
        COMMAND,
    ),
    (
        "name_in_a_folder",
        r#"open("/srv/scans/" + scan.name, "wb").close()"#,
        &[],
    ),
    (
        "names_of_a_list",
        r#"for one in request.FILES.getlist("scans"):
        open(f"/srv/scans/{one.name}", "wb").close()"#,
        &[],
    ),
    (
        "decoded_name",
        r#"open("/srv/scans/" + unquote(scan.name), "wb").close()"#,
        PATH,
    ),
    (
        "folder_of_the_form",
        r#"open("/srv/scans/" + request.POST["folder"] + scan.name, "wb").close()"#,
        PATH,
    ),
    ("whole_path", r#"open(scan.name, "rb").close()"#, PATH),
    ("path_on_disk", "os.unlink(scan.temporary_file_path())", &[]),
    (
        "names_in_an_archive",
        r#"open("/srv/scans/" + zipfile.ZipFile(scan.temporary_file_path()).namelist()[0], "wb").close()"#,
        &[("path-traversal", "plausible")],
    ),
    // The path ends in the extension of the client's file name.
    (
        "temporary_file_in_a_command",
        r#"os.system("identify " + scan.temporary_file_path())"#,
        COMMAND,
    ),
];

#[test]
fn django_names_a_stored_upload_itself() {
    let tree = Tree::new();
    for (case, statements, _) in DJANGO_VIEWS {
        tree.write(
            &format!("{case}/views.py"),
            &format!(
                r#"import os
import zipfile
from urllib.parse import unquote

from django.http import HttpResponse
from django.urls import path


def intake(request):
    scan = request.FILES["scan"]
    {statements}
    return HttpResponse(status=204)


urlpatterns = [path("{case}/", intake)]
"#
            ),
        );
    }
    let state = State::new();
    let (report, _) = json_scan(tree.path(), &state, &[]);
    let rows = finding_rows(&report);
    let mut wrong = Vec::new();
    for (case, _, expected) in DJANGO_VIEWS {
        let path = format!("{case}/views.py");
        let found: Vec<(&str, &str)> = rows
            .iter()
            .filter(|(_, p, _, _)| *p == path)
            .map(|(class, _, _, tier)| (class.as_str(), tier.as_str()))
            .collect();
        if found != *expected {
            wrong.push(format!("{path}: found {found:?}, expected {expected:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
