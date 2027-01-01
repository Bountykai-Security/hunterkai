//! Findings that stand only when some file of the scan shows a use (`project_use`).

use std::collections::BTreeSet;

use hunterkai_core::FileKind;
use hunterkai_core::ledger::{FileStatus, SkipRule};
use hunterkai_misuse::{CheckOptions, FileInput, MisuseReport, ProjectUses, check_file_with};

const RULE: &str = "js.cookie-signing-secret";

const ENTRY: &str = "const cookieParser = require(\"cookie-parser\");\n\
                     app.use(cookieParser(\"plum9\"));\n";

fn check(path: &str, code: &str) -> MisuseReport {
    let kind = FileKind::from_path(path);
    let units =
        hunterkai_parse::parse_file(kind, code.as_bytes(), 512).expect("the snippet parses");
    check_file_with(
        &FileInput {
            path,
            kind,
            bytes: code.as_bytes(),
            units: &units,
        },
        &CheckOptions::default(),
    )
}

/// Is the entry module's secret reported in a project that also holds these files?
fn reported(others: &[(&str, &str)], prepare: impl Fn(&mut ProjectUses)) -> bool {
    let entry = check("src/app.js", ENTRY);
    assert_eq!(entry.findings.len(), 1);
    assert_eq!(entry.findings[0].rule_id, RULE);
    assert!(entry.findings[0].needs_project_use);
    let mut uses = ProjectUses::default();
    prepare(&mut uses);
    for r in std::iter::once(entry.clone()).chain(others.iter().map(|(p, c)| check(p, c))) {
        uses.add_file(
            FileKind::from_path("a.js"),
            &FileStatus::Analysed,
            r.project_uses.as_deref(),
        );
    }
    uses.keeps("src/app.js", &entry.findings[0])
}

#[test]
fn a_use_in_another_file_keeps_the_finding() {
    assert!(!reported(&[], |_| {}));
    assert!(!reported(
        &[("src/cart.js", "const id = (req) => req.cookies.cart;\n")],
        |_| {}
    ));
    for code in [
        "const id = (req) => req.signedCookies.cart;\n",
        "const set = (res, id) => res.cookie(\"cart\", id, { signed: true });\n",
        "const set = (res, id) => res.cookie(\"cart\", id, { \"signed\": !0 });\n",
        "const key = (req) => req.secret;\n",
    ] {
        assert!(reported(&[("src/cart.js", code)], |_| {}), "{code}");
    }
    // Another language's file does not speak of this library.
    assert!(!reported(
        &[("tools/cart.py", "value = request.signedCookies\n")],
        |_| {}
    ));
}

#[test]
fn source_nobody_read_keeps_the_finding() {
    let js = FileKind::from_path("src/cart.js");
    let skipped = |rule| FileStatus::Skipped { rule };
    for rule in [
        SkipRule::TooLarge,
        SkipRule::Unreadable,
        SkipRule::UserExclude,
        SkipRule::LfsPointer,
        SkipRule::OutOfTreeSymlink,
    ] {
        assert!(
            reported(&[], |u| u.add_file(js, &skipped(rule), None)),
            "{rule:?}"
        );
    }
    let crashed = FileStatus::Crashed {
        detail: "worker".into(),
    };
    assert!(reported(&[], |u| u.add_file(js, &crashed, None)));
    assert!(reported(&[], |u| u.add_skipped_dir(SkipRule::Submodule)));
}

#[test]
fn files_that_are_not_the_applications_source_do_not_count() {
    let js = FileKind::from_path("src/cart.js");
    for rule in [
        SkipRule::Vendored,
        SkipRule::GitIgnored,
        SkipRule::Generated,
        SkipRule::Minified,
    ] {
        assert!(
            !reported(&[], |u| u.add_file(js, &FileStatus::Skipped { rule }, None)),
            "{rule:?}"
        );
        assert!(!reported(&[], |u| u.add_skipped_dir(rule)), "{rule:?}");
    }
    // A picture that is too large holds no code.
    let image = FileKind::from_path("docs/map.png");
    let too_large = FileStatus::Skipped {
        rule: SkipRule::TooLarge,
    };
    assert!(!reported(&[], |u| u.add_file(image, &too_large, None)));
}

#[test]
fn matches_that_are_uses_themselves_need_no_other() {
    let r = check(
        "src/sign.js",
        "const signature = require(\"cookie-signature\");\n\
         const signed = signature.sign(value, \"harbor-signing-7\");\n",
    );
    assert_eq!(r.findings.len(), 1);
    assert!(!r.findings[0].needs_project_use);
}

const HELPER: &str = "import hashlib\n\n\
                      def digest_of(text):\n    \
                          return hashlib.md5(text.encode()).hexdigest()\n\n\
                      def forget(files, label):\n    \
                          files.delete(\"badges/\" + digest_of(label))\n";

/// Is the weak digest of the module `src/badges.py` reported in a project whose other files
/// hold these texts?
fn digest_reported(others: &[(&str, Option<&str>)], prepare: impl Fn(&mut ProjectUses)) -> bool {
    let helper = check("src/badges.py", HELPER);
    assert_eq!(helper.findings.len(), 1);
    let finding = &helper.findings[0];
    assert_eq!(finding.rule_id, "py.weak-hash");
    assert_eq!(finding.returned_by, ["digest_of"]);
    let mut uses = ProjectUses::default();
    prepare(&mut uses);
    let functions: BTreeSet<&str> = finding.returned_by.iter().map(String::as_str).collect();
    uses.add_text("src/badges.py", Some(HELPER.as_bytes()), &functions);
    for (path, text) in others {
        uses.add_text(path, text.map(str::as_bytes), &functions);
    }
    uses.keeps("src/badges.py", finding)
}

#[test]
fn a_digest_returned_to_its_own_file_alone_is_not_reported() {
    assert!(!digest_reported(&[], |_| {}));
    // The name as a part of a longer one is another name.
    let other = "from .pages import page_digest_of, digest_of_page\n";
    assert!(!digest_reported(&[("src/pages.py", Some(other))], |_| {}));
}

#[test]
fn a_file_that_names_the_function_keeps_the_finding() {
    for (path, text) in [
        ("src/pages.py", "from .badges import digest_of\n"),
        (
            "src/pages.py",
            "import src.badges\n\nname = src.badges.digest_of(\"a\")\n",
        ),
        (
            "templates/page.html",
            "<img src=\"{{ digest_of(page) }}.png\">\n",
        ),
        ("config/jobs.yaml", "run: src.badges.digest_of\n"),
    ] {
        assert!(digest_reported(&[(path, Some(text))], |_| {}), "{path}");
    }
}

#[test]
fn text_nobody_read_keeps_the_finding() {
    assert!(digest_reported(&[("src/pages.py", None)], |_| {}));
    let too_large = FileStatus::Skipped {
        rule: SkipRule::TooLarge,
    };
    let py = FileKind::from_path("src/pages.py");
    assert!(digest_reported(&[], |u| u.add_file(py, &too_large, None)));
}

#[test]
fn functions_that_hand_on_their_own_parameters_are_named_too() {
    for (callers, names) in [
        (
            "def matches(entered, stored):\n    \
                 return digest_of(entered) == stored\n",
            &["digest_of", "matches"][..],
        ),
        // Through a variable, and through another such function.
        (
            "def matches(entered, stored):\n    \
                 plain = entered.strip()\n    \
                 return digest_of(plain) == stored\n\n\
             def known(entered, member):\n    \
                 return matches(entered, member.entry)\n",
            &["digest_of", "known", "matches"],
        ),
        // What a parameter holds under a name has that name, and it is no credential's.
        (
            "def current(picture):\n    \
                 return digest_of(picture.label) == picture.version\n",
            &["digest_of"],
        ),
        // A digest in a path protects nothing, whatever was hashed.
        (
            "def read(label):\n    \
                 return open(\"/srv/pictures/\" + digest_of(label)).read()\n",
            &["digest_of"],
        ),
    ] {
        let digest = "import hashlib\n\n\
                      def digest_of(text):\n    \
                          return hashlib.md5(text.encode()).hexdigest()\n\n";
        let r = check("src/entries.py", &format!("{digest}{callers}"));
        assert_eq!(r.findings.len(), 1, "{callers}");
        assert_eq!(r.findings[0].returned_by, names, "{callers}");
    }
}

#[test]
fn a_use_in_the_same_file_needs_no_other() {
    let r = check(
        "src/accounts.py",
        "import hashlib\n\n\
         def digest_of(text):\n    \
             return hashlib.md5(text.encode()).hexdigest()\n\n\
         def same_person(user, entered):\n    \
             return user.password == digest_of(entered)\n",
    );
    assert_eq!(r.findings.len(), 1);
    assert!(r.findings[0].returned_by.is_empty());
}
