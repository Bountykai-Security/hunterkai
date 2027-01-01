//! A literal key that the module compares when it is loaded, and with which it ends the program.
//! Each case is one file: an oven that signs its loaves, and has the key of the manual while nobody
//! gives it another one. The rules are read without the marks of those held for review: these are
//! questions to the rule for keys in the code, which gives way while it is held.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::rules_without_marks;
use hunterkai_core::{BlockingCause, FileKind};
use hunterkai_misuse::{CheckOptions, DevelopmentSettings, FileInput};

const TOP: &str = r#"import os
import sys

SAMPLE_SIGNING_KEY = "Crumb-example-0123456789"
PRACTICE = os.getenv("OVEN_PRACTICE", "no")
signing_key = os.getenv("OVEN_SIGNING_KEY", SAMPLE_SIGNING_KEY)
"#;

/// The blocking cause of the findings of `TOP` with `check` after it, which is one for all: a
/// check that spells the key is a second finding.
fn cause(check: &str) -> Option<BlockingCause> {
    cause_of(&format!("{TOP}{check}"))
}

/// The blocking cause of all findings of a module.
fn cause_of(code: &str) -> Option<BlockingCause> {
    let path = "bakery/oven.py";
    let kind = FileKind::from_path(path);
    let units = hunterkai_parse::parse_file(kind, code.as_bytes(), 512).unwrap();
    let input = FileInput {
        path,
        kind,
        bytes: code.as_bytes(),
        units: &units,
    };
    let report = rules_without_marks().check_file(&input, &CheckOptions::default());
    let mut found = report.findings;
    let mut settings = DevelopmentSettings::of(found.iter().map(|f| (path, f)));
    settings.add_text(path, kind, Some(code.as_bytes()));
    for f in &mut found {
        settings.hold(path, f);
    }
    let causes: Vec<_> = found.iter().map(|f| f.blocking_cause).collect();
    assert!(!causes.is_empty(), "{code}: nothing found");
    assert!(causes.iter().all(|c| *c == causes[0]), "{code}: {causes:?}");
    causes[0]
}

#[test]
fn the_program_ends_with_every_setting_left_alone() {
    for check in [
        "if signing_key == SAMPLE_SIGNING_KEY:\n    raise SystemExit('Give the oven a key.')\n",
        "if SAMPLE_SIGNING_KEY == signing_key:\n    sys.exit('Give the oven a key.')\n",
        "if signing_key == 'Crumb-example-0123456789':\n    raise ValueError\n",
        "if not signing_key or (signing_key == SAMPLE_SIGNING_KEY):\n    raise ValueError\n",
        "if PRACTICE != 'yes' and signing_key == SAMPLE_SIGNING_KEY:\n    raise ValueError\n",
        "if signing_key == SAMPLE_SIGNING_KEY and PRACTICE == 'no':\n    raise ValueError\n",
        "if PRACTICE == 'yes':\n    pass\nelif signing_key == SAMPLE_SIGNING_KEY:\n    raise ValueError\n",
        "if PRACTICE == 'yes':\n    print('Nothing counts.')\nelse:\n    if signing_key == SAMPLE_SIGNING_KEY:\n        print('Give the oven a key.')\n        sys.exit(1)\n",
        "if not signing_key:\n    raise ValueError\nif signing_key == SAMPLE_SIGNING_KEY:\n    raise ValueError\n",
    ] {
        assert_eq!(cause(check), Some(BlockingCause::AssumedSafeUse), "{check}");
    }
}

#[test]
fn any_other_check_leaves_the_key_listed() {
    for check in [
        "",
        // It asks for a setting, or for something nobody knows.
        "if os.getenv('OVEN_CHECKS') == 'yes':\n    if signing_key == SAMPLE_SIGNING_KEY:\n        raise ValueError\n",
        "if signing_key == SAMPLE_SIGNING_KEY and os.getenv('OVEN_CHECKS'):\n    raise ValueError\n",
        "if signing_key == SAMPLE_SIGNING_KEY and shop_is_open():\n    raise ValueError\n",
        "if PRACTICE == 'yes':\n    if signing_key == SAMPLE_SIGNING_KEY:\n        raise ValueError\n",
        "if PRACTICE != 'yes':\n    print('No check today.')\nelif signing_key == SAMPLE_SIGNING_KEY:\n    raise ValueError\n",
        // It ends the program with every other key.
        "if signing_key != SAMPLE_SIGNING_KEY:\n    raise ValueError\n",
        "if not signing_key == SAMPLE_SIGNING_KEY:\n    raise ValueError\n",
        // The program goes on.
        "if signing_key == SAMPLE_SIGNING_KEY:\n    print('Give the oven a key.')\n",
        "if signing_key == SAMPLE_SIGNING_KEY:\n    if PRACTICE == 'x':\n        raise ValueError\n",
        "try:\n    if signing_key == SAMPLE_SIGNING_KEY:\n        raise ValueError\nexcept ValueError:\n    pass\n",
        // Another value is refused.
        "if signing_key == 'changeme':\n    raise ValueError\n",
        // Nothing runs the check when the module is loaded, or a function uses the key itself.
        "def check():\n    if signing_key == SAMPLE_SIGNING_KEY:\n        raise ValueError\n",
        "if signing_key == SAMPLE_SIGNING_KEY:\n    raise ValueError\n\n\ndef key():\n    return signing_key or SAMPLE_SIGNING_KEY\n",
        // Another setting has the same default, before the check or after it.
        "session_secret = os.getenv('OVEN_SESSION_SECRET', SAMPLE_SIGNING_KEY)\nif signing_key == SAMPLE_SIGNING_KEY:\n    raise ValueError\n",
        "shop.signing_key = SAMPLE_SIGNING_KEY\nif signing_key == SAMPLE_SIGNING_KEY:\n    raise ValueError\n",
        "if signing_key == SAMPLE_SIGNING_KEY:\n    raise ValueError\nsigning_key = SAMPLE_SIGNING_KEY\n",
        // The check does not look at the setting, or not at what it holds.
        "if os.getenv('OVEN_LABEL') == SAMPLE_SIGNING_KEY:\n    raise ValueError\n",
        "if shop.signing_key == SAMPLE_SIGNING_KEY:\n    raise ValueError\n",
        "signing_key = signing_key.encode()\nif signing_key == SAMPLE_SIGNING_KEY:\n    raise ValueError\n",
    ] {
        assert_eq!(cause(check), None, "{check}");
    }
}

#[test]
fn the_check_has_to_compare_the_setting_that_has_the_value() {
    let refused = "if session_secret == \"Crumb-example-0123456789\":\n    raise ValueError\n";
    let held = Some(BlockingCause::AssumedSafeUse);
    let code = |setting: &str| format!("import os\n\n{setting}{refused}");
    for setting in [
        "session_secret = os.getenv(\"SESSION_SECRET\") or \"Crumb-example-0123456789\"\n",
        "session_secret: str = os.getenv(\"SESSION_SECRET\", \"Crumb-example-0123456789\")\n",
        "session_secret = config(\"SESSION_SECRET\", default=\"Crumb-example-0123456789\")\n",
    ] {
        assert_eq!(cause_of(&code(setting)), held, "{setting}");
    }
    // The setting holds something made of the value, which the check does not know again.
    let sample = "SAMPLE_SIGNING_KEY = \"Crumb-example-0123456789\"\n";
    for setting in [
        "derive(SAMPLE_SIGNING_KEY)",
        "derive(secret=SAMPLE_SIGNING_KEY)",
    ] {
        let code = format!(
            "{sample}signing_key = {setting}\nif signing_key == SAMPLE_SIGNING_KEY:\n    raise ValueError\n"
        );
        assert_eq!(cause_of(&code), None, "{setting}");
    }
    // An attribute of the settings, which the class gives its default.
    let oven = r#"import os

SAMPLE_SIGNING_KEY = "Crumb-example-0123456789"


class Oven:
    signing_key = os.getenv("OVEN_SIGNING_KEY", SAMPLE_SIGNING_KEY)


if Oven().signing_key == SAMPLE_SIGNING_KEY:
    raise ValueError
"#;
    assert_eq!(cause_of(oven), held);
    let other = oven.replace("if Oven().signing_key", "if Oven().label");
    assert_eq!(cause_of(&other), None);
    // Another class has an attribute of that name with the same default, which nothing refuses.
    let second = "class Shop:\n    signing_key = SAMPLE_SIGNING_KEY\n\n\nif Oven()";
    let two = oven.replace("if Oven()", second);
    assert_eq!(cause_of(&two), None);
}
