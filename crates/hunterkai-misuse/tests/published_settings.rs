//! Settings that a build tool writes into the pages it builds: what the name of a key says about
//! who may have it, and what its format says all the same.

use hunterkai_core::{BlockingCause, FileKind};
use hunterkai_misuse::{FileInput, check_file};

/// The rule and the blocking cause of every finding in a file of settings.
fn found(text: &str) -> Vec<(String, Option<BlockingCause>)> {
    let path = "web/.env";
    let findings = check_file(&FileInput {
        path,
        kind: FileKind::from_path(path),
        bytes: text.as_bytes(),
        units: &[],
    });
    findings
        .into_iter()
        .map(|f| (f.rule_id, f.blocking_cause))
        .collect()
}

#[test]
fn a_key_in_the_format_of_google_is_listed_under_the_names_of_keys_for_pages() {
    // Put together here, so that this file holds no text in the format.
    let key = format!("{}{}abcde", "AIza", "0123456789".repeat(3));
    let listed = [("secret.google-api-key".to_string(), None)];
    let held = [(
        "config.hardcoded-secret".to_string(),
        Some(BlockingCause::AssumedSafeUse),
    )];
    for name in ["VITE_FIREBASE_API_KEY", "VITE_GOOGLE_MAPS_API_KEY"] {
        assert_eq!(found(&format!("{name}={key}\n")), listed, "{name}");
        // In any other format only the name speaks.
        let text = format!("{name}=k-example-0123456789\n");
        assert_eq!(found(&text), held, "{name}");
    }
    // The rest of the configuration of a Firebase web app stands beside it.
    let web_app = format!(
        "VITE_FIREBASE_API_KEY={key}\nVITE_FIREBASE_AUTH_DOMAIN=lantern-example.firebaseapp.com\n"
    );
    assert_eq!(found(&web_app), held);
}
