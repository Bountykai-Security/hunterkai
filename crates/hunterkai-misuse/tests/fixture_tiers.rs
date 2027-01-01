//! The tier of the misuse findings of fixtures that a setting, a token's origin or a branch
//! decides: which ones are misuse present and which ones a context holds at Plausible, and why.
//! `tests/fixtures/expected.yaml` lists the same findings without their tier.

mod common;

use std::path::PathBuf;

use hunterkai_core::{BlockingCause, FileKind};
use hunterkai_misuse::{CheckOptions, FileInput, check_file_with};

/// Every misuse finding of a fixture: its first line, the cause that holds it at Plausible, and
/// its message.
fn findings(fixture: &str) -> Vec<(u32, Option<BlockingCause>, String)> {
    let file = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures")
        .join(fixture);
    let bytes = std::fs::read(&file).unwrap_or_else(|e| panic!("{}: {e}", file.display()));
    // The path a case is scanned under: its own directory is the root.
    let path = fixture.rsplit('/').next().unwrap_or(fixture);
    let kind = FileKind::from_path(path);
    // A configuration file has no code to parse.
    let units = match kind {
        FileKind::Config => Vec::new(),
        _ => hunterkai_parse::parse_file(kind, &bytes, 512).expect("the fixture parses"),
    };
    let report = check_file_with(
        &FileInput {
            path,
            kind,
            bytes: &bytes,
            units: &units,
        },
        &CheckOptions::default(),
    );
    assert!(report.capped.is_empty(), "{fixture}: {:?}", report.capped);
    report
        .findings
        .into_iter()
        .map(|f| (f.span.start_line, f.blocking_cause, f.message))
        .collect()
}

/// The fixture's findings are held at Plausible for `cause`, and each message starts by naming
/// what decides.
#[track_caller]
fn held(fixture: &str, cause: BlockingCause, lines: &[u32], says: &str) {
    let found = findings(fixture);
    let got: Vec<u32> = found.iter().map(|(line, _, _)| *line).collect();
    assert_eq!(got, lines, "{fixture}");
    for (line, held, message) in found {
        assert_eq!(held, Some(cause), "{fixture}:{line}");
        assert!(message.contains(says), "{fixture}:{line}: {message}");
    }
}

/// The fixture's findings are misuse present.
#[track_caller]
fn present(fixture: &str, lines: &[u32]) {
    let got: Vec<(u32, Option<BlockingCause>)> = findings(fixture)
        .into_iter()
        .map(|(line, held, _)| (line, held))
        .collect();
    let want: Vec<(u32, Option<BlockingCause>)> = lines.iter().map(|l| (*l, None)).collect();
    assert_eq!(got, want, "{fixture}");
}

/// The cause that holds the one finding of the first file of a case, whose files answer each
/// other's questions, and its message.
fn beside(case: &str, files: &[&str], fix_note: &str) -> (Option<BlockingCause>, String) {
    let folder = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures")
        .join(case);
    let read = |f: &&str| std::fs::read_to_string(folder.join(f)).expect("a fixture file");
    let code: Vec<String> = files.iter().map(read).collect();
    let code = code.iter().map(String::as_str);
    let files: Vec<(&str, &str)> = files.iter().copied().zip(code).collect();
    let scan = common::scan(&files);
    let finding = scan.finding(files[0].0, fix_note);
    (finding.blocking_cause, finding.message.clone())
}

#[test]
fn values_that_another_file_gives() {
    let tls = "tls-verify-certificates";
    let files = ["barometer/client.py", "barometer/recorder.py"];
    let (cause, says) = beside("python/tls-misuse/barometer_client_option", &files, tls);
    assert_eq!(cause, Some(BlockingCause::ConfiguredSetting));
    assert!(says.contains("barometer/recorder.py, line"), "{says}");
    let files = ["harbour/gauge.py", "harbour/report.py"];
    let (cause, _) = beside("python/tls-misuse/tide_gauge_caller", &files, tls);
    assert_eq!(cause, None);
    let files = ["timetable/feed.py", "timetable/settings.py"];
    let (cause, _) = beside("python/tls-misuse/timetable_feed_defaults", &files, tls);
    assert_eq!(cause, None);
    let files = [
        "board/timetable.py",
        "board/config/__init__.py",
        "board/config/network.py",
    ];
    let (cause, _) = beside(
        "python/tls-misuse/ferry_board_settings_package",
        &files,
        tls,
    );
    assert_eq!(cause, None);
    for (case, files) in [
        ("kiln_monitor_module", ["monitor.js", "schedule.js"]),
        ("greenhouse_client_class", ["client.ts", "report.ts"]),
    ] {
        let (cause, _) = beside(&format!("js/tls-misuse/{case}"), &files, tls);
        assert_eq!(cause, None, "{case}");
        let (cause, _) = beside(&format!("js/tls-misuse/{case}"), &files[..1], tls);
        assert_eq!(cause, Some(BlockingCause::ConfiguredSetting), "{case}");
    }
    // A file of variables that the repository ships.
    let files = ["relay.py", "docker-compose.yml"];
    let (cause, _) = beside("python/tls-misuse/orchard_relay_compose", &files, tls);
    assert_eq!(cause, None);
    let (cause, _) = beside("python/tls-misuse/orchard_relay_compose", &files[..1], tls);
    assert_eq!(cause, Some(BlockingCause::ConfiguredSetting));
    let files = ["levels.py", "docker-compose.yml"];
    let (cause, _) = beside("python/tls-misuse/mill_levels_mode", &files, tls);
    assert_eq!(cause, None);
    let (cause, _) = beside("python/tls-misuse/mill_levels_mode", &files[..1], tls);
    assert_eq!(cause, Some(BlockingCause::ConfiguredSetting));
}

#[test]
fn names_of_secrets_that_hold_something_else() {
    let held = Some(BlockingCause::AssumedSafeUse);
    let tiers = |fixture: &str| -> Vec<(u32, Option<BlockingCause>)> {
        let found = findings(fixture).into_iter();
        found.map(|(line, held, _)| (line, held)).collect()
    };
    assert_eq!(
        tiers("python/hardcoded-secret/aquarium_names_of_code.py"),
        [
            (5, held),
            (6, held),
            (7, None),
            (9, held),
            (21, held),
            (22, held),
            (38, held),
            (39, held)
        ]
    );
    // The same forms, where the file shows that they open something.
    present(
        "python/hardcoded-secret/keeper_words_that_open.py",
        &[3, 4, 5],
    );
    let browser = "js/hardcoded-secret/keys_for_the_browser";
    assert_eq!(
        tiers(&format!("{browser}/web/.env.production")),
        [(2, held), (3, None)]
    );
    present(&format!("{browser}/server/.env.production"), &[2]);
    // The key of a service that charges for its work, and one that a page has to hold.
    let page = "js/hardcoded-secret/printers_key_in_page/web/.env";
    assert_eq!(tiers(page), [(2, None), (3, held)]);
    let (_, _, message) = &findings(page)[0];
    assert!(message.contains("so every visitor can read the value"));
    assert_eq!(
        tiers("python/hardcoded-secret/museum_kiosk_wording.py"),
        [(11, held), (12, None)]
    );
    present(
        "python/hardcoded-secret/garden_records_and_texts/gardeners/is.json",
        &[6, 12, 18],
    );
}

#[test]
fn texts_that_somebody_was_meant_to_replace() {
    let case = "python/hardcoded-secret/keys_left_as_examples";
    // The mail password beside the cookie secret opens nothing.
    for (file, line) in [
        ("desk/settings.py", 8),
        ("deploy/desk.env", 2),
        ("deploy/desk.yaml", 4),
    ] {
        let fixture = format!("{case}/{file}");
        present(&fixture, &[line]);
        let (_, _, message) = &findings(&fixture)[0];
        assert!(message.starts_with("The value reads like an example"));
    }
    held(
        &format!("{case}/config/development.yaml"),
        BlockingCause::AssumedSafeUse,
        &[3],
        "The value reads like an example",
    );
}

#[test]
fn texts_in_scripts_without_spaces() {
    let held = Some(BlockingCause::AssumedSafeUse);
    let tiers = |fixture: &str| -> Vec<(u32, Option<BlockingCause>)> {
        let found = findings(fixture).into_iter();
        found.map(|(line, held, _)| (line, held)).collect()
    };
    assert_eq!(
        tiers("python/hardcoded-secret/museum_hints_without_spaces.py"),
        [
            // Hints and notes.
            (4, held),
            (5, held),
            (8, held),
            (9, held),
            // Three letters before a year, alone and between a user and a host.
            (11, held),
            (12, None),
            // A label, and a word that a person chose.
            (13, held),
            (14, None),
            // A word with a year and a sign.
            (15, None),
        ]
    );
    let museum = "js/hardcoded-secret/museum_hints_by_script";
    assert_eq!(
        tiers(&format!("{museum}/web/sign-in.js")),
        [(2, held), (3, held), (6, held)]
    );
    for (file, lines) in [("hints.json", [2, 3]), ("hints.properties", [1, 2])] {
        assert_eq!(
            tiers(&format!("{museum}/config/{file}")),
            lines.map(|line| (line, held)),
            "{file}"
        );
    }
    present(&format!("{museum}/config/archive.yaml"), &[4]);
    // Captions in forms, and names of places to fill in.
    let ferry = "python/hardcoded-secret/ferry_form_captions";
    assert_eq!(
        tiers(&format!("{ferry}/desk/captions.py")),
        [
            (2, held),
            (5, held),
            (6, held),
            (7, held),
            (8, None),
            // The same caption in three languages.
            (10, held),
            (11, held),
            (12, held),
        ]
    );
    assert_eq!(
        tiers(&format!("{ferry}/config/ferry.yaml")),
        [(4, held), (8, None)]
    );
}

#[test]
fn commands_of_a_shell_and_passwords_beside_their_names() {
    let held = Some(BlockingCause::AssumedSafeUse);
    let tiers = |fixture: &str| -> Vec<(u32, Option<BlockingCause>)> {
        let found = findings(fixture).into_iter();
        found.map(|(line, held, _)| (line, held)).collect()
    };
    assert_eq!(
        tiers("python/hardcoded-secret/observatory_console_guide.py"),
        [(8, held), (10, None), (19, None)]
    );
    assert_eq!(
        tiers("js/hardcoded-secret/observatory_console_guide.js"),
        [(5, held), (11, None)]
    );
}

#[test]
fn tokens_that_a_function_only_takes() {
    held(
        "js/broken-auth/locker_desk_extension.js",
        BlockingCause::AssumedSafeUse,
        &[6],
        "HunterKai does not see where this token comes from.",
    );
    let cards = ["library/cards.py", "library/loans.py", "library/views.py"];
    for (case, files) in [
        (
            "js/broken-auth/rowing_club_members",
            &["members.js", "routes.js"][..],
        ),
        (
            "js/broken-auth/choir_singer_module",
            &["singer.js", "routes.js"],
        ),
        (
            "js/broken-auth/garden_plot_grower",
            &["grower.ts", "routes.ts"],
        ),
        ("python/broken-auth/library_card_loans", &cards),
    ] {
        let (cause, _) = beside(case, files, "jwt-verify-signature");
        assert_eq!(cause, None, "{case}");
        // Without the file that passes the header nothing shows it.
        let (cause, _) = beside(case, &files[..1], "jwt-verify-signature");
        assert_eq!(cause, Some(BlockingCause::AssumedSafeUse), "{case}");
    }
}

#[test]
fn tokens_that_a_subclass_verifies() {
    held(
        "python/broken-auth/ferry_ticket_subclass.py",
        BlockingCause::AssumedSafeUse,
        &[10],
        "This file verifies tokens too.",
    );
    present("python/broken-auth/balloon_ticket_subclass.py", &[10]);
    // The class verifies another token.
    present("python/broken-auth/festival_desk_badge.py", &[12]);
}

#[test]
fn certificate_checks_an_explicit_setting_turns_off() {
    let cause = BlockingCause::ConfiguredSetting;
    held(
        "js/tls-misuse/webhook_certificate_option.js",
        cause,
        &[7],
        "the setting `skipTlsVerify` (line 6)",
    );
    held(
        "python/tls-misuse/directory_certificate_setting.py",
        cause,
        &[10],
        "the setting `DIRECTORY_VERIFY_CERTIFICATE` (line 7)",
    );
    held(
        "js/tls-misuse/hive_scale_setting.js",
        cause,
        &[4],
        "up to the setting `acceptAnyHiveCertificate` (line 4)",
    );
    held(
        "python/tls-misuse/archive_search_option.py",
        cause,
        &[11],
        "up to the setting `verify_certificate` (line 11)",
    );
    held(
        "python/tls-misuse/seed_bank_mirror.py",
        cause,
        &[11],
        "the setting `SEED_BANK` (line 10)",
    );
    present("python/tls-misuse/seed_bank_partners.py", &[12]);
    held(
        "js/tls-misuse/letter_archive_mode.ts",
        cause,
        &[8],
        "the setting `sslmode` (line 7)",
    );
    present("js/tls-misuse/letter_archive_default_mode.ts", &[8]);
    // Any caller of the function chooses the place of the catalogue.
    present("js/tls-misuse/seed_catalogue_connection.ts", &[8]);
    held(
        "python/tls-misuse/orchard_relay_mode.py",
        cause,
        &[17],
        "the setting `relay_tls` (line 15)",
    );
    present("python/tls-misuse/orchard_relay_encrypted_only.py", &[17]);
    // The address is set in every installation.
    present("python/tls-misuse/orchard_plan_when_deployed.py", &[11]);
    present(
        "js/tls-misuse/letter_archive_shared_address/archive.ts",
        &[10],
    );
    present("js/tls-misuse/broker_unverified_by_default.ts", &[8]);
    present("js/tls-misuse/mirror_both_branches.js", &[5, 6]);
    present("python/tls-misuse/exchange_rates_retry.py", &[8]);
}

#[test]
fn certificate_checks_that_no_setting_turns_off() {
    // What a request brings, in Python and in a resolver.
    present("python/tls-misuse/harbour_forecast_flag.py", &[11]);
    present("js/tls-misuse/garden_station_resolver.js", &[10]);
    // An ordinary argument, a test of an address, what the other side shows.
    present("js/tls-misuse/ferry_booking_body.js", &[7]);
    present("js/tls-misuse/archive_mirror_scheme.ts", &[7]);
    present("js/tls-misuse/label_printer_peer.js", &[6]);
    // A helper of the file whose default is insecure, and another branch that is as bad.
    present("python/tls-misuse/greenhouse_environment.py", &[15]);
    present("python/tls-misuse/radio_archive_options.py", &[13]);
}

#[test]
fn certificates_of_the_computer_itself() {
    held(
        "js/tls-misuse/kiln_simulator_check.js",
        BlockingCause::AssumedSafeUse,
        &[5],
        "crosses no network",
    );
    present("js/tls-misuse/kiln_simulator_host.js", &[5]);
    present("js/tls-misuse/harvest_page_and_broker.js", &[9]);
}

#[test]
fn certificates_that_are_only_read() {
    let cause = BlockingCause::AssumedSafeUse;
    let says = "only serves to look at the certificate";
    held(
        "python/tls-misuse/gate_certificate_expiry.py",
        cause,
        &[8],
        says,
    );
    held(
        "js/tls-misuse/lighthouse_certificate_watch.ts",
        cause,
        &[5],
        says,
    );
    present("python/tls-misuse/gate_code_after_certificate.py", &[8]);
    present("python/tls-misuse/gate_enrolment.py", &[8]);
    present("js/tls-misuse/lighthouse_lamp_command.ts", &[5]);
}

#[test]
fn certificate_checks_that_are_off_by_default() {
    let off = |fixture: &str, line: u32, says: &str| {
        let found = findings(fixture);
        let [(at, None, message)] = found.as_slice() else {
            panic!("{fixture}: {found:?}");
        };
        assert_eq!(*at, line, "{fixture}");
        assert!(message.starts_with(says), "{fixture}: {message}");
    };
    off(
        "js/tls-misuse/tide_table_client.ts",
        10,
        "The certificate check is off here unless the setting `checkHarbourCertificate` (line 9) \
         turns it on. ",
    );
    off(
        "python/tls-misuse/rainfall_session.py",
        8,
        "The certificate check is off here unless the setting `RAINFALL_VERIFY_TLS` (line 8) \
         turns it on. ",
    );
}

#[test]
fn cookie_flags_only_a_development_branch_drops() {
    let cause = BlockingCause::ConfiguredSetting;
    held(
        "python/misconfiguration/django_cookies_local_host.py",
        cause,
        &[10],
        "the setting `PUBLIC_HOST` (line 8)",
    );
    held(
        "js/misconfiguration/session_cookie_plain_http_option.js",
        cause,
        &[8],
        "the setting `allowPlainHttp` (line 7)",
    );
    present(
        "python/misconfiguration/django_cookies_never_secure.py",
        &[10],
    );
}

#[test]
fn tokens_that_come_from_their_issuer() {
    let cause = BlockingCause::AssumedSafeUse;
    held(
        "js/broken-auth/sign_in_answer_claims.js",
        cause,
        &[10],
        "gets the token itself from an OAuth or OpenID Connect endpoint",
    );
    held(
        "python/broken-auth/session_identity_claims.py",
        cause,
        &[9],
        "read from the application's session",
    );
    // The token is verified, with a key from an address that it names itself.
    held(
        "js/broken-auth/jwks_address_from_token.js",
        cause,
        &[5],
        "could not confirm that this one is verified before its claims are used",
    );
    // The verification may report to a callback, which would not stop the function.
    held(
        "js/broken-auth/courier_check_reports/couriers.js",
        cause,
        &[8],
        "could not confirm that this one is verified before its claims are used",
    );
    present("js/broken-auth/museum_token_helper.js", &[13]);
    present("python/broken-auth/reading_card_session.py", &[14]);
    present("js/broken-auth/studio_token_rotation.js", &[]);
    present("js/broken-auth/invitation_accepted_before_check.js", &[8]);
    present("js/broken-auth/kiosk_checks_another_token.ts", &[8]);
    present("python/broken-auth/pyjwt_failed_check_ignored.py", &[9]);
    present("python/broken-auth/pyjwt_partner_issuer_trusted.py", &[12]);
    present("js/broken-auth/jwt_decode_middleware.js", &[5]);
    present("python/broken-auth/pyjwt_verify_signature_false.py", &[10]);
}

#[test]
fn constants_on_the_ordinary_path_are_misuse_present() {
    present("js/tls-misuse/axios_https_agent.js", &[6]);
    present("js/tls-misuse/node_tls_env.ts", &[3]);
    present("python/tls-misuse/requests_verify_false.py", &[7]);
    present("python/tls-misuse/ssl_unverified_context.py", &[7]);
    present(
        "js/misconfiguration/express_session_cookie_insecure.js",
        &[5],
    );
}

/// A cookie named for a login that only says no is no credential. The one that another route sets
/// after the login is.
#[test]
fn a_cookie_that_holds_a_flag_is_held_and_one_that_holds_a_token_is_not() {
    for (fixture, flag, token) in [
        ("python/misconfiguration/theatre_door_cookies.py", 11, 18),
        ("js/misconfiguration/theatre_door_cookies.js", 7, 13),
    ] {
        let found = findings(fixture);
        let [(first, Some(cause), message), (second, None, _)] = found.as_slice() else {
            panic!("{fixture}: {found:?}");
        };
        assert_eq!((*first, *second), (flag, token), "{fixture}");
        assert_eq!(*cause, BlockingCause::AssumedSafeUse, "{fixture}");
        assert!(
            message.starts_with("The value of this cookie is written in the program itself"),
            "{fixture}: {message}"
        );
    }
}

/// A cookie that only says yes lets its holder in when the application signs it.
#[test]
fn a_signed_cookie_is_listed_whatever_its_value() {
    for (fixture, line) in [
        ("python/misconfiguration/belfry_signed_flag.py", 13),
        ("js/misconfiguration/belfry_signed_flag.js", 12),
    ] {
        let found = findings(fixture);
        assert!(
            matches!(found.as_slice(), [(at, None, _)] if *at == line),
            "{fixture}: {found:?}"
        );
    }
}

/// A text that takes the place of a secret is misuse present unless a check that runs refuses it.
#[test]
fn published_fallbacks_that_a_check_refuses() {
    let cause = BlockingCause::AssumedSafeUse;
    let refuses = "This file ends the program";
    present("js/hardcoded-secret/orchard_fallbacks.js", &[5, 6, 7]);
    present("python/hardcoded-secret/orchard_fallbacks.py", &[8, 9, 13]);
    present("js/hardcoded-secret/lantern_key_checks.js", &[3, 4]);
    present("python/hardcoded-secret/lantern_key_checks.py", &[7, 13]);
    present("js/hardcoded-secret/quarry_start_checks.js", &[3, 6, 7]);
    present("python/hardcoded-secret/quarry_start_checks.py", &[4, 5, 8]);
    held(
        "js/hardcoded-secret/lantern_key_checks_fixed.js",
        cause,
        &[3, 4],
        refuses,
    );
    held(
        "js/hardcoded-secret/quarry_start_checks_fixed.js",
        cause,
        &[3],
        refuses,
    );
    held(
        "python/hardcoded-secret/quarry_start_checks_fixed.py",
        cause,
        &[3],
        refuses,
    );
}
