//! Secrets never leave the crate unmasked: not in any finding field, not in the serialized
//! report, not in its Debug output, not in the snippet of another finding on the same line, and
//! not where the file writes the same value again or a credential no rule reports.
//!
//! The credentials below are synthetic. Known formats are assembled at run time from two parts,
//! so this file never holds a token a secret scanner would report.

use std::time::Duration;

use hunterkai_core::FileKind;
use hunterkai_misuse::{
    CheckOptions, FileInput, MisuseFinding, MisuseReport, SecretSpan, check_file_with,
    masked_site_text,
};

fn check(path: &str, src: &str) -> MisuseReport {
    check_with(path, src, &CheckOptions::default())
}

fn check_with(path: &str, src: &str, options: &CheckOptions) -> MisuseReport {
    let kind = FileKind::from_path(path);
    let units = if kind.is_code() {
        hunterkai_parse::parse_file(kind, src.as_bytes(), 512).unwrap_or_default()
    } else {
        Vec::new()
    };
    check_file_with(
        &FileInput {
            path,
            kind,
            bytes: src.as_bytes(),
            units: &units,
        },
        options,
    )
}

fn github_token() -> String {
    format!("{}{}", "gh", "p_R4nd0mS3cr3tV4lu3F0rM4sk1ngZx9Qw2Lp7K")
}

fn aws_key_id() -> String {
    format!("{}{}", "AK", "IAQ7Z3RW5TXN2KJ4MB")
}

fn stripe_key() -> String {
    format!("{}{}", "sk_li", "ve_4eC39HqLyjWDarjtT1zdp7dcZq")
}

fn private_key() -> String {
    format!(
        "{}{}",
        "-----BEGIN RSA PRIV",
        "ATE KEY-----\nMIIEowIBAAKCAQEAu3qZ1mXo8vN2pQ7rT5sW9yB4cD6fG8hJ0kL2mN4pR6tV8xZ\n\
         Qz9Wm1Xn3Bv5Cx7Dy9Ez1Fa3Gb5Hc7Id9Je1Kf3Lg5Mh7Ni9Oj1Pk3Ql5Rm7Sn\n\
         -----END RSA PRIV"
    ) + "ATE KEY-----"
}

/// Every way the report can be printed.
fn renderings(r: &MisuseReport) -> Vec<String> {
    vec![
        format!("{r:?}"),
        format!("{r:#?}"),
        serde_json::to_string(r).expect("report serializes"),
        serde_json::to_string_pretty(&r.findings).expect("findings serialize"),
    ]
}

/// Neither the secret nor any 8-character run of it (on one line) appears in any rendering.
/// For a private key that covers every line of key material and the END marker.
fn assert_masked(r: &MisuseReport, secret: &str) {
    let chars: Vec<char> = secret.chars().collect();
    let windows: Vec<String> = chars
        .windows(8)
        .map(|w| w.iter().collect::<String>())
        .filter(|w| !w.contains('\n'))
        .collect();
    for text in renderings(r) {
        assert!(!text.contains(secret), "secret leaked:\n{text}");
        for w in &windows {
            assert!(!text.contains(w.as_str()), "`{w}` leaked:\n{text}");
        }
    }
}

fn finding<'r>(r: &'r MisuseReport, rule: &str) -> &'r MisuseFinding {
    r.findings
        .iter()
        .find(|f| f.rule_id == rule)
        .unwrap_or_else(|| panic!("no {rule} finding in {:?}", r.findings))
}

/// The masked record keeps at most four leading characters, the length and a short hash.
fn assert_masked_record(f: &MisuseFinding, secret: &str) {
    let m = f.secret.as_ref().expect("secret recorded");
    assert!(m.prefix.chars().count() <= 4);
    assert!(secret.starts_with(&m.prefix));
    assert_eq!(m.hash.len(), 16);
    assert!(m.length >= 8);
}

#[test]
fn known_format_on_a_line_with_other_findings() {
    let token = github_token();
    let src = format!(
        "import hashlib\nAPI_TOKEN = \"{token}\"; digest = hashlib.md5(data).hexdigest()\n"
    );
    let r = check("app/client.py", &src);
    let f = finding(&r, "secret.github-token");
    assert_masked_record(f, &token);
    assert_eq!(f.secret.as_ref().unwrap().length as usize, token.len());
    // The weak-hash finding shares the line; its snippet is masked too.
    let weak = finding(&r, "py.weak-hash");
    assert!(weak.snippet.as_deref().unwrap_or("").contains("…("));
    // The name-based rule does not report the same value a second time.
    assert!(
        !r.findings
            .iter()
            .any(|f| f.rule_id == "py.hardcoded-secret")
    );
    assert_masked(&r, &token);
}

#[test]
fn name_based_secrets_in_code_are_masked() {
    let password = "Vq7#mZp2!xR9wLk";
    let src = format!("db = connect(host=\"db\", user=\"app\", password=\"{password}\")\n");
    let r = check("app/db.py", &src);
    assert_masked_record(finding(&r, "py.hardcoded-secret"), password);
    assert_masked(&r, password);

    let key = "f8d7c6b5a4e3d2c1x9";
    let src = format!(
        "const jwt = require(\"jsonwebtoken\");\nconst t = jwt.sign(payload, \"{key}\");\n"
    );
    let r = check("src/auth.js", &src);
    assert_masked_record(finding(&r, "js.jwt-hardcoded-secret"), key);
    assert_masked(&r, key);
}

#[test]
fn configuration_files_are_masked() {
    let password = "Xk8#pQ2!vM7rZt";
    let stripe = stripe_key();
    let src = format!("DB_HOST=db\nDB_PASSWORD={password}\nSTRIPE_KEY={stripe}\n");
    let r = check("deploy/.env", &src);
    assert_masked_record(finding(&r, "config.hardcoded-secret"), password);
    assert_masked_record(finding(&r, "secret.stripe-live-key"), &stripe);
    assert_masked(&r, password);
    assert_masked(&r, &stripe);

    let src = format!("database:\n  password: \"{password}\"\n");
    let r = check("config/prod.yaml", &src);
    assert_masked(&r, password);
    assert!(!r.findings.is_empty());

    let src = format!("{{\"smtp\": {{\"password\": \"{password}\"}}}}");
    let r = check("config/app.json", &src);
    assert_masked(&r, password);
    assert!(!r.findings.is_empty());
}

#[test]
fn private_keys_are_masked() {
    let key = private_key();
    let src = format!("SIGNING_KEY = \"\"\"{key}\"\"\"\n");
    let r = check("app/keys.py", &src);
    let f = finding(&r, "secret.private-key");
    assert_masked_record(f, &key);
    // The whole block is the secret, through the END marker.
    assert_eq!(
        f.secret.as_ref().unwrap().length as usize,
        key.chars().count()
    );
    assert_masked(&r, &key);

    // One source line with escaped newlines, far longer than any name-based secret.
    let body = (0..12)
        .map(|i| format!("MIIBOgIBAAJBAK{i:02}Zq9Lw3Xr7Tn5Vb1Mc8Hd2Kf6Pj4Qs0Ry9Ue3Wi7Oa5"))
        .collect::<Vec<_>>()
        .join("\\n");
    let one_line = format!(
        "{}{}\\n{body}\\n{}{}",
        "-----BEGIN PRIV", "ATE KEY-----", "-----END PRIV", "ATE KEY-----"
    );
    let src = format!("const signingKey = '{one_line}';\n");
    let r = check("src/keys.js", &src);
    let f = finding(&r, "secret.private-key");
    assert_eq!(
        f.secret.as_ref().unwrap().length as usize,
        one_line.chars().count()
    );
    assert_masked(&r, &one_line);
}

#[test]
fn secrets_in_workflow_snippets_are_masked() {
    let token = github_token();
    let src = format!(
        "on: issues\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: |\n          echo \"${{{{ github.event.issue.title }}}}\" && curl -H \"Authorization: token {token}\" https://api.example.com\n"
    );
    let r = check(".github/workflows/triage.yml", &src);
    assert!(r.not_checked.is_empty(), "{:?}", r.not_checked);
    let injection = finding(&r, "gha.script-injection");
    assert!(
        injection.snippet.as_deref().unwrap_or("").contains("…("),
        "{injection:?}"
    );
    finding(&r, "secret.github-token");
    assert_masked(&r, &token);
}

#[test]
fn secrets_in_symbols_are_masked() {
    let token = github_token();
    let src = format!(
        "const crypto = require(\"crypto\");\nfunction {token}(x) {{\n  return crypto.createHash(\"md5\").update(x).digest(\"hex\");\n}}\n"
    );
    let r = check("src/odd.js", &src);
    let weak = finding(&r, "js.weak-hash");
    assert!(weak.symbol.as_deref().unwrap_or("").contains("…("));
    assert_masked(&r, &token);
}

#[test]
fn aws_key_ids_in_any_file_are_masked() {
    let id = aws_key_id();
    for (path, src) in [
        (
            "README.md",
            format!("Use the key {id} for the demo bucket.\n"),
        ),
        ("tests/test_s3.py", format!("KEY = \"{id}\"\n")),
        ("terraform/main.tf", format!("access_key = \"{id}\"\n")),
    ] {
        let r = check(path, &src);
        assert_masked_record(finding(&r, "secret.aws-access-key-id"), &id);
        assert_masked(&r, &id);
    }
}

#[test]
fn messages_and_titles_are_rule_text_only() {
    let token = github_token();
    let src = format!(
        "import hashlib\nQZ_API_TOKEN = \"{token}\"\ndef qz_sign(qz_value):\n    return hashlib.md5(qz_value).hexdigest()\n"
    );
    let r = check("app/client.py", &src);
    assert!(r.findings.len() >= 2, "{:?}", r.findings);
    let rules = hunterkai_misuse::rules();
    for f in &r.findings {
        let rule = rules
            .iter()
            .find(|x| x.id == f.rule_id)
            .expect("listed rule");
        assert_eq!(f.title, rule.title);
        assert_eq!(f.fix_note, rule.fix_note);
        // Repository names appear only in `symbol` and `snippet`, never in the message.
        assert!(!f.message.to_lowercase().contains("qz_"), "{}", f.message);
    }
    assert_eq!(
        finding(&r, "py.weak-hash").symbol.as_deref(),
        Some("qz_sign")
    );
}

#[test]
fn reports_list_secret_ranges_without_values() {
    let token = github_token();
    let src = format!("TOKEN = \"{token}\"\nprint(TOKEN)\n");
    let r = check("app/settings.py", &src);
    assert!(!r.secrets.is_empty(), "no secret range reported");
    let span = &r.secrets[0];
    let start = span.range.start as usize;
    let end = span.range.end as usize;
    assert_eq!(&src[start..end], token, "the range covers the value");
    assert_eq!(
        span.masked,
        hunterkai_core::record::MaskedSecret::new(&token)
    );
    assert_masked(&r, &token);
}

#[test]
fn site_text_masks_reported_and_known_secrets() {
    let token = github_token();
    let src = format!("requests.get(url, headers={{\"Authorization\": \"{token}\"}})\n");
    let r = check("app/client.py", &src);
    // A snippet of any span over the line masks the token, whether or not a finding covers it.
    let text = hunterkai_misuse::masked_site_text(src.as_bytes(), 0..src.len(), &r.secrets);
    assert!(text.starts_with("requests.get(url"), "{text}");
    assert!(!text.contains(&token[4..16]), "{text}");
    let unreported = hunterkai_misuse::masked_site_text(src.as_bytes(), 0..src.len(), &[]);
    assert!(!unreported.contains(&token[4..16]), "{unreported}");
    // Other repository text is masked the same way.
    let name = format!("keys.{}", aws_key_id());
    assert!(!hunterkai_misuse::mask_known_secrets(&name).contains(&aws_key_id()[4..]));
    assert_eq!(
        hunterkai_misuse::mask_known_secrets("plain_name"),
        "plain_name"
    );
}

/// The masked text of every line of a file, as the engine quotes it.
fn quoted_lines(r: &MisuseReport, src: &str) -> Vec<String> {
    let mut start = 0;
    src.split_inclusive('\n')
        .map(|line| {
            let range = start..start + line.len();
            start = range.end;
            hunterkai_misuse::masked_site_text(src.as_bytes(), range, &r.secrets)
        })
        .collect()
}

/// No piece of `secret` is in the report or in any quoted line of the file.
fn assert_masked_everywhere(r: &MisuseReport, src: &str, secret: &str) {
    assert_masked(r, secret);
    let letters: Vec<char> = secret.chars().collect();
    for line in quoted_lines(r, src) {
        for piece in letters.windows(8) {
            let piece: String = piece.iter().collect();
            assert!(!line.contains(&piece), "`{piece}` leaked: {line}");
        }
    }
}

#[test]
fn a_secret_is_masked_wherever_its_file_writes_it() {
    let password = "Vq7mZp2xR9wLkT4s";
    let src = format!(
        "DB_PASSWORD = \"{password}\"\n\
         # the job logs in with {password} too\n\
         os.system(\"mysql -p{password} -e \" + query)\n\
         os.system(\"login.sh {password}\" + query)\n\
         NAMES = {{\"{password}\": 1}}\n"
    );
    let r = check("app/jobs.py", &src);
    assert_eq!(r.findings.len(), 1, "{:?}", r.findings);
    assert_masked_everywhere(&r, &src, password);
    // Every place has the masked form of the value.
    assert_eq!(r.secrets.len(), 5);
    let masked = hunterkai_core::record::MaskedSecret::new(password);
    assert!(r.secrets.iter().all(|s| s.masked == masked));

    // The value is found as it reads, also where its own place spells it with an escape.
    let src = "const secret = 'Vq7m\\x5ap2xR9wLk';\nrun('login Vq7mZp2xR9wLk ' + name);\n";
    let r = check("src/jobs.js", src);
    assert!(!r.findings.is_empty());
    assert_masked_everywhere(&r, src, "Vq7mZp2xR9wLk");
}

#[test]
fn credentials_no_rule_reports_are_masked() {
    let value = "Hs72bNcY5tGa9eUj";
    for (path, src) in [
        // Test code and comments, which the name-based rules leave out.
        ("tests/test_db.py", format!("PASSWORD = \"{value}\"\n")),
        ("app/db.py", format!("# password: {value}\n")),
        // Command lines, connection strings, URLs and headers.
        (
            "app/a.py",
            format!("run(\"mysql -u root -p{value} -e \" + q)\n"),
        ),
        (
            "app/b.py",
            format!("connect(\"Server=db;Password={value};\" + q)\n"),
        ),
        (
            "src/a.ts",
            format!("run(`dump postgres://svc:{value}@db/app ${{q}}`);\n"),
        ),
        (
            "src/b.js",
            format!("fetch(u, {{ headers: {{ Authorization: 'Bearer {value}' }} }});\n"),
        ),
        (
            "src/c.jsx",
            format!("export const a = <p>password: {value}</p>;\n"),
        ),
        (
            "web/page.vue",
            format!("<template><p>password: {value}</p></template>\n<script>\nx();\n</script>\n"),
        ),
        ("ops/backup.sh", format!("mysqldump -p{value} app\n")),
        (
            "docker-compose.yml",
            format!("services:\n  db:\n    environment:\n      DB_PASSWORD: {value}\n"),
        ),
    ] {
        let r = check(path, &src);
        assert!(r.findings.is_empty(), "{path}: {:?}", r.findings);
        assert_eq!(r.secrets.len(), 1, "{path}: {:?}", r.secrets);
        assert_masked_everywhere(&r, &src, value);
    }
}

/// The grammar does not read type arguments with an object type before a template, so the tree of
/// the file is one without them. A string in them is text of the file like any other.
#[test]
fn credentials_in_types_that_the_tree_leaves_out_are_masked() {
    let value = "Hs72bNcY5tGa9eUj";
    for written in [
        format!("'dump --token {value}'"),
        format!("\"mysql -p {value}\""),
        format!("`DB_PASSWORD={value} psql`"),
        format!("'Bearer {value}'"),
    ] {
        for path in ["src/a.ts", "src/a.tsx"] {
            let src = format!("run(sql<{{ a: {written}; token: Token2, b: B }}[]>`x`);\n");
            let r = check(path, &src);
            assert!(r.findings.is_empty(), "{src}: {:?}", r.findings);
            assert_eq!(r.secrets.len(), 1, "{src}: {:?}", r.secrets);
            assert_masked_everywhere(&r, &src, value);
            // The code of the type stays readable.
            let line = quoted_lines(&r, &src).pop().unwrap_or_default();
            assert!(line.ends_with("; token: Token2, b: B }[]>`x`);"), "{line}");
        }
    }
}

/// A credential can begin in one literal and end in another, or stand in the one after its name.
#[test]
fn credentials_split_over_literals_are_masked() {
    let value = "Hs72bNcY5tGa9eUj";
    let (first, second) = value.split_at(9);
    for (path, src) in [
        (
            "app/a.py",
            format!("HEADERS = {{\"Authorization\": \"Bearer \" + \"{value}\"}}\n"),
        ),
        (
            "app/b.py",
            format!("HEADERS = {{'X-Api-Key': '{first}' + '{second}'}}\n"),
        ),
        (
            "app/c.py",
            format!("run('PGPASSWORD={first}' '{second} psql ' + q)\n"),
        ),
        (
            "app/d.py",
            format!("connect('postgres://svc:{first}'\n        '{second}@db/app')\n"),
        ),
        (
            "app/e.py",
            format!("run(\"mysql -p\" + (\"{first}\" + \"{second}\") + \" -e \" + q)\n"),
        ),
        (
            "app/f.py",
            format!("run(f'dump {{q}} --password ' + '{first}'  # the job\n    + '{second}')\n"),
        ),
        (
            "src/a.js",
            format!(
                "fetch(u, {{ headers: {{ Authorization: 'Bearer {first}' + \"{second}\" }} }});\n"
            ),
        ),
        (
            "src/b.ts",
            format!("run(`mysql -p'{first}` + `{second}' -e ${{q}}`);\n"),
        ),
    ] {
        let r = check(path, &src);
        assert!(r.findings.is_empty(), "{path}: {:?}", r.findings);
        assert_eq!(r.secrets.len(), 1, "{path}: {:?}", r.secrets);
        let masked = hunterkai_core::record::MaskedSecret::new(value);
        assert_eq!(r.secrets[0].masked, masked, "{path}");
        for part in [value, first] {
            assert_masked_everywhere(&r, &src, part);
        }
        assert!(quoted_lines(&r, &src).iter().all(|l| !l.contains(second)));
    }

    // Another line that uses the whole value.
    let src = format!("DB_PASSWORD = '{first}' + '{second}'\nrun('login {value} ' + q)\n");
    let r = check("app/g.py", &src);
    assert_eq!(r.secrets.len(), 2, "{:?}", r.secrets);
    assert_masked_everywhere(&r, &src, value);
    assert!(quoted_lines(&r, &src).iter().all(|l| !l.contains(second)));
}

#[test]
fn code_that_only_names_a_credential_stays_readable() {
    let src = "\
def connect(password=default_password2):
    client = Client(token=settings.TOKEN2, api_key=read_key(1))
    return client.login(password=password or prompt2)
";
    let r = check("app/client.py", src);
    assert!(r.secrets.is_empty(), "{:?}", r.secrets);
    let lines: Vec<&str> = src.lines().map(str::trim).collect();
    assert_eq!(quoted_lines(&r, src), lines);
}

#[test]
fn secrets_past_the_most_findings_of_a_rule_are_masked() {
    let token = |i: usize| format!("{}{i:03}", &github_token()[..37]);
    let mut src: String = (0..130).map(|i| format!("{}\n", token(i))).collect();
    src.push_str(&format!("curl -H {}\n", token(77)));
    for path in ["notes/tokens.txt", "app/tokens.py"] {
        let r = check(path, &src);
        assert_eq!(r.findings.len(), 100);
        assert_eq!(r.secrets.len(), 131);
        assert_eq!(r.capped.len(), 1, "{:?}", r.capped);
        for i in 0..130 {
            assert!(
                r.secrets
                    .iter()
                    .any(|s| { s.masked == hunterkai_core::record::MaskedSecret::new(&token(i)) })
            );
        }
        assert_masked_everywhere(&r, &src, &token(129));
        assert_masked_everywhere(&r, &src, &token(77));
    }

    // The entries of a configuration file as well.
    let password = |i: usize| format!("Vq7mZp2xR9wLk{i:03}");
    let src: String = (0..130)
        .map(|i| format!("DB{i}_PASSWORD={}\n", password(i)))
        .collect();
    let r = check("deploy/.env", &src);
    assert_eq!((r.findings.len(), r.secrets.len()), (100, 130));
    assert_eq!(r.capped.len(), 1, "{:?}", r.capped);
    assert_masked_everywhere(&r, &src, &password(129));
}

#[test]
fn no_text_is_quoted_from_a_file_whose_secrets_could_not_be_looked_for() {
    let src = "import os\nlabel = 'spring-release-notes'\nos.system('deploy ' + label)\n";
    let all = [SecretSpan::whole_file(src.as_bytes())];
    for word in ["os", "label", "spring-release-notes", "deploy"] {
        let at = src.find(word).expect("the word is in the file");
        let quoted = masked_site_text(src.as_bytes(), at..at + word.len(), &all);
        assert!(!quoted.contains(word), "{quoted}");
    }
    // An empty file has nothing to mask.
    assert_eq!(
        masked_site_text(b"", 0..0, &[SecretSpan::whole_file(b"")]),
        ""
    );
}

/// A key that only a code rule knows as one is hidden, too, when the queries of the rules are
/// stopped before they reach it.
#[test]
fn literals_that_stopped_queries_did_not_read_are_masked() {
    let stopped = CheckOptions {
        query_limit: Some(Duration::ZERO),
        ..CheckOptions::default()
    };
    // Enough code for the clock to be read before the end.
    let padding = "f(1);\n".repeat(2_000);
    for key in ["f8d7c6b5a4e3d2c1x9", "harborlightkeeper"] {
        let route = format!(
            "const jwt = require('jsonwebtoken');\n\
             run('ls ' + dir + jwt.sign({{ a: 1 }}, '{key}'));\n\
             run(`login {key} ${{dir}}`); // not {key}\n"
        );
        let src = format!("{padding}{route}");
        let r = check_with("src/route.js", &src, &stopped);
        let first = r.capped.first().map(|c| c.stage.as_str());
        assert_eq!(first, Some("code-rules"), "{:?}", r.capped);
        assert!(r.findings.is_empty(), "{:?}", r.findings);
        assert_masked_everywhere(&r, &src, key);
        // The code around the literals stays readable.
        let lines = quoted_lines(&r, &src);
        assert!(lines[2_001].contains("+ dir + jwt.sign({ a: 1 }, '"));

        // Queries that come to their end find the key, and nothing else is hidden.
        let r = check("src/route.js", &src);
        finding(&r, "js.jwt-hardcoded-secret");
        assert_eq!(r.capped, []);
        assert_masked_everywhere(&r, &src, key);
        assert!(quoted_lines(&r, &src)[2_001].starts_with("run('ls ' + dir"));
    }

    // A string in type arguments that the tree leaves out.
    let src = format!("{padding}run('ls ' + dir, sql<{{ a: 'f8d7c6b5a4e3d2c1x9' }}[]>`x`);\n");
    let r = check_with("src/route.ts", &src, &stopped);
    let last = quoted_lines(&r, &src).pop().unwrap_or_default();
    assert!(last.contains("dir, sql<{ a: 'f8d7…("), "{last}");
    assert_masked_everywhere(&r, &src, "f8d7c6b5a4e3d2c1x9");

    // Python: the parts of one literal, an escape in another, and a name of the code that reads
    // like a literal of it.
    let src = format!(
        "{}import jwt\n\
         run(jwt.encode({{}}, 'f8d7c6b5a4' 'e3d2c1x9'))\n\
         run(jwt.encode({{}}, 'k9w2m5\\x71p4z7'))  # f8d7c6b5a4e3d2c1x9, k9w2m5qp4z7\n\
         run(request.username, 'username')\n",
        "f(1)\n".repeat(2_000)
    );
    let r = check_with("app/route.py", &src, &stopped);
    for part in ["f8d7c6b5a4", "e3d2c1x9", "k9w2m5qp4z7", "x71p4z7"] {
        let leaked = quoted_lines(&r, &src)
            .into_iter()
            .find(|l| l.contains(part));
        assert_eq!(leaked, None, "{part}");
    }
    let last = quoted_lines(&r, &src).pop().unwrap_or_default();
    assert!(last.starts_with("run(request.username, 'us…("), "{last}");
}

/// The bound on the matches that a query keeps open drops some of them.
#[test]
fn literals_are_masked_when_the_queries_drop_matches() {
    let src = format!(
        "x{};\nrun('deploy the harbor ' + dir);\n",
        "?.a".repeat(6_000)
    );
    let r = check("src/chain.js", &src);
    let dropped = |c: &hunterkai_misuse::Capped| c.bound.contains("simultaneous query matches");
    assert!(r.capped.iter().any(dropped), "{:?}", r.capped);
    let last = quoted_lines(&r, &src).pop().unwrap_or_default();
    assert!(!last.contains("harbor"), "{last}");
    assert!(last.ends_with("' + dir);"), "{last}");
}

#[test]
fn a_file_full_of_secrets_is_masked_within_bounds() {
    // More places than ranges are kept for: the rest is masked as one.
    let password = |i: usize| format!("Vq7mZp2xR{i:05}");
    let src: String = (0..12_000)
        .map(|i| format!("run(\"-p{}\")\n", password(i)))
        .collect();
    let r = check("ops/run.sh", &src);
    assert_eq!(r.secrets.len(), 10_000);
    assert!(
        r.capped.iter().any(|c| c.stage == "secret-masking"),
        "{:?}",
        r.capped
    );
    let lines = quoted_lines(&r, &src);
    for (i, line) in lines.iter().enumerate() {
        assert!(!line.contains(&password(i)), "{line}");
    }

    // Many secrets that start alike, among text that starts the same way: the search stops at
    // its bound and masks what it did not compare.
    let start = "Vq7mZp2x".repeat(40);
    let mut src: String = (0..600)
        .map(|i| format!("DB{i}_PASSWORD={start}{i:04}\n"))
        .collect();
    src.push_str("# ");
    src.push_str(&"Vq7mZp2x".repeat(20_000));
    src.push_str(&format!("\nlogin {start}0599\n"));
    let r = check("deploy/.env", &src);
    assert!(
        r.capped.iter().any(|c| c.stage == "secret-masking"),
        "{:?}",
        r.capped
    );
    let last = quoted_lines(&r, &src).pop().unwrap();
    assert!(!last.contains("0599"), "{last}");
}

/// Somebody can have chosen a sentence in a script without spaces as a password. So no report shows
/// one that stands under the name of a secret, whether a rule holds it there or none reads it.
#[test]
fn sentences_without_spaces_are_masked() {
    let value = "芝麻开门，芝麻开门吧！";
    for (rule, held, src) in [
        (
            "py.tls-verify-disabled",
            true,
            format!("requests.post(u, headers={{\"password\": \"{value}\"}}, verify=False)\n"),
        ),
        (
            "py.weak-hash",
            true,
            format!(
                "import hashlib\nPASSWORD = \"{value}\"\ndigest = \
                 hashlib.md5(\"{value}\".encode()).hexdigest()\n"
            ),
        ),
        (
            "py.tls-verify-disabled",
            false,
            format!("requests.get(u, verify=False)  # password: {value}\n"),
        ),
    ] {
        let r = check("app/feed.py", &src);
        finding(&r, rule);
        let named = r
            .findings
            .iter()
            .find(|f| f.rule_id == "py.hardcoded-secret");
        assert_eq!(
            named.is_some_and(|f| f.blocking_cause.is_some()),
            held,
            "{src}"
        );
        assert_masked_everywhere(&r, &src, value);
    }
}

/// Marks around a value make no placeholder of it, and a default inside one is a value.
#[test]
fn passwords_between_marks_and_defaults_are_masked() {
    for value in [
        "@@Harbor2024Lamp@@",
        "%%Harbor2024Lamp%%",
        "[[Harbor-Lamp-2291]]",
        "#{Harbor-Lamp-2291}",
        "@Harbor(Lamp2291)",
        "#{env.LOGIN:Harbor-Lamp-2291}",
        "$ENV{LOGIN:-Harbor-Lamp-2291}",
    ] {
        let src = format!("requests.get(u, verify=False, auth=Login(password=\"{value}\"))\n");
        let r = check("app/feed.py", &src);
        finding(&r, "py.tls-verify-disabled");
        assert_masked_everywhere(&r, &src, value);
    }
}

/// A setting with a text in its place on two lines has one finding, and another rule may quote
/// the line without one.
#[test]
fn texts_of_findings_that_are_joined_are_masked() {
    for (first, second) in [("orchard", "plum-basket-lane"), ("pears", "pears")] {
        let src = format!(
            "const jwt = require(\"jsonwebtoken\");\n\
             exports.issue = (id) => jwt.sign({{ id }}, process.env.JWT_SECRET || \"{first}\", {{ expiresIn: \"1h\" }});\n\
             exports.read = (pass) => jwt.verify(pass, process.env.JWT_SECRET || \"{second}\", {{ algorithms: [\"none\", \"HS256\"] }});\n"
        );
        let r = check("src/passes.js", &src);
        let fallbacks = r
            .findings
            .iter()
            .filter(|f| f.rule_id == "js.published-fallback-secret");
        assert_eq!(fallbacks.count(), 1, "{:?}", r.findings);
        let other = finding(&r, "js.jwt-none-algorithm");
        assert_eq!(other.span.start_line, 3);
        assert_masked_everywhere(&r, &src, second);
        assert!(!quoted_lines(&r, &src).concat().contains(first));
    }
}
