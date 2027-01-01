//! Signed tokens end to end through the binary. A signature says who signed a token and not who
//! wrote the text in it, so the claims are what a client may have chosen before, whether the
//! signature is checked or not. PyJWT (since 2.10) and python-jose refuse a token whose `sub` is no
//! string, as its standard asks, when they check it: a database takes that claim for no query operator, which
//! every claim of an unchecked token may hold, and of one that Authlib checks. Where the program
//! does not show which of the two it is, the token counts as unchecked.
//!
//! One synthetic application holds every case, each in a file of its own, and one scan reports
//! them all.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{State, Tree, finding_rows, json_scan};

/// A file, what stands between the read of the token and the places that take its claims, and the
/// tiers of the findings: of the command that names the claim `region`, and of the query that
/// compares a reader with the claim `sub`.
type Case = (
    &'static str,
    &'static str,
    Option<&'static str>,
    Option<&'static str>,
);

const PYTHON: &[Case] = &[
    (
        "checked",
        "claims = jwt.decode(token, KEY, algorithms=['HS256'], leeway=10)",
        Some("candidate"),
        None,
    ),
    (
        "checked_named_key",
        "claims = jwt.decode(token, key=KEY, algorithms=['HS256'], options={'verify_exp': False})",
        Some("candidate"),
        None,
    ),
    (
        "checked_by_jose",
        "claims = jose_jwt.decode(token, KEY, algorithms=['HS256'], options={'verify_aud': False})",
        Some("candidate"),
        None,
    ),
    (
        "checked_by_authlib",
        "claims = JsonWebToken(['HS256']).decode(token, KEY)",
        Some("candidate"),
        Some("candidate"),
    ),
    (
        "checked_link",
        "claims = URLSafeTimedSerializer(KEY).loads(token, max_age=60)",
        Some("plausible"),
        Some("plausible"),
    ),
    (
        "checked_by_key_set",
        "claims = jwt.decode(token, KEYS.get_signing_key_from_jwt(token).key, algorithms=['RS256'])",
        Some("candidate"),
        None,
    ),
    // The token chooses among the keys of the server.
    (
        "checked_by_named_key_of_ours",
        "claims = jwt.decode(token, OURS[jwt.get_unverified_header(token)['kid']], algorithms=['HS256'])",
        Some("candidate"),
        None,
    ),
    (
        "unchecked",
        "claims = jwt.decode(token, options={'verify_signature': False})",
        Some("candidate"),
        Some("candidate"),
    ),
    (
        "unchecked_with_key",
        "claims = jwt.decode(token, KEY, algorithms=['HS256'], options={'verify_signature': False})",
        Some("candidate"),
        Some("candidate"),
    ),
    (
        "unchecked_by_old_release",
        "claims = jwt.decode(token, KEY, verify=False)",
        Some("candidate"),
        Some("candidate"),
    ),
    (
        "without_key",
        "claims = jwt.decode(token, None, algorithms=['HS256'])",
        Some("candidate"),
        Some("candidate"),
    ),
    (
        "without_any_key",
        "claims = jwt.decode(token)",
        Some("candidate"),
        Some("candidate"),
    ),
    (
        "unchecked_by_jose",
        "claims = jose_jwt.get_unverified_claims(token)",
        Some("candidate"),
        Some("candidate"),
    ),
    (
        "unchecked_link",
        "fits, claims = URLSafeTimedSerializer(KEY).loads_unsafe(token)",
        Some("candidate"),
        Some("candidate"),
    ),
    // The key is part of the token, so the client signs what it likes.
    (
        "key_from_token",
        "claims = jwt.decode(token, jwt.get_unverified_header(token)['jwk'], algorithms=['RS256'])",
        Some("candidate"),
        None,
    ),
    // Read before the check, whatever the check says later.
    (
        "read_before_check",
        "claims = jwt.decode(token, options={'verify_signature': False})\n    jwt.decode(token, KEY, algorithms=['HS256'])",
        Some("candidate"),
        Some("candidate"),
    ),
    // The options come from elsewhere: they may switch the check off, so the token counts as
    // unchecked.
    (
        "undecided_options",
        "claims = jwt.decode(token, KEY, algorithms=['HS256'], options=current_app.config['OPTIONS'])",
        Some("candidate"),
        Some("candidate"),
    ),
    (
        "options_filled_later",
        "options = {}\n    options['verify_signature'] = False\n    claims = jwt.decode(token, KEY, algorithms=['HS256'], options=options)",
        Some("candidate"),
        Some("candidate"),
    ),
    (
        "options_updated",
        "options = {'verify_exp': False}\n    options.update(verify_signature=False)\n    claims = jwt.decode(token, KEY, algorithms=['HS256'], options=options)",
        Some("candidate"),
        Some("candidate"),
    ),
    (
        "options_updated_from_elsewhere",
        "options = {'verify_exp': False}\n    options.update(current_app.config['OPTIONS'])\n    claims = jwt.decode(token, KEY, algorithms=['HS256'], options=options)",
        Some("candidate"),
        Some("candidate"),
    ),
    (
        "options_filled_by_helper",
        "options = {}\n    loosen(options)\n    claims = jwt.decode(token, KEY, algorithms=['HS256'], options=options)",
        Some("candidate"),
        Some("candidate"),
    ),
    (
        "options_of_a_constant",
        "claims = jwt.decode(token, KEY, algorithms=['HS256'], options={**LOOSE, 'verify_exp': False})",
        Some("candidate"),
        Some("candidate"),
    ),
    (
        "options_made_by_a_call",
        "claims = jwt.decode(token, KEY, algorithms=['HS256'], options=dict(verify_signature=False))",
        Some("candidate"),
        Some("candidate"),
    ),
    (
        "options_copied",
        "options = LOOSE.copy()\n    options['verify_exp'] = True\n    claims = jwt.decode(token, KEY, algorithms=['HS256'], options=options)",
        Some("candidate"),
        Some("candidate"),
    ),
    (
        "options_made_by_a_call_and_filled",
        "options = dict(verify_exp=True)\n    options['verify_signature'] = False\n    claims = jwt.decode(token, KEY, algorithms=['HS256'], options=options)",
        Some("candidate"),
        Some("candidate"),
    ),
    (
        "options_made_by_a_call_and_filled_by_helper",
        "options = dict(verify_exp=True)\n    loosen(options)\n    claims = jwt.decode(token, KEY, algorithms=['HS256'], options=options)",
        Some("candidate"),
        Some("candidate"),
    ),
    // The function goes to code that calls it with objects the scan does not show.
    (
        "options_changed_by_each",
        "options = {}\n    list(map(loosen, [options]))\n    claims = jwt.decode(token, KEY, algorithms=['HS256'], options=options)",
        Some("candidate"),
        Some("candidate"),
    ),
    (
        "options_set_by_operator",
        "import operator\n    options = {}\n    operator.setitem(options, 'verify_signature', False)\n    claims = jwt.decode(token, KEY, algorithms=['HS256'], options=options)",
        Some("candidate"),
        Some("candidate"),
    ),
    (
        "options_written_in_the_call",
        "claims = jwt.decode(token, KEY, algorithms=['HS256'], options={'verify_exp': False})",
        Some("candidate"),
        None,
    ),
    (
        "options_made_of_pairs",
        "claims = jwt.decode(token, KEY, algorithms=['HS256'], options=dict([('verify_signature', False)]))",
        Some("candidate"),
        Some("candidate"),
    ),
    (
        "options_spread_from_elsewhere",
        "claims = jwt.decode(token, KEY, algorithms=['HS256'], options={'verify_aud': False, **current_app.config['OPTIONS']})",
        Some("candidate"),
        Some("candidate"),
    ),
    (
        "switched_off_by_zero",
        "claims = jwt.decode(token, KEY, algorithms=['HS256'], options={'verify_signature': 0})",
        Some("candidate"),
        Some("candidate"),
    ),
    (
        "switched_off_by_none",
        "claims = jwt.decode(token, KEY, algorithms=['HS256'], options={'verify_signature': None})",
        Some("candidate"),
        Some("candidate"),
    ),
    (
        "arguments_of_a_dict",
        "arguments = {'algorithms': ['HS256'], 'options': {'verify_signature': False}}\n    claims = jwt.decode(token, KEY, **arguments)",
        Some("candidate"),
        Some("candidate"),
    ),
    (
        "arguments_without_harm",
        "arguments = {'algorithms': ['HS256'], 'leeway': 10}\n    claims = jwt.decode(token, KEY, **arguments)",
        Some("candidate"),
        None,
    ),
    (
        "arguments_from_elsewhere",
        "claims = read(token, options={'verify_signature': False})",
        Some("candidate"),
        Some("candidate"),
    ),
    (
        "arguments_spread_to_a_helper",
        "claims = read_with(token, **{'options': {'verify_signature': False}})",
        Some("candidate"),
        Some("candidate"),
    ),
    // Nothing says which argument of the wrapper the token is, nor whether it checks one.
    (
        "arguments_handed_on",
        "def read_any(*given, **more):
        return jwt.decode(*given, **more)
    claims = read_any(token, KEY, algorithms=['HS256'])",
        Some("plausible"),
        Some("plausible"),
    ),
    // Only the check that is switched off refuses a `sub` that is no string.
    (
        "subject_unchecked",
        "claims = jwt.decode(token, KEY, algorithms=['HS256'], options={'verify_sub': False})",
        Some("candidate"),
        Some("candidate"),
    ),
    (
        "subject_unchecked_by_jose",
        "claims = jose_jwt.decode(token, key=KEY, algorithms=['HS256'], options={'verify_sub': False})",
        Some("candidate"),
        Some("candidate"),
    ),
    // The key is a function, which gets the header the client wrote.
    (
        "key_out_of_the_header",
        "claims = JsonWebToken(['RS256']).decode(token, key_in_header)",
        Some("candidate"),
        Some("candidate"),
    ),
    (
        "key_out_of_the_header_in_place",
        "claims = JsonWebToken(['RS256']).decode(token, lambda header, payload: header['jwk'])",
        Some("candidate"),
        Some("candidate"),
    ),
    (
        "key_chosen_by_the_header",
        "claims = JsonWebToken(['RS256']).decode(token, key_of_ours)",
        Some("candidate"),
        Some("candidate"),
    ),
    // Text codecs keep what they are given; what another library's decode() does is not known.
    // These claims hold a region and no name.
    (
        "codec_of_module",
        "claims = {'region': codecs.decode(token, 'utf-8')}",
        Some("candidate"),
        None,
    ),
    (
        "codec_of_text",
        "claims = {'region': token.encode('utf-8').decode('ascii')}",
        Some("candidate"),
        None,
    ),
    (
        "codec_of_a_class",
        "claims = {'region': str.encode(token).decode()}",
        Some("candidate"),
        None,
    ),
    (
        "codec_of_bytes",
        "claims = {'region': bytes.decode(request.data)}",
        Some("candidate"),
        None,
    ),
    // The method of a declared value has the same name, and its argument names the codec.
    (
        "codec_of_declared_bytes",
        "def shown(data: bytes):\n        return data.decode('utf-8', 'ignore')\n    claims = {'region': shown(request.data)}",
        Some("candidate"),
        None,
    ),
    (
        "codec_of_declared_text",
        "def shown(text: str):\n        return text.encode().decode()\n    claims = {'region': shown(token)}",
        Some("candidate"),
        None,
    ),
    (
        "codec_looked_up",
        "claims = {'region': codecs.lookup('utf-8').decode(request.data)[0]}",
        Some("candidate"),
        None,
    ),
    (
        "codec_unknown",
        "claims = {'region': morse_code.decode(token)}",
        Some("plausible"),
        None,
    ),
];

const JAVASCRIPT: &[Case] = &[
    (
        "checked",
        r#"const claims = jwt.verify(token, process.env.TOKEN_KEY, { algorithms: ["HS256"] });"#,
        Some("plausible"),
        Some("plausible"),
    ),
    (
        "checked_by_jose",
        r#"const { payload: claims } = await jose.jwtVerify(token, new TextEncoder().encode(process.env.TOKEN_KEY));"#,
        Some("plausible"),
        Some("plausible"),
    ),
    (
        "arguments_handed_on",
        "const check = (...given) => jwt.verify(...given);
  const claims = check(token, process.env.TOKEN_KEY);",
        Some("plausible"),
        Some("plausible"),
    ),
    (
        "arguments_handed_on_to_jose",
        "const check = async (...given) => jose.jwtVerify(...given);
  const { payload: claims } = await check(token, new TextEncoder().encode(process.env.TOKEN_KEY));",
        Some("plausible"),
        Some("plausible"),
    ),
    (
        "unchecked",
        "const claims = jwt.decode(token);",
        Some("candidate"),
        Some("candidate"),
    ),
    (
        "unchecked_by_jose",
        "const claims = jose.decodeJwt(token);",
        Some("candidate"),
        Some("candidate"),
    ),
    (
        "without_key",
        r#"const claims = jwt.verify(token, "", { algorithms: ["none"] });"#,
        Some("candidate"),
        Some("candidate"),
    ),
    (
        "key_from_token",
        "const claims = jwt.verify(token, jwt.decode(token, { complete: true }).header.jwk);",
        Some("candidate"),
        Some("candidate"),
    ),
    (
        "key_out_of_the_header",
        "const { payload: claims } = await jose.jwtVerify(token, keyInHeader);",
        Some("candidate"),
        Some("candidate"),
    ),
    (
        "key_out_of_the_header_in_place",
        "const { payload: claims } = await jose.jwtVerify(token, (header) => jose.importJWK(header.jwk));",
        Some("candidate"),
        Some("candidate"),
    ),
    (
        "key_embedded_in_the_token",
        "const { payload: claims } = await jose.jwtVerify(token, jose.EmbeddedJWK);",
        Some("candidate"),
        Some("candidate"),
    ),
    (
        "key_chosen_by_the_header",
        "const { payload: claims } = await jose.jwtVerify(token, (header) => KEYS[header.kid]);",
        Some("plausible"),
        Some("plausible"),
    ),
];

/// Options that switch nothing off.
const HARMLESS_OPTIONS: &[(&str, &str)] = &[
    (
        "options_made_without_harm",
        "claims = jwt.decode(token, KEY, algorithms=['HS256'], options=dict(verify_exp=False))",
    ),
    (
        "options_filled_without_harm",
        "options = {}\n    options['verify_exp'] = False\n    options.update(verify_aud=False)\n    claims = jwt.decode(token, KEY, algorithms=['HS256'], options={**options, 'leeway': 5})",
    ),
    (
        "options_of_a_helper",
        "claims = read_with(token, {'verify_exp': False})",
    ),
];

/// The function of [`python_file`] that switches the check off in the options it gets.
const LOOSEN: &str = "def loosen(options):\n    options['verify_signature'] = False\n\n\n";

fn python_file(statement: &str) -> String {
    format!(
        "import codecs\nimport os\n\nimport jwt\nimport morse_code\nfrom authlib.jose import JsonWebKey, JsonWebToken\nfrom flask import Blueprint, current_app, request\nfrom itsdangerous import URLSafeTimedSerializer\nfrom jose import jwt as jose_jwt\nfrom pymongo import MongoClient\n\nREADERS = MongoClient(os.environ['LIBRARY']).library.readers\nregions = Blueprint('regions', __name__)\nKEY = os.environ['TOKEN_KEY']\nOURS = {{'primary': KEY, 'spare': os.environ['SPARE_KEY']}}\nKEYS = jwt.PyJWKClient('https://login.example.com/jwks.json')\nLOOSE = {{'verify_signature': False}}\n\n\ndef loosen(options):\n    options['verify_signature'] = False\n\n\ndef read(token, **more):\n    return jwt.decode(token, KEY, algorithms=['HS256'], **more)\n\n\ndef read_with(token, options):\n    return jwt.decode(token, KEY, algorithms=['HS256'], options=options)\n\n\ndef key_in_header(header, payload):\n    return JsonWebKey.import_key(header['jwk'])\n\n\ndef key_of_ours(header, payload):\n    return OURS[header['kid']]\n\n\n@regions.route('/report')\ndef report():\n    token = request.args['token']\n    {statement}\n    os.system('build-report ' + claims['region'])\n    return READERS.find_one({{'name': claims['sub']}})\n"
    )
}

fn javascript_file(statement: &str) -> String {
    format!(
        "const {{ exec }} = require(\"child_process\");\nconst express = require(\"express\");\nconst jose = require(\"jose\");\nconst jwt = require(\"jsonwebtoken\");\nconst mongoose = require(\"mongoose\");\n\nconst router = express.Router();\nconst Reader = mongoose.model(\"Reader\", new mongoose.Schema({{ name: String }}));\nconst KEYS = {{ primary: process.env.TOKEN_KEY, spare: process.env.SPARE_KEY }};\n\nfunction keyInHeader(header) {{\n  return jose.importJWK(header.jwk);\n}}\n\nrouter.get(\"/report\", async (req, res) => {{\n  const token = req.query.token;\n  {statement}\n  exec(\"build-report \" + claims.region);\n  res.json(await Reader.findOne({{ name: claims.sub }}));\n}});\n\nmodule.exports = router;\n"
    )
}

/// The tiers of the findings a file must have: of its command and of its query.
type Tiers = (Option<&'static str>, Option<&'static str>);

/// Scan the files and say which of them do not have the findings of the tiers they name.
fn wrong_findings(files: &[(String, String, Tiers)]) -> Vec<String> {
    let tree = Tree::new();
    for (path, text, _) in files {
        tree.write(path, text);
    }
    let state = State::new();
    let (report, _) = json_scan(tree.path(), &state, &[]);
    let rows = finding_rows(&report);
    let mut wrong: Vec<String> = Vec::new();
    for (path, _, (command, query)) in files {
        for (class, tier) in [("command-injection", command), ("nosql-injection", query)] {
            let found: Vec<&str> = rows
                .iter()
                .filter(|(c, p, _, _)| c == class && p == path)
                .map(|(_, _, _, tier)| tier.as_str())
                .collect();
            let expected: Vec<&str> = tier.iter().copied().collect();
            if found != expected {
                wrong.push(format!(
                    "{path}: {class}: found {found:?}, expected {expected:?}"
                ));
            }
        }
    }
    wrong
}

#[test]
fn claims_are_what_somebody_gave_the_server_to_sign() {
    let mut files = Vec::new();
    for &(name, statement, command, query) in PYTHON {
        files.push((
            format!("reports/{name}.py"),
            python_file(statement),
            (command, query),
        ));
    }
    for &(name, statement, command, query) in JAVASCRIPT {
        files.push((
            format!("reports/{name}.js"),
            javascript_file(statement),
            (command, query),
        ));
    }
    let wrong = wrong_findings(&files);
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Nothing says which objects a function gets that switches the check off, so options with a name
/// are not known beside one, and the token may be an unchecked one.
#[test]
fn harmless_options_are_known_where_nothing_switches_the_check_off() {
    for (has_function, query) in [(false, None), (true, Some("candidate"))] {
        let mut files = Vec::new();
        for &(name, statement) in HARMLESS_OPTIONS {
            let mut text = python_file(statement);
            assert!(text.contains(LOOSEN));
            if !has_function {
                text = text.replace(LOOSEN, "");
            }
            files.push((
                format!("reports/{name}.py"),
                text,
                (Some("candidate"), query),
            ));
        }
        let wrong = wrong_findings(&files);
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }
}
