//! Which decoding calls the shipped token rules report, hold at Plausible and leave out.

use hunterkai_core::BlockingCause;

use crate::selftest::run_snippet;

/// What a rule does with a decoding call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Answer {
    /// Misuse present: in the default list.
    Listed,
    /// Held because the token is verified somewhere, in an order the code does not show.
    Unordered,
    /// Held because only fields that select the key are read, and the file verifies tokens.
    KeyOnly,
    /// Held because of where the token comes from.
    FromEndpoint,
    FromSignIn,
    FromSession,
    /// Held because the function takes it as a parameter, and nothing shows who passes it.
    FromCaller,
    /// No finding.
    Nothing,
}

use Answer::{
    FromCaller, FromEndpoint, FromSession, FromSignIn, KeyOnly, Listed, Nothing, Unordered,
};

fn answer(path: &str, code: &str) -> Answer {
    let found = run_snippet(path, code).unwrap_or_else(|e| panic!("{e}\n{code}"));
    let mut found = found
        .iter()
        .filter(|f| f.fix_note == "jwt-verify-signature");
    let Some(f) = found.next() else {
        return Nothing;
    };
    assert_eq!(found.next(), None, "one finding\n{code}");
    match f.blocking_cause {
        None => Listed,
        Some(BlockingCause::AssumedSafeUse) => {
            let says = |words: &str| f.message.contains(words);
            if says("OAuth or OpenID Connect endpoint.") {
                FromEndpoint
            } else if says("OAuth sign-in callback") {
                FromSignIn
            } else if says("the application's session") {
                FromSession
            } else if says("Only the issuer") {
                KeyOnly
            } else if says("does not see where this token comes from") {
                FromCaller
            } else {
                assert!(says("verifies tokens too"), "{}", f.message);
                Unordered
            }
        }
        Some(other) => panic!("{other:?}\n{code}"),
    }
}

#[track_caller]
fn js(cases: &[(&str, Answer)]) {
    for (code, want) in cases {
        for path in ["src/tokens.js", "src/tokens.ts", "src/tokens.tsx"] {
            let code = format!("const jwt = require(\"jsonwebtoken\");\n{code}");
            assert_eq!(answer(path, &code), *want, "{path}\n{code}");
        }
    }
}

#[track_caller]
fn ts(cases: &[(&str, Answer)]) {
    for (code, want) in cases {
        let code = format!("import jwt from \"jsonwebtoken\";\n{code}");
        assert_eq!(answer("src/tokens.ts", &code), *want, "{code}");
    }
}

#[track_caller]
fn py(cases: &[(&str, Answer)]) {
    for (code, want) in cases {
        let code = format!("import jwt\n{code}").replace("UNCHECKED", UNCHECKED);
        assert_eq!(answer("app/tokens.py", &code), *want, "{code}");
    }
}

const UNCHECKED: &str = "options={\"verify_signature\": False}";

#[test]
fn a_token_verified_before_its_claims_are_used() {
    js(&[
        // The header selects the key.
        (
            "function claimsOf(token, keys) {
               const { header } = jwt.decode(token, { complete: true });
               return jwt.verify(token, keys[header.kid], { algorithms: [\"RS256\"] });
             }",
            Nothing,
        ),
        // A test that only refuses, a lookup with a claim, and the claims after the check.
        (
            "async function memberOf(token) {
               const claims = jwt.decode(token);
               if (!claims || !claims.club) throw new Error(\"no club\");
               const club = await clubs.findOne({ id: claims.club });
               if (!club) {
                 return null;
               }
               jwt.verify(token, club.secret);
               return members.findOne({ id: claims.sub });
             }",
            Nothing,
        ),
        (
            "function nameOf(token) {
               const claims = jwt.decode(token);
               return jwt.verify(token, secret) && claims.name;
             }",
            Nothing,
        ),
        // Verified first, decoded afterwards.
        (
            "function read(token, key) {
               jwt.verify(token, key);
               const claims = jwt.decode(token);
               return claims.sub;
             }",
            Nothing,
        ),
        // `let` before a `try`, and a message in the log.
        (
            "function check(req, res, next) {
               let parts;
               try {
                 parts = jwt.decode(req.token, { complete: true });
               } catch (err) {
                 return res.status(401).end();
               }
               logger.debug(\"token of\", parts.payload.sub);
               try {
                 req.member = jwt.verify(req.token, keyFor(parts.header.kid));
               } catch (err) {
                 return res.status(401).end();
               }
               req.club = parts.payload.club;
               return next();
             }",
            Nothing,
        ),
        // The callback turns the error away first.
        (
            "function check(token, done) {
               const claims = jwt.decode(token);
               jwt.verify(token, keyFor(claims.club), (err) => {
                 if (err) return done(err);
                 done(null, claims);
               });
             }",
            Nothing,
        ),
        // The key comes through a callback.
        (
            "function check(token, done) {
               const { header } = jwt.decode(token, { complete: true });
               ring.fetch(header.kid, (failure, key) => {
                 if (failure) return done(failure);
                 jwt.verify(token, key.publicKey, done);
               });
             }",
            Nothing,
        ),
        // A promise around the callback form.
        (
            "function check(token) {
               const parts = jwt.decode(token, { complete: true });
               return new Promise((resolve, reject) => {
                 jwt.verify(token, keyFor(parts.header.kid), (err, claims) => (err ? reject(err) : resolve(claims)));
               });
             }",
            Nothing,
        ),
        // The algorithm of the header chooses between two checks.
        (
            "function check(token, keys) {
               const { header } = jwt.decode(token, { complete: true });
               if (header.alg === \"RS256\") {
                 return jwt.verify(token, keys.public, { algorithms: [\"RS256\"] });
               }
               return jwt.verify(token, keys.shared, { algorithms: [\"HS256\"] });
             }",
            Nothing,
        ),
        // A helper that finds the key id, in a file that verifies.
        (
            "const keyId = (token) => jwt.decode(token, { complete: true }).header.kid;
             const check = (token, keys) => jwt.verify(token, keys[keyId(token)]);",
            Nothing,
        ),
        // A claim refuses the token with an HTTP error.
        (
            "function check(req, res, next) {
               const claims = jwt.decode(req.token);
               if (claims.exp * 1000 < Date.now()) {
                 return res.status(401).json({ error: \"expired\", club: claims.club });
               }
               req.member = jwt.verify(req.token, secret);
               next();
             }",
            Nothing,
        ),
    ]);
    py(&[
        (
            "def claims_of(token, keys):
    unverified = jwt.decode(token, UNCHECKED)
    issuer, audience = unverified.get(\"iss\"), unverified.get(\"aud\")
    try:
        return jwt.decode(token, keys[issuer], audience=audience, algorithms=[\"RS256\"])
    except jwt.InvalidTokenError as err:
        raise Refused(f\"token of {issuer} refused\") from err
",
            Nothing,
        ),
        (
            "def member_of(token):
    claims = jwt.decode(token, UNCHECKED)
    if claims is None or \"club\" not in claims:
        raise ValueError(\"no club\")
    club = load_club(claims[\"club\"])
    jwt.decode(token, club.secret, algorithms=[\"HS256\"])
    return claims[\"sub\"]
",
            Nothing,
        ),
        // The same name takes the verified claims.
        (
            "def member_of(token, keys):
    claims = jwt.decode(token, verify=False)
    key = keys[claims[\"iss\"]]
    claims = jwt.decode(token, key, algorithms=[\"RS256\"])
    return claims[\"sub\"]
",
            Nothing,
        ),
    ]);
}

#[test]
fn claims_used_before_the_verification() {
    js(&[
        (
            "async function signIn(token, key) {
               const claims = jwt.decode(token);
               await sessions.create(claims.sub);
               jwt.verify(token, key);
             }",
            Listed,
        ),
        (
            "function check(req, res, next) {
               const claims = jwt.decode(req.token);
               if (claims.role === \"service\") return next();
               jwt.verify(req.token, secret);
               next();
             }",
            Listed,
        ),
        (
            "function check(req, res, next) {
               req.member = jwt.decode(req.token);
               jwt.verify(req.token, secret);
               next();
             }",
            Listed,
        ),
        // The token brings its own key.
        (
            "function check(token) {
               const claims = jwt.decode(token);
               return jwt.verify(token, claims.publicKey);
             }",
            Unordered,
        ),
        // Nobody waits for the outcome.
        (
            "function check(req, res, next) {
               const claims = jwt.decode(req.token);
               jwt.verify(req.token, secret, (err) => { if (err) logger.warn(err); });
               req.member = claims;
               next();
             }",
            Listed,
        ),
        (
            "function nameOf(token, strict) {
               const claims = jwt.decode(token);
               if (!strict) {
                 return claims.name;
               }
               return jwt.verify(token, secret).name;
             }",
            Listed,
        ),
        (
            "function check(token) {
               const claims = jwt.decode(token);
               claims.exp > Date.now() / 1000 && resume();
               jwt.verify(token, secret);
             }",
            Listed,
        ),
        // An object made from a claim.
        (
            "async function open(token) {
               const claims = jwt.decode(token);
               const session = new Session(claims.sub);
               await session.save();
               jwt.verify(token, secret);
             }",
            Listed,
        ),
        (
            "async function open(token) {
               const claims = jwt.decode(token);
               const member = await members.findOne({ id: claims.sub });
               await member.touch();
               return jwt.verify(token, member.secret);
             }",
            Unordered,
        ),
    ]);
    py(&[
        (
            "def sign_in(token, key):
    claims = jwt.decode(token, UNCHECKED)
    session = open_session(claims[\"sub\"])
    jwt.decode(token, key, algorithms=[\"RS256\"])
    return session
",
            Listed,
        ),
        (
            "def sign_in(token, key):
    claims = jwt.decode(token, UNCHECKED)
    create_session(claims[\"sub\"])
    jwt.decode(token, key, algorithms=[\"RS256\"])
",
            Listed,
        ),
        (
            "def sign_in(self, token, key):
    self.member = jwt.decode(token, UNCHECKED)
    jwt.decode(token, key, algorithms=[\"RS256\"])
",
            Listed,
        ),
        // The failure is swallowed.
        (
            "def member_of(token, key):
    claims = jwt.decode(token, UNCHECKED)
    try:
        jwt.decode(token, key, algorithms=[\"RS256\"])
    except jwt.InvalidTokenError:
        log.warning(\"bad signature\")
    return claims[\"sub\"]
",
            Listed,
        ),
        (
            "def member_of(token, key):
    claims = jwt.decode(token, UNCHECKED)
    with suppress(jwt.InvalidTokenError):
        jwt.decode(token, key, algorithms=[\"RS256\"])
    return claims[\"sub\"]
",
            Listed,
        ),
        // Verified on one way only.
        (
            "def member_of(token, key):
    claims = jwt.decode(token, UNCHECKED)
    if key is not None:
        jwt.decode(token, key, algorithms=[\"RS256\"])
    return claims[\"sub\"]
",
            Listed,
        ),
        (
            "def member_of(token, key=None):
    if key:
        return jwt.decode(token, key, algorithms=[\"RS256\"])[\"sub\"]
    return jwt.decode(token, UNCHECKED)[\"sub\"]
",
            Listed,
        ),
        (
            "def member_of(token, keys):
    claims = jwt.decode(token, UNCHECKED)
    for key in keys:
        jwt.decode(token, key, algorithms=[\"RS256\"])
    return claims[\"sub\"]
",
            Listed,
        ),
        // The check never runs.
        (
            "def member_of(token, key):
    claims = jwt.decode(token, UNCHECKED)
    def check():
        return jwt.decode(token, key, algorithms=[\"RS256\"])
    return claims[\"sub\"]
",
            Listed,
        ),
        // No verification at all.
        (
            "def member_of(token):
    return jwt.decode(token, UNCHECKED)[\"sub\"]
",
            FromCaller,
        ),
        (
            "def issuer_of(token):
    return jwt.decode(token, UNCHECKED)[\"iss\"]
",
            FromCaller,
        ),
    ]);
}

#[test]
fn a_decision_on_the_token_before_it_is_verified() {
    js(&[
        // The issuer lets the caller in.
        (
            "function check(req, res, next) {
               const claims = jwt.decode(req.token);
               if (claims.iss === \"internal\") return next();
               req.member = jwt.verify(req.token, secret);
               next();
             }",
            Unordered,
        ),
        (
            "const memberOf = (token) => {
               const claims = jwt.decode(token);
               return claims.iss === \"internal\" ? SERVICE : jwt.verify(token, secret);
             };",
            Unordered,
        ),
        (
            "function isMember(token) {
               const claims = jwt.decode(token);
               return claims.iss === \"internal\" || Boolean(jwt.verify(token, secret));
             }",
            Unordered,
        ),
        (
            "function memberOf(token) {
               const claims = jwt.decode(token);
               let member;
               if (claims.iss === \"internal\") {
                 member = SERVICE;
               } else {
                 member = jwt.verify(token, secret);
               }
               return member;
             }",
            Unordered,
        ),
        (
            "function memberOf(token, keys) {
               const { header } = jwt.decode(token, { complete: true });
               switch (header.alg) {
                 case \"RS256\":
                   return jwt.verify(token, keys.public);
                 case \"none\":
                   return GUEST;
                 default:
                   throw new Error(\"algorithm\");
               }
             }",
            Unordered,
        ),
        (
            "function memberOf(token) {
               return new Promise((resolve, reject) => {
                 const claims = jwt.decode(token);
                 if (claims.iss === \"internal\") resolve(SERVICE);
                 else jwt.verify(token, secret, (err, member) => (err ? reject(err) : resolve(member)));
               });
             }",
            Unordered,
        ),
        // The claims refuse a stranger, and the failed check lets the caller in.
        (
            "function check(req, res, next) {
               const claims = jwt.decode(req.token);
               if (claims.club !== CLUB) return res.sendStatus(401);
               try {
                 jwt.verify(req.token, secret);
               } catch (err) {
                 return next();
               }
               next();
             }",
            Unordered,
        ),
        (
            "function check(req, res, next) {
               const claims = jwt.decode(req.token);
               if (claims.club !== CLUB) return res.sendStatus(401);
               jobs.add(() => jwt.verify(req.token, secret));
               next();
             }",
            Unordered,
        ),
        (
            "function check(req, res, next) {
               const claims = jwt.decode(req.token);
               if (claims.club !== CLUB) return res.sendStatus(401);
               jwt.verify(req.token, secret, () => next());
             }",
            Unordered,
        ),
        // Whether the token can be decoded is all that is asked.
        (
            "function check(req, res, next) {
               if (!jwt.decode(req.token)) return res.sendStatus(401);
               if (settings.strict) jwt.verify(req.token, secret);
               next();
             }",
            Unordered,
        ),
        // Another function asks.
        (
            "const isInternal = (token) => jwt.decode(token).iss === \"internal\";
             const check = (token) => jwt.verify(token, secret);",
            Unordered,
        ),
        (
            "function check(req, res, next) {
               if (jwt.decode(req.token).iss === \"internal\") next();
             }
             const claimsOf = (token) => jwt.verify(token, secret);",
            Unordered,
        ),
    ]);
    py(&[
        (
            "def member_of(token, key):
    claims = jwt.decode(token, UNCHECKED)
    if claims[\"iss\"] == \"internal\":
        return SERVICE
    return jwt.decode(token, key, algorithms=[\"RS256\"])
",
            Listed,
        ),
        (
            "def is_member(token, key):
    claims = jwt.decode(token, UNCHECKED)
    if claims[\"club\"] != CLUB:
        return False
    try:
        jwt.decode(token, key, algorithms=[\"RS256\"])
    except jwt.InvalidTokenError:
        log.warning(\"bad signature\")
    return True
",
            Listed,
        ),
        (
            "def is_member(token, key):
    claims = jwt.decode(token, UNCHECKED)
    if claims[\"club\"] != CLUB:
        return False
    with suppress(jwt.InvalidTokenError):
        jwt.decode(token, key, algorithms=[\"RS256\"])
    return True
",
            Listed,
        ),
        (
            "def is_token(token, key):
    claims = jwt.decode(token, UNCHECKED)
    if not claims:
        return False
    try:
        jwt.decode(token, key, algorithms=[\"RS256\"])
    except jwt.InvalidTokenError:
        pass
    return True
",
            Listed,
        ),
        // Left for the code that runs next.
        (
            "def load_member(request, key):
    claims = jwt.decode(request.token, UNCHECKED)
    if claims[\"iss\"] == \"internal\":
        request.member = SERVICE
    else:
        request.member = jwt.decode(request.token, key, algorithms=[\"RS256\"])
",
            Listed,
        ),
        (
            "class FerryPass:
    def __init__(self, token):
        self._token = token
        self._scribble = jwt.decode(token, UNCHECKED)

    def is_member(self):
        if self._scribble[\"club\"] != CLUB:
            return False
        return True

    def claims(self, key):
        return jwt.decode(self._token, key, algorithms=[\"RS256\"])
",
            Unordered,
        ),
    ]);
}

#[test]
fn a_decision_that_leaves_every_way_verified() {
    js(&[
        // One check or the other.
        (
            "function claimsOf(token, keys) {
               const { header } = jwt.decode(token, { complete: true });
               let claims;
               if (header.alg === \"RS256\") {
                 claims = jwt.verify(token, keys.public);
               } else {
                 claims = jwt.verify(token, keys.shared);
               }
               return claims;
             }",
            Nothing,
        ),
        (
            "function claimsOf(token, keys) {
               const { header } = jwt.decode(token, { complete: true });
               return header.alg === \"RS256\" ? jwt.verify(token, keys.public) : jwt.verify(token, keys.shared);
             }",
            Nothing,
        ),
        (
            "function claimsOf(token, keys) {
               const { header } = jwt.decode(token, { complete: true });
               switch (header.alg) {
                 case \"RS256\":
                   return jwt.verify(token, keys.public);
                 case \"HS256\":
                   return jwt.verify(token, keys.shared);
                 default:
                   throw new Error(\"algorithm\");
               }
             }",
            Nothing,
        ),
        // The test chooses the key.
        (
            "function claimsOf(token, keys) {
               const { header } = jwt.decode(token, { complete: true });
               const key = header.alg === \"RS256\" ? keys.public : keys.shared;
               return jwt.verify(token, key);
             }",
            Nothing,
        ),
        // A caller without a token goes on as nobody.
        (
            "function check(req, res, next) {
               const claims = jwt.decode(req.token);
               if (!claims) return next();
               if (claims.exp * 1000 < Date.now()) return res.sendStatus(401);
               req.member = jwt.verify(req.token, secret);
               next();
             }",
            Nothing,
        ),
        // So does one whose check fails: the claims are those of the check.
        (
            "function memberOf(token, keys) {
               const { header } = jwt.decode(token, { complete: true });
               if (header.typ !== \"JWT\") return null;
               let claims = null;
               try {
                 claims = jwt.verify(token, keys[header.kid]);
               } catch (err) {
                 logger.warn(err);
               }
               return claims && claims.sub;
             }",
            Nothing,
        ),
        (
            "function check(req, payload, done) {
               const claims = jwt.decode(req.token);
               if (claims.iss !== ISSUER) return done(new Error(\"issuer\"));
               try {
                 jwt.verify(req.token, secret);
               } catch (err) {
                 return done(err);
               }
               done(null, claims);
             }",
            Nothing,
        ),
        (
            "function memberOf(token) {
               return new Promise((resolve, reject) => {
                 const claims = jwt.decode(token);
                 if (!claims) return resolve(null);
                 if (claims.iss !== ISSUER) return reject(new Error(\"issuer\"));
                 jwt.verify(token, secret, (err, member) => (err ? reject(err) : resolve(member)));
               });
             }",
            Nothing,
        ),
        (
            "function check(req, res, next) {
               const claims = jwt.decode(req.token);
               if (claims.club !== CLUB) return res.status(403).json({ error: \"club\" });
               jwt.verify(req.token, secret, (err) => {
                 if (err != null) return res.sendStatus(401);
                 next();
               });
             }",
            Nothing,
        ),
        // The key is found by its id.
        (
            "async function claimsOf(token) {
               const { header } = jwt.decode(token, { complete: true });
               const { keys } = await keyRing.load();
               const key = keys.find((k) => k.kid === header.kid);
               if (!key) throw new Error(\"unknown key\");
               return jwt.verify(token, key.publicKey);
             }",
            Nothing,
        ),
        (
            "function publicKeyOf(token, keys) {
               const { header } = jwt.decode(token, { complete: true });
               return keys.find((k) => { return k.kid === header.kid; });
             }
             const claimsOf = (token, keys) => jwt.verify(token, publicKeyOf(token, keys));",
            Nothing,
        ),
    ]);
    py(&[(
        "def claims_of(token, keys):
    parts = jwt.decode_complete(token, UNCHECKED)
    key = next((k for k in keys if k[\"kid\"] == parts[\"header\"][\"kid\"]), None)
    if key is None:
        raise Refused(\"unknown key\")
    return jwt.decode(token, key[\"pem\"], algorithms=[\"RS256\"])
",
        Nothing,
    )]);
}

#[test]
fn a_token_that_brings_its_own_key() {
    js(&[
        (
            "function claimsOf(token) {
               const { header } = jwt.decode(token, { complete: true });
               return jwt.verify(token, createPublicKey({ key: header.jwk, format: \"jwk\" }));
             }",
            Unordered,
        ),
        (
            "async function claimsOf(token) {
               const claims = jwt.decode(token);
               const client = jwksClient({ jwksUri: `${claims.iss}/.well-known/jwks.json` });
               const key = await client.getSigningKey();
               return jwt.verify(token, key.getPublicKey());
             }",
            Unordered,
        ),
        // The issuer is a known one.
        (
            "async function claimsOf(token) {
               const claims = jwt.decode(token);
               if (!ISSUERS.includes(claims.iss)) throw new Error(\"issuer\");
               const client = jwksClient({ jwksUri: `${claims.iss}/.well-known/jwks.json` });
               const key = await client.getSigningKey();
               return jwt.verify(token, key.getPublicKey());
             }",
            Nothing,
        ),
        (
            "async function claimsOf(token) {
               const claims = jwt.decode(token);
               const key = await loadKey(claims.iss + \"/keys\");
               return jwt.verify(token, key, { issuer: ISSUER });
             }",
            Nothing,
        ),
        // The issuer and the key id name an entry of a table.
        (
            "function claimsOf(token, keys) {
               const { header, payload } = jwt.decode(token, { complete: true });
               return jwt.verify(token, keys[`${payload.iss}/${header.kid}`]);
             }",
            Nothing,
        ),
    ]);
    py(&[
        (
            "def claims_of(token):
    header = jwt.decode_complete(token, UNCHECKED)[\"header\"]
    return jwt.decode(token, load_key(header[\"jwk\"]), algorithms=[\"RS256\"])
",
            Listed,
        ),
        (
            "def claims_of(token):
    issuer = jwt.decode(token, UNCHECKED)[\"iss\"]
    key_set = jwt.PyJWKClient(f\"{issuer}/.well-known/jwks.json\")
    key = key_set.get_signing_key_from_jwt(token).key
    return jwt.decode(token, key, algorithms=[\"RS256\"])
",
            Listed,
        ),
        (
            "def claims_of(token):
    issuer = jwt.decode(token, UNCHECKED)[\"iss\"]
    keys = requests.get(urljoin(issuer, \"keys\"), timeout=5).json()
    return jwt.decode(token, keys[0], algorithms=[\"RS256\"], issuer=issuer)
",
            Listed,
        ),
        (
            "def claims_of(token):
    issuer = jwt.decode(token, UNCHECKED)[\"iss\"]
    if issuer not in ISSUERS:
        raise Refused(f\"{issuer} is not known\")
    key_set = jwt.PyJWKClient(f\"{issuer}/.well-known/jwks.json\")
    key = key_set.get_signing_key_from_jwt(token).key
    return jwt.decode(token, key, algorithms=[\"RS256\"])
",
            Nothing,
        ),
        // A missing issuer is refused, any other one is trusted.
        (
            "def claims_of(token):
    issuer = jwt.decode(token, UNCHECKED).get(\"iss\")
    if not issuer:
        raise Refused(\"no issuer\")
    key_set = jwt.PyJWKClient(issuer + \"/.well-known/jwks.json\")
    key = key_set.get_signing_key_from_jwt(token).key
    return jwt.decode(token, key, algorithms=[\"RS256\"])
",
            Listed,
        ),
    ]);
}

#[test]
fn a_key_that_another_reading_of_the_token_gives() {
    let jose = |parts: &str| {
        format!(
            "import {{ EmbeddedJWK, decodeJwt, decodeProtectedHeader, importJWK, jwtVerify }} from \"jose\";
             {parts}
             export async function memberOf(token, client) {{
               const claims = decodeJwt(token);
               const header = decodeProtectedHeader(token);
               const key = KEY;
               await jwtVerify(token, key);
               return claims.sub;
             }}"
        )
    };
    let key = |key: &str| jose("").replace("KEY;", &format!("{key};"));
    let cases = [
        (key("await importJWK(header.jwk)"), Unordered),
        (
            key("keys[header.kid] ?? (await importJWK(header.jwk))"),
            Unordered,
        ),
        (
            key("await importX509(`-----BEGIN CERTIFICATE-----\\n${header.x5c[0]}`)"),
            Unordered,
        ),
        (key("createRemoteJWKSet(new URL(header.jku))"), Unordered),
        // The library asks a function for the key, and one takes it from the token.
        (key("(header) => importJWK(header.jwk)"), Unordered),
        (key("({ jwk }) => importJWK(jwk)"), Unordered),
        (key("EmbeddedJWK"), Listed),
        // The header only says which key it is.
        (key("await loadKey(header.kid)"), Nothing),
        (key("keys.find((key) => key.kid === header.kid)"), Nothing),
        (key("(header) => loadKey(header.kid)"), Nothing),
        // It is compared with a known one, or belongs to somebody known.
        (
            key("pinned.find((entry) => entry.x5c[0] === header.x5c[0]).key"),
            Nothing,
        ),
        (key("await importJWK(client.jwk)"), Nothing),
    ];
    for (code, want) in cases {
        assert_eq!(answer("src/tokens.js", &code), want, "{code}");
    }
    let named = "function keyFor(header) { return importJWK(header.jwk); }";
    let code = jose(named).replace("(token, key)", "(token, keyFor)");
    assert_eq!(answer("src/tokens.js", &code), Unordered, "{code}");

    js(&[
        // A function of the file gives it back.
        (
            "function keyOf(header) { return header.jwk || KEY; }
             function memberOf(token) {
               const { header, payload } = jwt.decode(token, { complete: true });
               jwt.verify(token, keyOf(header));
               return payload.sub;
             }",
            Unordered,
        ),
        (
            "function keyOf(header) { return keys[header.kid] || KEY; }
             function memberOf(token) {
               const { header, payload } = jwt.decode(token, { complete: true });
               jwt.verify(token, keyOf(header));
               return payload.sub;
             }",
            Nothing,
        ),
    ]);
    let member = |key: &str| {
        format!(
            "def member_of(token):
    claims = jwt.decode(token, UNCHECKED)
    header = jwt.get_unverified_header(token)
    key = {key}
    jwt.decode(token, key, algorithms=[\"RS256\"])
    return claims[\"sub\"]
"
        )
    };
    for (key, want) in [
        ("jwt.PyJWK(header[\"jwk\"]).key", Listed),
        (
            "KEYS.get(header[\"kid\"]) or load_pem(header[\"x5c\"][0])",
            Listed,
        ),
        ("jwt.PyJWK(KEYS[header[\"kid\"]]).key", Nothing),
    ] {
        py(&[(&member(key), want)]);
    }
}

#[test]
fn an_answer_given_without_a_verification() {
    js(&[
        // The issuer decides who is answered.
        (
            "function list(req, res) {
               const claims = jwt.decode(req.token);
               if (claims.iss === \"internal\") {
                 res.json(records.all());
                 return;
               }
               jwt.verify(req.token, secret);
               res.json(records.all());
             }",
            Unordered,
        ),
        (
            "function list(req, res) {
               const claims = jwt.decode(req.token);
               if (claims.iss === \"internal\") {
                 res.json(records.all());
               } else {
                 jwt.verify(req.token, secret);
                 res.json(records.all());
               }
             }",
            Unordered,
        ),
        // Whether the token can be decoded is all that is asked.
        (
            "function list(req, res) {
               const claims = jwt.decode(req.token);
               if (!claims) return res.sendStatus(401);
               if (settings.strict) jwt.verify(req.token, secret);
               res.json(records.all());
             }",
            Unordered,
        ),
        (
            "function check(req, res, next) {
               const claims = jwt.decode(req.token);
               if (!claims) return res.sendStatus(401);
               keyRing.load((failure, key) => {
                 if (!settings.strict) return res.json(records.all());
                 jwt.verify(req.token, key);
                 next();
               });
             }",
            Unordered,
        ),
        // A function that only fails says by ending that the token is valid.
        (
            "function assertMember(token) {
               const claims = jwt.decode(token);
               if (claims.iss === \"internal\") return;
               jwt.verify(token, secret);
             }",
            Unordered,
        ),
        (
            "function assertMember(token) {
               const claims = jwt.decode(token);
               if (claims.iss !== \"internal\") jwt.verify(token, secret);
             }",
            Unordered,
        ),
        (
            "function assertMember(token) {
               const claims = jwt.decode(token);
               if (claims.iss === \"internal\") return;
               const member = jwt.verify(token, secret);
               if (member.club !== CLUB) throw new Error(\"club\");
             }",
            Unordered,
        ),
        (
            "function assertMember(token) {
               const claims = jwt.decode(token);
               if (claims.iss === \"internal\") return;
               jwt.verify(token, secret);
               counter.inc(\"verified\");
             }",
            Unordered,
        ),
        // The caller gets a function that takes who he is.
        (
            "function check(token, allow) {
               const claims = jwt.decode(token);
               if (claims.iss === \"internal\") {
                 allow(SERVICE);
                 return;
               }
               allow(jwt.verify(token, secret));
             }",
            Unordered,
        ),
        (
            "function check(token, done) {
               const claims = jwt.decode(token);
               if (claims.iss === \"internal\") return done(null);
               jwt.verify(token, secret, done);
             }",
            Unordered,
        ),
        // The refusal is caught, and lets the caller in.
        (
            "function check(req, res, next) {
               try {
                 const claims = jwt.decode(req.token);
                 if (claims.iss !== ISSUER) throw new Error(\"issuer\");
               } catch (err) {
                 return next();
               }
               req.member = jwt.verify(req.token, secret);
               next();
             }",
            Unordered,
        ),
        // A token without an issuer is no missing token.
        (
            "function check(req, res, next) {
               const claims = jwt.decode(req.token);
               if (!claims.iss) return next();
               req.member = jwt.verify(req.token, keyFor(claims.iss));
               next();
             }",
            Unordered,
        ),
        // Nothing tells a caller without a token from one whose token is verified.
        (
            "function requireMember(req, res, next) {
               const claims = jwt.decode(req.token);
               if (!claims) return next();
               jwt.verify(req.token, keyFor(claims.iss));
               next();
             }",
            Unordered,
        ),
        // Another function verifies, for other issuers.
        (
            "function memberOf(token) {
               const claims = jwt.decode(token);
               if (claims.iss === \"internal\") return SERVICE;
               return checked(token);
             }
             const checked = (token) => jwt.verify(token, secret);",
            Unordered,
        ),
        // The outcome goes to another function, or the issuer finds more than a key.
        (
            "const isMember = (token) => respond(jwt.decode(token).iss === \"internal\");
             const checked = (token) => jwt.verify(token, secret);",
            Unordered,
        ),
        (
            "const tenantOf = (token) => tenants[jwt.decode(token).iss];
             const checked = (token) => jwt.verify(token, secret);",
            Unordered,
        ),
        (
            "function loadMember(req) {
               req.member = accounts[jwt.decode(req.token).iss];
             }
             const checked = (token) => jwt.verify(token, secret);",
            Unordered,
        ),
        (
            "function startSession(token) {
               const claims = jwt.decode(token);
               grant(claims.iss);
             }
             const checked = (token) => jwt.verify(token, secret);",
            Unordered,
        ),
        (
            "function requireIssuer(req) {
               if (jwt.decode(req.token).iss !== ISSUER) throw new Error(\"issuer\");
             }
             const checked = (token) => jwt.verify(token, secret);",
            Unordered,
        ),
        // The issuer says whose records are given.
        (
            "function list(req, res) {
               const claims = jwt.decode(req.token);
               if (settings.strict) jwt.verify(req.token, secret);
               return res.json(records.of(claims.iss));
             }",
            Unordered,
        ),
        (
            "function setTenant(req, res, next) {
               req.tenant = jwt.decode(req.token).iss;
               if (settings.strict) jwt.verify(req.token, secret);
               next();
             }",
            Unordered,
        ),
    ]);
    py(&[
        (
            "def member(token, key):
    claims = jwt.decode(token, UNCHECKED)
    if claims[\"iss\"] == \"internal\":
        yield SERVICE
    else:
        yield jwt.decode(token, key, algorithms=[\"RS256\"])
",
            Listed,
        ),
        (
            "def assert_member(token, key):
    claims = jwt.decode(token, UNCHECKED)
    if claims[\"iss\"] == \"internal\":
        return
    jwt.decode(token, key, algorithms=[\"RS256\"])
",
            Listed,
        ),
        (
            "def assert_member(token, key):
    claims = jwt.decode(token, UNCHECKED)
    if claims[\"club\"] != CLUB:
        raise Refused(\"club\")
    try:
        jwt.decode(token, key, algorithms=[\"RS256\"])
    except jwt.InvalidTokenError:
        log.warning(\"bad signature\")
",
            Listed,
        ),
        (
            "def tenant_of(token, key, strict):
    claims = jwt.decode(token, UNCHECKED)
    if strict:
        jwt.decode(token, key, algorithms=[\"RS256\"])
    return tenants.get(claims[\"iss\"])
",
            Listed,
        ),
        (
            "def list_records(request, response, key):
    claims = jwt.decode(request.token, UNCHECKED)
    if claims[\"iss\"] == \"internal\":
        response.write(records.all())
        return
    jwt.decode(request.token, key, algorithms=[\"RS256\"])
    response.write(records.all())
",
            Listed,
        ),
        (
            "class FerryPass:
    def __init__(self, token):
        self._token = token
        self._scribble = jwt.decode(token, UNCHECKED)

    def tenant(self):
        return tenants[self._scribble[\"iss\"]]

    def claims(self, key):
        return jwt.decode(self._token, key, algorithms=[\"RS256\"])
",
            Unordered,
        ),
        // In a class, for the methods that come next.
        (
            "class Session:
    def __init__(self, token, key):
        self._token = token
        self._scribble = jwt.decode(token, UNCHECKED)
        if self._scribble[\"iss\"] == \"internal\":
            self.member = SERVICE
        else:
            self.member = jwt.decode(token, key, algorithms=[\"RS256\"])
",
            Listed,
        ),
    ]);
}

#[test]
fn an_end_that_turns_the_caller_away() {
    js(&[
        // The verified caller gets an answer, the others none.
        (
            "function check(req, res, next) {
               const claims = jwt.decode(req.token);
               if (!ISSUERS.includes(claims.iss)) {
                 res.status(401).json({ error: \"issuer\" });
                 return;
               }
               jwt.verify(req.token, keyFor(claims.iss));
               next();
             }",
            Nothing,
        ),
        (
            "function memberOf(token) {
               const claims = jwt.decode(token);
               if (claims.iss !== ISSUER) return;
               return jwt.verify(token, secret);
             }",
            Nothing,
        ),
        (
            "function list(req, res) {
               const claims = jwt.decode(req.token);
               if (claims.iss !== ISSUER) return;
               jwt.verify(req.token, secret);
               res.json(records.all());
             }",
            Nothing,
        ),
        (
            "function assertMember(req, res) {
               const claims = jwt.decode(req.token);
               if (claims.iss !== ISSUER) {
                 res.sendStatus(401);
                 return;
               }
               jwt.verify(req.token, secret);
             }",
            Nothing,
        ),
        // A sign-in library takes `false` for a refusal.
        (
            "const strategy = new Strategy((token, done) => {
               const claims = jwt.decode(token);
               if (claims.iss !== ISSUER) return done(null, false, { message: \"issuer\" });
               jwt.verify(token, secret, (err, member) => {
                 if (err) return done(null, false);
                 done(null, member);
               });
             });",
            Nothing,
        ),
        // A caller whose token fails goes on as nobody, and one with a valid token is known.
        (
            "function load(req, res, next) {
               const claims = jwt.decode(req.token);
               if (claims.iss !== ISSUER) return res.sendStatus(401);
               try {
                 req.member = jwt.verify(req.token, secret);
               } catch (err) {
                 return next();
               }
               next();
             }",
            Nothing,
        ),
        (
            "function load(req, res, next) {
               const claims = jwt.decode(req.token);
               if (claims.iss !== ISSUER) return res.sendStatus(401);
               jwt.verify(req.token, secret, (err, member) => {
                 if (err) return next();
                 req.member = member;
                 next();
               });
             }",
            Nothing,
        ),
        // The key comes through a promise.
        (
            "async function claimsOf(token) {
               const { header } = jwt.decode(token, { complete: true });
               if (!header) throw new Error(\"token\");
               const key = await new Promise((resolve, reject) => {
                 ring.fetch(header.kid, (failure, found) => (failure ? reject(failure) : resolve(found)));
               });
               return jwt.verify(token, key);
             }",
            Nothing,
        ),
        (
            "async function claimsOf(token) {
               const { header } = jwt.decode(token, { complete: true });
               let key = cache.get(header.kid);
               if (!key) {
                 await refresh();
                 key = cache.get(header.kid);
               }
               if (!key) return null;
               return jwt.verify(token, key);
             }",
            Nothing,
        ),
        // A claim finds the key in a list.
        (
            "function claimsOf(token, clubs) {
               const claims = jwt.decode(token);
               const club = clubs.find((c) => c.id === claims.club);
               if (!club) throw new Error(\"club\");
               return jwt.verify(token, club.secret);
             }",
            Nothing,
        ),
        (
            "function claimsOf(token, clubs) {
               const claims = jwt.decode(token);
               if (!clubs.some((c) => c.issuer === claims.iss)) throw new Error(\"issuer\");
               return jwt.verify(token, keyFor(claims.iss));
             }",
            Nothing,
        ),
        // A helper that gives the key and its id.
        (
            "function keyOf(token, keys) {
               const { header } = jwt.decode(token, { complete: true });
               if (!keys[header.kid]) throw new Error(\"unknown key\");
               return { id: header.kid, key: keys[header.kid] };
             }
             const claimsOf = (token, keys) => jwt.verify(token, keyOf(token, keys).key);",
            Nothing,
        ),
        (
            "function keyOf(token) {
               const { header, payload } = jwt.decode(token, { complete: true });
               if (header.alg === \"HS256\") return SHARED_SECRET;
               switch (payload.iss) {
                 case CLUB:
                   return clubKeys.current;
                 case ARCHIVE:
                   return keyRing.latest();
                 default:
                   throw new Error(\"issuer\");
               }
             }
             const claimsOf = (token) => jwt.verify(token, keyOf(token));",
            Nothing,
        ),
        (
            "async function prepare(token) {
               const { header } = jwt.decode(token, { complete: true });
               if (!header.kid) throw new Error(\"key id\");
               await ring.load(header.kid);
             }
             const claimsOf = (token) => jwt.verify(token, ring.current);",
            Nothing,
        ),
    ]);
    py(&[
        (
            "def load_member(request, key):
    claims = jwt.decode(request.token, UNCHECKED)
    if claims[\"iss\"] != ISSUER:
        return
    request.member = jwt.decode(request.token, key, algorithms=[\"RS256\"])
",
            Nothing,
        ),
        (
            "def load_member(request):
    claims = jwt.decode(request.token, UNCHECKED)
    key = KEYS.get(claims[\"iss\"])
    if key is None:
        return
    try:
        request.member = jwt.decode(request.token, key, algorithms=[\"RS256\"])
    except jwt.InvalidTokenError:
        request.token_failed = True
",
            Nothing,
        ),
        (
            "def member_of(token, clubs):
    claims = jwt.decode(token, UNCHECKED)
    club = next((c for c in clubs if c.id == claims[\"club\"]), None)
    if club is None:
        abort(401)
    return jwt.decode(token, club.secret, algorithms=[\"HS256\"])
",
            Nothing,
        ),
        (
            "class FerryPass:
    def __init__(self, token, leeway):
        self._token = token
        self._scribble = jwt.decode(token, UNCHECKED)
        if self._scribble[\"iss\"] not in ISSUERS:
            raise Refused(\"issuer\")
        self._leeway = leeway
        self._load_keys()

    def _require_club(self):
        if self._scribble[\"aud\"] != CLUB:
            raise Refused(\"club\")

    def claims(self, key):
        self._require_club()
        return jwt.decode(self._token, key, algorithms=[\"RS256\"], leeway=self._leeway)
",
            Nothing,
        ),
    ]);
}

#[test]
fn a_key_address_that_the_token_names() {
    js(&[
        // Discovery asks the address the token names.
        (
            "async function claimsOf(token) {
               const claims = jwt.decode(token);
               const provider = await Issuer.discover(claims.iss);
               return jwt.verify(token, await provider.key());
             }",
            Unordered,
        ),
        (
            "async function claimsOf(token) {
               const claims = jwt.decode(token);
               const answer = await fetch(`https://${claims.host}/keys`);
               return jwt.verify(token, await answer.text());
             }",
            Unordered,
        ),
        (
            "const keySetOf = (token) => remoteKeys(new URL(`${jwt.decode(token).iss}/keys`));
             const claimsOf = (token) => jwt.verify(token, keySetOf(token));",
            Unordered,
        ),
        (
            "function claimsOf(token) {
               const { header } = jwt.decode(token, { complete: true });
               return jwt.verify(token, secret, { algorithms: [header.alg] });
             }",
            Unordered,
        ),
        // The test asks for something else than a known issuer, or stands on one way only.
        (
            "async function claimsOf(token) {
               const claims = jwt.decode(token);
               if (!claims.iss.includes(\"example.com\")) throw new Error(\"issuer\");
               return jwt.verify(token, await loadKey(`${claims.iss}/keys`));
             }",
            Unordered,
        ),
        (
            "async function claimsOf(token) {
               const claims = jwt.decode(token);
               if (claims.iss.slice(-11) !== \"example.com\") throw new Error(\"issuer\");
               return jwt.verify(token, await loadKey(`${claims.iss}/keys`));
             }",
            Unordered,
        ),
        (
            "async function claimsOf(token) {
               const claims = jwt.decode(token);
               if (settings.strict) {
                 if (!ISSUERS.includes(claims.iss)) throw new Error(\"issuer\");
               }
               return jwt.verify(token, await loadKey(`${claims.iss}/keys`));
             }",
            Unordered,
        ),
        (
            "async function claimsOf(req) {
               const claims = jwt.decode(req.token);
               if (claims.iss !== req.query.issuer) throw new Error(\"issuer\");
               return jwt.verify(req.token, await loadKey(`${claims.iss}/keys`));
             }",
            Unordered,
        ),
        (
            "async function claimsOf(token) {
               const claims = jwt.decode(token);
               ISSUERS.includes(claims.iss);
               return jwt.verify(token, await loadKey(`${claims.iss}/keys`));
             }",
            Unordered,
        ),
        (
            "async function claimsOf(req, res) {
               const claims = jwt.decode(req.token);
               if (!ISSUERS.includes(claims.iss)) res.sendStatus(401);
               return jwt.verify(req.token, await loadKey(`${claims.iss}/keys`));
             }",
            Unordered,
        ),
        // A known issuer, by a table, a function that fails and a helper.
        (
            "async function claimsOf(token) {
               const claims = jwt.decode(token);
               const provider = PROVIDERS[claims.iss];
               if (!provider) throw new Error(\"issuer\");
               return jwt.verify(token, await loadKey(`${claims.iss}/keys`));
             }",
            Nothing,
        ),
        (
            "async function claimsOf(token) {
               const claims = jwt.decode(token);
               assertTrusted(claims.iss);
               return jwt.verify(token, await loadKey(`${claims.iss}/keys`));
             }",
            Nothing,
        ),
        (
            "function claimsOf(token) {
               const { header } = jwt.decode(token, { complete: true });
               if (!ALGORITHMS.includes(header.alg)) throw new Error(\"algorithm\");
               return jwt.verify(token, publicKey, { algorithms: [header.alg] });
             }",
            Nothing,
        ),
        (
            "const keySetOf = (token) => {
               const { iss } = jwt.decode(token);
               if (!ISSUERS.includes(iss)) throw new Error(\"issuer\");
               return remoteKeys(new URL(`${iss}/keys`));
             };
             const claimsOf = (token) => jwt.verify(token, keySetOf(token));",
            Nothing,
        ),
    ]);
    py(&[
        (
            "def claims_of(token):
    issuer = jwt.decode(token, UNCHECKED)[\"iss\"]
    if \"example.com\" not in issuer:
        raise Refused(\"issuer\")
    key = load_key(f\"{issuer.rstrip('/')}/keys\")
    return jwt.decode(token, key, algorithms=[\"RS256\"])
",
            Listed,
        ),
        (
            "def claims_of(token):
    issuer = jwt.decode(token, UNCHECKED)[\"iss\"]
    if issuer not in ISSUERS:
        raise Refused(\"issuer\")
    key = load_key(f\"{issuer.rstrip('/')}/keys\")
    return jwt.decode(token, key, algorithms=[\"RS256\"])
",
            Nothing,
        ),
    ]);
}

#[test]
fn the_ways_to_write_an_address() {
    js(&[
        (
            "async function claimsOf(token) {
               const claims = jwt.decode(token);
               return jwt.verify(token, await loadKey(claims.iss + KEYS_PATH));
             }",
            Unordered,
        ),
        (
            "async function claimsOf(token) {
               const claims = jwt.decode(token);
               return jwt.verify(token, await loadKey(`${claims.iss}${settings.jwksPath}`));
             }",
            Unordered,
        ),
        (
            "async function claimsOf(token) {
               const claims = jwt.decode(token);
               const address = [claims.iss, \"keys\", \"current\"].join(\"/\");
               return jwt.verify(token, await loadKey(address));
             }",
            Unordered,
        ),
        (
            "async function claimsOf(token) {
               const { iss } = jwt.decode(token);
               return jwt.verify(token, await loadKey(iss.replace(/\\/$/, \"\").concat(\"/keys\")));
             }",
            Unordered,
        ),
        (
            "async function claimsOf(token) {
               const { iss } = jwt.decode(token);
               const answer = await axios.get(iss, { timeout: 5000 });
               return jwt.verify(token, answer.data.key);
             }",
            Unordered,
        ),
        // The address begins with something the token does not choose.
        (
            "async function claimsOf(token) {
               const { iss } = jwt.decode(token);
               return jwt.verify(token, await loadKey(`https://keys.example.org/${iss}/current`));
             }",
            Nothing,
        ),
        (
            "async function claimsOf(token) {
               const { header } = jwt.decode(token, { complete: true });
               const base = KEY_SERVER + header.kid;
               return jwt.verify(token, await loadKey(base + \"/current\"));
             }",
            Nothing,
        ),
        (
            "async function claimsOf(token) {
               const { iss } = jwt.decode(token);
               const answer = await axios.get(settings.keysUrl, { params: { issuer: iss } });
               return jwt.verify(token, answer.data.key);
             }",
            Nothing,
        ),
        // A name for a cache, not an address.
        (
            "async function claimsOf(token) {
               const { header, payload } = jwt.decode(token, { complete: true });
               const key = await keyCache.get(payload.iss + \":\" + header.kid);
               return jwt.verify(token, key);
             }",
            Nothing,
        ),
        // The verification says which issuer it expects.
        (
            "async function claimsOf(token) {
               const { iss } = jwt.decode(token);
               const key = await loadKey(`${iss}/keys`);
               return jwt.verify(token, key, { issuer: settings.issuer });
             }",
            Nothing,
        ),
        (
            "async function claimsOf(token) {
               const { iss } = jwt.decode(token);
               const key = await loadKey(`${iss}/keys`);
               return jwt.verify(token, key, { issuer: iss });
             }",
            Unordered,
        ),
        (
            "async function claimsOf(token) {
               const { aud } = jwt.decode(token);
               const key = await loadKey(`${aud}/keys`);
               return jwt.verify(token, key, { issuer: settings.issuer });
             }",
            Unordered,
        ),
    ]);
    py(&[
        (
            "def claims_of(token):
    issuer = jwt.decode(token, UNCHECKED)[\"iss\"]
    key = load_key(\"{}/keys\".format(issuer))
    return jwt.decode(token, key, algorithms=[\"RS256\"])
",
            Listed,
        ),
        (
            "def claims_of(token):
    issuer = jwt.decode(token, UNCHECKED)[\"iss\"]
    key = load_key(\"https://{host}/keys\".format(kind=\"rsa\", host=issuer))
    return jwt.decode(token, key, algorithms=[\"RS256\"])
",
            Listed,
        ),
        (
            "KEYS_ADDRESS = \"https://%s/keys\"

def claims_of(token):
    issuer = jwt.decode(token, UNCHECKED)[\"iss\"]
    key = load_key(KEYS_ADDRESS % issuer)
    return jwt.decode(token, key, algorithms=[\"RS256\"])
",
            Listed,
        ),
        (
            "def claims_of(token):
    issuer = jwt.decode(token, UNCHECKED)[\"iss\"]
    keys = requests.get(issuer + settings.KEYS_PATH, timeout=5).json()
    return jwt.decode(token, keys[\"current\"], algorithms=[\"RS256\"])
",
            Listed,
        ),
        (
            "def claims_of(token):
    issuer = jwt.decode(token, UNCHECKED)[\"iss\"]
    keys = requests.get(url=\"/\".join([issuer, \"keys\"]), timeout=5).json()
    return jwt.decode(token, keys[\"current\"], algorithms=[\"RS256\"])
",
            Listed,
        ),
        (
            "KEYS_ADDRESS = \"https://keys.example.org/{}/current\"

def claims_of(token):
    issuer = jwt.decode(token, UNCHECKED)[\"iss\"]
    key = load_key(KEYS_ADDRESS.format(issuer))
    return jwt.decode(token, key, algorithms=[\"RS256\"])
",
            Nothing,
        ),
        (
            "def claims_of(token):
    issuer = jwt.decode(token, UNCHECKED)[\"iss\"]
    key = load_key(\"{}/{}/keys\".format(settings.KEY_SERVER, issuer))
    return jwt.decode(token, key, algorithms=[\"RS256\"])
",
            Nothing,
        ),
        (
            "def claims_of(token):
    issuer = jwt.decode(token, UNCHECKED)[\"iss\"]
    keys = requests.get(f\"{issuer}/keys\", timeout=5).json()
    key = next(k for k in keys[\"keys\"] if k[\"use\"] == \"sig\")
    return jwt.decode(token, key, algorithms=[\"RS256\"], issuer=settings.ISSUER)
",
            Nothing,
        ),
    ]);
}

#[test]
fn a_function_of_the_file_that_fetches_the_key() {
    js(&[
        (
            "const keyFrom = async (issuer) => (await fetch(`${issuer}/keys`)).text();
             async function claimsOf(token) {
               const { iss } = jwt.decode(token);
               return jwt.verify(token, await keyFrom(iss));
             }",
            Unordered,
        ),
        (
            "async function claimsOf(token) {
               const { header, payload } = jwt.decode(token, { complete: true });
               const key = await loadKey({ id: header.kid, issuer: payload.iss });
               return jwt.verify(token, key);
             }
             async function loadKey({ id, issuer: address }) {
               const answer = await fetch(`${address}/keys/${id}`);
               return answer.text();
             }",
            Unordered,
        ),
        (
            "async function claimsOf(token) {
               const claims = jwt.decode(token);
               const key = await loadKey(claims);
               return jwt.verify(token, key);
             }
             async function loadKey(claims) {
               const answer = await fetch(`${claims.iss}/keys`);
               return answer.text();
             }",
            Unordered,
        ),
        (
            "class Verifier {
               async claims(token) {
                 const { iss } = jwt.decode(token);
                 return jwt.verify(token, await this.loadKey(iss));
               }
               async loadKey(issuer) {
                 return this.fetchText(issuer + \"/keys\");
               }
               async fetchText(address) {
                 return (await fetch(address)).text();
               }
             }",
            Unordered,
        ),
        // It knows its issuers, or gets the key from a place of its own.
        (
            "async function loadKey(issuer) {
               if (!ISSUERS.includes(issuer)) throw new Error(\"issuer\");
               return (await fetch(`${issuer}/keys`)).text();
             }
             async function claimsOf(token) {
               const { iss } = jwt.decode(token);
               return jwt.verify(token, await loadKey(iss));
             }",
            Nothing,
        ),
        (
            "async function loadKey(options) {
               const answer = await fetch(`https://keys.example.org/${options.id}`);
               return answer.text();
             }
             async function claimsOf(token) {
               const { header } = jwt.decode(token, { complete: true });
               return jwt.verify(token, await loadKey({ id: header.kid }));
             }",
            Nothing,
        ),
        // The issuer is known before the function is called.
        (
            "const keyFrom = async (issuer) => (await fetch(`${issuer}/keys`)).text();
             async function claimsOf(token) {
               const { iss } = jwt.decode(token);
               if (iss !== settings.issuer) throw new Error(\"issuer\");
               return jwt.verify(token, await keyFrom(iss));
             }",
            Nothing,
        ),
    ]);
    py(&[
        (
            "def load_key(key_id, *, issuer):
    return requests.get(f\"{issuer}/keys/{key_id}\", timeout=5).text

def claims_of(token, key_id):
    issuer = jwt.decode(token, UNCHECKED)[\"iss\"]
    key = load_key(key_id, issuer=issuer)
    return jwt.decode(token, key, algorithms=[\"RS256\"])
",
            Listed,
        ),
        (
            "class Verifier:
    def claims(self, token):
        issuer = jwt.decode(token, UNCHECKED)[\"iss\"]
        return jwt.decode(token, self._load_key(issuer), algorithms=[\"RS256\"])

    @cached
    def _load_key(self, issuer):
        return requests.get(f\"{issuer}/keys\", timeout=5).text
",
            Listed,
        ),
        (
            "def load_key(issuer):
    return KEYS[issuer]

def claims_of(token):
    issuer = jwt.decode(token, UNCHECKED)[\"iss\"]
    return jwt.decode(token, load_key(issuer), algorithms=[\"RS256\"])
",
            Nothing,
        ),
    ]);
}

#[test]
fn an_answer_that_only_looks_like_a_refusal() {
    js(&[
        (
            "function card(token, strict) {
               const claims = jwt.decode(token);
               if (!strict) return { name: claims.name, width: 420 };
               return jwt.verify(token, secret);
             }",
            Listed,
        ),
        (
            "function card(req, res) {
               const claims = jwt.decode(req.token);
               if (!req.strict) return res.json({ name: claims.name, retry: () => failWith(toast) });
               return res.json(jwt.verify(req.token, secret));
             }",
            Listed,
        ),
    ]);
    py(&[(
        "def card(token, key, strict):
    claims = jwt.decode(token, UNCHECKED)
    if not strict:
        return {\"name\": claims[\"name\"], \"width\": 420}
    return jwt.decode(token, key, algorithms=[\"RS256\"])
",
        Listed,
    )]);
}

#[test]
fn options_that_are_not_known_verify_nothing() {
    py(&[(
        "def member_of(token, key, options):
    claims = jwt.decode(token, UNCHECKED)
    jwt.decode(token, key, algorithms=[\"RS256\"], options=options)
    return claims[\"sub\"]
",
        Listed,
    )]);
}

#[test]
fn a_check_that_is_off_verifies_nothing() {
    let code = "import jwt

def member_of(token, key):
    claims = jwt.decode(token, verify=False)
    jwt.decode(token, key, verify=False)
    return claims[\"sub\"]
";
    let found = run_snippet("app/tokens.py", code).unwrap();
    let listed = found.iter().filter(|f| f.blocking_cause.is_none());
    assert_eq!(listed.count(), 2, "{found:?}");
}

#[test]
fn a_verification_that_takes_the_algorithm_from_the_token() {
    // The token says how it is to be checked, whichever way that is written.
    for given in [
        "algorithms=[jwt.get_unverified_header(token)[\"alg\"]]",
        "[jwt.get_unverified_header(token).get(\"alg\")]",
        "algorithms=[header[\"alg\"]]",
        "algorithms=[alg]",
        "algorithms=accepted",
        "algorithms=[header.get(\"alg\") or \"RS256\"]",
    ] {
        let code = format!(
            "def member_of(token, key):
    header = jwt.get_unverified_header(token)
    alg = header[\"alg\"]
    accepted = [alg]
    claims = jwt.decode(token, UNCHECKED)
    jwt.decode(token, key, {given})
    return claims[\"sub\"]
"
        );
        py(&[(&code, Listed)]);
    }
    // The application's own list, that of its key, or its table by algorithm.
    for given in [
        "algorithms=ALGORITHMS",
        "algorithms=[bell_key[\"alg\"]]",
        "algorithms=[ACCEPTED[header[\"alg\"]]]",
        "algorithms=[\"RS256\"], options={\"require\": [\"exp\"]}",
    ] {
        let code = format!(
            "def ringer_of(rope, key, bell_key):
    told = jwt.decode(rope, UNCHECKED)
    header = jwt.get_unverified_header(rope)
    jwt.decode(rope, key, {given})
    return told[\"sub\"]
"
        );
        py(&[(&code, Nothing)]);
    }

    let jose = |options: &str| {
        let code = format!(
            "import {{ decodeJwt, decodeProtectedHeader, jwtVerify }} from \"jose\";
             export async function memberOf(token, key) {{
               const {{ alg, kid }} = decodeProtectedHeader(token);
               const options = {{ algorithms: [alg] }};
               const claims = decodeJwt(token);
               await jwtVerify(token, key, {options});
               return claims.sub;
             }}"
        );
        answer("src/tokens.ts", &code)
    };
    assert_eq!(jose("{ algorithms: [alg] }"), Unordered);
    assert_eq!(jose("options"), Unordered);
    assert_eq!(jose("{ algorithms: [\"ES256\"] }"), Nothing);
    assert_eq!(jose("{ algorithms: accepted[kid] }"), Nothing);
}

#[test]
fn a_verification_whose_failure_is_only_reported() {
    js(&[
        (
            "function memberOf(token) {
               const claims = jwt.decode(token);
               try {
                 jwt.verify(token, secret);
               } catch (error) {
                 console.warn(error);
               }
               return claims.sub;
             }",
            Listed,
        ),
        (
            "function memberOf(token) {
               const claims = jwt.decode(token);
               try { jwt.verify(token, secret); } catch {}
               return claims.sub;
             }",
            Listed,
        ),
        (
            "class Gate {
               memberOf(token) {
                 const claims = jwt.decode(token);
                 try { jwt.verify(token, secret); } catch (error) { this.logger.error(error); }
                 return claims.sub;
               }
             }",
            Listed,
        ),
        // Functions of this name may throw.
        (
            "function memberOf(token) {
               const claims = jwt.decode(token);
               try { jwt.verify(token, secret); } catch { error(401, \"bad token\"); }
               return claims.sub;
             }",
            Unordered,
        ),
        (
            "class Gate {
               memberOf(token) {
                 const claims = jwt.decode(token);
                 try { jwt.verify(token, secret); } catch (reason) { this.error(reason); }
                 return claims.sub;
               }
             }",
            Unordered,
        ),
        // Behind the check in the same `try`, only a valid token is used.
        (
            "function memberOf(token) {
               const claims = jwt.decode(token);
               try {
                 jwt.verify(token, secret);
                 return claims.sub;
               } catch (error) {
                 console.warn(error);
               }
             }",
            Nothing,
        ),
        // Something tells the code behind the `try` how the check came out.
        (
            "function memberOf(token) {
               const claims = jwt.decode(token);
               let valid = false;
               try {
                 jwt.verify(token, secret);
                 valid = true;
               } catch (error) {
                 console.warn(error);
               }
               return valid ? claims.sub : null;
             }",
            Unordered,
        ),
        (
            "function memberOf(token) {
               const claims = jwt.decode(token);
               let member = null;
               try {
                 member = jwt.verify(token, secret);
               } catch (error) {
                 console.warn(error);
               }
               return member && claims.sub;
             }",
            Unordered,
        ),
        (
            "function memberOf(token, failures) {
               const claims = jwt.decode(token);
               try { jwt.verify(token, secret); } catch (error) { failures.add(token); }
               return failures.has(token) ? null : claims.sub;
             }",
            Unordered,
        ),
    ]);
}

#[test]
fn a_verification_that_may_report_to_a_callback() {
    let gate = |before: &str, rest: &str| {
        format!(
            "{before}
             app.use((req, res, next) => {{
               jwt.verify(req.token, KEY, {rest});
               const claims = jwt.decode(req.token);
               req.member = claims.sub;
               next();
             }});"
        )
    };
    // What the function does with the error is not to be seen here.
    for (before, rest) in [
        (
            "const { onVerified } = require(\"./outcome\");",
            "onVerified",
        ),
        ("const outcome = require(\"./outcome\");", "outcome.report"),
        (
            "const outcome = require(\"./outcome\");",
            "{ algorithms: [\"RS256\"] }, outcome",
        ),
        ("", "gate.onVerified"),
        ("", "options.onVerified"),
        ("", "once(report)"),
        ("const report = once(warn);", "report"),
    ] {
        js(&[(&gate(before, rest), Unordered)]);
    }
    js(&[(
        "function memberOf(token, handler) {
           jwt.verify(token, KEY, handler);
           return jwt.decode(token).sub;
         }",
        Unordered,
    )]);
    ts(&[(
        "import { onVerified } from \"./outcome\";
         export function memberOf(token: string) {
           jwt.verify(token, KEY, onVerified);
           return (jwt.decode(token) as Claims).sub;
         }",
        Unordered,
    )]);
    // The options of the check, which throws then.
    for (before, rest) in [
        ("", "{ algorithms: [\"RS256\"] }"),
        ("", "{ algorithms: [\"RS256\"] }, undefined"),
        ("", "null"),
        (
            "const { VERIFY_OPTIONS } = require(\"./keys\");",
            "VERIFY_OPTIONS",
        ),
        ("const config = require(\"./config\");", "config.jwt"),
        ("const accepted = { algorithms: [\"RS256\"] };", "accepted"),
        (
            "const accepted = Object.freeze({ algorithms: [\"RS256\"] });",
            "accepted",
        ),
        ("", "optionsFor(req)"),
    ] {
        js(&[(&gate(before, rest), Nothing)]);
    }
    js(&[
        (
            "function memberOf(token, options) {
               jwt.verify(token, KEY, options);
               return jwt.decode(token).sub;
             }",
            Nothing,
        ),
        // The function in this file only writes a message.
        (
            "const onVerified = (error) => { if (error) console.warn(error); };
             function memberOf(token) {
               jwt.verify(token, KEY, onVerified);
               return jwt.decode(token).sub;
             }",
            Listed,
        ),
        // Used before the check, whatever that does.
        (
            "const { onVerified } = require(\"./outcome\");
             async function open(token) {
               const claims = jwt.decode(token);
               await accounts.create({ email: claims.email });
               jwt.verify(token, KEY, onVerified);
             }",
            Listed,
        ),
        // Only the header is read here, and the callback gets the outcome.
        (
            "const { onVerified } = require(\"./outcome\");
             function check(token) {
               const { header } = jwt.decode(token, { complete: true });
               jwt.verify(token, keys[header.kid], onVerified);
             }",
            Nothing,
        ),
    ]);
    // These libraries take no callback.
    let jose = "import { decodeJwt, jwtVerify } from \"jose\";
         import { rules } from \"./keys\";
         export async function memberOf(token) {
           await jwtVerify(token, KEY, rules);
           return decodeJwt(token).sub;
         }";
    assert_eq!(answer("src/tokens.ts", jose), Nothing);
    py(&[(
        "from keys import ACCEPTED

def member_of(token, key):
    jwt.decode(token, key, ACCEPTED)
    return jwt.decode(token, UNCHECKED)[\"sub\"]
",
        Nothing,
    )]);
}

#[test]
fn a_verification_without_a_key_verifies_nothing() {
    let member = |check: &str| {
        format!(
            "function memberOf(token, ...rest) {{
               const claims = jwt.decode(token);
               {check};
               return claims.sub;
             }}"
        )
    };
    let js_checks = [
        ("jwt.verify(token)", Listed),
        ("jwt.verify(token, null)", Listed),
        (
            "jwt.verify(token, undefined, { algorithms: [\"HS256\"] })",
            Listed,
        ),
        ("jwt.verify(token, \"\")", Listed),
        ("jwt.verify(token, process.env.TOKEN_KEY)", Nothing),
        // The key is among them.
        ("jwt.verify(token, ...rest)", Nothing),
    ];
    for (check, want) in js_checks {
        js(&[(&member(check), want)]);
    }
    let member = |check: &str| {
        format!(
            "def member_of(token, key):
    claims = jwt.decode(token, UNCHECKED)
    {check}
    return claims[\"sub\"]
"
        )
    };
    let py_checks = [
        ("jwt.decode(token, algorithms=[\"HS256\"])", Listed),
        ("jwt.decode(token, \"\", algorithms=[\"HS256\"])", Listed),
        (
            "jwt.decode(token, key=\"\", algorithms=[\"HS256\"])",
            Listed,
        ),
        (
            "jwt.decode(token, key=key, algorithms=[\"HS256\"])",
            Nothing,
        ),
        ("jwt.decode(token, key, algorithms=[\"HS256\"])", Nothing),
    ];
    for (check, want) in py_checks {
        py(&[(&member(check), want)]);
    }
}

#[test]
fn a_verification_that_may_not_run() {
    let member = |check: &str| {
        format!(
            "def member_of(token, keys):
    claims = jwt.decode(token, UNCHECKED)
    {check}
    return claims[\"sub\"]
"
        )
    };
    for check in [
        "for key in keys:\n        jwt.decode(token, key, algorithms=[\"RS256\"])",
        "found = [jwt.decode(token, key, algorithms=[\"RS256\"]) for key in keys]",
        "found = {key: jwt.decode(token, key, algorithms=[\"RS256\"]) for key in keys}",
        "found = (jwt.decode(token, key, algorithms=[\"RS256\"]) for key in keys)",
        "with suppress(jwt.InvalidTokenError):\n        jwt.decode(token, keys[0], algorithms=[\"RS256\"])",
    ] {
        py(&[(&member(check), Listed)]);
    }
}

#[test]
fn verification_of_another_token() {
    js(&[
        (
            "function memberOf(idToken, accessToken) {
               const claims = jwt.decode(idToken);
               jwt.verify(accessToken, secret);
               return claims.sub;
             }",
            Listed,
        ),
        // Another value under the same name.
        (
            "function memberOf(req) {
               let token = req.body.identity;
               const claims = jwt.decode(token);
               token = req.cookies.session;
               jwt.verify(token, secret);
               return claims.sub;
             }",
            Listed,
        ),
        // The new value may be the same token, or be given only sometimes.
        (
            "function memberOf(req) {
               let token = req.body.identity;
               const claims = jwt.decode(token);
               token = req.body.identity.trim();
               jwt.verify(token, secret);
               return claims.sub;
             }",
            Unordered,
        ),
        (
            "function memberOf(req) {
               const sent = req.body.identity;
               let token = sent;
               const claims = jwt.decode(token);
               token = req.body.identity;
               jwt.verify(token, secret);
               return claims.sub;
             }",
            Unordered,
        ),
        (
            "function memberOf(req) {
               let token = req.body.identity;
               const claims = jwt.decode(token);
               const { jti: other } = claims;
               token = other;
               jwt.verify(token, secret);
               return claims.sub;
             }",
            Unordered,
        ),
        (
            "function memberOf(req) {
               let token = req.body.identity;
               const claims = jwt.decode(token);
               if (claims.stale) {
                 token = req.cookies.session;
               }
               jwt.verify(token, secret);
               return claims.sub;
             }",
            Unordered,
        ),
        // The variable of a loop, a pattern, and a part added to it.
        (
            "function memberOf(token, others) {
               const claims = jwt.decode(token);
               for (token of others) seen.add(token);
               jwt.verify(token, secret);
               return claims.sub;
             }",
            Unordered,
        ),
        (
            "function memberOf(token, req) {
               const claims = jwt.decode(token);
               ({ token } = req.cookies);
               jwt.verify(token, secret);
               return claims.sub;
             }",
            Unordered,
        ),
        (
            "function memberOf(token, rest) {
               const claims = jwt.decode(token);
               token += rest;
               jwt.verify(token, secret);
               return claims.sub;
             }",
            Unordered,
        ),
        // A parameter of the same name in the function that verifies.
        (
            "function memberOf(token) {
               const claims = jwt.decode(token);
               others.forEach((token) => jwt.verify(token, secret));
               return claims.sub;
             }",
            Unordered,
        ),
        // The same token under another name.
        (
            "function memberOf(token) {
               const raw = token.trim();
               const claims = jwt.decode(raw);
               jwt.verify(token, secret);
               return claims.sub;
             }",
            Unordered,
        ),
    ]);
    py(&[
        (
            "def member_of(id_token, access_token, key):
    claims = jwt.decode(id_token, UNCHECKED)
    jwt.decode(access_token, key, algorithms=[\"RS256\"])
    return claims[\"sub\"]
",
            Listed,
        ),
        (
            "def member_of(request, key):
    token = request.form[\"identity\"]
    claims = jwt.decode(token, UNCHECKED)
    token = request.cookies[\"session\"]
    jwt.decode(token, key, algorithms=[\"RS256\"])
    return claims[\"sub\"]
",
            Listed,
        ),
        (
            "def member_of(token, others, key):
    claims = jwt.decode(token, UNCHECKED)
    for token in others:
        seen.add(token)
    jwt.decode(token, key, algorithms=[\"RS256\"])
    return claims[\"sub\"]
",
            Listed,
        ),
    ]);
}

#[test]
fn code_outside_any_function() {
    js(&[
        (
            "const token = process.argv[2];
             const claims = jwt.decode(token);
             jwt.verify(token, secret);
             console.log(claims.sub);
             members.add(claims.sub);",
            Nothing,
        ),
        (
            "const claims = jwt.decode(token);
             members.add(claims.sub);
             jwt.verify(token, secret);",
            Listed,
        ),
        // A function made after the check runs after it; one made before it may not.
        (
            "const claims = jwt.decode(token);
             jwt.verify(token, secret);
             const nameOf = () => claims.name;",
            Nothing,
        ),
        (
            "const claims = jwt.decode(token);
             const nameOf = () => claims.name;
             jwt.verify(token, secret);",
            Unordered,
        ),
        // A parameter of the same name.
        (
            "const claims = jwt.decode(token);
             const nameOf = (claims) => claims.name;
             jwt.verify(token, secret);",
            Nothing,
        ),
        // A function that fills a variable of the module gives the claims to anybody.
        (
            "let claims = null;
             function open(token) {
               claims = jwt.decode(token);
               jwt.verify(token, secret);
             }",
            Listed,
        ),
        (
            "let claims = null;
             function open(token) {
               claims = jwt.decode(token);
             }
             function check(token) { return jwt.verify(token, secret); }",
            Unordered,
        ),
    ]);
    ts(&[
        (
            "export const claims = jwt.decode(token);
             jwt.verify(token, secret);",
            Nothing,
        ),
        (
            "export const claims = jwt.decode(token);
             if (strict) jwt.verify(token, secret);",
            Unordered,
        ),
        (
            "const claims = jwt.decode(token);
             if (strict) jwt.verify(token, secret);
             export { claims };",
            Unordered,
        ),
    ]);
    py(&[
        (
            "claims = jwt.decode(token, UNCHECKED)
jwt.decode(token, key, algorithms=[\"RS256\"])
print(claims[\"sub\"])
",
            Nothing,
        ),
        (
            "claims = jwt.decode(token, UNCHECKED)
members.add(claims[\"sub\"])
jwt.decode(token, key, algorithms=[\"RS256\"])
",
            Listed,
        ),
        (
            "if __name__ == \"__main__\":
    claims = jwt.decode(token, UNCHECKED)
    jwt.decode(token, key, algorithms=[\"RS256\"])
    print(claims[\"sub\"])
",
            Nothing,
        ),
        // Other files can read the claims, and nothing has checked them.
        (
            "claims = jwt.decode(token, UNCHECKED)
if STRICT:
    jwt.decode(token, key, algorithms=[\"RS256\"])
",
            Listed,
        ),
    ]);
}

#[test]
fn a_verification_somewhere_else() {
    js(&[
        // Another function of the file verifies tokens: the finding is Plausible and says so.
        (
            "const nameOf = (token) => jwt.decode(token).name;
             const check = (token) => jwt.verify(token, secret);",
            Unordered,
        ),
        // The check may not run, and then the claims are used all the same.
        (
            "function check(token, options) {
               const { header, payload } = jwt.decode(token, { complete: true });
               if (options.strict) jwt.verify(token, keyFor(header.kid));
               return payload.sub;
             }",
            Unordered,
        ),
        // Here nothing rests on the unverified token but the key it is checked with.
        (
            "function check(token, options) {
               const { header } = jwt.decode(token, { complete: true });
               if (options.strict) jwt.verify(token, keyFor(header.kid));
             }",
            Nothing,
        ),
        // No verification in the file.
        (
            "const nameOf = (token) => jwt.decode(token).name;",
            FromCaller,
        ),
        (
            "const keyId = (token) => jwt.decode(token, { complete: true }).header.kid;",
            FromCaller,
        ),
    ]);
}

#[test]
fn promises_count_once_they_are_awaited() {
    let run = |code: &str| {
        answer(
            "src/tokens.ts",
            &format!("import {{ decodeJwt, jwtVerify }} from \"jose\";\n{code}"),
        )
    };
    for (code, want) in [
        (
            "export async function memberOf(token: string) {
               const claims = decodeJwt(token);
               await jwtVerify(token, keyFor(claims.iss));
               return claims.sub;
             }",
            Nothing,
        ),
        (
            "export async function memberOf(token: string) {
               const claims = decodeJwt(token);
               jwtVerify(token, keyFor(claims.iss));
               return claims.sub;
             }",
            Listed,
        ),
        (
            "export function memberOf(token: string) {
               const claims = decodeJwt(token);
               return jwtVerify(token, keyFor(claims.iss)).then(() => claims.sub);
             }",
            Nothing,
        ),
        (
            "export async function memberOf(token: string) {
               const claims = decodeJwt(token);
               await Promise.all([jwtVerify(token, keyFor(claims.iss)), touch()]);
               return claims.sub;
             }",
            Unordered,
        ),
    ] {
        assert_eq!(run(code), want, "{code}");
    }
}

#[test]
fn a_class_that_verifies_its_token() {
    py(&[
        (
            "class FerryPass:
    def __init__(self, token):
        self._token = token
        self._scribble = jwt.decode(token, UNCHECKED)

    @property
    def line(self):
        return self._scribble[\"iss\"]

    def claims(self, key):
        return jwt.decode(self._token, key, algorithms=[\"RS256\"])
",
            Nothing,
        ),
        // The subject is read without the check, which stands in another method.
        (
            "class FerryPass:
    def __init__(self, token):
        self._token = token
        self._scribble = jwt.decode(token, UNCHECKED)

    @property
    def subject(self):
        return self._scribble[\"sub\"]

    def claims(self, key):
        return jwt.decode(self._token, key, algorithms=[\"RS256\"])
",
            Unordered,
        ),
        // Other files can read a public attribute.
        (
            "class FerryPass:
    def __init__(self, token):
        self._token = token
        self.scribble = jwt.decode(token, UNCHECKED)

    def claims(self, key):
        return jwt.decode(self._token, key, algorithms=[\"RS256\"])
",
            Unordered,
        ),
        // The attribute may hold another token by then.
        (
            "class FerryPass:
    def __init__(self, token):
        self._token = token
        self._scribble = jwt.decode(token, UNCHECKED)
        self._line = self._scribble[\"iss\"]

    def replace(self, token):
        self._token = token

    def claims(self, key):
        return jwt.decode(self._token, key, algorithms=[\"RS256\"])
",
            KeyOnly,
        ),
        // Read by its name in a string.
        (
            "class FerryPass:
    def __init__(self, token):
        self._token = token
        self._scribble = jwt.decode(token, UNCHECKED)

    def field(self, name):
        return getattr(self, \"_scribble\")[name]

    def claims(self, key):
        return jwt.decode(self._token, key, algorithms=[\"RS256\"])
",
            Unordered,
        ),
    ]);
    ts(&[
        (
            "export class FerryPass {
               constructor(private readonly token: string) {}
               keyId() { return jwt.decode(this.token, { complete: true })!.header.kid; }
               claims(keys: Keys) { return jwt.verify(this.token, keys[this.keyId()]); }
             }",
            Nothing,
        ),
        (
            "export class FerryPass {
               private parts: jwt.Jwt | null;
               constructor(private readonly token: string) {
                 this.parts = jwt.decode(this.token, { complete: true });
               }
               claims(keys: Keys) { return jwt.verify(this.token, keys[this.parts!.header.kid!]); }
             }",
            Nothing,
        ),
        (
            "export class FerryPass {
               parts: jwt.Jwt | null;
               constructor(private readonly token: string) {
                 this.parts = jwt.decode(this.token, { complete: true });
               }
               claims(keys: Keys) { return jwt.verify(this.token, keys[this.parts!.header.kid!]); }
             }",
            Unordered,
        ),
    ]);
}

#[test]
fn a_token_from_the_identity_provider() {
    js(&[
        (
            "async function signIn(code) {
               const response = await fetch(settings.tokenUrl, { method: \"POST\", body: form(code) });
               const answer = await response.json();
               return jwt.decode(answer.id_token);
             }",
            FromEndpoint,
        ),
        (
            "async function signIn(code) {
               const { data } = await axios.post(`${issuer}/oauth/token`, { code });
               const { email } = jwt.decode(data.id_token);
               return accounts.findOne({ email });
             }",
            FromEndpoint,
        ),
        (
            "async function signIn(code) {
               const { tokens } = await oauthClient.getToken(code);
               return jwt.decode(tokens.id_token);
             }",
            FromEndpoint,
        ),
        (
            "async function profile(accessToken) {
               const answer = await fetch(endpoints.userInfoUrl, { headers: bearer(accessToken) });
               return jwt.decode(await answer.text());
             }",
            FromEndpoint,
        ),
        (
            "async function readUserinfo(response) {
               const body = await response.text();
               return jwt.decode(body.trim());
             }",
            FromEndpoint,
        ),
        // A connection that is not protected, an endpoint nobody names, and data of a request.
        (
            "async function signIn(code) {
               const answer = await (await fetch(\"http://login.example.org/oauth/token\", form(code))).json();
               return jwt.decode(answer.id_token);
             }",
            Listed,
        ),
        (
            "const TOKEN_URL = \"http://login.example.org/token\";
             async function signIn(code) {
               const answer = await (await fetch(TOKEN_URL, form(code))).json();
               return jwt.decode(answer.id_token);
             }",
            Listed,
        ),
        (
            "async function signIn(code) {
               const { data } = await axios.post(tokenUrl, form(code), { httpsAgent: new https.Agent({ rejectUnauthorized: false }) });
               return jwt.decode(data.id_token);
             }",
            Listed,
        ),
        (
            "async function signIn(id) {
               const answer = await (await fetch(`${partner}/members/${id}`)).json();
               return jwt.decode(answer.token);
             }",
            Listed,
        ),
        ("const signIn = (req) => jwt.decode(req.body.id_token);", Listed),
        (
            "async function signIn(request) {
               const { id_token } = await request.json();
               return jwt.decode(id_token);
             }",
            Listed,
        ),
        ("const signIn = (req) => jwt.decode(req.get(\"X-Id-Token\"));", Listed),
        (
            "function signIn(req) {
               const tokens = authClient.getToken(req);
               return jwt.decode(tokens.id_token);
             }",
            Listed,
        ),
        // Whoever sends the request chooses the endpoint.
        (
            "async function signIn(req) {
               const answer = await (await fetch(req.query.token_url, form(req.query.code))).json();
               return jwt.decode(answer.id_token);
             }",
            Listed,
        ),
        (
            "async function signIn(req) {
               const { issuer } = req.body;
               const { data } = await axios.post(`${issuer}/oauth/token`, form(req.body.code));
               return jwt.decode(data.id_token);
             }",
            Listed,
        ),
        (
            "async function signIn(req) {
               const answer = await fetch(\"https://\" + req.query.host + \"/oauth/token\", form(req.query.code));
               return jwt.decode((await answer.json()).id_token);
             }",
            Listed,
        ),
        (
            "async function signIn(req) {
               const answer = await fetch(new URL(\"/oauth/token\", req.query.issuer), form(req.query.code));
               return jwt.decode((await answer.json()).id_token);
             }",
            Listed,
        ),
        // The request only brings the code.
        (
            "async function signIn(req) {
               const answer = await fetch(new URL(\"/oauth/token\", settings.issuer), form(req.query.code));
               return jwt.decode((await answer.json()).id_token);
             }",
            FromEndpoint,
        ),
        (
            "async function signIn(req) {
               const answer = await fetch(\"https://\" + settings.host + \"/oauth/token\", form(req.query.code));
               return jwt.decode((await answer.json()).id_token);
             }",
            FromEndpoint,
        ),
        (
            "async function signIn(req) {
               const { data } = await axios.post(`${issuer}/oauth/token?code=${req.query.code}`, req.body);
               return jwt.decode(data.id_token);
             }",
            FromEndpoint,
        ),
        (
            "async function signIn(req) {
               let tokenUrl = settings.tokenUrl;
               tokenUrl = tokenUrl.trim() || defaultTokenUrl;
               const { data } = await axios.post(tokenUrl, form(req.query.code));
               return jwt.decode(data.id_token);
             }",
            FromEndpoint,
        ),
        // A parameter's name proves nothing.
        ("const claimsOf = (idToken) => jwt.decode(idToken);", FromCaller),
        ("const claimsOf = (tokens) => jwt.decode(tokens.idToken);", Listed),
        // The function verifies the token itself, too late.
        (
            "async function signIn(code) {
               const { id_token } = await exchangeCodeForToken(code);
               const claims = jwt.decode(id_token);
               await accounts.create(claims);
               jwt.verify(id_token, key);
             }",
            Listed,
        ),
    ]);
    py(&[
        (
            "def sign_in(code):
    answer = requests.post(settings.OAUTH_TOKEN_URL, data={\"code\": code}).json()
    return jwt.decode(answer[\"id_token\"], UNCHECKED)
",
            FromEndpoint,
        ),
        (
            "def sign_in(request):
    token = oauth.directory.authorize_access_token(request)
    return jwt.decode(token[\"id_token\"], UNCHECKED)
",
            FromEndpoint,
        ),
        (
            "def sign_in(code):
    response = http.request(\"POST\", TOKEN_ENDPOINT, data={\"code\": code})
    return jwt.decode(response.json().get(\"id_token\"), UNCHECKED)
",
            FromEndpoint,
        ),
        (
            "def sign_in(code):
    answer = requests.post(TOKEN_URL, data={\"code\": code}, verify=False).json()
    return jwt.decode(answer[\"id_token\"], UNCHECKED)
",
            Listed,
        ),
        (
            "def sign_in(request):
    token_url = request.args.get(\"token_url\")
    answer = requests.post(token_url, data={\"code\": request.args[\"code\"]}).json()
    return jwt.decode(answer[\"id_token\"], UNCHECKED)
",
            Listed,
        ),
        (
            "def sign_in(request):
    answer = requests.post(f\"https://{request.json['host']}/oauth2/token\", data=form(request)).json()
    return jwt.decode(answer[\"id_token\"], UNCHECKED)
",
            Listed,
        ),
        (
            "def sign_in(request):
    answer = requests.post(f\"https://login.example.org/oauth2/token\", data=request.form).json()
    return jwt.decode(answer[\"id_token\"], UNCHECKED)
",
            FromEndpoint,
        ),
        (
            "def sign_in(request):
    return jwt.decode(request.POST[\"id_token\"], UNCHECKED)
",
            Listed,
        ),
        (
            "def sign_in(request):
    return jwt.decode(request.headers.get(\"X-Id-Token\"), UNCHECKED)
",
            Listed,
        ),
    ]);
}

#[test]
fn a_function_that_only_reads_the_token_of_a_request() {
    let gate = |before: &str, token: &str| {
        format!(
            "{before}
             app.use(async (req, res, next) => {{
               const token = await {token};
               req.member = jwt.decode(token).sub;
               next();
             }});"
        )
    };
    for (before, token) in [
        // The function in sight says what it does, whatever its name.
        (
            "function fetchToken(req) { return req.headers.authorization.split(\" \")[1]; }",
            "fetchToken(req)",
        ),
        (
            "const refreshAccessToken = (request) => request.cookies.token;",
            "refreshAccessToken(req)",
        ),
        (
            "async function fetchToken(id) { const row = await vault.get(id); return row.token; }",
            "fetchToken(req.params.id)",
        ),
        (
            "async function fetchToken(id) { const row = await vault.get(id); return row.token; }",
            "fetchToken(17)",
        ),
        (
            "async function fetchToken(req) { await audit.post(LOG_URL, req.ip); return req.query.token; }",
            "fetchToken(req)",
        ),
        // One in another file is given the request, or a part of it that is no code.
        (
            "const { fetchToken } = require(\"./credentials\");",
            "fetchToken(req)",
        ),
        (
            "const { fetchToken } = require(\"./credentials\");",
            "fetchToken(req.headers.authorization)",
        ),
        (
            "const { exchangeToken } = require(\"./credentials\");",
            "exchangeToken({ header: req.get(\"Authorization\") })",
        ),
        (
            "const { exchangeToken } = require(\"./credentials\");",
            "exchangeToken(bearerOf(req))",
        ),
        ("", "client.getToken(req.headers.authorization)"),
        ("", "client.getToken({ value: req.cookies.token })"),
        ("", "oauthClient.getToken(req.body)"),
        (
            "const credentials = require(\"./credentials\");",
            "credentials.fetchToken(req)",
        ),
        (
            "const { fetchToken } = require(\"./credentials\");",
            "fetchToken()",
        ),
    ] {
        js(&[(&gate(before, token), Listed)]);
    }
    js(&[
        (
            "function signIn(req) {
               const header = req.headers.authorization;
               const token = refreshAccessToken(header);
               return jwt.decode(token).sub;
             }",
            Listed,
        ),
        (
            "class Gate {
               fetchToken(req) { return req.get(\"Authorization\").slice(7); }
               enter(req) {
                 const token = this.fetchToken(req);
                 return jwt.decode(token).sub;
               }
             }",
            Listed,
        ),
    ]);
    // Code that a request brings is what an exchange is given.
    let sign_in = |before: &str, tokens: &str| {
        format!(
            "{before}
             app.get(\"/back\", async (req, res) => {{
               {tokens};
               res.json(jwt.decode(tokens.id_token).email);
             }});"
        )
    };
    let trade = "const { exchangeCodeForTokens, refreshAccessToken } = require(\"./directory\");";
    for (before, tokens) in [
        (
            trade,
            "const { code } = req.query; const tokens = await exchangeCodeForTokens(code)",
        ),
        (trade, "const tokens = await exchangeCodeForTokens(req.query.code, KEY)"),
        (
            trade,
            "const tokens = await exchangeCodeForTokens({ code: req.query.code, state: req.query.state })",
        ),
        (
            trade,
            "const code = new URL(req.url, HOST).searchParams.get(\"code\"); const tokens = await exchangeCodeForTokens(code)",
        ),
        (trade, "const tokens = await refreshAccessToken(req.cookies.refresh_token)"),
        ("", "const tokens = await oauthClient.getToken({ code: req.query.code, redirect_uri: BACK })"),
        (
            "",
            "const tokens = await client.callback(BACK, client.callbackParams(req), { state: req.session.state })",
        ),
        (
            "const directory = require(\"openid-client\");",
            "const tokens = await directory.authorizationCodeGrant(config, new URL(req.url, HOST))",
        ),
        // Functions in sight that send a request for it.
        (
            "async function exchangeCodeForTokens(req) {
               const { data } = await axios.post(TOKEN_URL, form(req.query.code));
               return data;
             }",
            "const tokens = await exchangeCodeForTokens(req)",
        ),
        (
            "async function fetchToken(code) {
               const answer = await fetch(settings.directory, { method: \"POST\", body: form(code) });
               if (!answer.ok) throw new Error(\"no tokens\");
               const body = await answer.json();
               return { id_token: body.id_token, state: answer.status };
             }",
            "const tokens = await fetchToken(req.query.code)",
        ),
        (
            "const fetchToken = (code) => new Promise((resolve, reject) => {
               const sent = https.request(address, (answer) => collect(answer, resolve));
               sent.on(\"error\", reject);
               sent.end(form(code));
             });",
            "const tokens = await fetchToken(req.query.code)",
        ),
    ] {
        js(&[(&sign_in(before, tokens), FromEndpoint)]);
    }
    py(&[
        (
            "from flask import request

def fetch_token():
    return request.headers[\"Authorization\"].split()[1]

def member():
    token = fetch_token()
    return jwt.decode(token, UNCHECKED)[\"sub\"]
",
            Listed,
        ),
        (
            "from credentials import fetch_token

def member(request):
    token = fetch_token(request)
    return jwt.decode(token, UNCHECKED)[\"sub\"]
",
            Listed,
        ),
        (
            "def member(request):
    token = client.fetch_token(request.headers[\"Authorization\"])
    return jwt.decode(token, UNCHECKED)[\"sub\"]
",
            Listed,
        ),
        (
            "def member(authorization: str = Header()):
    token = fetch_token(authorization)
    return jwt.decode(token, UNCHECKED)[\"sub\"]
",
            Listed,
        ),
        (
            "def sign_in(request):
    tokens = flow.fetch_token(authorization_response=request.url)
    return jwt.decode(tokens[\"id_token\"], UNCHECKED)[\"email\"]
",
            FromEndpoint,
        ),
        (
            "def sign_in(request):
    tokens = client.fetch_token(TOKEN_URL, code=request.args[\"code\"])
    return jwt.decode(tokens[\"id_token\"], UNCHECKED)[\"email\"]
",
            FromEndpoint,
        ),
        (
            "def sign_in(request, session):
    tokens = directory.acquire_token_by_auth_code_flow(session[\"flow\"], request.args)
    return jwt.decode(tokens[\"id_token\"], UNCHECKED)[\"email\"]
",
            FromEndpoint,
        ),
        (
            "class Directory:
    def fetch_token(self, code):
        answer = self.session.post(self.token_url, data={\"code\": code})
        return answer.json()

    def sign_in(self, request):
        tokens = self.fetch_token(request.GET[\"code\"])
        return jwt.decode(tokens[\"id_token\"], UNCHECKED)[\"email\"]
",
            FromEndpoint,
        ),
    ]);
}

#[test]
fn a_function_in_sight_that_gets_tokens() {
    let sign_in = |before: &str, tokens: &str| {
        format!(
            "{before}
             app.get(\"/back\", async (req, res) => {{
               const tokens = await {tokens};
               res.json(jwt.decode(tokens.id_token).email);
             }});"
        )
    };
    // What the function returns is the answer to a request it sends.
    for (before, tokens) in [
        (
            "const exchangeCode = (code) => fetch(directory, form(code)).then((answer) => answer.json());",
            "exchangeCode(req.query.code)",
        ),
        (
            "function exchangeCode(code) {
               return new Promise((resolve, reject) => {
                 request.post({ url: directory, form: form(code) }, (error, answer, body) => {
                   if (error) return reject(error);
                   resolve(JSON.parse(body));
                 });
               });
             }",
            "exchangeCode(req.query.code)",
        ),
        // Kept until it runs out.
        (
            "let kept = null;
             async function fetchToken(code) {
               if (kept && kept.until > Date.now()) return kept;
               const answer = await axios.post(directory, form(code));
               kept = { id_token: answer.data.id_token, until: Date.now() + 60000 };
               return kept;
             }",
            "fetchToken(req.query.code)",
        ),
        (
            "async function fetchToken(code) {
               const kept = await cache.get(\"tokens\");
               if (kept) return kept;
               const { data } = await axios.post(directory, form(code));
               return data;
             }",
            "fetchToken(req.query.code)",
        ),
        // Tried again, and given up.
        (
            "async function exchangeCode(code, tries = 0) {
               try {
                 return (await axios.post(directory, form(code))).data;
               } catch (error) {
                 if (tries > 2) return null;
                 return exchangeCode(code, tries + 1);
               }
             }",
            "exchangeCode(req.query.code)",
        ),
        // The library's method of the same name does the work.
        (
            "class Directory {
               async exchangeCode(code) { return this.library.exchangeCode({ code }); }
             }",
            "directory.exchangeCode(req.query.code)",
        ),
    ] {
        js(&[(&sign_in(before, tokens), FromEndpoint)]);
    }
    for (before, tokens) in [
        // Over a connection that is not protected, or to an address that a request names.
        (
            "const exchangeCode = async (code) => (await fetch(\"http://login.example.org/trade\", form(code))).json();",
            "exchangeCode(req.query.code)",
        ),
        (
            "const exchangeCode = async (code) => (await axios.post(directory, form(code), { httpsAgent: new https.Agent({ rejectUnauthorized: false }) })).data;",
            "exchangeCode(req.query.code)",
        ),
        (
            "const exchangeCode = async (issuer, code) => (await axios.post(`${issuer}/oauth/token`, form(code))).data;",
            "exchangeCode(req.body.issuer, req.body.code)",
        ),
        (
            "const exchangeCode = async (req) => (await axios.post(req.body.directory, form(req.body.code))).data;",
            "exchangeCode(req)",
        ),
        // What it is given, on one of the ways.
        (
            "async function fetchToken(given) {
               if (given.id_token) return given;
               return (await axios.post(TOKEN_URL, form(given.code))).data;
             }",
            "fetchToken(values)",
        ),
        (
            "async function refreshAccessToken(given) {
               try {
                 const { data } = await axios.post(TOKEN_URL, form(given.refreshToken));
                 return { ...given, id_token: data.id_token };
               } catch (error) {
                 return { ...given, error };
               }
             }",
            "refreshAccessToken(values)",
        ),
        (
            "const exchangeCode = (req) => fetch(directory).then(() => ({ id_token: req.headers.authorization }));",
            "exchangeCode(req)",
        ),
        // The request it sends has nothing to do with it.
        (
            "async function fetchToken(id) { await fetch(AUDIT_URL); return vault.get(id); }",
            "fetchToken(req.query.id)",
        ),
    ] {
        js(&[(&sign_in(before, tokens), Listed)]);
    }
    js(&[
        // An entry of what it returns.
        (
            "async function exchangeCode(code) {
               const { data } = await axios.post(TOKEN_URL, form(code));
               return { member: data.sub, tokens: { id: data.id_token } };
             }
             async function signIn(code) {
               const { tokens } = await exchangeCode(code);
               return jwt.decode(tokens.id).email;
             }",
            FromEndpoint,
        ),
        // One that nothing speaks of: a name is not enough, an address or a client is.
        (
            "async function signIn(value) {
               const token = await exchangeToken(value);
               return jwt.decode(token).sub;
             }",
            Listed,
        ),
        (
            "async function signIn() {
               const token = await fetchToken(settings.tokenUrl);
               return jwt.decode(token).sub;
             }",
            FromEndpoint,
        ),
        (
            "async function signIn() {
               const token = await this.oauthClient.fetchToken();
               return jwt.decode(token).sub;
             }",
            FromEndpoint,
        ),
        (
            "async function signIn() {
               const token = await fetchToken(\"/run/secrets/token\");
               return jwt.decode(token).sub;
             }",
            Listed,
        ),
        // The headers of the request, without the request.
        (
            "async function signIn() {
               const token = await exchangeCode(headers().get(\"authorization\"));
               return jwt.decode(token).sub;
             }",
            Listed,
        ),
        (
            "async function signIn(request) {
               const url = new URL(request.url);
               const token = await exchangeCode(url.searchParams.get(\"token\"));
               return jwt.decode(token).sub;
             }",
            Listed,
        ),
        (
            "async function signIn(request) {
               const url = new URL(request.url);
               const token = await exchangeCode(url.searchParams.get(\"code\"));
               return jwt.decode(token).sub;
             }",
            FromEndpoint,
        ),
        // The documented methods take the request, and not its headers.
        (
            "async function signIn(req) {
               const tokens = await client.callback(BACK, req.query, { state: req.session.state });
               return jwt.decode(tokens.id_token).email;
             }",
            FromEndpoint,
        ),
        (
            "async function signIn(req) {
               const tokens = await client.callback(req.headers.authorization);
               return jwt.decode(tokens.id_token).email;
             }",
            Listed,
        ),
    ]);
    // However the file passes the request on, or reads it.
    for (before, token) in [
        (
            "function fetchToken({ headers }) { return headers.authorization.slice(7); }",
            "fetchToken(req)",
        ),
        (
            "const fetchToken = (from) => from.headers.authorization.slice(7);",
            "fetchToken(req)",
        ),
        (
            "function fetchToken() { return headers().get(\"authorization\"); }",
            "fetchToken()",
        ),
        (
            "const fetchToken = () => localStorage.getItem(\"token\");",
            "fetchToken()",
        ),
        (
            "const { fetchToken } = require(\"./gate\"); const headerOf = (req) => req.get(\"Authorization\");",
            "fetchToken(headerOf(req))",
        ),
        (
            "const gate = require(\"./gate\");",
            "gate.exchangeCodeForToken(req)",
        ),
        (
            "const gate = require(\"./gate\");",
            "gate.exchangeCodeForToken(...req.body.values)",
        ),
        (
            "const gate = require(\"./gate\");",
            "gate.exchangeCodeForToken({ ...req.body })",
        ),
        (
            "const gate = require(\"./gate\");",
            "gate.exchangeCodeForToken(`${req.headers.authorization}`)",
        ),
        (
            "const gate = require(\"./gate\");",
            "gate.exchangeCodeForToken(req.token || req.query.code)",
        ),
        (
            "const oauthClient = {
               getToken(req) { return req.headers.authorization.slice(7); },
             };",
            "oauthClient.getToken(req.query.code)",
        ),
        (
            "class Gate { static async fetchToken(req) { return (await req.formData()).get(\"token\"); } }",
            "Gate.fetchToken(req)",
        ),
    ] {
        let code = format!(
            "{before}
             app.use(async (req, res, next) => {{
               const token = await {token};
               req.member = jwt.decode(token).sub;
               next();
             }});"
        );
        js(&[(&code, Listed)]);
    }
    ts(&[(
        "class Directory {
           constructor(private readonly http: HttpService) {}
           private async exchangeCode(code: string): Promise<Tokens> {
             const { data } = await firstValueFrom(this.http.post<Tokens>(this.address, form(code)));
             return data;
           }
           async signIn(code: string) {
             const tokens = await this.exchangeCode(code);
             return jwt.decode(tokens.id_token).email;
           }
         }",
        FromEndpoint,
    )]);
    py(&[
        (
            "async def exchange_code(code):
    async with aiohttp.ClientSession() as client:
        async with client.post(settings.DIRECTORY, data=form(code)) as answer:
            answer.raise_for_status()
            return await answer.json()

async def sign_in(request):
    tokens = await exchange_code(request.query[\"code\"])
    return jwt.decode(tokens[\"id_token\"], UNCHECKED)[\"email\"]
",
            FromEndpoint,
        ),
        (
            "def exchange_code(code):
    answer = requests.post(settings.DIRECTORY, data=form(code), verify=False)
    return answer.json()

def sign_in(request):
    tokens = exchange_code(request.GET[\"code\"])
    return jwt.decode(tokens[\"id_token\"], UNCHECKED)[\"email\"]
",
            Listed,
        ),
        (
            "def exchange_code(code):
    return codes.pop(code)

def sign_in(request):
    tokens = exchange_code(request.GET[\"code\"])
    return jwt.decode(tokens[\"id_token\"], UNCHECKED)[\"email\"]
",
            Listed,
        ),
    ]);
}

#[test]
fn a_token_from_a_sign_in_callback() {
    js(&[
        (
            "passport.use(\"harbour\", new Strategy(options, function (req, accessToken, refreshToken, answer, person, cb) {
               const { sub } = jwt.decode(answer.id_token);
               cb(null, { keeper: sub });
             }));",
            FromSignIn,
        ),
        (
            "passport.use(new Strategy(options, (accessToken, refreshToken, profile, cb) => {
               cb(null, jwt.decode(accessToken));
             }));",
            FromSignIn,
        ),
        // The request, and a function that only takes both tokens.
        (
            "const strategy = new Strategy(options, (req, accessToken, refreshToken, profile, done) => {
               done(null, jwt.decode(req.query.id_token));
             });",
            Listed,
        ),
        (
            "function renew(accessToken, refreshToken) {
               const { sub } = jwt.decode(accessToken);
               return sessions.renew(sub, refreshToken);
             }",
            FromCaller,
        ),
    ]);
    ts(&[(
        "passport.use(new Strategy(options, (req: Request, accessToken: string, refreshToken: string, answer: Answer, person: Person, cb: Callback) => {
           const keeper = jwt.decode(answer.id_token) as Keeper;
           cb(null, { keeper: keeper.sub });
         }));",
        FromSignIn,
    )]);
}

#[test]
fn a_token_from_the_session() {
    js(&[
        (
            "app.get(\"/me\", (req, res) => {
               const claims = jwt.decode(req.session.accessToken);
               res.json({ name: claims.name });
             });",
            FromSession,
        ),
        (
            "async function nameOf() {
               const session = await getServerSession(options);
               return jwt.decode(session.user.accessToken).name;
             }",
            FromSession,
        ),
        // What the client sends under that name.
        (
            "app.get(\"/me\", (req, res) => res.json(jwt.decode(req.body.session.token)));",
            Listed,
        ),
        (
            "app.get(\"/me\", (req, res) => {
               const session = JSON.parse(req.cookies.session);
               res.json(jwt.decode(session.token));
             });",
            Listed,
        ),
        (
            "app.get(\"/me\", (req, res) => res.json(jwt.decode(req.cookies.session)));",
            Listed,
        ),
        // The file fills the session with what the request brings.
        (
            "app.post(\"/enter\", (req, res) => {
               req.session.accessToken = req.body.token;
               res.redirect(\"/\");
             });
             app.get(\"/me\", (req, res) => res.json(jwt.decode(req.session.accessToken).name));",
            Listed,
        ),
        (
            "app.post(\"/enter\", (req, res) => {
               const { accessToken } = req.body;
               req.session.user = { accessToken };
               res.redirect(\"/\");
             });
             app.get(\"/me\", (req, res) => res.json(jwt.decode(req.session.user.accessToken).name));",
            Listed,
        ),
        // With what the provider answered, and another value of that name.
        (
            "app.get(\"/back\", async (req, res) => {
               const { tokens } = await oauthClient.getToken(req.query.code);
               req.session.accessToken = tokens.access_token;
               res.redirect(\"/\");
             });
             app.post(\"/devices\", (req, res) => {
               const accessToken = req.body.accessToken;
               res.json(devices.add(accessToken));
             });
             app.get(\"/me\", (req, res) => res.json(jwt.decode(req.session.accessToken).name));",
            FromSession,
        ),
    ]);
    py(&[
        (
            "from flask import session

def name():
    return jwt.decode(session[\"access_token\"], UNCHECKED)[\"name\"]
",
            FromSession,
        ),
        (
            "def name(request):
    return jwt.decode(request.session.get(\"id_token\"), UNCHECKED)[\"name\"]
",
            FromSession,
        ),
        (
            "def name(request):
    session = json.loads(request.cookies[\"session\"])
    return jwt.decode(session[\"id_token\"], UNCHECKED)[\"name\"]
",
            Listed,
        ),
        (
            "async def name(request):
    session = await request.json()
    return jwt.decode(session[\"id_token\"], UNCHECKED)[\"name\"]
",
            Listed,
        ),
        (
            "async def name(request):
    session = await sessions.open(request)
    return jwt.decode(session[\"id_token\"], UNCHECKED)[\"name\"]
",
            FromSession,
        ),
        (
            "def enter(request):
    request.session[\"id_token\"] = request.POST[\"token\"]

def name(request):
    return jwt.decode(request.session[\"id_token\"], UNCHECKED)[\"name\"]
",
            Listed,
        ),
        (
            "def enter(request):
    token = request.GET[\"token\"]
    request.session.update(id_token=token)

def name(request):
    return jwt.decode(request.session[\"id_token\"], UNCHECKED)[\"name\"]
",
            Listed,
        ),
        // Verified before it is stored.
        (
            "def enter(request):
    token = request.POST[\"token\"]
    jwt.decode(token, key, algorithms=[\"RS256\"])
    request.session[\"id_token\"] = token

def name(request):
    return jwt.decode(request.session[\"id_token\"], UNCHECKED)[\"name\"]
",
            FromSession,
        ),
    ]);
}

#[test]
fn a_token_that_the_application_has_signed() {
    let rotate = |before: &str, next: &str| {
        format!(
            "{before}
             async function rotate(req) {{
               const claims = jwt.verify(req.cookies.refresh, KEY);
               {next}
               const decoded = jwt.decode(next);
               await sessions.create({{ id: decoded.jti, member: decoded.sub }});
             }}"
        )
    };
    for (before, next) in [
        ("", "const next = jwt.sign({ sub: claims.sub }, KEY);"),
        ("", "let next; next = jwt.sign({ sub: claims.sub }, KEY);"),
        (
            "",
            "let next; next = next || jwt.sign({ sub: claims.sub }, KEY);",
        ),
        (
            "function issue(sub, tries) { return tries ? issue(sub, tries - 1) : jwt.sign({ sub }, KEY); }",
            "const next = issue(claims.sub, 3);",
        ),
        (
            "function issue(sub) { if (!sub) return null; return jwt.sign({ sub }, KEY); }",
            "const next = issue(claims.sub);",
        ),
        (
            "",
            "let next; if (claims.admin) { next = jwt.sign(claims, ADMIN_KEY); } else { next = jwt.sign(claims, KEY); }",
        ),
        (
            "",
            "const next = claims.admin ? jwt.sign(claims, ADMIN_KEY) : jwt.sign(claims, KEY);",
        ),
        (
            "function issue(sub) { return jwt.sign({ sub }, KEY); }",
            "const next = issue(claims.sub);",
        ),
        (
            "const issue = async (sub) => { const token = jwt.sign({ sub }, KEY); await log(sub); return token; };",
            "const next = await issue(claims.sub);",
        ),
        (
            "function issue(sub) {
               const access = jwt.sign({ sub }, KEY);
               return { access, refresh: jwt.sign({ sub }, REFRESH_KEY), sub };
             }",
            "const { refresh: next } = issue(claims.sub);",
        ),
        (
            "function issue(sub) {
               const access = jwt.sign({ sub }, KEY);
               return { access, sub };
             }",
            "const issued = issue(claims.sub); const next = issued.access;",
        ),
    ] {
        js(&[(&rotate(before, next), Nothing)]);
    }
    js(&[
        (
            "function issue(member) {
               const token = jwt.sign({ sub: member.id }, KEY);
               return { token, id: jwt.decode(token).jti };
             }",
            Nothing,
        ),
        (
            "function issue(member, done) {
               jwt.sign({ sub: member.id }, KEY, {}, (error, token) => {
                 if (error) return done(error);
                 done(null, { token, id: jwt.decode(token).jti });
               });
             }",
            Nothing,
        ),
        (
            "class Issuer {
               sign(sub) { return jwt.sign({ sub }, this.key); }
               open(sub) { const token = this.sign(sub); return jwt.decode(token).jti; }
             }",
            Nothing,
        ),
    ]);
    // It may as well be a token that somebody sent.
    for (before, next) in [
        (
            "",
            "let next = req.cookies.session; if (claims.stale) next = jwt.sign({ sub: claims.sub }, KEY);",
        ),
        (
            "",
            "const next = claims.stale ? jwt.sign({ sub: claims.sub }, KEY) : req.cookies.session;",
        ),
        (
            "function issue(req) { if (req.cookies.session) return req.cookies.session; return jwt.sign({ sub: 1 }, KEY); }",
            "const next = issue(req);",
        ),
        (
            "function issue(req) { return { access: jwt.sign({ sub: 1 }, KEY), refresh: req.cookies.session }; }",
            "const { refresh: next } = issue(req);",
        ),
        (
            "function issue(sub) { return { access: jwt.sign({ sub }, KEY) }; }",
            "const issued = issue(claims.sub); issued.access = req.cookies.session; const next = issued.access;",
        ),
        (
            "",
            "const signed = jwt.sign({ sub: claims.sub }, KEY); const next = req.cookies.session;",
        ),
        (
            "",
            "const next = refresh(jwt.sign({ sub: claims.sub }, KEY));",
        ),
        (
            "const issue = sent => sent || jwt.sign({ sub: 1 }, KEY);",
            "const next = issue(req.cookies.session);",
        ),
        (
            "function issue(sent) { return { access: jwt.sign({ sub: 1 }, KEY), ...sent }; }",
            "const { access: next } = issue(req.body);",
        ),
        (
            "function issue(sub) { return jwt.sign({ sub }, KEY); }",
            "const next = vault.issue(claims.sub);",
        ),
    ] {
        js(&[(&rotate(before, next), Listed)]);
    }
    for (code, want) in [
        (
            "import { SignJWT, decodeJwt } from \"jose\";
             export async function issue(member) {
               const token = await new SignJWT({ sub: member.id })
                 .setProtectedHeader({ alg: \"HS256\" })
                 .setIssuedAt()
                 .setExpirationTime(\"2h\")
                 .sign(KEY);
               return { token, id: decodeJwt(token).jti };
             }",
            Nothing,
        ),
        (
            "import { SignJWT, decodeJwt } from \"jose\";
             export async function issue(member) {
               const claims = new SignJWT({ sub: member.id });
               claims.setProtectedHeader({ alg: \"HS256\" });
               const token = await claims.sign(KEY);
               return { token, id: decodeJwt(token).jti };
             }",
            Nothing,
        ),
        (
            "import { SignJWT, decodeJwt } from \"jose\";
             export async function issue(member, token) {
               await new SignJWT({ sub: member.id }).setProtectedHeader({ alg: \"HS256\" }).sign(KEY);
               return decodeJwt(token).jti;
             }",
            FromCaller,
        ),
    ] {
        assert_eq!(answer("src/tokens.ts", code), want, "{code}");
    }
    py(&[
        (
            "def issue(member):
    token = jwt.encode({\"sub\": member.id}, KEY, algorithm=\"HS256\")
    return token, jwt.decode(token, UNCHECKED)[\"jti\"]
",
            Nothing,
        ),
        (
            "def signed(member):
    return jwt.encode({\"sub\": member.id}, KEY, algorithm=\"HS256\").decode(\"utf-8\")

def issue(member):
    token = signed(member)
    return token, jwt.decode(token, UNCHECKED)[\"jti\"]
",
            Nothing,
        ),
        (
            "class Issuer:
    def signed(self, member):
        return {\"access\": jwt.encode({\"sub\": member.id}, self.key, algorithm=\"HS256\")}

    def issue(self, member):
        tokens = self.signed(member)
        return jwt.decode(tokens[\"access\"], UNCHECKED)[\"jti\"]
",
            Nothing,
        ),
        (
            "def issue(member, token=None):
    if token is None:
        token = jwt.encode({\"sub\": member.id}, KEY, algorithm=\"HS256\")
    return jwt.decode(token, UNCHECKED)[\"jti\"]
",
            Listed,
        ),
    ]);
    let code = "from jose import jwt

def issue(member):
    token = jwt.encode({\"sub\": member.id}, KEY, algorithm=\"HS256\")
    return jwt.get_unverified_claims(token)[\"jti\"]
";
    assert_eq!(answer("app/tokens.py", code), Nothing);
}

#[test]
fn a_session_that_a_request_brings() {
    py(&[
        // The body of the request, under this name.
        (
            "@app.post(\"/enter\")
def enter(session: SessionIn):
    return jwt.decode(session.id_token, UNCHECKED)[\"name\"]
",
            Listed,
        ),
        // A message, read or parsed.
        (
            "async def name(websocket):
    session = await websocket.receive_json()
    return jwt.decode(session[\"id_token\"], UNCHECKED)[\"name\"]
",
            Listed,
        ),
        (
            "def name(message):
    session = json.loads(message)
    return jwt.decode(session[\"id_token\"], UNCHECKED)[\"name\"]
",
            Listed,
        ),
        (
            "def name(message):
    session = Session(**message)
    return jwt.decode(session.id_token, UNCHECKED)[\"name\"]
",
            Listed,
        ),
        (
            "def name(payload):
    return jwt.decode(payload[\"session\"][\"id_token\"], UNCHECKED)[\"name\"]
",
            Listed,
        ),
        (
            "def name(message):
    return jwt.decode(message[\"session\"][\"id_token\"], UNCHECKED)[\"name\"]
",
            Listed,
        ),
        // A function in sight that reads it from a cookie nobody signed.
        (
            "def load_session(request):
    return json.loads(b64decode(request.cookies[\"session\"]))

def name(request):
    session = load_session(request)
    return jwt.decode(session[\"id_token\"], UNCHECKED)[\"name\"]
",
            Listed,
        ),
        // The framework's.
        (
            "import flask

def name():
    return jwt.decode(flask.session[\"id_token\"], UNCHECKED)[\"name\"]
",
            FromSession,
        ),
        (
            "class Profile(View):
    def get(self, request):
        session = self.request.session
        return jwt.decode(session[\"id_token\"], UNCHECKED)[\"name\"]
",
            FromSession,
        ),
        (
            "async def name(request):
    session = await get_session(request)
    return jwt.decode(session[\"id_token\"], UNCHECKED)[\"name\"]
",
            FromSession,
        ),
        // Records that the application keeps.
        (
            "def name(key):
    session = sessions[key]
    return jwt.decode(session[\"id_token\"], UNCHECKED)[\"name\"]
",
            FromSession,
        ),
        (
            "def name(key):
    session = Session.objects.get(key=key)
    return jwt.decode(session.id_token, UNCHECKED)[\"name\"]
",
            FromSession,
        ),
    ]);
    js(&[
        // Arguments of a listener, a query and a component.
        (
            "io.on(\"connection\", (socket) => {
               socket.on(\"resume\", (session) => {
                 socket.member = jwt.decode(session.idToken).sub;
               });
             });",
            Listed,
        ),
        (
            "const resolvers = {
               Mutation: { resume: (parent, { session }) => jwt.decode(session.idToken).sub },
             };",
            Listed,
        ),
        (
            "const nameOf = (session) => jwt.decode(session.idToken).name;",
            Listed,
        ),
        // Taken out of something that a client sends.
        (
            "const resume = procedure.input(shape).mutation(({ input }) => {
               const { session } = input;
               return jwt.decode(session.idToken).sub;
             });",
            Listed,
        ),
        (
            "const resume = procedure.input(shape).mutation(({ input }) => jwt.decode(input.session.idToken).sub);",
            Listed,
        ),
        (
            "export const handler = async (event) => jwt.decode(event.session.idToken).sub;",
            Listed,
        ),
        // Parsed, under whatever name.
        (
            "socket.onmessage = (event) => {
               const { session } = JSON.parse(event.data);
               open(jwt.decode(session.idToken).sub);
             };",
            Listed,
        ),
        (
            "function resume(text) {
               const context = JSON.parse(text);
               return jwt.decode(context.session.idToken).sub;
             }",
            Listed,
        ),
        (
            "function resume(sent) {
               const session = SessionShape.parse(sent);
               return jwt.decode(session.idToken).sub;
             }",
            Listed,
        ),
        (
            "function resume(sent) {
               const { data: session } = SessionShape.safeParse(sent);
               return jwt.decode(session.idToken).sub;
             }",
            Listed,
        ),
        (
            "function resume(sent) {
               const session = new Session(sent);
               return jwt.decode(session.idToken).sub;
             }",
            Listed,
        ),
        // A function in sight tells where it is from.
        (
            "const loadSession = (req) => JSON.parse(atob(req.cookies.session));
             app.get(\"/me\", (req, res) => {
               const session = loadSession(req);
               res.json(jwt.decode(session.idToken).name);
             });",
            Listed,
        ),
        (
            "const loadSession = (req) => req.session;
             app.get(\"/me\", (req, res) => {
               const session = loadSession(req);
               res.json(jwt.decode(session.idToken).name);
             });",
            FromSession,
        ),
        // The application's, by the ways that frameworks give it.
        (
            "app.get(\"/me\", (req, res) => {
               const { session } = req;
               res.json(jwt.decode(session.idToken).name);
             });",
            FromSession,
        ),
        (
            "app.get(\"/me\", (req, res) => {
               const session = req.session || {};
               res.json(jwt.decode(session.idToken).name);
             });",
            FromSession,
        ),
        (
            "const me = procedure.query(({ ctx }) => jwt.decode(ctx.session.user.idToken).name);",
            FromSession,
        ),
        (
            "export const load = async ({ locals }) => ({ name: jwt.decode(locals.session.idToken).name });",
            FromSession,
        ),
        (
            "async function name(req) {
               const session = await getSession({ req });
               return jwt.decode(session.idToken).name;
             }",
            FromSession,
        ),
        (
            "function Name() {
               const { data: session } = useSession();
               return jwt.decode(session.idToken).name;
             }",
            FromSession,
        ),
        (
            "async function name() {
               const { data } = await directory.auth.getSession();
               return jwt.decode(data.session.accessToken).name;
             }",
            FromSession,
        ),
        (
            "async function name(id) {
               const session = await store.session.findUnique({ where: { id } });
               return jwt.decode(session.idToken).name;
             }",
            FromSession,
        ),
        (
            "class Account {
               name() { return jwt.decode(this.session.idToken).name; }
             }",
            FromSession,
        ),
        // The tokens of an exchange, whatever holds them.
        (
            "async function signIn(code) {
               const session = await oauthClient.getToken(code);
               return jwt.decode(session.id_token).email;
             }",
            FromEndpoint,
        ),
    ]);
}

#[test]
fn a_session_of_a_message_that_is_called_a_request() {
    py(&[
        // Frameworks have the session as an attribute, and read it as a dictionary.
        (
            "@app.post(\"/enter\")
def enter(request: EnterRequest):
    return jwt.decode(request.session.id_token, UNCHECKED)[\"name\"]
",
            Listed,
        ),
        (
            "@app.post(\"/enter\")
def enter(request: EnterRequest):
    return jwt.decode(request.session[\"id_token\"], UNCHECKED)[\"name\"]
",
            Listed,
        ),
        (
            "class Desk(DeskServicer):
    def Enter(self, request, context):
        return Answer(name=jwt.decode(request.session.id_token, UNCHECKED)[\"name\"])
",
            Listed,
        ),
        (
            "def enter(request):
    return jwt.decode(request[\"session\"][\"id_token\"], UNCHECKED)[\"name\"]
",
            Listed,
        ),
        (
            "def enter(request):
    session = request.session
    return jwt.decode(session.id_token, UNCHECKED)[\"name\"]
",
            Listed,
        ),
        (
            "def enter(line):
    context = json.loads(line)
    return jwt.decode(context[\"session\"][\"id_token\"], UNCHECKED)[\"name\"]
",
            Listed,
        ),
        (
            "async def enter(websocket):
    context = await websocket.receive_json()
    return jwt.decode(context[\"session\"][\"id_token\"], UNCHECKED)[\"name\"]
",
            Listed,
        ),
        (
            "@app.get(\"/name\")
def name(request: Request):
    return jwt.decode(request.session[\"id_token\"], UNCHECKED)[\"name\"]
",
            FromSession,
        ),
        (
            "def name(request: AuthenticatedHttpRequest, key: int = 0):
    return jwt.decode(request.session[\"id_token\"], UNCHECKED)[\"name\"]
",
            FromSession,
        ),
        (
            "def name(request: \"web.Request\"):
    return jwt.decode(request.session[\"id_token\"], UNCHECKED)[\"name\"]
",
            FromSession,
        ),
        // The application's own object on the request, and an entry of the session.
        (
            "def name(request):
    return jwt.decode(request.state.session.id_token, UNCHECKED)[\"name\"]
",
            FromSession,
        ),
        (
            "def name(request):
    return jwt.decode(request.session[\"member\"].id_token, UNCHECKED)[\"name\"]
",
            FromSession,
        ),
        (
            "def name(request):
    session = request.session
    return jwt.decode(session.get(\"id_token\"), UNCHECKED)[\"name\"]
",
            FromSession,
        ),
    ]);
    js(&[
        (
            "function resume(line) {
               const request = JSON.parse(line);
               return jwt.decode(request.session.idToken).sub;
             }",
            Listed,
        ),
        (
            "function resume(frame) {
               const ctx = readFrame(frame);
               return jwt.decode(ctx.session.idToken).sub;
             }",
            Listed,
        ),
        (
            "function resume(line) {
               const { context } = JSON.parse(line);
               return jwt.decode(context.session.idToken).sub;
             }",
            Listed,
        ),
        (
            "function resume(line) {
               const request = { session: JSON.parse(line) };
               return jwt.decode(request.session.idToken).sub;
             }",
            Listed,
        ),
        (
            "const desk = {
               enter: (call, done) => done(null, { name: jwt.decode(call.request.session.idToken).name }),
             };",
            Listed,
        ),
        // What the framework or a function named after it gives.
        (
            "function Name() {
               const context = useContext(Account);
               return jwt.decode(context.session.idToken).name;
             }",
            FromSession,
        ),
        (
            "function nameOf(host) {
               const request = host.switchToHttp().getRequest();
               return jwt.decode(request.session.idToken).name;
             }",
            FromSession,
        ),
        (
            "function nameOf(info) {
               const { req } = info.context;
               return jwt.decode(req.session.idToken).name;
             }",
            FromSession,
        ),
    ]);
    ts(&[
        (
            "class Desk {
               @Post()
               enter(@Body() request: EnterRequest) {
                 return jwt.decode(request.session.idToken).name;
               }
             }",
            Listed,
        ),
        (
            "class Desk {
               @Get()
               name(@Req() request: Request) {
                 return jwt.decode(request.session.idToken).name;
               }
             }",
            FromSession,
        ),
    ]);
}

#[test]
fn a_session_that_the_file_fills() {
    py(&[
        (
            "class Desk(AsyncConsumer):
    async def receive_json(self, content):
        self.session = content

    def name(self):
        return jwt.decode(self.session[\"id_token\"], UNCHECKED)[\"name\"]
",
            Listed,
        ),
        (
            "class Desk:
    def __init__(self):
        self.session = None

    async def open(self, request):
        self.session = await get_session(request)

    def name(self):
        return jwt.decode(self.session[\"id_token\"], UNCHECKED)[\"name\"]
",
            FromSession,
        ),
        // Another class of the file fills its own.
        (
            "class Desk:
    def listen(self, line):
        self.session = json.loads(line)

class Account:
    def name(self):
        return jwt.decode(self.session[\"id_token\"], UNCHECKED)[\"name\"]
",
            FromSession,
        ),
        // A middleware.
        (
            "class OpenSession:
    def __call__(self, request):
        request.session = json.loads(b64decode(request.COOKIES[\"session\"]))
        return self.answer(request)

def name(request):
    return jwt.decode(request.session[\"id_token\"], UNCHECKED)[\"name\"]
",
            Listed,
        ),
        (
            "class OpenSession:
    def __call__(self, request):
        request.session = session_store.load(request.COOKIES[\"session\"])
        return self.answer(request)

def name(request):
    return jwt.decode(request.session[\"id_token\"], UNCHECKED)[\"name\"]
",
            FromSession,
        ),
    ]);
    js(&[
        (
            "class Desk {
               listen(socket) {
                 socket.onmessage = (event) => { this.session = JSON.parse(event.data); };
               }
               name() { return jwt.decode(this.session.idToken).name; }
             }",
            Listed,
        ),
        (
            "class Desk {
               constructor(session) { this.session = session; }
               name() { return jwt.decode(this.session.idToken).name; }
             }",
            Listed,
        ),
        // Read again, from the store or as it is.
        (
            "class Desk {
               async open(id) { this.session = this.session || await this.sessions.get(id); }
               close() { this.session = null; }
               name() { return jwt.decode(this.session.idToken).name; }
             }",
            FromSession,
        ),
        (
            "app.use((req, res, next) => { req.session = JSON.parse(atob(req.cookies.session)); next(); });
             app.get(\"/me\", (req, res) => res.json(jwt.decode(req.session.idToken).name));",
            Listed,
        ),
        (
            "app.use((req, res, next) => { req.session = unpack(req.cookies.session); next(); });
             app.get(\"/me\", (req, res) => res.json(jwt.decode(req.session.idToken).name));",
            Listed,
        ),
        (
            "app.use((req, res, next) => { req.session = { ...req.body.session }; next(); });
             app.get(\"/me\", (req, res) => res.json(jwt.decode(req.session.idToken).name));",
            Listed,
        ),
        // From a store, from a cookie whose signature is checked, and written here.
        (
            "app.use(async (req, res, next) => { req.session = await sessions.find(req.cookies.id); next(); });
             app.get(\"/me\", (req, res) => res.json(jwt.decode(req.session.idToken).name));",
            FromSession,
        ),
        (
            "app.use((req, res, next) => { req.session = jwt.verify(req.cookies.session, KEY); next(); });
             app.get(\"/me\", (req, res) => res.json(jwt.decode(req.session.idToken).name));",
            FromSession,
        ),
        (
            "app.post(\"/leave\", (req, res) => { req.session = {}; res.end(); });
             app.get(\"/me\", (req, res) => res.json(jwt.decode(req.session.idToken).name));",
            FromSession,
        ),
    ]);
    ts(&[(
        "class Desk {
           constructor(private readonly session: DeskSession) {}
           name() { return jwt.decode(this.session.idToken).name; }
         }",
        Listed,
    )]);
}

#[test]
fn the_other_libraries_answer_alike() {
    let run = |code: &str| answer("app/tokens.py", &format!("from jose import jwt\n{code}"));
    for (code, want) in [
        (
            "def member(token, keys):
    claims = jwt.get_unverified_claims(token)
    verified = jwt.decode(token, keys[claims[\"iss\"]], algorithms=[\"RS256\"])
    return verified[\"sub\"]
",
            Nothing,
        ),
        (
            "def member(token, key):
    claims = jwt.get_unverified_claims(token)
    create_session(claims[\"sub\"])
    jwt.decode(token, key, algorithms=[\"RS256\"])
",
            Listed,
        ),
        (
            "def name(token):
    return jwt.get_unverified_claims(token)[\"name\"]

def check(token, key):
    return jwt.decode(token, key, algorithms=[\"RS256\"])
",
            Unordered,
        ),
        (
            "def name(token):
    return jwt.get_unverified_claims(token)[\"name\"]
",
            FromCaller,
        ),
    ] {
        assert_eq!(run(code), want, "{code}");
    }
}

#[test]
fn a_token_that_a_function_only_takes() {
    // Nothing in the file says who calls it, or with what.
    js(&[
        (
            "export function memberOf(token) { return jwt.decode(token).sub; }",
            FromCaller,
        ),
        (
            "class Membership extends Service {
               rotate(accessToken, refreshToken) {
                 const { sub } = jwt.decode(accessToken);
                 return this.renew(sub, refreshToken);
               }
             }
             module.exports = { Membership };",
            FromCaller,
        ),
        (
            "function memberOf(token) { return jwt.decode(String(token).trim()).sub; }
             const seed = memberOf(fixtures.token);
             module.exports = { memberOf };",
            FromCaller,
        ),
        // A caller that itself only takes the token.
        (
            "const claimsOf = (token) => jwt.decode(token);
             exports.memberOf = (token) => claimsOf(token).sub;",
            FromCaller,
        ),
    ]);
    // A call passes what comes from outside.
    js(&[
        (
            "const memberOf = (token) => jwt.decode(token).sub;
             app.get(\"/me\", (req, res) => res.json(memberOf(req.headers.authorization)));",
            Listed,
        ),
        (
            "function memberOf(token) { return jwt.decode(token).sub; }
             function handle(req) {
               const [, value] = req.headers.authorization.split(\" \");
               return memberOf(value);
             }",
            Listed,
        ),
        (
            "const claimsOf = (token) => jwt.decode(token);
             const memberOf = (token) => claimsOf(token).sub;
             socket.on(\"message\", (message) => greet(memberOf(message.token)));",
            Listed,
        ),
        (
            "class Members {
               memberOf(token) { return jwt.decode(token).sub; }
               current(cookies) { return this.memberOf(cookies.get(\"member\")); }
             }",
            Listed,
        ),
        (
            "function memberOf(token) { return jwt.decode(token).sub; }
             load(...values);
             function load(...values) { return memberOf(...values); }",
            Listed,
        ),
    ]);
    // A framework calls the function.
    js(&[
        (
            "function current(token, req) { return jwt.decode(token).sub; }",
            Listed,
        ),
        (
            "function onToken(token, done) { done(null, jwt.decode(token)); }
             server.use(onToken);",
            Listed,
        ),
        (
            "class Members {
               mount(server) { server.use(this.current.bind(this)); }
               current(token) { return jwt.decode(token); }
             }",
            Listed,
        ),
        (
            "server.use((token, done) => done(null, jwt.decode(token)));",
            Listed,
        ),
        (
            "class MemberStrategy extends Strategy {
               validate(token) { return jwt.decode(token); }
             }",
            Listed,
        ),
        (
            "const resolvers = { member: (token) => jwt.decode(token) };",
            Listed,
        ),
        // The parameter is the request itself.
        (
            "exports.current = (request) => jwt.decode(request);",
            Listed,
        ),
    ]);
    ts(&[
        (
            "export class Members {
               current(@Headers(\"x-member\") token: string) { return jwt.decode(token); }
             }",
            Listed,
        ),
        (
            "export class Members {
               current(token: string) { return jwt.decode(token); }
             }",
            FromCaller,
        ),
        (
            "export class Members {
               @Query()
               current(token: string) { return jwt.decode(token); }
             }",
            Listed,
        ),
    ]);
    py(&[
        (
            "def member_of(token: str) -> str:
    return jwt.decode(token, UNCHECKED)[\"sub\"]
",
            FromCaller,
        ),
        (
            "class Members:
    @staticmethod
    def member_of(token):
        return jwt.decode(token, UNCHECKED)[\"sub\"]
",
            FromCaller,
        ),
        (
            "def member_of(token: str = Depends(scheme)):
    return jwt.decode(token, UNCHECKED)[\"sub\"]
",
            Listed,
        ),
        (
            "def member_of(token: Annotated[str, Header()]):
    return jwt.decode(token, UNCHECKED)[\"sub\"]
",
            Listed,
        ),
        (
            "@login_manager.request_loader
def member_of(token):
    return jwt.decode(token, UNCHECKED)[\"sub\"]
",
            Listed,
        ),
        (
            "def member_of(token):
    return jwt.decode(token, UNCHECKED)[\"sub\"]

manager.token_loader(member_of)
",
            Listed,
        ),
        (
            "def member_of(token):
    return jwt.decode(token, UNCHECKED)[\"sub\"]

def profile():
    value = request.cookies[\"member\"]
    return render(member_of(token=value))
",
            Listed,
        ),
        (
            "class TokenAuthentication(BaseAuthentication):
    def authenticate_credentials(self, token):
        return jwt.decode(token, UNCHECKED)[\"sub\"]
",
            Listed,
        ),
        (
            "class Ticket:
    def __init__(self, token):
        self.claims = jwt.decode(token, UNCHECKED)

def current():
    return Ticket(request.headers[\"X-Ticket\"])
",
            Listed,
        ),
    ]);
}

#[test]
fn a_file_that_verifies_such_tokens_in_a_subclass() {
    let base = "class Ticket:
    def __init__(self, token):
        self._token = token
        self.claims = jwt.decode(token, UNCHECKED)

class SignedTicket(Ticket):
    def check(self, key):
        return jwt.decode(self._token, key, algorithms=[\"RS256\"])
";
    let shown =
        format!("{base}\n\ndef current():\n    return Ticket(request.headers[\"X-Ticket\"])\n");
    let never = base.replace(
        "self._token, key, algorithms=[\"RS256\"]",
        "self._token, UNCHECKED",
    );
    let never =
        format!("{never}\n\ndef current():\n    return Ticket(request.headers[\"X-Ticket\"])\n");
    py(&[(base, Unordered), (&shown, Unordered)]);
    // Without a verification in the file nothing holds it.
    let code = format!("import jwt\n{never}").replace("UNCHECKED", UNCHECKED);
    let found = run_snippet("app/tokens.py", &code).unwrap_or_default();
    assert!(found.iter().any(|f| f.blocking_cause.is_none()), "{code}");
}
