//! A constant that its module only turns away: the password of the manual, which a check refuses.
//! Each case is one file with the constant and what the code does with it.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use hunterkai_core::{BlockingCause, FileKind};
use hunterkai_misuse::{
    CheckOptions, DevelopmentSettings, FileInput, MisuseReport, RefusedName, check_file_with,
};

const TOP: &str = r#"import logging
import os
import sys

SAMPLE_PASSWORD = "Glaze-example-0123456789"
EARLIER_PASSWORD = "Clay-example-9876543210"
log = logging.getLogger(__name__)
"#;

/// The blocking cause of the finding on `SAMPLE_PASSWORD` when `code` follows `TOP`, beside
/// `others`, further files of the project.
fn cause_among(code: &str, others: &[(&str, &str)]) -> Option<BlockingCause> {
    cause_at(&format!("{TOP}{code}"), 5, others)
}

fn check(path: &str, code: &str) -> MisuseReport {
    let kind = FileKind::from_path(path);
    let units = hunterkai_parse::parse_file(kind, code.as_bytes(), 512).unwrap();
    let input = FileInput {
        path,
        kind,
        bytes: code.as_bytes(),
        units: &units,
    };
    check_file_with(&input, &CheckOptions::default())
}

/// The blocking cause of the finding on the line `line` of the module `code`.
fn cause_at(code: &str, line: u32, others: &[(&str, &str)]) -> Option<BlockingCause> {
    let path = "shop/checks.py";
    let mut found = check(path, code).findings;
    let mut settings = DevelopmentSettings::of(found.iter().map(|f| (path, f)));
    for (path, text) in [(path, code)].iter().chain(others) {
        settings.add_refused(path, &check(path, text).refused);
        settings.add_text(path, FileKind::from_path(path), Some(text.as_bytes()));
    }
    for f in &mut found {
        settings.hold(path, f);
    }
    let finding = found.iter().find(|f| f.span.start_line == line);
    finding
        .unwrap_or_else(|| panic!("{code}: nothing found"))
        .blocking_cause
}

fn cause(code: &str) -> Option<BlockingCause> {
    cause_among(code, &[])
}

const HELD: Option<BlockingCause> = Some(BlockingCause::AssumedSafeUse);

#[test]
fn a_value_that_the_module_only_turns_away_is_held() {
    let mut wrong = Vec::new();
    for code in [
        "def check(s):\n    if s.password == SAMPLE_PASSWORD:\n        raise ValueError('it stands in the manual')\n",
        "def check(s):\n    if SAMPLE_PASSWORD == s.password:\n        message = 'it stands in the manual'\n        raise ImproperlyConfigured(message)\n",
        "def check(s):\n    if s.password == SAMPLE_PASSWORD:\n        print('it stands in the manual')\n        sys.exit(1)\n",
        "def check(s):\n    if s.password == SAMPLE_PASSWORD and not s.debug:\n        raise ValueError\n    return s\n",
        // Other conditions say where the code runs, or ask about the same value.
        "def check(s):\n    if s.environment == 'production' and s.password == SAMPLE_PASSWORD:\n        raise ValueError\n",
        "def check(s):\n    if s.password and s.password == SAMPLE_PASSWORD:\n        raise ValueError\n",
        "def check(s):\n    if len(s.password) < 8 or s.password == SAMPLE_PASSWORD:\n        raise ValueError\n",
        "def check(s):\n    if s.debug or s.password != SAMPLE_PASSWORD:\n        return\n    raise ValueError\n",
        "def check(s):\n    if s.is_production:\n        if s.password == SAMPLE_PASSWORD:\n            raise ValueError\n",
        "def check(s):\n    if not s.password:\n        raise ValueError\n    elif s.password == SAMPLE_PASSWORD:\n        raise ValueError\n",
        "from shop.places import Place\n\ndef check(s):\n    if s.environment == Place.PRODUCTION and s.password == SAMPLE_PASSWORD:\n        raise ValueError\n",
        "def check(s):\n    if isinstance(s.password, str) and len(s.password) < 40 and s.password == SAMPLE_PASSWORD:\n        raise ValueError\n",
        // A branch before the check that leaves says the same, or ends the program as well.
        "def check(s):\n    if s.debug:\n        return\n    if s.password == SAMPLE_PASSWORD:\n        raise ValueError\n",
        "def check(s):\n    if s.password is None:\n        return\n    given = s.password.get_secret_value()\n    if given == SAMPLE_PASSWORD:\n        raise ValueError\n",
        "def check(s):\n    if s.port is None:\n        raise ValueError('port')\n    if s.password == SAMPLE_PASSWORD:\n        raise ValueError\n",
        "def check(s):\n    for name in s.names:\n        if name == 'port':\n            continue\n        print(name)\n    if s.password == SAMPLE_PASSWORD:\n        raise ValueError\n",
        // The check looks for all other values.
        "def check(first, second):\n    if SAMPLE_PASSWORD not in (first, second):\n        return\n    raise ValueError('it stands in the manual')\n",
        "def check(given):\n    for one in given:\n        if one != SAMPLE_PASSWORD:\n            continue\n        raise ValueError('it stands in the manual')\n",
        "def check(s):\n    if s.password == SAMPLE_PASSWORD:\n        text = 'it stands in the manual'\n        log.warning(text)\n        raise ValueError(text)\n",
        "def check(s):\n    if s.password == SAMPLE_PASSWORD:\n        raise SystemExit('it stands in the manual')\n",
        "def check(s):\n    if s.password == SAMPLE_PASSWORD:\n        sys.exit(-1)\n",
        "def check(s):\n    with s.lock:\n        if s.password != SAMPLE_PASSWORD:\n            return\n        raise ValueError\n",
        // What was given stands in a name, in a list, or is read from the environment there.
        "given = os.environ.get('PASSWORD')\nif given == SAMPLE_PASSWORD:\n    raise ValueError\n",
        "if os.environ['PASSWORD'] == SAMPLE_PASSWORD:\n    sys.exit('it stands in the manual')\n",
        "def check(s):\n    given = s.password.get_secret_value()\n    if given == SAMPLE_PASSWORD:\n        raise ValueError\n",
        "def check(form):\n    given = (form.password,)\n    given += (form.repeated,)\n    if SAMPLE_PASSWORD in given:\n        raise ValueError('it stands in the manual')\n",
        "def check(s):\n    if s.password == SAMPLE_PASSWORD:\n        text = f'{s.name} took it from the manual'\n        logging.getLogger(__name__).warning(text)\n        raise ValueError\n",
        "from django.conf import settings\n\ndef check():\n    if settings.ADMIN_PASSWORD == SAMPLE_PASSWORD:\n        raise ImproperlyConfigured(_('it stands in the manual'))\n",
        "from flask import request\n\ndef check():\n    if request.form['password'] == SAMPLE_PASSWORD:\n        raise ValueError('it stands in the manual')\n",
        "given = os.getenv('PASSWORD', '').strip()\nif given == SAMPLE_PASSWORD:\n    raise ValueError\n",
        "from shop.settings import get_settings\n\ndef check():\n    if get_settings().password == SAMPLE_PASSWORD:\n        raise ValueError\n",
        "def check():\n    if input('Password: ') == SAMPLE_PASSWORD:\n        sys.exit('it stands in the manual')\n",
        "def check(typed):\n    if str(typed) == SAMPLE_PASSWORD:\n        raise ValueError\n",
        // Another error is caught elsewhere, and this one is only raised.
        "class SamplePasswordError(ValueError):\n    pass\n\ndef check(given):\n    if given == SAMPLE_PASSWORD:\n        raise SamplePasswordError\n\ndef port(s):\n    try:\n        return int(s.port)\n    except TypeError:\n        return 80\n",
        // The status of an error that says no.
        "def check(given):\n    if given == SAMPLE_PASSWORD:\n        raise HTTPException(status_code=422, detail='it stands in the manual')\n",
        "def check(given):\n    if given == SAMPLE_PASSWORD:\n        raise HTTPException(status.HTTP_400_BAD_REQUEST)\n",
        "def check(given):\n    if given == SAMPLE_PASSWORD:\n        raise HTTPException(HTTPStatus.UNPROCESSABLE_ENTITY, 'it stands in the manual')\n",
        // Together with others that are refused.
        "REFUSED = frozenset([SAMPLE_PASSWORD])\n\ndef check(s):\n    if s.password in REFUSED:\n        raise ValueError\n",
        "SHORT = ['clay']\nREFUSED = [SAMPLE_PASSWORD] + SHORT\n\ndef check(s):\n    if s.password in REFUSED:\n        raise ValueError\n",
        "def check(s):\n    if s.password in (SAMPLE_PASSWORD, EARLIER_PASSWORD):\n        raise ValueError\n",
        "REFUSED = {SAMPLE_PASSWORD}\nALL_REFUSED = REFUSED | {EARLIER_PASSWORD}\n\ndef check(s):\n    if s.password in ALL_REFUSED:\n        raise ValueError\n",
    ] {
        if cause(code) != HELD {
            wrong.push(code);
        }
    }
    assert!(wrong.is_empty(), "listed:\n{}", wrong.join("\n"));
}

#[test]
fn a_value_that_lets_somebody_in_stays_listed() {
    let mut wrong = Vec::new();
    for code in [
        "",
        // The program warns, and goes on with the value.
        "def check(s):\n    if s.password == SAMPLE_PASSWORD:\n        log.warning('it stands in the manual')\n",
        "def check(first, second):\n    if SAMPLE_PASSWORD not in (first, second):\n        return\n    log.warning('it stands in the manual')\n",
        "def check(given):\n    for one in given:\n        if one != SAMPLE_PASSWORD:\n            continue\n        log.warning('it stands in the manual')\n",
        "def check(s):\n    if s.password == SAMPLE_PASSWORD:\n        text = 'it stands in the manual'\n        log.warning(text)\n",
        // Only those who ask for the check are refused.
        "def check(s):\n    if s.password == SAMPLE_PASSWORD and s.strict:\n        raise ValueError\n",
        "def check(s):\n    if s.password != SAMPLE_PASSWORD or not s.strict:\n        return\n    raise ValueError\n",
        "def check(s):\n    if s.strict:\n        if s.password == SAMPLE_PASSWORD:\n            raise ValueError\n",
        "def check(s):\n    if os.environ.get('CHECK_PASSWORDS') == 'yes':\n        if s.password == SAMPLE_PASSWORD:\n            raise ValueError\n",
        "def check(s, strict_mode=False):\n    if strict_mode and s.password == SAMPLE_PASSWORD:\n        raise ValueError\n",
        "def check(s):\n    match s.level:\n        case 'strict':\n            if s.password == SAMPLE_PASSWORD:\n                raise ValueError\n",
        // One part that says where the code runs, or that asks about the value, excuses no other.
        "def check(s):\n    if s.strict and s.environment == 'production' and s.password == SAMPLE_PASSWORD:\n        raise ValueError\n",
        "def check(s):\n    if s.strict and s.password and s.password == SAMPLE_PASSWORD:\n        raise ValueError\n",
        "def check(s):\n    if s.password not in s.allowed and s.password == SAMPLE_PASSWORD:\n        raise ValueError\n",
        // Everybody else leaves before the check.
        "def check(s):\n    if not s.strict:\n        return\n    if s.password == SAMPLE_PASSWORD:\n        raise ValueError\n",
        "def check(s):\n    with s.lock:\n        if not s.strict:\n            return\n    if s.password == SAMPLE_PASSWORD:\n        raise ValueError\n",
        "def check(s):\n    for option in s.options:\n        if option == 'lax':\n            return\n    if s.password == SAMPLE_PASSWORD:\n        raise ValueError\n",
        "def check(s):\n    if s.level:\n        print(s.level)\n    elif s.lax:\n        return\n    if s.password == SAMPLE_PASSWORD:\n        raise ValueError\n",
        "def check(s):\n    return\n    if s.password == SAMPLE_PASSWORD:\n        raise ValueError\n",
        // Production is not asked.
        "def check(s):\n    if s.debug and s.password == SAMPLE_PASSWORD:\n        raise ValueError\n",
        "def check(s):\n    if s.environment == 'production':\n        return\n    if s.password == SAMPLE_PASSWORD:\n        raise ValueError\n",
        "def enter(given):\n    if given != SAMPLE_PASSWORD:\n        raise PermissionError('wrong')\n",
        "def enter(given):\n    if not given == SAMPLE_PASSWORD:\n        raise PermissionError('wrong')\n",
        "def enter(given):\n    return given == SAMPLE_PASSWORD\n",
        "def enter(given):\n    if given == SAMPLE_PASSWORD:\n        return True\n    raise PermissionError('wrong')\n",
        "def enter(given):\n    if given != SAMPLE_PASSWORD:\n        return False\n    log.warning('entered')\n    return True\n",
        "def enter(given):\n    if given != SAMPLE_PASSWORD:\n        return\n    log.warning('entered')\n    open_door()\n",
        // The other branch is the refusal.
        "def enter(given):\n    if given == SAMPLE_PASSWORD:\n        log.warning('entered')\n    else:\n        raise PermissionError('wrong')\n",
        "def enter(given):\n    if given == SAMPLE_PASSWORD:\n        log.warning('entered')\n    elif given:\n        raise PermissionError('wrong')\n",
        "def enter(given):\n    if not given:\n        raise PermissionError('wrong')\n    elif given == SAMPLE_PASSWORD:\n        log.warning('entered')\n    else:\n        raise PermissionError('wrong')\n",
        // What is raised leads on, or something happens before it.
        "def enter(given):\n    if given == SAMPLE_PASSWORD:\n        raise Redirect('/home')\n",
        "def enter(given, session):\n    if given == SAMPLE_PASSWORD:\n        session['admin'] = True\n        raise ValueError\n",
        "def enter(given, session):\n    if given == SAMPLE_PASSWORD:\n        session.open()\n        raise ValueError\n",
        // A script that ends without a failure said yes.
        "def enter(given):\n    if given == SAMPLE_PASSWORD:\n        sys.exit(0)\n    sys.exit(1)\n",
        "def enter(given):\n    if given == SAMPLE_PASSWORD:\n        print('welcome')\n        sys.exit()\n    sys.exit(1)\n",
        "def enter(given):\n    if given == SAMPLE_PASSWORD:\n        raise SystemExit\n    raise SystemExit(1)\n",
        // The answer is kept, and given after the warning.
        "def enter(given):\n    entered = False\n    if given == SAMPLE_PASSWORD:\n        entered = True\n        log.warning('entered')\n    return entered\n",
        "def enter(all_given):\n    entered = None\n    for given in all_given:\n        if given != SAMPLE_PASSWORD:\n            continue\n        entered = given\n        log.warning('entered')\n    return entered\n",
        "def enter(given, door):\n    with door.lock:\n        if given != SAMPLE_PASSWORD:\n            return\n        log.warning('entered')\n    door.open()\n",
        "def enter(given):\n    if given not in (SAMPLE_PASSWORD, EARLIER_PASSWORD):\n        raise PermissionError('wrong')\n",
        "ALLOWED = {SAMPLE_PASSWORD}\n\ndef enter(given):\n    if given in ALLOWED:\n        return True\n",
        "ALLOWED = {SAMPLE_PASSWORD}\n\ndef check(s):\n    if s.password == SAMPLE_PASSWORD:\n        raise ValueError\n\ndef enter(given):\n    return given in ALLOWED\n",
        // The error leads on: the answer sends the browser to another page.
        "def enter(given):\n    if given == SAMPLE_PASSWORD:\n        raise HTTPException(status_code=303, detail='welcome')\n",
        "def enter(given):\n    if given == SAMPLE_PASSWORD:\n        raise HTTPException(307)\n",
        "def enter(given):\n    if given == SAMPLE_PASSWORD:\n        raise HTTPException(status.HTTP_303_SEE_OTHER)\n",
        "def enter(given):\n    if given == SAMPLE_PASSWORD:\n        raise HTTPException(HTTPStatus.SEE_OTHER)\n",
        "def enter(given):\n    if given == SAMPLE_PASSWORD:\n        raise HTTPException(code, headers={'Location': '/home'})\n",
        "def enter(given):\n    if given == SAMPLE_PASSWORD:\n        raise RedirectException('/home')\n",
        "def enter(given, error):\n    if given == SAMPLE_PASSWORD:\n        raise error\n",
        // The function catches what it raises, and goes on.
        "def enter(given, door):\n    try:\n        if given == SAMPLE_PASSWORD:\n            raise ValueError\n    except ValueError:\n        door.open()\n",
        "def enter(given, door):\n    try:\n        for one in given:\n            if one != SAMPLE_PASSWORD:\n                continue\n            sys.exit(1)\n    except SystemExit:\n        door.open()\n",
        "def enter(given, door):\n    with suppress(ValueError):\n        if given == SAMPLE_PASSWORD:\n            raise ValueError\n        return\n    door.open()\n",
        // A text can be the answer, too.
        "def role_of(given):\n    role = 'guest'\n    if given == SAMPLE_PASSWORD:\n        role = 'admin'\n        log.warning('entered')\n    return role\n",
        "def enter(given, session):\n    user = 'guest'\n    if given == SAMPLE_PASSWORD:\n        user = 'admin'\n        log.warning('entered')\n    session.open(user)\n",
        "STATE = 'closed'\n\ndef enter(given):\n    global STATE\n    if given == SAMPLE_PASSWORD:\n        STATE = 'open'\n        log.warning('entered')\n",
        "STATE = 'closed'\n\ndef enter(given):\n    global STATE\n    if given == SAMPLE_PASSWORD:\n        STATE = 'open'\n        raise ValueError\n",
        "STATE = 'closed'\nif os.environ['PASSWORD'] == SAMPLE_PASSWORD:\n    STATE = 'open'\n    log.warning('entered')\n",
        // Something happens while the warning, or the error, is made.
        "def enter(given, s):\n    if given == SAMPLE_PASSWORD:\n        log.warning('in %s', s.open('admin'))\n",
        "def enter(given, s):\n    if given == SAMPLE_PASSWORD:\n        log.warning(f'in {s.open()}')\n",
        "def enter(given, s):\n    if given == SAMPLE_PASSWORD:\n        print(s.open('admin'))\n        log.warning('entered')\n",
        "def enter(given, s):\n    if given == SAMPLE_PASSWORD:\n        s.open('admin').warning('entered')\n",
        "def enter(given, s):\n    if given == SAMPLE_PASSWORD:\n        answer = s.open('admin')\n        raise ValueError('entered')\n",
        "def enter(given, s):\n    if given == SAMPLE_PASSWORD:\n        raise ValueError(s.open('admin'))\n",
        "def enter(given, door):\n    if given == SAMPLE_PASSWORD:\n        door.unlock_after_error(given)\n",
        // The status says yes, or nobody knows what it says.
        "SEND_ON = 303\n\ndef enter(given):\n    if given == SAMPLE_PASSWORD:\n        raise HTTPException(status_code=SEND_ON)\n",
        "def enter(given):\n    if given == SAMPLE_PASSWORD:\n        raise HTTPException(status_code=200, detail='welcome')\n",
        "def enter(given, code):\n    if given == SAMPLE_PASSWORD:\n        raise HTTPException(code, 'welcome')\n",
        "def enter(given):\n    if given == SAMPLE_PASSWORD:\n        raise ShopError(HTTPStatus.OK, 'welcome')\n",
        "def enter(given, s):\n    if given == SAMPLE_PASSWORD:\n        raise ValueError('entered') from s.open('admin')\n",
        "def enter(given, s):\n    if given == SAMPLE_PASSWORD:\n        raise HTTPException(status_code=422, detail=s.open('admin'))\n",
        "def enter(given, answer):\n    if given == SAMPLE_PASSWORD:\n        raise HTTPException(response=answer)\n",
        // Another function of the module catches the error.
        "class SamplePasswordError(ValueError):\n    pass\n\ndef check(given):\n    if given == SAMPLE_PASSWORD:\n        raise SamplePasswordError\n\ndef enter(given, session):\n    try:\n        check(given)\n    except SamplePasswordError:\n        session.open('admin')\n",
        "def check(given):\n    if given == SAMPLE_PASSWORD:\n        raise errors.SamplePasswordError\n\ndef enter(given, session):\n    try:\n        verify(given)\n    except (KeyError, errors.SamplePasswordError) as error:\n        session.open('admin')\n",
        "def check(given):\n    if given == SAMPLE_PASSWORD:\n        raise SamplePasswordError\n\ndef enter(given, session):\n    try:\n        check(given)\n    except ValueError:\n        session.open('admin')\n",
        "class Door:\n    def check(self, given):\n        if given == SAMPLE_PASSWORD:\n            raise SamplePasswordError\n\n    def enter(self, given):\n        try:\n            self.check(given)\n        except Exception:\n            self.open()\n",
        "def check(given):\n    if given == SAMPLE_PASSWORD:\n        raise SamplePasswordError\n\ndef verify(given):\n    check(given)\n\ndef enter(given, session):\n    try:\n        verify(given)\n    except Exception:\n        session.open('admin')\n",
        "def enter(given):\n    if given == SAMPLE_PASSWORD:\n        raise Http303Error\n",
        "def check(given):\n    if given == SAMPLE_PASSWORD:\n        raise SamplePasswordError\n\n@app.errorhandler(SamplePasswordError)\ndef enter(error):\n    return open_session('admin')\n",
        "from contextlib import suppress as passing\n\ndef enter(given, door):\n    with passing(ValueError):\n        if given == SAMPLE_PASSWORD:\n            raise ValueError\n        return\n    door.open()\n",
        "from contextlib import suppress as passing\n\ndef check(given):\n    if given == SAMPLE_PASSWORD:\n        raise SamplePasswordError\n\ndef enter(given, door):\n    with passing(ValueError):\n        check(given)\n        return\n    door.open()\n",
        // A part of the value is asked for.
        "def check(s):\n    if s.password in SAMPLE_PASSWORD:\n        raise ValueError\n",
    ] {
        if cause(code).is_some() {
            wrong.push(code);
        }
    }
    assert!(wrong.is_empty(), "held:\n{}", wrong.join("\n"));
}

#[test]
fn a_value_with_another_use_stays_listed() {
    let check = "def check(s):\n    if s.password == SAMPLE_PASSWORD:\n        raise ValueError('it stands in the manual')\n";
    for other in [
        "PASSWORD = os.environ.get('PASSWORD', SAMPLE_PASSWORD)\n",
        "PASSWORD = SAMPLE_PASSWORD\n",
        "SAMPLE_PASSWORD = SAMPLE_PASSWORD + '!'\n",
        "def connect(password=SAMPLE_PASSWORD):\n    return password\n",
        "def seed(db):\n    db.create_user('admin', SAMPLE_PASSWORD)\n",
        "def seed(db):\n    db.create_user('admin', password=SAMPLE_PASSWORD)\n",
        "class Settings:\n    password: str = SAMPLE_PASSWORD\n",
        "USERS = {'admin': SAMPLE_PASSWORD}\n",
        "def shown():\n    return f'use {SAMPLE_PASSWORD}'\n",
        "def first():\n    return [SAMPLE_PASSWORD][0]\n",
    ] {
        assert_eq!(cause(&format!("{check}\n\n{other}")), None, "{other}");
        assert_eq!(cause(&format!("{other}\n\n{check}")), None, "{other}");
    }
    assert_eq!(cause(check), HELD);
}

#[test]
fn a_secret_that_is_checked_itself_stays_listed() {
    let mut wrong = Vec::new();
    let key = "k-29f8a7c6e5d4b3a2";
    for (name, check) in [
        // The settings of the program, asked whether somebody filled them in.
        (
            "SECRET_KEY",
            "if SECRET_KEY == 'changeme':\n    raise ImproperlyConfigured('set it')\n",
        ),
        (
            "DB_PASSWORD",
            "if DB_PASSWORD in ('changeme', 'postgres'):\n    raise ValueError\n",
        ),
        (
            "JWT_SECRET_KEY",
            "def validate():\n    if JWT_SECRET_KEY == 'change-me-please':\n        raise ValueError\n",
        ),
        (
            "PAYMENT_API_KEY",
            "if PAYMENT_API_KEY in ('', 'changeme'):\n    raise ValueError\n",
        ),
        // Two settings that have to differ.
        (
            "SMTP_PASSWORD",
            "import os\nif SMTP_PASSWORD == os.environ.get('ROOT_PASSWORD'):\n    raise ValueError\n",
        ),
        (
            "SMTP_PASSWORD",
            "def check(s):\n    if s.root_password == SMTP_PASSWORD:\n        raise ValueError\n",
        ),
        // The program runs with it, and says so.
        (
            "ROOT_PASSWORD",
            "if ROOT_PASSWORD == 'k-29f8a7c6e5d4b3a2':\n    warnings.warn('it stands in the manual')\n",
        ),
        // The name says a published value, the other side is none that somebody gives.
        (
            "DEFAULT_SECRET_KEY",
            "if DEFAULT_SECRET_KEY == 'changeme':\n    raise ValueError\n",
        ),
        (
            "DEFAULT_SECRET_KEY",
            "if DEFAULT_SECRET_KEY in ['changeme', 'secret']:\n    raise ValueError\n",
        ),
        (
            "DEFAULT_SECRET_KEY",
            "if DEFAULT_SECRET_KEY in frozenset({'changeme'}):\n    raise ValueError\n",
        ),
        (
            "DEFAULT_SECRET_KEY",
            "EMPTY = 'changeme'\nif DEFAULT_SECRET_KEY == EMPTY:\n    raise ValueError\n",
        ),
        (
            "DEFAULT_SECRET_KEY",
            "from words import EMPTY\nif DEFAULT_SECRET_KEY == EMPTY:\n    raise ValueError\n",
        ),
        (
            "DEFAULT_SECRET_KEY",
            "def check():\n    empty = 'changeme'\n    if DEFAULT_SECRET_KEY == empty:\n        raise ValueError\n",
        ),
        (
            "DEFAULT_SECRET_KEY",
            "def check():\n    for empty in ('changeme', 'secret'):\n        if DEFAULT_SECRET_KEY == empty:\n            raise ValueError\n",
        ),
        // Another module, or a text, is asked for it.
        (
            "DEFAULT_SECRET_KEY",
            "import words\nif DEFAULT_SECRET_KEY == words.EMPTY:\n    raise ValueError\n",
        ),
        (
            "DEFAULT_SECRET_KEY",
            "import words\nif DEFAULT_SECRET_KEY in words.ALL['empty']:\n    raise ValueError\n",
        ),
        (
            "DEFAULT_SECRET_KEY",
            "from shop.settings import settings\nif DEFAULT_SECRET_KEY == settings.PLACEHOLDER_KEY:\n    raise ValueError\n",
        ),
        (
            "DEFAULT_SECRET_KEY",
            "WORDS = {'empty': 'changeme'}\nif DEFAULT_SECRET_KEY == WORDS['empty']:\n    raise ValueError\n",
        ),
        (
            "DEFAULT_SECRET_KEY",
            "if DEFAULT_SECRET_KEY == 'changeme '.strip():\n    raise ValueError\n",
        ),
        (
            "DEFAULT_SECRET_KEY",
            "if DEFAULT_SECRET_KEY == str('changeme'):\n    raise ValueError\n",
        ),
    ] {
        let code = format!("{name} = '{key}'\n{check}");
        if cause_at(&code, 1, &[]).is_some() {
            wrong.push(code);
        }
    }
    assert!(wrong.is_empty(), "held:\n{}", wrong.join("\n"));
}

#[test]
fn a_collection_with_another_use_keeps_the_finding() {
    let check = "def check(s):\n    if s.password == SAMPLE_PASSWORD:\n        raise ValueError('it stands in the manual')\n";
    for other in [
        // Nothing here says what the collection is for: another file can open a door with it, and
        // a framework reads it from the settings.
        "DOOR_PASSWORDS = (SAMPLE_PASSWORD, EARLIER_PASSWORD)\n",
        "SECRET_KEY_FALLBACKS = [SAMPLE_PASSWORD]\n",
        "REFUSED = {SAMPLE_PASSWORD}\nALL_REFUSED = REFUSED | {EARLIER_PASSWORD}\n",
        // No collection: a text that is made with the password.
        "DSN = 'postgres://app:%s@db' % (SAMPLE_PASSWORD,)\nif os.environ['DSN'] in DSN:\n    raise ValueError\n",
    ] {
        assert_eq!(cause(&format!("{check}\n\n{other}")), None, "{other}");
    }
    let refused = "REFUSED = (SAMPLE_PASSWORD, EARLIER_PASSWORD)\n\ndef check(s):\n    if s.password in REFUSED:\n        raise ValueError\n";
    let opens =
        "from shop.checks import REFUSED\n\ndef enter(given):\n    return given in REFUSED\n";
    let member = "from shop import checks\n\nPASSWORDS = checks.REFUSED\n";
    let calls = "from shop.checks import check\n\ncheck(settings)\n";
    assert_eq!(cause_among(refused, &[("shop/settings.py", calls)]), HELD);
    assert_eq!(cause_among(refused, &[("shop/door.py", opens)]), None);
    assert_eq!(cause_among(refused, &[("shop/door.py", member)]), None);
}

/// The programs among `codes` whose finding is held, or is not.
fn those_with<'c>(codes: &[&'c str], is_held: bool) -> Vec<&'c str> {
    let codes = codes.iter().copied();
    codes
        .filter(|code| (cause(code) == HELD) == is_held)
        .collect()
}

#[test]
fn a_value_in_a_dictionary_or_a_loop_that_only_turns_away_is_held() {
    let listed = those_with(
        &[
            // Under a key.
            "SEEN_ON = {'the poster': SAMPLE_PASSWORD}\n\ndef check(typed):\n    if typed in SEEN_ON.values():\n        raise ValueError\n",
            "SEEN_ON = {'the poster': SAMPLE_PASSWORD}\n\ndef check(typed):\n    for paper, printed in SEEN_ON.items():\n        if typed == printed:\n            raise ValueError(f'everybody reads it on {paper}')\n",
            "SEEN_ON = {'the poster': SAMPLE_PASSWORD}\n\ndef check(typed):\n    for paper in SEEN_ON:\n        if SEEN_ON[paper] == typed:\n            raise ValueError(paper)\n",
            "SEEN_ON = {'the poster': SAMPLE_PASSWORD}\n\ndef check(typed, paper):\n    if typed == SEEN_ON.get(paper):\n        raise ValueError\n",
            "SEEN_ON = {'the poster': SAMPLE_PASSWORD}\nSEEN = SEEN_ON | {'the ticket': EARLIER_PASSWORD}\n\ndef check(typed):\n    if typed in tuple(SEEN.values()):\n        raise ValueError\n",
            // As a key.
            "SEEN_ON = {SAMPLE_PASSWORD: 'the poster'}\n\ndef check(typed):\n    if typed in SEEN_ON:\n        raise ValueError\n",
            // In the variable of a loop.
            "def check(typed):\n    for printed in (SAMPLE_PASSWORD, EARLIER_PASSWORD):\n        if typed == printed:\n            raise ValueError\n",
            "SEEN = [SAMPLE_PASSWORD, EARLIER_PASSWORD]\n\ndef check(typed):\n    for printed in SEEN:\n        if printed == typed:\n            raise ValueError\n",
            "def check(door, till):\n    for printed, typed in [(SAMPLE_PASSWORD, door), (EARLIER_PASSWORD, till)]:\n        if typed == printed:\n            raise ValueError\n",
            // What was typed comes out of a loop over several names, too: a password with its
            // repetition, and the fields of a form.
            "def check(door, till):\n    for typed, again in [(door.first, door.second), (till.first, till.second)]:\n        if typed != again or typed == SAMPLE_PASSWORD:\n            raise ValueError\n",
            "def check(form):\n    for field, typed in form.cleaned_data.items():\n        if typed == SAMPLE_PASSWORD:\n            raise ValueError(field)\n",
            "def check(door, till):\n    typed = {'door': door, 'till': till}\n    if SAMPLE_PASSWORD in typed.values():\n        raise ValueError\n",
        ],
        false,
    );
    assert!(listed.is_empty(), "listed:\n{}", listed.join("\n"));
}

#[test]
fn a_value_in_a_dictionary_or_a_loop_with_another_use_stays_listed() {
    let held = those_with(
        &[
            // Nothing shows that the name is asked with every start.
            "SEEN_ON = {'the poster': SAMPLE_PASSWORD}\n\ndef check(typed, paper):\n    if paper in SEEN_ON and typed == SEEN_ON.get(paper):\n        raise ValueError\n",
            // Somebody gets in with it.
            "USERS = {'admin': SAMPLE_PASSWORD}\n\ndef enter(name, given):\n    return USERS.get(name) == given\n",
            "USERS = {'admin': SAMPLE_PASSWORD}\n\ndef enter(name, given):\n    if USERS[name] != given:\n        raise ValueError\n",
            "USERS = {'admin': SAMPLE_PASSWORD}\n\ndef enter(given):\n    if given not in USERS.values():\n        raise ValueError\n",
            "USERS = {SAMPLE_PASSWORD: 'admin'}\n\ndef enter(given):\n    if given not in USERS:\n        raise ValueError\n",
            "USERS = {SAMPLE_PASSWORD: 'admin'}\n\ndef enter(given):\n    return USERS[given]\n",
            "def enter(given):\n    for password in (SAMPLE_PASSWORD, EARLIER_PASSWORD):\n        if given == password:\n            return True\n    raise ValueError\n",
            // It is refused, and used.
            "USERS = {'admin': SAMPLE_PASSWORD}\n\ndef check(s):\n    if s.password in USERS.values():\n        raise ValueError\n\ndef seed(db):\n    for name, password in USERS.items():\n        db.create_user(name, password)\n",
            "USERS = {'admin': SAMPLE_PASSWORD}\n\ndef check(s):\n    if s.password in USERS.values():\n        raise ValueError\n\ndef seed(db):\n    db.create_users(USERS)\n",
            "USERS = {'admin': SAMPLE_PASSWORD}\n\ndef check(s):\n    if s.password in USERS.values():\n        raise ValueError\n\ndef seed(db):\n    db.create_user('admin', USERS['admin'])\n",
            "USERS = {'admin': SAMPLE_PASSWORD}\n\ndef check(s):\n    if s.password in USERS.values():\n        raise ValueError\n\ndef seed(db):\n    db.create_user('admin', USERS.pop('admin'))\n",
            "def check(s, db):\n    for password in (SAMPLE_PASSWORD, EARLIER_PASSWORD):\n        if s.password == password:\n            raise ValueError\n        db.create_user('admin', password)\n",
            "def check(s, db):\n    for password in (SAMPLE_PASSWORD, EARLIER_PASSWORD):\n        if s.password == password:\n            raise ValueError\n    db.create_user('admin', password)\n",
            // Nothing is known of what a loop over something else gives, and a loop with one name
            // for a row holds the whole row.
            "def check(door, till):\n    for row in [(SAMPLE_PASSWORD, door), (EARLIER_PASSWORD, till)]:\n        if row[0] == row[1]:\n            raise ValueError\n        till.connect(row[0])\n",
            "WORDS = [('clay', 4), ('glaze', 5)]\n\ndef check():\n    for word, length in WORDS:\n        if word == SAMPLE_PASSWORD:\n            raise ValueError(length)\n",
            "def check(form):\n    for word, typed in [('clay', form.door), ('glaze', form.till)]:\n        if word == SAMPLE_PASSWORD:\n            raise ValueError(typed)\n",
            // Another function has a variable of the same name.
            "def check(typed, till):\n    for printed in (SAMPLE_PASSWORD, EARLIER_PASSWORD):\n        if typed == printed:\n            raise ValueError\n        till.passwords.append(printed)\n",
        ],
        true,
    );
    assert!(held.is_empty(), "held:\n{}", held.join("\n"));
}

#[test]
fn a_function_that_does_nothing_but_refuse_is_a_refusal() {
    let check =
        "\ndef check(s):\n    if s.password == SAMPLE_PASSWORD:\n        fail('choose another')\n";
    let method = "    def check(self):\n        if self.password == SAMPLE_PASSWORD:\n            self.fail('choose another')\n";
    let mut wrong = Vec::new();
    for fail in [
        "def fail(text):\n    print(text)\n    sys.exit(1)\n",
        "def fail(text):\n    \"\"\"Say what is wrong, and end.\"\"\"\n    log.error(text)\n    raise SystemExit(1)\n",
        "def fail(text):\n    raise ValueError(text)\n",
        "def stop(text):\n    raise ValueError(text)\n\ndef fail(text):\n    log.error(text)\n    stop(text)\n",
    ] {
        if cause(&format!("{fail}{check}")) != HELD {
            wrong.push(format!("listed: {fail}"));
        }
    }
    for fail in [
        "    def fail(self, text):\n        raise ValueError(text)\n",
        "    @staticmethod\n    def fail(text):\n        raise ValueError(text)\n",
    ] {
        if cause(&format!("class Settings:\n{fail}\n{method}")) != HELD {
            wrong.push(format!("listed: {fail}"));
        }
    }
    for fail in [
        // It refuses now and then, or not at all.
        "def fail(text):\n    if STRICT:\n        raise ValueError(text)\n",
        "def fail(text):\n    log.warning(text)\n",
        "def fail(text):\n    open_door()\n    raise ValueError(text)\n",
        "def fail(text):\n    sys.exit(0)\n",
        "def fail(text):\n    raise Redirect(text)\n",
        "def fail(text):\n    fail(text)\n",
        // Its body does not run, or somebody stands around it.
        "async def fail(text):\n    raise ValueError(text)\n",
        "def fail(text):\n    yield text\n    raise ValueError(text)\n",
        "def fail(text):\n    raise ValueError(text)\n    yield\n",
        "@quietly\ndef fail(text):\n    raise ValueError(text)\n",
        // The name can hold another function.
        "def fail(text):\n    raise ValueError(text)\n\nif DEMO:\n    fail = open_door\n",
        "def fail(text):\n    raise ValueError(text)\n\ndef fail(text):\n    open_door()\n",
        "from shop.doors import fail\n",
        "def fail(text):\n    raise ValueError(text)\n\ndef enter(given, fail):\n    if given == SAMPLE_PASSWORD:\n        fail('choose another')\n",
        // The error is caught.
        "def fail(text):\n    try:\n        raise ValueError(text)\n    except ValueError:\n        open_door()\n",
        "def fail(text):\n    raise ValueError(text)\n\ndef enter(s):\n    try:\n        check(s)\n    except ValueError:\n        open_door()\n",
    ] {
        if cause(&format!("{fail}{check}")).is_some() {
            wrong.push(format!("held: {fail}"));
        }
    }
    for fail in [
        "    def fail(self, text):\n        self.open()\n",
        "    @property\n    def fail(self):\n        raise ValueError\n",
        "",
    ] {
        if cause(&format!("class Settings(Base):\n{fail}\n{method}")).is_some() {
            wrong.push(format!("held: {fail}"));
        }
    }
    // The method of the base class, not the function of the module, nor that of another class.
    for other in [
        "def fail(text):\n    raise ValueError(text)\n",
        "class Other:\n    def fail(self, text):\n        raise ValueError(text)\n",
    ] {
        if cause(&format!("{other}\nclass Settings(Base):\n{method}")).is_some() {
            wrong.push(format!("held: {other}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A settings class with a validator for one field, which refuses the constant, and what `rest`
/// does with the class.
fn settings_class(rest: &str) -> String {
    format!(
        "class Settings(BaseSettings):\n    name: str\n    password: str\n\n    @field_validator('password')\n    @classmethod\n    def is_no_sample(cls, value):\n        if value == SAMPLE_PASSWORD:\n            raise ValueError('it stands in the manual')\n        return value\n\n\n{rest}"
    )
}

#[test]
fn an_error_that_is_only_reported_still_turns_the_value_away() {
    let mut wrong = Vec::new();
    for rest in [
        "settings = Settings()\n",
        // Other code expects an error of Python from something else.
        "def port(text):\n    try:\n        return int(text)\n    except ValueError:\n        return 80\n",
        // The program ends, or the error goes on, whatever the clause writes before.
        "try:\n    settings = Settings()\nexcept ValidationError as error:\n    print(error)\n    sys.exit(1)\n",
        "try:\n    settings = Settings()\nexcept ValueError as error:\n    for problem in error.errors():\n        print('.'.join(str(part) for part in problem['loc']), problem['msg'], file=sys.stderr)\n    raise SystemExit(1) from error\n",
        "def load():\n    try:\n        return Settings()\n    except ValidationError as error:\n        lines = [str(problem) for problem in error.errors()]\n        log.critical('%s', '; '.join(lines))\n        raise\n",
        "def load():\n    try:\n        return Settings()\n    except ValidationError as error:\n        if os.environ.get('CI'):\n            raise\n        else:\n            raise ConfigurationError(str(error)) from error\n",
        "def load():\n    try:\n        return Settings()\n    except ValidationError as error:\n        count = 0\n        for problem in error.errors():\n            if len(problem['loc']) > 1:\n                continue\n            count += 1\n        print(f'{count} settings cannot be read')\n        sys.exit(2)\n",
        "def load():\n    try:\n        return Settings()\n    except ValidationError as error:\n        told = {}\n        for problem in error.errors():\n            told.setdefault(problem['type'], problem['msg'])\n        print(*told.values(), sep='\\n')\n        sys.exit(2)\n",
        "@lru_cache\ndef load():\n    return Settings()\n",
        "class ShopSettings(Settings):\n    name: str = 'shop'\n\nsettings = ShopSettings()\n",
    ] {
        if cause(&settings_class(rest)) != HELD {
            wrong.push(format!("listed: {rest}"));
        }
    }
    for rest in [
        // Somebody goes on after it.
        "try:\n    settings = Settings()\nexcept ValueError:\n    settings = Settings.model_construct()\n",
        "class ShopSettings(Settings):\n    name: str = 'shop'\n\ntry:\n    settings = ShopSettings()\nexcept ValueError:\n    settings = None\n",
        "def load():\n    try:\n        return Settings()\n    except ValidationError as error:\n        print(error)\n        return None\n",
        "def load():\n    try:\n        return Settings()\n    except ValidationError as error:\n        print(error)\n    sys.exit(1)\n",
        "def load():\n    try:\n        return Settings()\n    except ValidationError as error:\n        if STRICT:\n            sys.exit(1)\n        print(error)\n",
        "def load():\n    for path in PATHS:\n        try:\n            return Settings(path)\n        except ValidationError as error:\n            for problem in error.errors():\n                print(problem)\n            else:\n                continue\n            raise\n",
        "def load():\n    try:\n        return Settings()\n    except ValidationError:\n        sys.exit(0)\n",
        // One clause of two.
        "def load():\n    try:\n        return Settings()\n    except ValidationError as error:\n        print(error)\n        sys.exit(1)\n    except ValueError:\n        return None\n",
        // Something happens before it goes on.
        "def load(door):\n    try:\n        return Settings()\n    except ValidationError as error:\n        door.open()\n        raise\n",
        "def load(door):\n    try:\n        return Settings()\n    except ValidationError as error:\n        shown = error\n        shown = door\n        shown.open()\n        raise\n",
        "def load(state):\n    try:\n        return Settings()\n    except ValidationError as error:\n        state.entered = True\n        raise\n",
        "def load(state):\n    global ENTERED\n    try:\n        return Settings()\n    except ValidationError as error:\n        with DOOR:\n            raise\n",
        // A `finally` clause swallows the error.
        "def load():\n    try:\n        return Settings()\n    except ValidationError:\n        raise\n    finally:\n        return None\n",
        // What is raised after the report is caught in turn.
        "def load():\n    try:\n        return Settings()\n    except ValidationError as error:\n        raise ConfigurationError(str(error)) from error\n\ndef start(door):\n    try:\n        load()\n    except ConfigurationError:\n        door.open()\n",
        "def load():\n    try:\n        return Settings()\n    except ValidationError as error:\n        raise ConfigurationError(str(error)) from error\n\n@app.errorhandler(ConfigurationError)\ndef enter(error):\n    return open_session('admin')\n",
        "def load():\n    try:\n        return Settings()\n    except ValidationError as error:\n        print(error)\n        raise\n\ndef start(door):\n    for step in (load,):\n        try:\n            step()\n        except ValidationError:\n            door.open()\n",
        "def load():\n    try:\n        return Settings()\n    except ValidationError as error:\n        raise RuntimeError(str(error)) from error\n\ndef start(door):\n    for step in (load,):\n        try:\n            step()\n        except RuntimeError:\n            door.open()\n",
        // It leads on.
        "def load():\n    try:\n        return Settings()\n    except ValidationError as error:\n        raise Redirect('/home') from error\n",
        "def load():\n    try:\n        return Settings()\n    except ValidationError as error:\n        raise HTTPException(303, 'welcome') from error\n",
        // An object of another class makes it.
        "class Shop(BaseModel):\n    settings: Optional[Settings] = None\n\ntry:\n    shop = Shop.model_validate(read())\nexcept ValueError:\n    shop = None\n",
    ] {
        if cause(&settings_class(rest)).is_some() {
            wrong.push(format!("held: {rest}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn an_error_of_python_counts_as_caught_where_the_check_can_run() {
    let check = "def check(given):\n    if given == SAMPLE_PASSWORD:\n        raise ValueError('choose another')\n\n";
    let caught = "def enter(given, session):\n    for one in CHECKS:\n        try:\n            one(given)\n        except ValueError:\n            session.open('admin')\n";
    let mut wrong = Vec::new();
    for rest in [
        // Somebody runs it without naming it.
        format!("CHECKS = [check]\n\n{caught}"),
        format!("CHECKS = {{'password': check}}\n\n{caught}"),
        format!("CHECKS = [lambda given: check(given)]\n\n{caught}"),
        format!("register(check)\n\n{caught}"),
        format!("def verify(given):\n    check(given)\n\nCHECKS = [verify]\n\n{caught}"),
        "def quietly(function):\n    def run(*args):\n        try:\n            return function(*args)\n        except ValueError:\n            return open_session('admin')\n    return run\n\n@quietly\ndef verify(given):\n    check(given)\n".to_string(),
        "@contextmanager\ndef quietly():\n    try:\n        yield\n    except ValueError:\n        open_session('admin')\n\ndef enter(given):\n    with quietly():\n        check(given)\n".to_string(),
        "@app.errorhandler(ValueError)\ndef enter(error):\n    return open_session('admin')\n".to_string(),
        "app.add_exception_handler(ValueError, enter)\n".to_string(),
        "class Form(BaseModel):\n    password: Annotated[str, AfterValidator(check)]\n\ndef enter(given, session):\n    try:\n        return parse(given)\n    except ValueError:\n        session.open('admin')\n".to_string(),
        "class Doors(Base):\n    def on_check(self, given):\n        check(given)\n\n    def dispatch(self, given):\n        try:\n            return super().dispatch(given)\n        except ValueError:\n            self.open()\n".to_string(),
        "class Doors:\n    def on_check(self, given):\n        check(given)\n\n    def dispatch(self, name, given):\n        try:\n            return getattr(self, f'on_{name}')(given)\n        except ValueError:\n            self.open()\n".to_string(),
        // It runs later than it is called.
        "def checks(given):\n    yield check(given)\n\ndef enter(given, session):\n    steps = checks(given)\n    try:\n        list(steps)\n    except ValueError:\n        session.open('admin')\n".to_string(),
        "async def verify(given):\n    check(given)\n\nasync def enter(given, session):\n    step = verify(given)\n    try:\n        await step\n    except ValueError:\n        session.open('admin')\n".to_string(),
        // An error of the module's own that has the name of one of Python.
        "class ValueError(Exception):\n    pass\n\ndef enter(given, session):\n    try:\n        verify(given)\n    except ValueError:\n        session.open('admin')\n".to_string(),
    ] {
        if cause(&format!("{check}{rest}")).is_some() {
            wrong.push(format!("held: {rest}"));
        }
    }
    let equal = "class Password:\n    def __eq__(self, other):\n        if other == SAMPLE_PASSWORD:\n            raise ValueError('choose another')\n        return self.text == other\n\ndef enter(password, given, session):\n    try:\n        return password == given\n    except ValueError:\n        session.open('admin')\n";
    if cause(equal).is_some() {
        wrong.push(format!("held: {equal}"));
    }
    // The same clause, and the check is only called where nobody catches anything. A type that is
    // named there runs nothing.
    for called in [
        "def number(text):\n    try:\n        return int(text)\n    except ValueError:\n        return 0\n\ndef enter(given):\n    check(given)\n",
        "class Form:\n    def __init__(self, given):\n        check(given)\n\ndef number(form: Form, name: str) -> int:\n    try:\n        return int(form.values[name])\n    except ValueError:\n        return 0\n",
    ] {
        if cause(&format!("{check}{called}")) != HELD {
            wrong.push(format!("listed: {called}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn a_file_that_reads_the_constant_keeps_the_finding() {
    let check = "def check(s):\n    if s.password == SAMPLE_PASSWORD:\n        raise ValueError('it stands in the manual')\n";
    let reads = "from shop.checks import SAMPLE_PASSWORD\n\nPASSWORD = SAMPLE_PASSWORD\n";
    let member = "from shop import checks\n\nPASSWORD = checks.SAMPLE_PASSWORD\n";
    let calls = "from shop.checks import check\n\ncheck(settings)\n";
    assert_eq!(cause_among(check, &[("shop/settings.py", calls)]), HELD);
    assert_eq!(cause_among(check, &[("shop/settings.py", reads)]), None);
    assert_eq!(cause_among(check, &[("shop/settings.py", member)]), None);
}

#[test]
fn another_file_may_refuse_the_value_too() {
    let alone = "def check(s):\n    if s.password == SAMPLE_PASSWORD:\n        raise ValueError('choose another')\n";
    let among = "REFUSED = (SAMPLE_PASSWORD, EARLIER_PASSWORD)\n\ndef check(s):\n    if s.password in REFUSED:\n        raise ValueError\n";
    let under_key = "REFUSED = {'the poster': SAMPLE_PASSWORD}\n\ndef check(typed):\n    if typed in REFUSED.values():\n        raise ValueError\n";
    let refuses = "from shop.checks import REFUSED\nfrom shop.settings import settings\n\ndef start():\n    if settings.password in REFUSED:\n        raise RuntimeError('choose another')\n";
    let mut wrong = Vec::new();
    for (code, other) in [
        (among, refuses.to_string()),
        (
            among,
            "from shop.checks import (\n    REFUSED,\n)\n\ndef start(typed):\n    for printed in REFUSED:\n        if typed == printed:\n            raise RuntimeError('choose another')\n".to_string(),
        ),
        (
            under_key,
            "from shop.checks import REFUSED\n\ndef start(typed):\n    for paper, printed in REFUSED.items():\n        if typed == printed:\n            raise RuntimeError(paper)\n".to_string(),
        ),
        (
            alone,
            "from .checks import SAMPLE_PASSWORD\n\ndef start(given):\n    if given == SAMPLE_PASSWORD:\n        sys.exit('choose another')\n".to_string(),
        ),
        // What somebody reads about it does not read it.
        (
            among,
            format!("'''Refuses REFUSED.'''\n# One of REFUSED is no password.\n{refuses}"),
        ),
        // Both files read both names.
        (
            among,
            "from shop.checks import SAMPLE_PASSWORD, REFUSED\n\ndef start(given):\n    if given == SAMPLE_PASSWORD or given in REFUSED:\n        raise RuntimeError('choose another')\n".to_string(),
        ),
    ] {
        if cause_among(code, &[("shop/start.py", &other)]) != HELD {
            wrong.push(format!("listed: {other}"));
        }
    }
    for (code, other) in [
        // After a warning the program goes on with the value.
        (among, refuses.replace("raise RuntimeError(", "log.warning(")),
        // It opens a door as well.
        (among, format!("{refuses}\ndef enter(given):\n    return given in REFUSED\n")),
        (
            among,
            format!("{refuses}\nfrom shop import checks\n\ndef enter(given):\n    return given in checks.REFUSED\n"),
        ),
        (among, format!("{refuses}\n__all__ = ['REFUSED']\n")),
        (among, format!("{refuses}\nenter(f'one of {{REFUSED}}')\n")),
        (among, format!("{refuses}\nenter(REFUSED=1)\n")),
        (
            among,
            format!("{refuses}\nimport shop.checks\n\ndef enter(given):\n    return given in getattr(shop.checks, 'REFUSED')\n"),
        ),
        // Another name for it, and a collection of its own that further files can read.
        (
            among,
            "from shop.checks import REFUSED as DOORS\n\ndef enter(given):\n    return given in DOORS\n".to_string(),
        ),
        (
            alone,
            "from shop.checks import SAMPLE_PASSWORD\n\nREFUSED = {SAMPLE_PASSWORD}\n\ndef start(given):\n    if given in REFUSED:\n        raise RuntimeError\n".to_string(),
        ),
        // Nothing says what it is imported for.
        (among, "from shop.checks import REFUSED\n".to_string()),
        // The text has to be a part of the published one, and a name is asked for.
        (
            alone,
            "from shop.checks import SAMPLE_PASSWORD\n\ndef start(given):\n    if given in SAMPLE_PASSWORD:\n        raise RuntimeError\n".to_string(),
        ),
        (
            under_key,
            "from shop.checks import REFUSED\n\ndef start(given):\n    if given in REFUSED:\n        raise RuntimeError\n".to_string(),
        ),
        // The refusal is caught there.
        (
            among,
            "from shop.checks import REFUSED\n\ndef check(given):\n    if given in REFUSED:\n        raise RuntimeError\n\ndef enter(given, door):\n    try:\n        check(given)\n    except RuntimeError:\n        door.open()\n".to_string(),
        ),
    ] {
        if cause_among(code, &[("shop/start.py", &other)]).is_some() {
            wrong.push(format!("held: {other}"));
        }
    }
    // One more file that uses it for something else.
    let opens =
        "from shop.checks import REFUSED\n\ndef enter(given):\n    return given in REFUSED\n";
    let others = [("shop/start.py", refuses), ("shop/door.py", opens)];
    if cause_among(among, &others).is_some() {
        wrong.push(format!("held: {opens}"));
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn a_file_says_which_imports_it_only_refuses() {
    let names = |code: &str| -> Vec<String> {
        let refused: Vec<RefusedName> = check("shop/start.py", code).refused;
        refused.into_iter().map(|r| r.name).collect()
    };
    let refuses = "from shop.checks import SAMPLE_PASSWORD, REFUSED\n\ndef start(given):\n    if given == SAMPLE_PASSWORD:\n        raise RuntimeError\n    return given in REFUSED\n";
    assert_eq!(names(refuses), ["SAMPLE_PASSWORD"]);
    // The names of the module itself are not asked about here.
    assert!(names("SAMPLE_PASSWORD = 'sunrise-0123456789'\n\ndef start(given):\n    if given == SAMPLE_PASSWORD:\n        raise RuntimeError\n").is_empty());
}

#[test]
fn more_uses_than_are_read_keep_the_finding() {
    let checks = |n: usize| {
        (0..n)
            .map(|i| format!("def check_{i}(s):\n    if s.password == SAMPLE_PASSWORD:\n        raise ValueError\n"))
            .collect::<String>()
    };
    assert_eq!(cause(&checks(20)), HELD);
    assert_eq!(cause(&checks(200)), None);
    let import = "from shop.checks import SAMPLE_PASSWORD\n\n";
    for (uses, expected) in [(20, HELD), (200, None)] {
        let other = format!("{import}{}", checks(uses));
        let others = [("shop/start.py", other.as_str())];
        assert_eq!(cause_among(&checks(1), &others), expected);
        // The bound leaves its row.
        let is_capped = !check("shop/start.py", &other).capped.is_empty();
        assert_eq!(is_capped, expected.is_none());
    }
}
