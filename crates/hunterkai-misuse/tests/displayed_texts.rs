//! Texts that people read, in every form in which applications keep them: a caption under the key
//! `password` is no password. A real one keeps its finding, also between texts.
//!
//! Every text, name and key here is made up.

use hunterkai_core::{BlockingCause, FileKind};
use hunterkai_misuse::{FileInput, MisuseFinding, check_file};

fn secrets(path: &str, src: &str) -> Vec<MisuseFinding> {
    secrets_in(path, src.as_bytes())
}

fn secrets_in(path: &str, bytes: &[u8]) -> Vec<MisuseFinding> {
    let kind = FileKind::from_path(path);
    let units = hunterkai_parse::parse_file(kind, bytes, 512).unwrap_or_default();
    let mut found = check_file(&FileInput {
        path,
        kind,
        bytes,
        units: &units,
    });
    found.retain(|f| f.rule_id.ends_with(".hardcoded-secret"));
    found
}

/// Nothing is reported.
fn assert_text(path: &str, src: &str) {
    let found = secrets(path, src);
    assert!(found.is_empty(), "{path}: {found:?}");
}

/// Reported as misuse present, `count` times.
fn assert_listed(path: &str, src: &str, count: usize) {
    let found = secrets(path, src);
    let listed = found.iter().filter(|f| f.blocking_cause.is_none());
    assert_eq!(listed.count(), count, "{path}: {found:?}");
}

/// Held at Plausible, `count` times, each with a sentence that says why.
fn assert_undecided(path: &str, src: &str, count: usize) {
    let found = secrets(path, src);
    assert_eq!(found.len(), count, "{path}: {found:?}");
    for f in &found {
        let cause = f.blocking_cause;
        assert_eq!(cause, Some(BlockingCause::AssumedSafeUse), "{path}");
        assert!(f.message.contains("cannot confirm"), "{path}");
    }
}

/// Is `caption` a word that could be a password people chose?
fn is_plain(caption: &str) -> bool {
    matches!(caption, "Wachtwoord" | "Mot-de-passe")
}

/// The flat catalogue of a lending library: `caption` stands beside the field for the password of
/// a reader's card, and beside the one for the passphrase of a locker.
fn flat(caption: &str, others: [&str; 5]) -> String {
    let [greeting, account, enter, advice, leave] = others;
    let entries = [
        ("desk.greeting", greeting),
        ("desk.cardPassword", caption),
        ("desk.account", account),
        ("desk.advice", advice),
        ("shelf.enter", enter),
        ("shelf.lockerPassphrase", caption),
        ("shelf.leave", leave),
    ];
    let lines = entries.map(|(key, text)| format!("  \"{key}\": \"{text}\""));
    format!("{{\n{}\n}}\n", lines.join(",\n"))
}

/// Captions of a password field with four other texts, by language tag.
const CATALOGUES: [(&str, &str, [&str; 5]); 17] = [
    (
        "de",
        "Kennwort:",
        [
            "Willkommen zurück",
            "Benutzername",
            "Anmelden",
            "Brauchen Sie Hilfe?",
            "Zurück",
        ],
    ),
    (
        "nl",
        "Wachtwoord",
        [
            "Welkom terug",
            "Gebruiker",
            "Aanmelden",
            "Heb je hulp nodig?",
            "Ga terug",
        ],
    ),
    (
        "es_MX",
        "Contraseña",
        [
            "Hola de nuevo",
            "Usuario",
            "Entrar",
            "¿Necesitas ayuda?",
            "Volver",
        ],
    ),
    (
        "ca",
        "Contrase\\u00f1a:",
        [
            "Hola de nou",
            "Usuari",
            "Entra",
            "Et cal ajuda?",
            "Torna enrere",
        ],
    ),
    (
        "fr",
        "Mot-de-passe",
        [
            "Bon retour",
            "Nom d'utilisateur",
            "Connexion",
            "Besoin d'aide ?",
            "Retour",
        ],
    ),
    (
        "tr",
        "Şifre",
        [
            "Tekrar hoş geldiniz",
            "Kullanıcı",
            "Giriş",
            "Yardım gerekli mi?",
            "Geri",
        ],
    ),
    (
        "pl",
        "Hasło:",
        [
            "Witaj ponownie",
            "Użytkownik",
            "Zaloguj",
            "Potrzebujesz pomocy?",
            "Wróć",
        ],
    ),
    (
        "ru",
        "Пароль",
        [
            "С возвращением",
            "Пользователь",
            "Войти",
            "Нужна помощь?",
            "Назад",
        ],
    ),
    (
        "el",
        "Κωδικός",
        [
            "Καλώς ήρθες πάλι",
            "Χρήστης",
            "Σύνδεση",
            "Χρειάζεσαι βοήθεια;",
            "Πίσω",
        ],
    ),
    (
        "ar",
        "كلمة\u{a0}المرور",
        [
            "مرحبا بعودتك",
            "المستخدم",
            "دخول",
            "هل تحتاج مساعدة؟",
            "رجوع",
        ],
    ),
    (
        "he",
        "סיסמה:",
        ["ברוך שובך", "משתמש", "כניסה", "צריך עזרה?", "חזרה"],
    ),
    (
        "fa",
        "گذرواژه\u{200c}ها",
        ["خوش آمدید", "کاربر", "ورود", "کمک لازم است؟", "بازگشت"],
    ),
    (
        "hi",
        "पासवर्ड",
        ["वापसी पर स्वागत", "उपयोगकर्ता", "प्रवेश", "मदद चाहिए?", "वापस"],
    ),
    (
        "ja",
        "パスワードを入力",
        [
            "おかえりなさい",
            "利用者",
            "ログイン",
            "お困りですか",
            "戻る",
        ],
    ),
    (
        "zh-Hant-TW",
        "密碼：",
        ["歡迎回來", "使用者", "登入", "需要幫助嗎", "返回"],
    ),
    (
        "ko",
        "비밀번호",
        [
            "다시 오셨군요",
            "사용자",
            "로그인",
            "도움이 필요하세요?",
            "뒤로",
        ],
    ),
    (
        "th",
        "รหัสผ่าน",
        ["ยินดีต้อนรับกลับ", "ผู้ใช้", "เข้าสู่ระบบ", "ต้องการความช่วยเหลือ", "กลับ"],
    ),
];

#[test]
fn captions_of_every_language_and_script_are_texts() {
    for (tag, caption, others) in CATALOGUES {
        let src = flat(caption, others);
        for path in [
            format!("web/texts/{tag}.json"),
            format!("web/ui/strings_{tag}.json"),
            format!("web/texts/sign-in.{tag}.json5"),
        ] {
            if is_plain(caption) {
                assert_undecided(&path, &src, 2);
            } else {
                assert_text(&path, &src);
            }
        }
        // A plain word in a long table of texts is one of them.
        let more: String = (0..30)
            .map(|n| format!("  \"help.line{n}\": \"{}\",\n", others[0]))
            .collect();
        let long = src.replacen("{\n", &format!("{{\n{more}"), 1);
        assert_text(&format!("web/texts/{tag}.json"), &long);
        // A folder alone does not say that much, nor does a name that may be the name of a site.
        let folder = format!("web/texts/{tag}/sign-in.json");
        // The rules read no value with less than six characters, or with a space in it.
        let is_read = caption.chars().count() > 5 && !caption.contains(char::is_whitespace);
        let count = if is_read { 2 } else { 0 };
        assert_undecided(&folder, &src, count);
        assert_undecided(&folder, &long, count);
        if tag.len() == 2 {
            assert_undecided(&format!("web/ui/shop.{tag}.json"), &long, count);
        }
    }
}

#[test]
fn a_folder_with_the_letters_of_a_language_hides_no_password() {
    let module = "APP_TITLE = \"Harbor Portal\"\nSUPPORT = \"Ask the team\"\nGREETING = \"Welcome \
                  back\"\nDEFAULT_PASSWORD = \"Sommerregen\"\n";
    assert_undecided("my/portal.py", module, 1);
    let config = "title: Harbor Portal\nsupport: Ask the team\ngreeting: Welcome \
                  back\nadmin_password: Sommerregen\n";
    assert_undecided("hr/portal.yaml", config, 1);
    // Hardly a text stands beside it.
    let modes = "ROLE = \"editor\"\nMODE = \"nightly\"\nAPP_NAME = \"harbor\"\nSCHEME = \
                 \"dark\"\nDEFAULT_PASSWORD = \"Sommerregen\"\n";
    assert_listed("my/portal.py", modes, 1);
    assert_listed("app/portal.py", modes, 1);
}

#[test]
fn a_catalogue_without_a_language_in_its_name_is_undecided() {
    for (_, caption, others) in CATALOGUES {
        let src = flat(caption, others).replace("shelf.lockerPassphrase", "shelf.sign");
        let listed = |path: &str| {
            let found = secrets(path, &src);
            found.iter().filter(|f| f.blocking_cause.is_none()).count()
        };
        assert_eq!(listed("web/ui-strings.json"), 0, "{caption}");
        // Where the file does not say what it holds, a plain word needs more texts around it.
        let expected = usize::from(is_plain(caption));
        assert_eq!(listed("web/sign-in.json"), expected, "{caption}");
    }
    let more: String = (0..12)
        .map(|n| format!("  \"help.line{n}\": \"Zo werkt het hier\",\n"))
        .collect();
    let src = format!("{{\n{more}  \"desk.cardPassword\": \"Wachtwoord\"\n}}\n");
    assert_undecided("web/ui-strings.json", &src, 1);
}

#[test]
fn every_format_of_a_catalogue_is_read() {
    // Nested JSON, one object for each language.
    assert_text(
        "web/ui-strings.json",
        r#"{
  "sv": {
    "signIn": {"title": "Välkommen tillbaka", "password": "Lösenord", "submit": "Logga in nu"},
    "mail": {"hint": "Vi skriver till dig", "back": "Tillbaka"}
  },
  "fi": {
    "signIn": {"title": "Tervetuloa takaisin", "password": "Salasana:", "submit": "Kirjaudu sisään"},
    "mail": {"hint": "Kirjoitamme sinulle pian", "back": "Takaisin"}
  }
}
"#,
    );
    // YAML with the language as its root, and with flat keys.
    assert_text(
        "app/texts/sign_in.yml",
        "# Texts of the sign-in page\nda:\n  sign_in:\n    title: Velkommen tilbage igen\n    \
         password: \"Adgangskode:\"\n    hints:\n      - Glemt din kode?\n    submit: Log ind nu\n  \
         mail:\n    back: Gå tilbage\n    help: Har du brug for hjælp?\n",
    );
    assert_text(
        "app/texts/it.yaml",
        "sign_in.title: \"Bentornato a casa\"\nsign_in.password: 'Parola-chiave:'\nsign_in.help: \
         Serve una mano?\nsign_in.submit: Entra adesso\n",
    );
    assert_text(
        "app/texts/active.nb.toml",
        "[signIn]\ntitle = \"Velkommen tilbake igjen\"\npassword = \"Passord:\"\n\n[mail]\nback = \
         \"Gå tilbake\"\nhelp = \"Trenger du hjelp?\"\n",
    );
    // Java writes letters outside Latin-1 as escapes.
    assert_text(
        "src/main/resources/Texts_cs_CZ.properties",
        "signIn.title=V\\u00edtejte zp\\u011bt\nsignIn.password=Heslo\\:\nsignIn.newPassword=Nov\\u00e9-heslo\n\
         signIn.help=Pot\\u0159ebujete pomoc?\nsignIn.submit=P\\u0159ihl\\u00e1sit se\n",
    );
    // The formats of translation tools hold their texts under keys that name no field.
    assert_text(
        "app/texts/de.po",
        "msgid \"signIn.password\"\nmsgstr \"Kennwort:\"\n",
    );
    assert_text(
        "lib/texts/app_de.arb",
        "{\"@@locale\": \"de\", \"password\": \"Kennwort:\", \"title\": \"Willkommen zurück\"}\n",
    );
    assert_text(
        "app/texts/de.xliff",
        "<unit id=\"password\"><source>Password:</source><target>Kennwort:</target></unit>\n",
    );
}

#[test]
fn message_modules_are_texts() {
    let js = r#"
export const labelsPt = {
  shelf: {
    free: (n) => `Restam ${n} cacifos`,
    lockerPassphrase: "Senha:",
    advice: "Pergunte ao balcão",
  },
  desk: { cardPassword: "Palavra-passe:", greeting: "A biblioteca abriu", enter: "Pode entrar" },
};
"#;
    assert_text("src/ui/captions.ts", js);
    assert_text("src/ui/captions.js", js);
    assert_text(
        "src/ui/pt.ts",
        &js.replace("labelsPt", "captions")
            .replace("};\n", "} as const;\n"),
    );
    assert_text(
        "bot/captions.py",
        r#"
CAPTIONS = {
    "hu": {
        "title": "Üdvözöljük újra itt",
        "password": "Jelszó",
        "submit": "Belépés most",
    },
    "ro": {
        "title": "Bine ai revenit",
        "password": "Parola:",
        "submit": "Intră în cont",
    },
}
"#,
    );
    // The constants of a module stand beside whatever else the module does.
    assert_undecided(
        "bot/captions_fi.py",
        "TITLE = \"Tervetuloa takaisin\"\nCARD_PASSWORD = \"Salasana:\"\nSUBMIT = \"Kirjaudu \
         sisään\"\nHELP = \"Tarvitsetko apua?\"\nBACK = \"Mene takaisin\"\n",
        1,
    );
    let called = "CAPTIONS_DE = dict(title=\"Willkommen zurück\", password=\"Kennwort:\", \
                  help=\"Brauchen Sie Hilfe?\", submit=\"Jetzt anmelden\")\n";
    assert_text("bot/captions.py", called);
    assert_undecided("bot/captions.py", &called.replace("_DE", ""), 1);
}

#[test]
fn a_password_between_settings_is_listed_also_as_an_ordinary_word() {
    // Settings of a shop, with the texts it shows. A country or a language names the file.
    let settings = r#"{
  "title": "Unser kleiner Laden",
  "welcome": "Willkommen bei uns",
  "imprint": "Angaben nach dem Gesetz",
  "relayHost": "mail.internal",
  "relayUser": "versand",
  "relayPassword": "Sommerregen",
  "footer": "Alle Rechte vorbehalten"
}
"#;
    for path in ["config/shop.json", "config/de.json", "config/de/shop.json"] {
        assert_listed(path, settings, 1);
        assert_listed(path, &settings.replace("Sommerregen", "Müllerstraße"), 1);
        // The user beside it is enough, and so is a port.
        let user = settings.replace("  \"relayHost\": \"mail.internal\",\n", "");
        assert_listed(path, &user, 1);
        let port = user.replace("\"relayUser\": \"versand\"", "\"relayPort\": 587");
        assert_listed(path, &port, 1);
    }
    assert_listed(
        "config/fr.yaml",
        "shop:\n  title: Notre petite boutique\n  welcome: Bienvenue chez nous\nrelay:\n  host: \
         mail.internal\n  port: 587\n  password: Tournesol\n",
        1,
    );
    assert_listed(
        "config/shop_it.properties",
        "title=Il nostro negozio\nwelcome=Benvenuti da noi\nfooter=Tutti i diritti \
         riservati\nrelay.host=mail.internal\nrelay.password=Girasole\n",
        1,
    );
    assert_listed(
        "config/de.toml",
        "title = \"Unser kleiner Laden\"\nwelcome = \"Willkommen bei uns\"\n\n[database]\nurl = \
         \"postgres://db.internal/shop\"\npassword = \"Sommerregen\"\n",
        1,
    );
    assert_listed(
        "shop/settings_de.py",
        "TITLE = \"Unser kleiner Laden\"\nWELCOME = \"Willkommen bei uns\"\nFOOTER = \"Alle Rechte \
         vorbehalten\"\nRELAY_HOST = \"mail.internal\"\nRELAY_PASSWORD = \"Sommerregen\"\n",
        1,
    );
    assert_listed(
        "shop/settings_de.py",
        "import os\n\nSHOP = {\n    \"title\": \"Unser kleiner Laden\",\n    \"welcome\": \
         \"Willkommen bei uns\",\n    \"imprint\": \"Angaben nach dem Gesetz\",\n    \"relay_user\": \
         os.environ[\"RELAY_USER\"],\n    \"relay_password\": \"Sommerregen\",\n}\n",
        1,
    );
    // Passwords people chose, one for each service, are words as well.
    let chosen = r#"{
  "shopPassword": "Sommerregen",
  "mailPassword": "Müllerstraße",
  "ticketPassword": "Grüner Winterwald",
  "greeting": "Willkommen bei uns",
  "archivePassword": "Morgentau"
}
"#;
    let found = secrets("config/de.json", chosen);
    assert!(found.len() >= 3, "{found:?}");
    assert!(found.iter().all(|f| f.blocking_cause.is_none()));
    // Two entries are no table.
    assert_listed("config/de.json", "{\"password\": \"Sommerregen\"}\n", 1);
}

/// `count` lines of texts for a JSON object.
fn texts(count: usize) -> String {
    (0..count)
        .map(|n| format!("  \"help.line{n}\": \"So geht das hier\",\n"))
        .collect()
}

#[test]
fn a_password_beside_one_word_settings_is_listed_also_between_many_texts() {
    for password in ["Sommerregen", "Blütenstaub", "Libertà", "Sommer?"] {
        let settings = format!(
            "\"relay\": {{\"host\": \"mailserver\", \"user\": \"versand\", \"password\": \"{password}\"}}"
        );
        let src = format!("{{\n{}  {settings}\n}}\n", texts(40));
        assert_listed("config/de.json", &src, 1);
        let yaml = format!(
            "database:\n  user: versand\n  name: laden\n  engine: postgres\n  password: {password}\n"
        );
        for path in [
            "config/de.yaml",
            "config/shop.de.yaml",
            "deploy/de/settings.yaml",
        ] {
            assert_listed(path, &yaml, 1);
        }
        let py = format!(
            "DB_HOST = \"postgres\"\nDB_USER = \"versand\"\nDB_NAME = \"laden\"\nDB_PASSWORD = \"{password}\"\n"
        );
        assert_listed("deploy/it/settings.py", &py, 1);
        // The host stands further away in the same object.
        let far = format!(
            "{{\n{}  \"db\": {{\"host\": \"postgres\", \"user\": \"versand\", \"a\": \"Eins\", \"b\": \"Zwei\", \
             \"c\": \"Drei\", \"password\": \"{password}\"}}\n}}\n",
            texts(40)
        );
        assert_listed("config/de.json", &far, 1);
        // With one of them it can be a caption beside another one.
        let user = src.replace("\"host\": \"mailserver\", ", "");
        assert_undecided("config/de.json", &user, 1);
    }
}

#[test]
fn the_host_of_a_connection_is_near_whichever_of_its_settings_comes_first() {
    let between = [
        "\"mail.subject\": \"Ihre Bestellung ist da\"",
        "\"mail.greeting\": \"Guten Tag\"",
        "\"mail.closing\": \"Bis bald im Laden\"",
    ]
    .join(", ");
    let host = "\"mail.host\": \"mail.example.org\"";
    let more = texts(20);
    for password in ["Sommerregen", "Blütenstaub"] {
        let password = format!("\"mail.password\": \"{password}\"");
        for five in [
            format!("{host}, {between}, {password}"),
            format!("{password}, {between}, {host}"),
        ] {
            let src = format!("{{\n{more}  {five},\n{more}  \"end\": \"Bis bald\"\n}}\n");
            assert_listed("web/de.json", &src, 1);
        }
    }
    // An address further away has nothing to do with a caption.
    let caption = "\"account.password\": \"Kennwort\", \"account.leave\": \"Hier geht es hinaus\"";
    let src =
        format!("{{\n{more}  {caption}, {between}, {host},\n{more}  \"end\": \"Bis bald\"\n}}\n");
    assert_text("web/de.json", &src);
}

#[test]
fn a_password_without_texts_around_it_is_listed() {
    for password in ["Blütenstaub", "Sommer?", "Sommerregen"] {
        let src =
            format!("stage: nightly\nrole: editor\ntheme: dark\nadmin_password: {password}\n");
        for path in [
            "config/de.yaml",
            "deploy/de/settings.yaml",
            "app/texts/de.yaml",
        ] {
            assert_listed(path, &src, 1);
        }
    }
}

#[test]
fn records_of_people_are_no_texts_whatever_their_name_ends_in() {
    let names = ["Alma Berg", "Nils Holm", "Ida Lund", "Per Dahl"];
    let row = |(n, name): (usize, &&str)| {
        format!(
            "    \"{n}\": {{\"name\": \"{name}\", \"city\": \"Bergen\", \"password\": \"Sommerregen\"}}"
        )
    };
    let rows: Vec<String> = names.iter().enumerate().map(row).collect();
    let rows = rows.join(",\n");
    let object = format!("{{\n{rows}\n}}\n");
    for path in [
        "data/members_by_id.json",
        "data/members.json",
        "data/no/members.json",
    ] {
        assert_listed(path, &object, 4);
    }
    for name in ["MEMBERS_BY_ID", "MEMBERS"] {
        assert_listed("app/members.py", &format!("{name} = {object}"), 4);
    }
    let list = "- name: Alma Berg\n  password: Sommerregen\n".repeat(4);
    assert_listed("data/members_by_id.yaml", &list, 4);
    let constants = "TITLE = \"Harbor Portal\"\nMODE = \"nightly\"\nROLE = \"editor\"\nADMIN_PASSWORD = \
                     \"Señorita\"\n";
    assert_listed(
        "src/find-by-id.py",
        &constants.replace("Harbor Portal", "Harbor"),
        1,
    );
    assert_undecided(
        "src/find-by-id.py",
        &format!("HELP = \"Ask the team\"\n{constants}"),
        1,
    );
}

#[test]
fn records_keep_their_passwords_where_a_name_is_that_of_a_language() {
    let record = |n: usize| {
        let word = ["Kornblume", "Wiesenweg", "Nordwind", "Birkenlaub"][n % 4];
        format!(
            "{{\"who\": \"Gardener {n}\", \"bed\": \"Behind the old shed\", \"tools\": \"Rake and spade\", \
             \"password\": \"{word}\"}}"
        )
    };
    let records: Vec<String> = (0..8).map(record).collect();
    let list = format!("[{}]\n", records.join(",\n"));
    for path in [
        "garden/is.json",
        "garden/keys_no.json",
        "garden/members.json",
    ] {
        assert_listed(path, &list, 8);
    }
    assert_listed("garden/keys.py", &format!("KEYS_IS = {list}"), 8);
    // So they are in a list under such a letter pair, and in the form of every other file.
    assert_listed("garden/members.json", &format!("{{\"is\": {list}}}\n"), 8);
    let one = |start: &str, end: &str, word: &str| {
        let fields = [
            ("who", "Gardener"),
            ("bed", "Behind the old shed"),
            ("tools", "Rake and spade"),
            ("open", "Until the first frost"),
            ("password", word),
        ];
        let line = |(key, value): (&str, &str)| format!("{key}{end}\"{value}\"\n");
        format!("{start}{}", fields.map(line).join("  "))
    };
    // Letters outside ASCII make no text of a word, in one record or in many.
    for word in [
        "Kornblume",
        "Kornåker",
        "Blåbærvej",
        "Rosenbed7!",
        "Blåbær37",
        "Ромашка",
        "Μαργαρίτα",
    ] {
        let translated = list.replace("Kornblume", word);
        assert_listed("garden/is.json", &translated, 8);
        assert_listed("garden/keys.py", &format!("KEYS_IS = {translated}"), 8);
        let single = format!("[{}]\n", records[0].replace("Kornblume", word));
        assert_listed("garden/is.json", &single, 1);
        let items = one("- ", ": ", word);
        assert_listed("garden/is.yaml", &items, 1);
        assert_listed("garden/is.yaml", &items.repeat(4), 4);
        let sections = one("[[members]]\n  ", " = ", word);
        assert_listed("garden/is.toml", &sections, 1);
        assert_listed("garden/is.toml", &sections.repeat(4), 4);
    }
    // The end of a caption shows a text, but no list says for certain that it is one.
    for caption in ["Løsenord:", "パスワードを入力"] {
        let translated = list.replace("Kornblume", caption);
        let found = secrets("garden/is.json", &translated);
        let held = found.iter().filter(|f| f.blocking_cause.is_some());
        assert_eq!((found.len(), held.count()), (8, 2), "{caption}: {found:?}");
    }
    // Under the letters of countries they look like a table of translations.
    let countries = ["no", "is", "fi", "et", "da", "sv", "lt", "lv"].iter();
    let entries = countries
        .zip(&records)
        .map(|(c, r)| format!("\"{c}\": {r}"));
    let object = format!("{{{}}}\n", entries.collect::<Vec<_>>().join(",\n"));
    assert_undecided("garden/keys.json", &object, 8);
    // Texts that are written with other letters are captions there.
    let translated = object.replace("Kornblume", "Lösenordet");
    assert_undecided("garden/keys.json", &translated, 6);
}

#[test]
fn a_word_with_a_digit_behind_it_is_no_caption() {
    let (_, _, others) = CATALOGUES[0];
    for password in ["Lanterns4", "Harvest9!", "Bluebells37", "Glühwürmchen8"] {
        assert_listed("web/texts/en.json", &flat(password, others), 2);
    }
    for caption in ["OAuth2-Secret", "Lanterns!", "Lanterns"] {
        assert_undecided("web/texts/en.json", &flat(caption, others), 2);
    }
}

#[test]
fn a_constant_beside_a_dictionary_of_texts_is_listed() {
    let texts: String = (0..36)
        .map(|n| format!("    \"line{n}\": \"So geht das hier\",\n"))
        .collect();
    for password in ["Sommerregen", "Blütenstaub"] {
        let src = format!("MESSAGES = {{\n{texts}}}\nADMIN_PASSWORD = \"{password}\"\n");
        assert_listed("bot/main.py", &src, 1);
        assert_listed("bot/main_de.py", &src, 1);
        let src =
            format!("const messages = {{\n{texts}}};\nconst adminPassword = \"{password}\";\n");
        assert_listed("bot/main.de.js", &src, 1);
    }
}

#[test]
fn a_generated_key_of_letters_is_no_word() {
    for (key, value) in [
        ("mapsApiKey", "QWKZJXVHNMPLRT"),
        ("signingSecret", "Kqzvmwhtbnrxpdlfgjcsyqwzhtrvnplk"),
        ("relayPassword", "kqzv/mwht/Bnrxpdlf"),
        // A single vowel among eight letters, and two among twelve with six consonants in a row.
        ("relayPassword", "Wkrubdlt"),
        ("relayPassword", "Wkbdltuqroqz"),
    ] {
        let src = format!("{{\n{}  \"{key}\": \"{value}\"\n}}\n", texts(40));
        assert_listed("web/texts/de.json", &src, 1);
    }
    // Letters without a sign of either stay undecided: too many for a word, or with as few vowels
    // as some words have.
    for value in ["Hgeoafkiwbanqpudolme", "Wkrubdltoq", "Wkbdltuqroq"] {
        let src = format!("{{\n{}  \"signingSecret\": \"{value}\"\n}}\n", texts(40));
        assert_undecided("web/texts/de.json", &src, 1);
    }
}

#[test]
fn a_word_with_few_vowels_is_no_generated_key() {
    // It has as few as letters drawn at random have, so alone it may be a password.
    for caption in ["Passwords", "Startkennwort"] {
        let src = format!("{{\n{}  \"desk.password\": \"{caption}\"\n}}\n", texts(40));
        assert_undecided("web/texts/de.json", &src, 1);
    }
    // Beside a caption it is another one, and no setting.
    for word in ["Nachricht", "Bildschirm"] {
        let src = format!(
            "CAPTIONS = {{\n    \"title\": \"Willkommen im Bootshaus\",\n    \"member\": \
             \"Mitglied\",\n    \"password\": \"Kennwort:\",\n    \"show\": \"{word}\",\n    \
             \"next\": \"Weiter geht es hier\",\n    \"help\": \"Brauchen Sie Hilfe?\",\n    \
             \"leave\": \"Zurück zum Steg\",\n    \"close\": \"Fenster schließen\",\n}}\n"
        );
        assert_undecided("bot/captions.py", &src, 1);
    }
    let (_, caption, others) = CATALOGUES[0];
    let two = "{\n  \"desk.message\": \"Nachricht\",\n  \"desk.screen\": \"Bildschirm\",\n";
    let src = flat(caption, others).replacen("{\n", two, 1);
    assert_text("web/texts/de.json", &src);
}

#[test]
fn a_form_that_asks_for_passwords_only_is_undecided() {
    let form = |[first, second, third]: [&str; 3]| {
        format!(
            "{{\"currentPassword\": \"{first}\", \"otherPassword\": \"{second}\", \
             \"repeatedPassword\": \"{third}\"}}\n"
        )
    };
    let spanish = form(["Contraseña", "Contraseña-nueva", "Repetir-contraseña"]);
    assert_undecided("web/dialogs/es.json", &spanish, 3);
    // Without a language in the name they may be three passwords.
    assert_listed("config/access.json", &spanish, 3);
    // In a script without spaces they are sentences.
    let japanese = form([
        "現在のパスワード",
        "新しいパスワード",
        "新しいパスワード（確認）",
    ]);
    assert_undecided("web/dialogs/ja.json", &japanese, 3);
    assert_undecided("config/access.json", &japanese, 3);
}

/// Sentences in scripts that are written without spaces between words.
const SENTENCES: [&str; 9] = [
    "请输入您的登录密码",
    "密碼不能為空，請重新輸入",
    "请在config.yaml中填写密钥",
    "パスワードを入力してください",
    "8文字以上のパスワード",
    "กรุณากรอกรหัสผ่าน",
    "ກະລຸນາໃສ່ລະຫັດຜ່ານ",
    "សូមបញ្ចូលពាក្យសម្ងាត់",
    "စကားဝှက်ထည့်ပါ",
];

/// `text` with every letter outside ASCII as an escape, as JSON and Java write it.
fn escaped(text: &str) -> String {
    let mut out = String::new();
    for unit in text.encode_utf16() {
        match u8::try_from(unit) {
            Ok(ascii) if ascii.is_ascii() => out.push(char::from(ascii)),
            _ => out.push_str(&format!("\\u{unit:04x}")),
        }
    }
    out
}

/// Somebody can have chosen the sentence as a password, so it is held and never left out.
#[test]
fn a_sentence_without_spaces_is_undecided_wherever_it_stands() {
    for sentence in SENTENCES {
        for text in [sentence.to_string(), escaped(sentence)] {
            for (path, src) in [
                (
                    "app/notes.py",
                    format!("NOTES = {{\"password\": \"{text}\"}}\n"),
                ),
                ("app/notes.py", format!("API_KEY = \"{text}\"\n")),
                (
                    "app/notes.py",
                    format!("class Notes:\n    api_key = \"{text}\"\n"),
                ),
                (
                    "app/notes.py",
                    format!("form = build(password=\"{text}\", rows=3)\n"),
                ),
                (
                    "app/notes.py",
                    format!(
                        "NOTES = {{\"locker_password\": \"{text}\", \"gate_secret\": \"{text}\"}}\n"
                    ),
                ),
                (
                    "src/notes.js",
                    format!("const notes = {{ password: \"{text}\" }};\n"),
                ),
                (
                    "src/notes.ts",
                    format!("export class Notes {{ apiKey = `{text}`; }}\n"),
                ),
                (
                    "config/form.json",
                    format!("{{\"password\": \"{text}\"}}\n"),
                ),
                (
                    "config/form.yaml",
                    format!("login:\n  password: \"{text}\"\n"),
                ),
                ("config/form.properties", format!("login.password={text}\n")),
                (
                    "config/form.toml",
                    format!("[login]\npassword = \"{text}\"\n"),
                ),
            ] {
                assert_undecided(path, &src, 1 + src.matches("gate_secret").count());
            }
            // Between the settings of a connection as well.
            for (path, src) in connections(&text) {
                assert_undecided(path, &src, 1);
            }
        }
    }
}

#[test]
fn a_word_with_a_number_and_a_sign_is_a_password_in_every_script() {
    for value in [
        "กรุงเทพ2024!",
        "さくらんぼう2024!",
        "管理员登录密码2024!",
        "ວຽງຈັນ2024!",
        "ភ្នំពេញ#99",
        // One letter of another alphabet between generated ones.
        "Harbor#0123456789密Lamp",
        "HaRbOrLaMpのKeEpEr",
        "hArBoRlAмpKeEpEr",
    ] {
        for (path, src) in connections(value) {
            assert_listed(path, &src, 1);
        }
        assert_listed("app/notes.py", &format!("PASSWORD = \"{value}\"\n"), 1);
        assert_listed(
            "src/notes.js",
            &format!("const password = \"{value}\";\n"),
            1,
        );
        assert_listed(".env", &format!("PASSWORD={value}\n"), 1);
    }
    // Without the sign it may be a text where no connection takes it.
    let word = "กรุงเทพ2024";
    assert_undecided("app/notes.py", &format!("PASSWORD = \"{word}\"\n"), 1);
    for (path, src) in connections(word) {
        assert_listed(path, &src, 1);
    }
}

/// People join the number to the word, and end it with a question mark.
#[test]
fn a_number_that_is_joined_to_a_word_counts_like_one_behind_it() {
    for value in ["กรุงเทพ-2024!", "กรุงเทพ.2024!", "管理员登录密码-2024!"]
    {
        for (path, src) in connections(value) {
            assert_listed(path, &src, 1);
        }
        assert_listed("app/notes.py", &format!("PASSWORD = \"{value}\"\n"), 1);
        assert_listed(
            "app/db.py",
            &format!(
                "db = connect(host=\"db.internal\", user=\"versand\", password=\"{value}\")\n"
            ),
            1,
        );
    }
    // Without a sign that says so it may be a text where no connection takes it.
    for value in ["さくらんぼう-2024", "กรุงเทพ2024?", "2024-กรุงเทพ"]
    {
        for (path, src) in connections(value) {
            assert_listed(path, &src, 1);
        }
        assert_undecided("app/notes.py", &format!("PASSWORD = \"{value}\"\n"), 1);
    }
    // The length that a hint asks for is no number of that kind.
    for hint in ["管理员登录密码(6-128)", "管理员登录密码,6-128位"] {
        for (path, src) in connections(hint) {
            assert_undecided(path, &src, 1);
        }
    }
}

#[test]
fn a_value_of_such_letters_that_could_be_a_password_is_undecided() {
    for value in [
        "管理员2024",
        "初始密码为example2291",
        "默认密码是P@ssw0rd",
        "密钥abc123",
    ] {
        assert_undecided(
            "app/notes.py",
            &format!("NOTES = {{\"password\": \"{value}\"}}\n"),
            1,
        );
        assert_undecided(
            "config/form.json",
            &format!("{{\"password\": \"{value}\"}}\n"),
            1,
        );
        let escaped = escaped(value);
        assert_undecided(
            "config/form.json",
            &format!("{{\"password\": \"{escaped}\"}}\n"),
            1,
        );
        // Beside a user and a host it is the password.
        let settings =
            format!("{{\"user\": \"versand\", \"host\": \"db\", \"password\": \"{value}\"}}\n");
        assert_listed("config/form.json", &settings, 1);
        assert_listed("app/db.py", &format!("DATABASE = {settings}"), 1);
    }
    // A short label before a generated part.
    for value in ["密钥k-29f8a7c6e5d4b3a2", "キー29f8a7c6e5d4b3a2"] {
        assert_listed(
            "app/notes.py",
            &format!("NOTES = {{\"password\": \"{value}\"}}\n"),
            1,
        );
        assert_listed("config/form.yaml", &format!("password: {value}\n"), 1);
    }
}

#[test]
fn a_sentence_that_may_be_a_key_in_use_is_undecided() {
    let sentence = "这是一个很长的应用密钥";
    for src in [
        format!("app.secret_key = \"{sentence}\"\n"),
        format!("app.config[\"SECRET_KEY\"] = \"{sentence}\"\n"),
        format!("SESSION_SECRET = \"{sentence}\"\n"),
        format!("TOKENS = {{\"jwt_secret\": \"{sentence}\", \"algorithm\": \"HS256\"}}\n"),
        format!("def enter(password):\n    return password == \"{sentence}\"\n"),
        format!(
            "GATE_PASSWORD = \"{sentence}\"\n\ndef enter(given):\n    return given == GATE_PASSWORD\n"
        ),
        format!(
            "GATE_PASSWORD = \"{sentence}\"\n\ndef enter(given):\n    \
             return hmac.compare_digest(given, GATE_PASSWORD.encode())\n"
        ),
    ] {
        assert_undecided("app/web.py", &src, 1);
    }
    let constant = format!("const gatePassword = \"{sentence}\";\n");
    for (compares, shows) in [
        (
            "export const mayEnter = (given) => given === gatePassword;\n",
            "console.log(gatePassword);\n",
        ),
        (
            "export const mayEnter = (given) => safeEqual(given, gatePassword);\n",
            "alert(gatePassword);\n",
        ),
    ] {
        assert_undecided("src/door.js", &format!("{constant}{compares}"), 1);
        assert_undecided("src/door.js", &format!("{constant}{shows}"), 1);
    }
    assert_undecided(".env.production", &format!("JWT_SECRET={sentence}\n"), 1);
    assert_undecided(
        "config/app.json",
        &format!("{{\"secret_key\": \"{sentence}\"}}\n"),
        1,
    );
}

#[test]
fn one_word_of_another_alphabet_is_undecided_and_a_password_with_digits_is_listed() {
    for word in [
        "Подтверждение",
        "Пароль:",
        "Συνθηματικό",
        "הסיסמהשלך",
        "पासवर्ड",
        "비밀번호를입력하세요",
    ] {
        assert_undecided(
            "app/notes.py",
            &format!("NOTES = {{\"password\": \"{word}\"}}\n"),
            1,
        );
        assert_undecided("app/notes.py", &format!("LOGIN_PASSWORD = \"{word}\"\n"), 1);
        assert_undecided("config/form.yaml", &format!("password: \"{word}\"\n"), 1);
        let escaped = escaped(word);
        assert_undecided(
            "config/form.json",
            &format!("{{\"password\": \"{escaped}\"}}\n"),
            1,
        );
        let settings =
            format!("{{\"user\": \"versand\", \"host\": \"db\", \"password\": \"{word}\"}}\n");
        assert_listed("config/form.json", &settings, 1);
    }
    for password in [
        "Пароль2024!",
        "река#ключ_77",
        "비밀번호2024!",
        "कुंजी2291!",
        "Müllerweg!2024",
    ] {
        assert_listed(
            "app/notes.py",
            &format!("NOTES = {{\"password\": \"{password}\"}}\n"),
            1,
        );
        assert_listed(
            "config/form.yaml",
            &format!("password: \"{password}\"\n"),
            1,
        );
        let escaped = escaped(password);
        assert_listed(
            "config/form.json",
            &format!("{{\"password\": \"{escaped}\"}}\n"),
            1,
        );
    }
}

/// `word` as the password between the settings of a connection, in every kind of file.
fn connections(word: &str) -> [(&'static str, String); 5] {
    [
        (
            "app/db.py",
            format!(
                "DATABASE = {{\"user\": \"versand\", \"host\": \"db\", \"password\": \"{word}\"}}\n"
            ),
        ),
        (
            "app/db.py",
            format!(
                "DB_HOST = \"db\"\nDB_USER = \"versand\"\nDB_PORT = 5432\nDB_PASSWORD = \"{word}\"\n"
            ),
        ),
        (
            ".env",
            format!("DB_HOST=db\nDB_USER=versand\nDB_PORT=5432\nDB_PASSWORD={word}\n"),
        ),
        (
            "config/db.yaml",
            format!("database:\n  host: db\n  user: versand\n  password: \"{word}\"\n"),
        ),
        (
            "config/db.json",
            format!("{{\"host\": \"db\", \"port\": 5432, \"password\": \"{word}\"}}\n"),
        ),
    ]
}

#[test]
fn the_name_of_a_setting_in_any_alphabet_is_undecided_also_in_a_connection() {
    for name in [
        "ВАШ_ТОКЕН",
        "ваш_ключ_сюда",
        "여기에_API_키",
        "ΤΟ_ΚΛΕΙΔΙ_ΣΑΣ",
        "ضع_المفتاح_هنا",
        "आपका_टोकन",
        "DEIN_SCHLÜSSEL",
        "votre_clé_api",
        "DeinSchlüssel",
        "[ВАШ_ТОКЕН]",
        "{токен}",
        "__КЛЮЧ__",
        "%votre_clé%",
        "«ВАШ_ТОКЕН»",
        // In another alphabet than the Latin one, wherever the capitals stand.
        "Ваш_токен_здесь",
        "Ваш_Токен_Здесь",
        "ваш_API_ключ",
        "Το_κλειδί_σας",
        "ваш_токен...",
    ] {
        for (path, src) in connections(name) {
            assert_undecided(path, &src, 1);
        }
        assert_undecided("app/bot.py", &format!("BOT_TOKEN = \"{name}\"\n"), 1);
    }
    // Words with hyphens are the label of a key that a service issues, and a phrase that a person
    // chose as a password.
    let label = "votre-clé-api";
    assert_undecided("app/maps.py", &format!("MAPS_API_KEY = \"{label}\"\n"), 1);
    let env = format!("MAPS_HOST=maps\nMAPS_PORT=80\nMAPS_API_KEY={label}\n");
    assert_undecided(".env", &env, 1);
    // A digit, a sign, two words in ordinary writing and one word may be a password.
    for password in [
        "ВАШ_ТОКЕН_2291",
        "ваш_ключ!",
        "Grüner_Baum",
        "Müllerstraße",
        "grüne-brücke-im-mai",
    ] {
        for (path, src) in connections(password) {
            assert_listed(path, &src, 1);
        }
    }
}

#[test]
fn a_caption_keeps_its_punctuation_and_the_numbers_of_its_form() {
    for caption in [
        "비밀번호(확인)",
        "비밀번호(8자이상)",
        "비밀번호（6~20자）",
        "아이디/비밀번호",
        "Логин/Пароль",
        "„Пароль“",
        "Пароль—повторно",
        "Ваш-Токен",
        "Κωδικός;",
        "كلمةالمرور؟",
        "पासवर्ड।",
    ] {
        assert_undecided("app/form.py", &format!("PASSWORD = \"{caption}\"\n"), 1);
        for src in [
            format!("{{\"password\": \"{caption}\", \"maxLength\": 30, \"minLength\": 8}}"),
            format!(
                "{{\"rows\": 3, \"password\": \"{caption}\", \"help\": \"https://example.com/help\"}}"
            ),
        ] {
            assert_undecided("web/form.json", &src, 1);
            assert_undecided("app/form.py", &format!("FIELD = {src}\n"), 1);
        }
        for (path, src) in connections(caption) {
            assert_listed(path, &src, 1);
        }
    }
    // The name of a format in a script without spaces.
    for src in [
        r#"{"api_secret": "SHA256密钥", "maxLength": 32}"#,
        r#"{"api_secret": "SHA256密钥", "help": "https://example.com/help"}"#,
    ] {
        assert_undecided("web/form.json", src, 1);
    }
    // With a digit or a sign that a password has, no number has to stand beside it.
    for password in [
        "Пароль1",
        "Пароль!",
        "Пароль#весна",
        "Müller1",
        "비밀번호12",
        "비밀번호2024",
        "비밀번호(2024)",
        "비밀번호(77)",
    ] {
        for src in [
            format!("{{\"password\": \"{password}\"}}"),
            format!("{{\"user\": \"Anna\", \"password\": \"{password}\"}}"),
            format!("{{\"password\": \"{password}\", \"timeout\": 30}}"),
        ] {
            assert_listed("config/access.json", &src, 1);
            assert_listed("app/access.py", &format!("ACCESS = {src}\n"), 1);
        }
    }
}

#[test]
fn a_form_whose_captions_are_mostly_ascii_words_is_undecided() {
    for form in [
        r#"{"title": "Acceso", "name": "Nombre", "mail": "Correo", "password": "Contraseña", "submit": "Enviar"}"#,
        r#"{"title": "Inloggning", "name": "Namn", "mail": "Adress", "password": "Lösenord", "submit": "Skicka"}"#,
    ] {
        assert_undecided("web/form.json", form, 1);
        assert_undecided("app/form.py", &format!("FIELDS = {form}\n"), 1);
        // Beside the settings of the program.
        let server = r#"{"host": "0.0.0.0", "port": 80, "log": "info"}"#;
        let src = format!("{{\"server\": {server}, \"form\": {form}}}");
        assert_undecided("web/form.json", &src, 1);
        // With the numbers, the flags and the language that a form has as well.
        let more = form.replace('}', r#", "lang": "es", "required": 1, "maxLength": 30}"#);
        assert_undecided("web/form.json", &more, 1);
        assert_undecided("app/form.py", &format!("FORM = {more}\n"), 1);
        // A user and a host among them, or more settings than captions, leave the finding.
        for settings in [
            r#", "user": "versand", "host": "db"}"#,
            r#", "port": 5432}"#,
            r#", "a": 1, "b": 2, "c": 3, "d": "low", "e": 5}"#,
        ] {
            let src = form.replace('}', settings);
            assert_listed("web/form.json", &src, 1);
            assert_listed("app/form.py", &format!("FORM = {src}\n"), 1);
        }
    }
    let captions = |password: &str| {
        format!(
            "TITLE = \"Acceso\"\nNAME = \"Nombre\"\nMAIL = \"Correo\"\nPASSWORD = \"{password}\"\n\
             SUBMIT = \"Enviar\"\n"
        )
    };
    assert_undecided("app/sign_in.py", &captions("Contraseña"), 1);
    // In ASCII letters it may be a word that a person chose. One setting among the captions, and
    // one or two constants beside it, leave the finding as well.
    assert_listed("app/sign_in.py", &captions("Contrasena"), 1);
    assert_listed(
        "app/sign_in.py",
        &(captions("Contraseña") + "ROWS = 3\n"),
        1,
    );
    let few = "DB_NAME = \"Lager\"\nDB_USER = \"Anna\"\nDB_PASSWORD = \"Müllerstraße\"\n";
    assert_listed("app/db.py", few, 1);
}

#[test]
fn labels_are_told_by_their_own_object_whatever_the_file_holds() {
    let labels = r#"{"name": "Benutzername", "password": "Kennwort", "submit": "Anmelden"}"#;
    for src in [
        format!("{{\"labels\": {labels}, \"maxLength\": 30, \"required\": 1}}"),
        format!(
            "{{\"port\": 80, \"host\": \"0.0.0.0\", \"user\": \"versand\", \"labels\": {labels}}}"
        ),
        format!("{{\"rows\": 3, \"texts\": {{\"signIn\": {labels}, \"signUp\": {labels}}}}}"),
    ] {
        let count = src.matches("password").count();
        assert_undecided("web/form.json", &src, count);
        assert_undecided("app/form.py", &format!("FORM = {src}\n"), count);
    }
    let yaml = "server:\n  port: 80\nlabels:\n  name: Benutzername\n  password: Kennwort\n";
    assert_undecided("config/app.yaml", yaml, 1);
    // The password of a connection beside the labels, and one between them.
    for src in [
        r#"{"labels": {"name": "Benutzername"}, "mail": {"user": "versand", "host": "mail", "password": "Sommerregen"}}"#,
        r#"{"labels": {"name": "Benutzername", "mail": {"user": "versand", "password": "Sommerregen"}}}"#,
        r#"{"labels": [{"name": "Alma", "password": "Herbstregen"}, {"name": "Nils", "password": "Sommerregen"}, {"name": "Ida", "password": "Nordwind"}], "rows": 3}"#,
    ] {
        let count = src.matches("password").count();
        assert_listed("web/form.json", src, count);
        assert_listed("app/form.py", &format!("FORM = {src}\n"), count);
    }
}

#[test]
fn two_captions_side_by_side_are_undecided() {
    for src in [
        r#"{"username": "Usuario", "password": "Contraseña"}"#,
        r#"{"email": "Correo", "username": "Usuario", "password": "Contraseña"}"#,
        r#"{"password": "Passwort-Zurücksetzen"}"#,
    ] {
        assert_undecided("web/form.json", src, 1);
        assert_undecided("app/forms.py", &format!("FIELDS = {src}\n"), 1);
    }
    // An account, a record of a person, and a plain word.
    for src in [
        r#"{"username": "versand", "password": "Müllerstraße"}"#,
        r#"{"port": 5432, "password": "Müllerstraße"}"#,
        r#"{"username": "Usuario", "password": "Sommerregen"}"#,
        r#"[{"name": "Alma", "password": "Señorita"}, {"name": "Nils", "password": "Blütenstaub"}, {"name": "Ida", "password": "Libertà"}]"#,
    ] {
        let count = src.matches("password").count();
        assert_listed("web/form.json", src, count);
        assert_listed("app/forms.py", &format!("FIELDS = {src}\n"), count);
    }
    assert_listed("app/db.py", "DB_PASSWORD = \"Müllerstraße\"\n", 1);
}

/// Two, three and five languages side by side hold the same entries, as the records of people do.
fn assert_the_same_labels_in_several_languages() {
    let words = [
        ("de", ["Willkommen", "Kennwort", "Einmalcode"]),
        ("nl", ["Welkom", "Wachtwoord", "Toegangscode"]),
        ("da", ["Velkommen", "Adgangskode", "Engangskode"]),
        ("it", ["Benvenuto", "Parola-chiave", "Codice-temporaneo"]),
        ("pt-BR", ["Boas-vindas", "Senha-atual", "Token-de-acesso"]),
    ];
    let table = |keys: &[&str], count: usize| {
        let row = |(key, [hello, password, token]): &(&str, [&str; 3])| {
            format!(
                "    \"{key}\": {{\"hello\": \"{hello}\", \"password\": \"{password}\", \
                 \"access_token\": \"{token}\"}}"
            )
        };
        let rows = words
            .iter()
            .zip(keys)
            .map(|((_, words), key)| (*key, *words));
        let rows: Vec<String> = rows.take(count).map(|entry| row(&entry)).collect();
        format!("{{\n{}\n}}\n", rows.join(",\n"))
    };
    let languages = words.map(|(language, _)| language);
    for count in [2, 3, 5] {
        let texts = table(&languages, count);
        for name in ["TEXTS", "MESSAGES", "I18N", "BOT_L10N", "translations"] {
            assert_undecided("bot/words.py", &format!("{name} = {texts}"), 2 * count);
        }
        let file = format!("{{\"translations\": {texts}}}\n");
        assert_undecided("web/words.json", &file, 2 * count);
        // Another name, and a user in lower case beside the password.
        assert_listed("bot/words.py", &format!("SHOPS = {texts}"), 2 * count);
        let users = texts.replace("\"hello\": \"W", "\"user\": \"w");
        assert_listed("bot/words.py", &format!("TEXTS = {users}"), 2 * count);
    }
    // Three people and more are records, whatever the table is called.
    let people = table(&["anna", "nils", "olga", "per", "tove"], 5);
    for name in ["TEXTS", "I18N"] {
        assert_listed("bot/words.py", &format!("{name} = {people}"), 10);
    }
}

#[test]
fn a_table_that_is_called_after_its_labels_is_undecided() {
    let labels = r#"{"name": "Benutzername", "password": "Kennwort", "secret": "Geheimwort", "submit": "Anmelden"}"#;
    for (path, src) in [
        ("app/forms.py", format!("LABELS = {labels}\n")),
        (
            "app/forms.py",
            format!("class SignIn:\n    labels = {labels}\n"),
        ),
        (
            "app/forms.py",
            format!("SIGN_IN_TEXTS = {{\"form\": {labels}}}\n"),
        ),
        ("src/form.js", format!("const labels = {labels};\n")),
        (
            "src/form.ts",
            format!("export const formCaptions = {labels} as const;\n"),
        ),
        (
            "web/form.json",
            format!("{{\"title\": \"Willkommen\", \"labels\": {labels}}}\n"),
        ),
    ] {
        assert_undecided(path, &src, 2);
    }
    // What the author calls such an object, one of a single entry too, or the whole file.
    for name in [
        "PLACEHOLDERS",
        "column_names",
        "verbose_names",
        "field_labels",
        "help_texts",
        "HINTS",
    ] {
        for src in [
            labels,
            r#"{"password": "Kennwort", "secret": "Geheimwort"}"#,
        ] {
            assert_undecided("app/forms.py", &format!("{name} = {src}\n"), 2);
        }
        let src =
            format!("{{\"form\": {{\"{name}\": {{\"password\": \"Kennwort\"}}, \"rows\": 3}}}}\n");
        assert_undecided("web/form.json", &src, 1);
    }
    for (path, src) in [
        ("web/labels.json", labels.to_string()),
        (
            "web/sign-in.messages.json",
            format!("{{\"form\": {labels}}}\n"),
        ),
        (
            "web/strings.yaml",
            "name: Benutzername\npassword: Kennwort\nsecret: Geheimwort\n".to_string(),
        ),
        (
            "web/messages.properties",
            "login.name=Benutzername\nlogin.password=Kennwort\nlogin.secret=Geheimwort\n"
                .to_string(),
        ),
    ] {
        assert_undecided(path, &src, 2);
    }
    // Such a file with a setting in it, and one with another name.
    for (path, src) in [
        (
            "config/messages.yaml",
            "name: Lager\nport: 5672\npassword: Kennwort\nsecret: Geheimwort\n",
        ),
        (
            "config/messages.yaml",
            "user: versand\npassword: Kennwort\nsecret: Geheimwort\n",
        ),
        (
            "config/access.yaml",
            "name: Lager\npassword: Kennwort\nsecret: Geheimwort\n",
        ),
        // A module can hold any constant, whatever its name says.
        (
            "app/texts.py",
            "GREETING = \"Willkommen\"\nPASSWORD = \"Kennwort\"\nSECRET = \"Geheimwort\"\n",
        ),
    ] {
        assert_listed(path, src, 2);
    }
    // Two languages side by side.
    let texts = r#"{"de": {"hello": "Willkommen", "password": "Kennwort"}, "nl": {"hello": "Welkom", "password": "Wachtwoord"}}"#;
    assert_undecided("app/forms.py", &format!("TEXTS = {texts}\n"), 2);
    assert_the_same_labels_in_several_languages();
    // Another name says nothing, and neither does this one beside a setting, a user or a word in
    // lower case, nor for a value with digits.
    assert_listed("app/forms.py", &format!("ACCESS = {labels}\n"), 2);
    for src in [
        r#"{"user": "versand", "password": "Kennwort"}"#,
        r#"{"title": "Lager", "port": 5432, "password": "Kennwort"}"#,
        r#"{"title": "Lager", "mode": "strict", "password": "Kennwort"}"#,
        r#"{"title": "Lager", "password": "Kennwort2024"}"#,
        r#"{"password": "Kennwort2024"}"#,
    ] {
        assert_listed("app/forms.py", &format!("LABELS = {src}\n"), 1);
        assert_listed("web/form.json", &format!("{{\"labels\": {src}}}\n"), 1);
    }
}

/// `ln`, `cd`, `cp` and `ps` are commands of a shell, and short names of fields.
#[test]
fn a_password_beside_short_names_of_fields_is_listed() {
    let tables = |value: &str| {
        [
            (
                "app/keepers.py",
                format!(
                    "KEEPER = {{\"fn\": \"Alma\", \"ln\": \"Berg\", \"cd\": \"B-7\", \"pwd\": \"{value}\"}}\n"
                ),
            ),
            (
                "app/keepers.py",
                format!("KEEPER = dict(fn=\"Alma\", ln=\"Berg\", cd=\"B-7\", pwd=\"{value}\")\n"),
            ),
            (
                "src/keepers.js",
                format!(
                    "const pool = {{ host: \"db\", cp: 1, ps: 2, ln: 3, cd: 4, pwd: \"{value}\" }};\n"
                ),
            ),
            (
                "config/keepers.json",
                format!(
                    "{{\"fn\": \"Alma\", \"ln\": \"Berg\", \"cd\": \"B-7\", \"pwd\": \"{value}\"}}\n"
                ),
            ),
            (
                "config/keepers.yaml",
                format!("keeper:\n  fn: Alma\n  ln: Berg\n  cd: B-7\n  pwd: {value}\n"),
            ),
            (
                "config/keepers.ini",
                format!("[keeper]\nfn = Alma\nln = Berg\ncd = B-7\npwd = {value}\n"),
            ),
        ]
    };
    for password in ["S3cure!Passw0rd", "harbor-0123456789", "Sommerregen"] {
        for (path, src) in tables(password) {
            assert_listed(path, &src, 1);
        }
    }
    // Words in small letters may be what the command answers, and a password that a person chose.
    for (path, src) in tables("under-which-dome") {
        assert_undecided(path, &src, 1);
    }
}

#[test]
fn a_text_in_another_encoding_is_undecided() {
    // Japanese in Shift JIS, where a letter often ends in an ASCII character.
    let hint = b"\x83\x70\x83\x58\x83\x8f\x81\x5b\x83\x68\x82\xf0\x93\xfc\x97\xcd";
    for (path, before, after) in [
        (
            "app/notes.py",
            &b"NOTES = {\"password\": \""[..],
            &b"\"}\n"[..],
        ),
        ("config/form.ini", b"[login]\npassword=", b"\n"),
    ] {
        let found = secrets_in(path, &[before, hint, after].concat());
        assert_eq!(found.len(), 1, "{path}: {found:?}");
        assert!(found[0].message.contains("not written in UTF-8"), "{path}");
        // A password with a few letters that are no UTF-8: one or several side by side in a file
        // written in Latin-1, and two Chinese ones behind a key.
        for password in [
            &b"M\xfcllerweg!2024"[..],
            b"Harbor-\xdcbung0123456789!\xe4\xf6\xfc",
            b"harbor-lamp-0123456789-\xc3\xdc\xc2\xeb",
        ] {
            let found = secrets_in(path, &[before, password, after].concat());
            assert_eq!(found.len(), 1, "{path}: {found:?}");
            assert_eq!(found[0].blocking_cause, None, "{path}");
        }
    }
}

#[test]
fn brackets_stand_inside_a_text_without_spaces() {
    for caption in ["密码(必填)", "{name}的密码", "비밀번호(필수)", "密码[{0}]"] {
        let src = format!("{{\n{}  \"password\": \"{caption}\"\n}}\n", texts(40));
        assert_text("web/texts/zh.json", &src);
    }
    let src = format!(
        "{{\n{}  \"password\": \"Schlüssel(optional)\"\n}}\n",
        texts(40)
    );
    assert_undecided("web/texts/de.json", &src, 1);
    // A user and a password are written like this.
    let src = format!(
        "{{\n{}  \"password\": \"versand:Sommerregen\"\n}}\n",
        texts(40)
    );
    assert_listed("web/texts/de.json", &src, 1);
}

#[test]
fn a_number_in_a_text_without_spaces_is_no_password_and_one_behind_it_may_be() {
    let (_, _, others) = CATALOGUES[14];
    let catalogue = |value: &str| flat(value, others);
    assert_text("web/texts/zh.json", &catalogue("密碼至少12個字"));
    assert_undecided("web/texts/zh.json", &catalogue("櫻花盛開的時候12"), 2);
    for password in ["櫻花盛開的時候123", "櫻花盛開的時候2024"] {
        assert_undecided("web/texts/zh.json", &catalogue(password), 2);
        let login = format!(r#"{{"user": "versand", "host": "db", "password": "{password}"}}"#);
        assert_listed("web/db.json", &login, 1);
    }
}

#[test]
fn a_generated_key_in_a_catalogue_is_listed() {
    let (_, _, others) = CATALOGUES[0];
    for key in [
        "k-29f8a7c6e5d4b3a2",
        "XkpQvMrZtLwBnGhY",
        "QWZTRPLKJHGFDSAMNB",
        "S3cure!Passw0rd",
        "Sommer2024",
        "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
    ] {
        for path in ["web/texts/de.json", "web/texts/de/sign-in.json"] {
            assert_listed(path, &flat(key, others), 2);
        }
    }
    let code = format!(
        "MESSAGES_DE = {{\n    \"title\": \"Willkommen zurück\",\n    \"help\": \"Brauchen Sie \
         Hilfe?\",\n    \"back\": \"Bitte zurück gehen\",\n    \"api_key\": \"{}\",\n}}\n",
        "k-29f8a7c6e5d4b3a2"
    );
    assert_listed("bot/captions.py", &code, 1);
}

#[test]
fn odd_input_is_read_in_linear_time_and_never_panics() {
    let deep = "{\"a\":[".repeat(60_000) + "{\"password\": \"Kennwort:\"";
    assert_listed("web/de.json", &deep, 1);
    let password = "\"password\": \"Kennwort:\",";
    let many = format!("{{{}\"end\": 1}}", password.repeat(30_000));
    let _ = secrets("web/de.json", &many);
    let _ = secrets("web/de.yaml", &"  - password: Kennwort:\n".repeat(30_000));
    let nested: String = (0..2_000)
        .map(|n| format!("{}password: Kennwort:\n", " ".repeat(n)))
        .collect();
    let _ = secrets("web/de.yaml", &nested);
    for broken in [
        "{\"password\": \"Kennwort:",
        "{\"password\": \"Kennwort:\"",
        "\"password\": \"Kennwort:\"}}}]]",
        "{'a': \"\\\", \"password\": \"Kennwort:\"}",
        "/* {\"password\": \"Kennwort:\"}",
        "{\"password\": \"\\ud83d\\uKennwort:\"}",
    ] {
        let _ = secrets("web/de.json", broken);
    }
}
