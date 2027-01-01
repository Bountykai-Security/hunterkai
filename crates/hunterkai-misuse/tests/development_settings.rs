//! Settings of a developer's own computer: what a file says about itself is a sign, and the
//! other files of the scan confirm it or not. The snippets of the rules cover a project of one
//! file.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{Scan, scan, scan_without_marks};
use hunterkai_core::{BlockingCause, FileKind};
use hunterkai_misuse::{DevelopmentSettings, MisuseFinding};

const KEY: &str = "SECRET_KEY = \"dj4ng0-l0c4l-k3y-9f8e7d6c5b4a\"\n";
const DEBUG: &str = "DEBUG = True\n";
const ANY_HOST: &str = "ALLOWED_HOSTS = [\"*\"]\n";
const LOCAL_HOSTS: &str = "ALLOWED_HOSTS = [\"127.0.0.1\", \"localhost\"]\n";
const PRODUCTION: &str = "import os\n\nDEBUG = False\nSECRET_KEY = os.environ[\"SECRET_KEY\"]\n";

/// The findings of the file at `path`, once every file of the scan was asked.
fn findings(files: &[(&str, &str)], path: &str) -> Vec<MisuseFinding> {
    findings_by(scan, files, path)
}

fn findings_by(
    scan: fn(&[(&str, &str)]) -> Scan,
    files: &[(&str, &str)],
    path: &str,
) -> Vec<MisuseFinding> {
    let kind = |path: &str| FileKind::from_path(path);
    let code: Vec<(&str, &str)> = files
        .iter()
        .filter(|(p, _)| kind(p).is_code())
        .copied()
        .collect();
    let mut found: Vec<(String, MisuseFinding)> = scan(&code)
        .reports
        .into_iter()
        .flat_map(|(p, r)| r.findings.into_iter().map(move |f| (p.clone(), f)))
        .collect();
    let mut settings = DevelopmentSettings::of(found.iter().map(|(p, f)| (p.as_str(), f)));
    for (path, text) in files {
        if DevelopmentSettings::reads(path, kind(path)) {
            settings.add_text(path, kind(path), Some(text.as_bytes()));
        }
    }
    for (path, finding) in &mut found {
        settings.hold(path, finding);
        assert!(finding.development.is_empty());
    }
    found.retain(|(p, _)| p == path);
    found.into_iter().map(|(_, f)| f).collect()
}

/// Every finding of the file is held, and there is one for each of these rules.
fn assert_held(files: &[(&str, &str)], path: &str, rules: &[&str]) {
    let found = findings(files, path);
    let ids: Vec<&str> = found.iter().map(|f| f.rule_id.as_str()).collect();
    assert_eq!(ids, rules, "{path}");
    for f in &found {
        let last = files.last();
        assert_eq!(
            f.blocking_cause,
            Some(BlockingCause::AssumedSafeUse),
            "{last:?}: {f:?}"
        );
        assert!(f.message.starts_with("Settings for development: "), "{f:?}");
    }
}

/// The file has findings, and none is held.
fn assert_listed(files: &[(&str, &str)], path: &str) {
    let found = findings(files, path);
    assert!(!found.is_empty(), "{path}: nothing found");
    for f in &found {
        let last = files.last();
        assert_eq!(f.blocking_cause, None, "{last:?}: {f:?}");
    }
}

/// The finding of a literal key in `code`, as the check of its file gives it.
fn literal_key(path: &str, code: &str) -> MisuseFinding {
    let scan = scan(&[(path, code)]);
    scan.finding(path, "secret-from-environment").clone()
}

/// `files`, and one more.
fn with<'a>(files: &[(&'a str, &'a str)], more: (&'a str, &'a str)) -> Vec<(&'a str, &'a str)> {
    let mut all = files.to_vec();
    all.push(more);
    all
}

const DJANGO_RULES: [&str; 3] = [
    "py.hardcoded-secret",
    "py.django-debug",
    "py.django-allowed-hosts-any",
];

#[test]
fn a_settings_module_for_development_is_held_beside_the_others() {
    let local = format!("from .base import *\n{KEY}{DEBUG}{ANY_HOST}");
    let base = "INSTALLED_APPS = [\"shop\"]\n";
    let files = [
        ("site/settings/base.py", base),
        ("site/settings/local.py", local.as_str()),
        (
            "manage.py",
            "import os\nos.environ.setdefault(\"DJANGO_SETTINGS_MODULE\", \"site.settings.local\")\n",
        ),
    ];
    let path = "site/settings/local.py";
    assert_held(&files, path, &DJANGO_RULES);
    let production = with(&files, ("site/settings/production.py", PRODUCTION));
    assert_held(&production, path, &DJANGO_RULES);

    // The package itself holds the common settings.
    let package = [
        ("site/settings/__init__.py", base),
        ("site/settings/local.py", local.as_str()),
    ];
    assert_held(&package, path, &DJANGO_RULES);

    // A name that only the people of one project understand says nothing.
    for name in ["site/settings/devserver.py", "site/settings/workbench.py"] {
        let production = ("site/settings/production.py", PRODUCTION);
        let files = [("site/settings/base.py", base), (name, &local), production];
        assert_listed(&files, name);
    }

    // The only settings there are, whatever they are called.
    assert_listed(&[(path, local.as_str())], path);
    // Settings for tests are no others to run with.
    let tests = [(path, local.as_str()), ("site/settings/testing.py", base)];
    assert_listed(&tests, path);

    // A program loads them by their name, whatever it is called, also where there are others for
    // production.
    let load =
        "import os\nos.environ.setdefault(\"DJANGO_SETTINGS_MODULE\", \"site.settings.local\")\n";
    for program in ["site/wsgi.py", "serve.py", "deploy/site.wsgi"] {
        assert_listed(&with(&files, (program, load)), path);
        assert_listed(&with(&production, (program, load)), path);
    }
    // Or by a name that it makes from the environment, which is this one for whoever says none.
    for package in [
        "import_module(\"site.settings.\" + os.environ.get(\"STAGE\", \"local\"))\n",
        "stage = os.environ.get(\"STAGE\") or \"local\"\nimport_module(f\".{stage}\", __name__)\n",
    ] {
        let package = ("site/settings/__init__.py", package);
        assert_listed(&with(&production, package), path);
    }
    let asks = "import_module(\"site.settings.\" + os.environ[\"STAGE\"])\n";
    let asks = ("site/settings/__init__.py", asks);
    assert_held(&with(&production, asks), path, &DJANGO_RULES);
    // The file of its container.
    let container = "ENV DJANGO_SETTINGS_MODULE=site.settings.local\nCMD gunicorn site.wsgi\n";
    assert_listed(&with(&files, ("Dockerfile", container)), path);
    // The container of a project with settings for production is one for development too.
    assert_held(
        &with(&production, ("Dockerfile", container)),
        path,
        &DJANGO_RULES,
    );
}

#[test]
fn settings_that_others_build_on_are_listed() {
    let local = format!("{KEY}{DEBUG}");
    let path = "site/settings/local.py";
    let base = "INSTALLED_APPS = [\"shop\"]\n";
    let project = [
        (path, local.as_str()),
        ("site/settings/base.py", base),
        ("site/settings/production.py", PRODUCTION),
    ];
    let rules = &DJANGO_RULES[..2];
    assert_held(&project, path, rules);

    for package in [
        "from .local import *\n",
        "from site.settings.local import *\n",
        "from site.settings import local as chosen\n",
        "import site.settings.local\n",
        "from . import (\n    local,\n)\n",
        // One after the other is no choice.
        "from .production import *\nfrom .local import *\n",
        "from .base import *\nfrom .production import *\n\ntry:\n    from .local import *\nexcept ImportError:\n    pass\n",
        "if DEBUG:\n    from .production import *\n    from .local import *\n",
    ] {
        assert_listed(
            &with(&project, ("site/settings/__init__.py", package)),
            path,
        );
    }
    // One of the two is chosen, and it may be the other one.
    let switch = "import os\n\nif os.environ.get(\"STAGE\") == \"production\":\n    from .production import *\nelse:\n    from .local import *\n";
    assert_held(
        &with(&project, ("site/settings/__init__.py", switch)),
        path,
        rules,
    );
    // And so is whoever asks for this one.
    for asked in [
        "import os\n\nif os.environ.get(\"STAGE\") == \"local\":\n    from .local import *\n",
        "import os\n\nif os.environ.get(\"DEV\"): from .local import *\n",
        "import os\n\nmatch os.environ.get(\"STAGE\"):\n    case \"local\" | \"dev\":\n        from .local import *\n",
    ] {
        assert_held(
            &with(&project, ("site/settings/__init__.py", asked)),
            path,
            rules,
        );
    }
    for given in [
        "import os\n\nif os.environ.get(\"STAGE\") != \"production\":\n    from .local import *\n",
        "import os\n\nif os.environ.get(\"STAGE\") in (\"local\", None):\n    from .local import *\n",
        "import os\n\nif os.environ.get(\"STAGE\", \"local\") == \"local\":\n    from .local import *\n",
        "import os\n\nif os.environ.get(\"STAGE\") == \"local\" or DEBUG:\n    from .local import *\n",
    ] {
        assert_listed(&with(&project, ("site/settings/__init__.py", given)), path);
    }
    // Other settings for development, and a module with the same name elsewhere.
    let docker = "from .local import *\n";
    assert_held(
        &with(&project, ("site/settings/dev_docker.py", docker)),
        path,
        rules,
    );
    let namesake = "from .local import Storage\n";
    assert_held(
        &with(&project, ("site/storage/__init__.py", namesake)),
        path,
        rules,
    );

    // Beside `settings.py`, which takes the names of the other one in.
    let beside = [
        ("site/local_settings.py", local.as_str()),
        ("site/settings.py", "TIME_ZONE = \"UTC\"\n"),
    ];
    assert_held(&beside, "site/local_settings.py", rules);
    let taken_in = [
        ("site/local_settings.py", local.as_str()),
        (
            "site/settings.py",
            "TIME_ZONE = \"UTC\"\ntry:\n    from .local_settings import *\nexcept ImportError:\n    pass\n",
        ),
    ];
    assert_listed(&taken_in, "site/local_settings.py");
}

#[test]
fn settings_that_answer_only_their_own_machine_are_held_until_a_server_names_them() {
    let settings = format!("{KEY}{DEBUG}{LOCAL_HOSTS}");
    let path = "shop/settings.py";
    let rules = &DJANGO_RULES[..2];
    let manage =
        "import os\nos.environ.setdefault(\"DJANGO_SETTINGS_MODULE\", \"shop.settings\")\n";
    let files = [(path, settings.as_str()), ("manage.py", manage)];
    assert_held(&files, path, rules);
    assert_listed(&with(&files, ("shop/wsgi.py", manage)), path);
    for (file, text) in [
        (
            "Procfile",
            "web: DJANGO_SETTINGS_MODULE=shop.settings uvicorn shop.asgi\n",
        ),
        (
            "deploy/start.sh",
            "export DJANGO_SETTINGS_MODULE=shop.settings\n",
        ),
        (
            "compose.yaml",
            "environment:\n  DJANGO_SETTINGS_MODULE: shop.settings\n",
        ),
        // Where the application starts in `shop`.
        (
            "deploy/web.service",
            "Environment=DJANGO_SETTINGS_MODULE=settings\n",
        ),
        (
            "deploy/web.yaml",
            "env:\n  - name: DJANGO_SETTINGS_MODULE\n    value: settings\n",
        ),
        ("templates/web.conf.j2", "module = shop/settings.py\n"),
        (
            "shop/deployment.py",
            "from .settings import *\n\nDEBUG = False\n",
        ),
    ] {
        assert_listed(&with(&files, (file, text)), path);
    }
    // A unit file runs the command line, which names the settings itself.
    let run = "[Service]\nExecStart=/srv/shop/bin/python manage.py runserver 127.0.0.1:8000\n";
    assert_listed(&with(&files, ("deploy/shop.service", run)), path);
    let check = "[Service]\nExecStart=/srv/shop/bin/python manage.py check\n";
    for start in [
        ("deploy/shop.service", check),
        ("dev/shop.service", run),
        ("Makefile", "run:\n\tpython manage.py runserver\n"),
    ] {
        assert_held(&with(&files, start), path, rules);
    }
    // A module that only shares a word with settings for production is none.
    let work = [
        (
            "Procfile",
            "web: DJANGO_SETTINGS_MODULE=shop.settings uvicorn shop.asgi\n",
        ),
        ("shop/production.py", "class Batch:\n    pass\n"),
    ];
    assert_listed(&with(&with(&files, work[0]), work[1]), path);
    // Text for people starts nothing, and a word alone is no name of a module.
    for (file, text) in [
        (
            "README.md",
            "Run it with `DJANGO_SETTINGS_MODULE=shop.settings`.\n",
        ),
        ("CODEOWNERS", "settings @shop\n"),
        (
            "deploy/start.sh",
            "echo DJANGO_SETTINGS_MODULE has a value: settings\n",
        ),
        (
            "deploy/start.sh",
            "DJANGO_SETTINGS_MODULE value value settings\n",
        ),
        ("shop/views.py", "from django.conf import settings\n"),
    ] {
        assert_held(&with(&files, (file, text)), path, rules);
    }
    // With others for production beside them, a container may be one for development.
    let production = (
        "shop/settings_production.py",
        "ALLOWED_HOSTS = [\"shop.example.com\"]\n",
    );
    let found = findings(&with(&files, production), path);
    assert!(
        found
            .iter()
            .all(|f| f.message.contains("found no other file"))
    );
    let container = ("Dockerfile", "ENV DJANGO_SETTINGS_MODULE=shop.settings\n");
    let found = findings(&with(&with(&files, production), container), path);
    assert!(!found.is_empty());
    for f in found {
        assert!(
            f.message.contains("settings for production beside it"),
            "{f:?}"
        );
    }

    // The scan starts in the folder of the project itself.
    let inside = [("settings.py", settings.as_str()), ("wsgi.py", manage)];
    assert_listed(&inside, "settings.py");
    assert_held(&inside[..1], "settings.py", rules);

    // Any other list says nothing, and neither does one that changes later.
    for hosts in [
        "ALLOWED_HOSTS = [\"localhost\", \"shop.example.com\"]\n",
        "ALLOWED_HOSTS = [\"localhost.example.com\"]\n",
        "ALLOWED_HOSTS = [\"127.0.0.1.example.com\"]\n",
        "ALLOWED_HOSTS = [\"localhost\", HOST]\n",
        "ALLOWED_HOSTS = []\n",
        "ALLOWED_HOSTS = [\"localhost\"]\nALLOWED_HOSTS.append(HOST)\n",
        "ALLOWED_HOSTS = [\"localhost\"]\nif HOST:\n    from .deployed import *\n",
        "ALLOWED_HOSTS = [\"localhost\"]\nglobals().update(overrides)\n",
        "if LOCAL:\n    ALLOWED_HOSTS = [\"localhost\"]\n",
    ] {
        let settings = format!("{KEY}{DEBUG}{hosts}");
        assert_listed(&[(path, settings.as_str())], path);
    }
}

#[test]
fn the_project_that_tries_a_package_out_is_held_until_something_outside_starts_it() {
    let settings = format!("{KEY}{DEBUG}{ANY_HOST}");
    let path = "dev_site/settings.py";
    let own =
        "import os\nos.environ.setdefault(\"DJANGO_SETTINGS_MODULE\", \"dev_site.settings\")\n";
    let files = [
        (path, settings.as_str()),
        ("dev_site/wsgi.py", own),
        ("dev_site/test_settings.py", "from .settings import *\n"),
        ("manage.py", own),
        ("package/views.py", "from django.conf import settings\n"),
        (
            "Dockerfile",
            "CMD python manage.py runserver 0.0.0.0:8000\n",
        ),
    ];
    assert_held(&files, path, &DJANGO_RULES);
    for (file, text) in [
        ("Dockerfile.web", "CMD gunicorn dev_site.wsgi\n"),
        ("uwsgi.ini", "wsgi-file = dev_site/wsgi.py\n"),
        (
            "deploy.sh",
            "DJANGO_SETTINGS_MODULE=dev_site.settings gunicorn app\n",
        ),
        ("Procfile", "web: gunicorn dev_site.wsgi\n"),
        (
            "Makefile",
            "serve:\n\tuwsgi --module dev_site.wsgi:application\n",
        ),
        (
            "apache/site.wsgi",
            "from dev_site.wsgi import application\n",
        ),
        ("site/settings.py", "from dev_site.settings import *\n"),
        // The script puts the name together: it may be that of any project.
        (
            "deploy/start.sh",
            "SITE=dev_site\nexec gunicorn \"${SITE}.wsgi:application\"\n",
        ),
        (
            "deploy/start.sh",
            "exec uvicorn \"${1}_site.asgi:application\"\n",
        ),
        (
            "deploy/start.sh",
            "exec uwsgi --wsgi-file /srv/$SITE/web/wsgi.py\n",
        ),
        // The configuration of a process manager for Node.js.
        (
            "ecosystem.config.js",
            "module.exports = { apps: [{ script: \"gunicorn\", args: \"dev_site.wsgi\" }] };\n",
        ),
    ] {
        assert_listed(&with(&files, (file, text)), path);
    }
    for (file, text) in [
        (
            "deploy/start.sh",
            "exec gunicorn site.wsgi \"$HOST.example\"\n",
        ),
        ("deploy/start.sh", "# exec gunicorn \"$SITE.wsgi\"\n"),
        ("dev/start.sh", "exec gunicorn \"$SITE.wsgi\"\n"),
    ] {
        assert_held(&with(&files, (file, text)), path, &DJANGO_RULES);
    }
    // Settings for production are what they say, wherever they lie.
    let deployed = "dev_project/settings/production.py";
    assert_listed(&[(deployed, settings.as_str())], deployed);
    // A folder of any other name is no sign.
    assert_listed(
        &[("project/settings.py", settings.as_str())],
        "project/settings.py",
    );
}

/// The settings of the site that a package with tide tables has for its tests.
const TIDES: &str = "testserver/testsite/settings.py";

/// The package around it, whose settings are `settings`.
fn tides(settings: &str) -> Vec<(&str, &str)> {
    let own =
        "import os\nos.environ.setdefault(\"DJANGO_SETTINGS_MODULE\", \"testsite.settings\")\n";
    vec![
        (TIDES, settings),
        ("testserver/testsite/asgi.py", own),
        ("testserver/manage.py", own),
        ("tides/tables.py", "from django.db import models\n"),
        ("setup.py", "import setuptools\n\nsetuptools.setup()\n"),
        (
            "compose.yaml",
            "services:\n  site:\n    command: python testserver/manage.py runserver\n",
        ),
    ]
}

fn tides_settings() -> String {
    format!("{KEY}{DEBUG}{ANY_HOST}INSTALLED_APPS = [\"tides\"]\nSESSION_COOKIE_SECURE = False\n")
}

/// The rules that report something in these settings.
const TIDES_RULES: [&str; 4] = [
    DJANGO_RULES[0],
    DJANGO_RULES[1],
    DJANGO_RULES[2],
    "py.cookie-insecure",
];

#[test]
fn the_project_a_package_has_for_its_tests_is_held_where_a_test_runner_names_its_settings() {
    let settings = tides_settings();
    let files = tides(&settings);
    // The name alone says little: it can be all there is.
    assert_listed(&files, TIDES);
    let tested = with(
        &files,
        (
            "tox.ini",
            "[testenv]\nset_env = DJANGO_SETTINGS_MODULE=testsite.settings\ncommands = pytest\n",
        ),
    );
    assert_held(&tested, TIDES, &TIDES_RULES);
    for (file, text) in [
        ("Procfile", "web: uvicorn testsite.asgi:application\n"),
        (
            "run.sh",
            "export DJANGO_SETTINGS_MODULE=testsite.settings\nexec gunicorn harbour\n",
        ),
        ("harbour/settings.py", "from testsite.settings import *\n"),
        // The command line of the project runs with them too, from whatever folder around it.
        (
            "Dockerfile",
            "WORKDIR /srv/testserver\nCMD python manage.py runserver 0.0.0.0:8000\n",
        ),
        (
            "testserver/Dockerfile",
            "CMD python manage.py runserver 0.0.0.0:8000\n",
        ),
        (
            "container/bin/serve-tides",
            "cd /srv/testserver && exec python manage.py runserver 0.0.0.0:8000\n",
        ),
        ("Dockerfile", "COPY testserver/testsite /srv/testsite\n"),
        ("Dockerfile", "COPY testserver /srv\nCMD /srv/run.sh\n"),
        (
            "Procfile",
            "clock: cd testserver && python manage.py count_waves\n",
        ),
    ] {
        assert_listed(&with(&tested, (file, text)), TIDES);
    }
    for (file, text) in [
        (
            ".github/workflows/water.yml",
            "run: cd testserver && python manage.py test\n",
        ),
        (
            "Dockerfile.dev",
            "WORKDIR /srv/testserver\nCMD python manage.py runserver\n",
        ),
        // The image makes a project of its own.
        (
            "Dockerfile",
            "RUN django-admin startproject harbour\nCMD python manage.py runserver\n",
        ),
    ] {
        assert_held(&with(&tested, (file, text)), TIDES, &TIDES_RULES);
    }
}

#[test]
fn each_file_in_which_a_test_runner_keeps_its_settings_can_name_them() {
    let settings = tides_settings();
    let files = tides(&settings);
    let pytest = "DJANGO_SETTINGS_MODULE = \"testsite.settings\"\n";
    let tox = "set_env = { DJANGO_SETTINGS_MODULE = \"testsite.settings\" }\n";
    // The table of a file that the runner has for itself, and its tables in one that it shares.
    for (file, table, entry) in [
        ("pytest.ini", "[pytest]", pytest),
        (".pytest.ini", "[pytest]", pytest),
        ("pytest.toml", "[pytest]", pytest),
        (".pytest.toml", "[pytest]", pytest),
        ("tox.ini", "[pytest]", pytest),
        ("tox.toml", "[env_run_base]", tox),
        ("setup.cfg", "[tool:pytest]", pytest),
        ("setup.cfg", "[testenv:tables]", tox),
        ("pyproject.toml", "[tool.pytest]", pytest),
        ("pyproject.toml", "[tool.pytest.ini_options]", pytest),
        ("pyproject.toml", "[tool.tox.env_run_base]", tox),
        (
            "pyproject.toml",
            "[tool.tox]\nlegacy_tox_ini = \"\"\"\n[testenv]",
            tox,
        ),
    ] {
        let text = format!("{table}\n{entry}");
        assert_held(&with(&files, (file, &text)), TIDES, &TIDES_RULES);
        // Where the file says it for somebody else, it is listed.
        let is_shared = matches!(file, "setup.cfg" | "pyproject.toml");
        for other in [
            "[options.entry_points]",
            "[project.entry-points.\"harbour\"]",
        ] {
            let more = format!("{text}\n{other}\nwater = \"testsite.settings\"\n");
            let more = with(&files, (file, &more));
            let only = format!("{table}\nxfail_strict = true\n\n{other}\n{entry}");
            let only = with(&files, (file, &only));
            if is_shared {
                assert_listed(&more, TIDES);
                assert_listed(&only, TIDES);
            } else {
                assert_held(&more, TIDES, &TIDES_RULES);
            }
        }
    }
    // Another tool, whose table only begins like that of a runner, or that has no table at all.
    for (file, text) in [
        ("pyproject.toml", format!("[tool.pytester]\n{pytest}")),
        ("pyproject.toml", format!("[project]\n{pytest}")),
        ("setup.cfg", format!("[options]\n{pytest}")),
        ("setup.cfg", pytest.to_string()),
    ] {
        assert_listed(&with(&files, (file, &text)), TIDES);
    }
}

#[test]
fn a_task_beside_the_settings_of_a_test_runner_may_start_the_project() {
    let settings = tides_settings();
    let files = tides(&settings);
    let pytest = "[tool.pytest.ini_options]\nDJANGO_SETTINGS_MODULE = \"testsite.settings\"\n";
    let tox =
        "[tool.tox.env_run_base]\nset_env = { DJANGO_SETTINGS_MODULE = \"testsite.settings\" }\n";
    let serve = "[tool.poe.tasks]\nserve = \"python manage.py runserver 0.0.0.0:8000\"\n";
    let list = "[tool.pdm.scripts]\nserve = { cmd = [\"python\", \"manage.py\", \"runserver\"] }\n";
    let check = "[tool.poe.tasks]\nlook = \"python manage.py check\"\n";
    let comment =
        "[tool.poe.tasks]\n# serve = \"python manage.py runserver\"\nbook = \"make html\"\n";
    for text in [
        format!("{pytest}\n{serve}"),
        format!("{serve}\n{pytest}"),
        format!("{tox}\n{list}"),
    ] {
        assert_listed(&with(&files, ("pyproject.toml", &text)), TIDES);
    }
    for text in [
        format!("{pytest}\n{check}"),
        format!("{pytest}\n{comment}"),
        // The runner itself runs it for the tests.
        format!("{tox}commands = [[\"python\", \"manage.py\", \"migrate\"], [\"pytest\"]]\n"),
    ] {
        let files = with(&files, ("pyproject.toml", &text));
        assert_held(&files, TIDES, &TIDES_RULES);
    }

    // The runner has a file of its own, and the command line lies at the root of the package.
    let path = "testapp/settings.py";
    let settings = format!("{KEY}{DEBUG}INSTALLED_APPS = [\"testapp\", \"tides.tables\"]\n");
    let own =
        "import os\nos.environ.setdefault(\"DJANGO_SETTINGS_MODULE\", \"testapp.settings\")\n";
    let files = [
        (path, settings.as_str()),
        ("manage.py", own),
        ("tides/tables.py", "import math\n"),
        (
            "pytest.ini",
            "[pytest]\nDJANGO_SETTINGS_MODULE = testapp.settings\n",
        ),
    ];
    let build = "[build-system]\nrequires = [\"hatchling\"]\n";
    let text = format!("{build}\n{check}");
    let checked = with(&files, ("pyproject.toml", &text));
    assert_held(&checked, path, &DJANGO_RULES[..2]);
    let text = format!("{build}\n{serve}");
    assert_listed(&with(&files, ("pyproject.toml", &text)), path);
}

#[test]
fn a_project_named_for_tests_that_is_all_there_is_stays_listed() {
    let path = "testapp/settings.py";
    let runner = (
        "pytest.ini",
        "[pytest]\nDJANGO_SETTINGS_MODULE = testapp.settings\n",
    );
    let build = (
        "pyproject.toml",
        "[build-system]\nrequires = [\"hatchling\"]\nbuild-backend = \"hatchling.build\"\n",
    );
    let alone = format!("{KEY}{DEBUG}INSTALLED_APPS = [\"django.contrib.admin\", \"testapp\"]\n");
    assert_listed(&[(path, alone.as_str()), runner, build], path);
    let beside = format!("{KEY}{DEBUG}INSTALLED_APPS = [\"testapp\", \"tides.tables\"]\n");
    let package = ("src/tides/tables.py", "import math\n");
    assert_listed(&[(path, beside.as_str()), runner, package], path);
    let files = [(path, beside.as_str()), runner, package, build];
    assert_held(&files, path, &DJANGO_RULES[..2]);
    // Whatever runs the command line of the root runs with these settings.
    let own =
        "import os\nos.environ.setdefault(\"DJANGO_SETTINGS_MODULE\", \"testapp.settings\")\n";
    let files = with(&files, ("manage.py", own));
    assert_held(&files, path, &DJANGO_RULES[..2]);
    for (file, text) in [
        (
            "Dockerfile",
            "RUN python manage.py check\nCMD python manage.py runserver 0.0.0.0:8000\n",
        ),
        ("run.sh", "exec python manage.py count_waves\n"),
    ] {
        assert_listed(&with(&files, (file, text)), path);
    }
    // A test runner names the settings of any project.
    let runner = (
        "pytest.ini",
        "[pytest]\nDJANGO_SETTINGS_MODULE = harbour.settings\n",
    );
    let settings = tides_settings();
    let harbour = "harbour/settings.py";
    assert_listed(&[(harbour, settings.as_str()), runner], harbour);
}

/// A class for development with a password, one for production, and what both are made of.
const CLASSES: [(&str, &str); 3] = [
    (
        "stages/dev.py",
        "from .common import Common\n\n\nclass DevSettings(Common):\n    DB_PASSWORD = \"S3cure!Passw0rd\"\n",
    ),
    (
        "stages/common.py",
        "class Common:\n    DB_PASSWORD = None\n",
    ),
    (
        "stages/live.py",
        "from .common import Common\n\n\nclass LiveSettings(Common):\n    DEBUG = False\n",
    ),
];
const PASSWORD_RULE: [&str; 1] = ["py.hardcoded-secret"];

#[test]
fn a_class_of_settings_for_development_is_held_beside_one_for_production() {
    let path = CLASSES[0].0;
    assert_held(&CLASSES, path, &PASSWORD_RULE);

    // No class for production, or one of another package.
    assert_listed(&CLASSES[..2], path);
    let elsewhere = [CLASSES[0], ("billing/live.py", CLASSES[2].1)];
    assert_listed(&elsewhere, path);

    // Whoever wants it has to ask for it, and a type, an import and a comment use nothing.
    for (file, text) in [
        (
            "stages/table.py",
            "STAGES = {\"dev\": DevSettings, \"live\": LiveSettings}\nsettings = STAGES[stage]\n",
        ),
        (
            "stages/table.py",
            "STAGES = {Stage.DEV: DevSettings(), Stage.LIVE: LiveSettings()}\n",
        ),
        (
            "stages/table.py",
            "STAGES = [\n    (\"dev\", DevSettings.LABEL, DevSettings),\n    (\"live\", LiveSettings.LABEL, LiveSettings),\n]\n",
        ),
        (
            "stages/table.py",
            "STAGES = [{\"stage\": \"dev\", \"make\": DevSettings}, {\"stage\": \"live\", \"make\": LiveSettings}]\n",
        ),
        (
            "app.py",
            "if stage == \"dev\":\n    settings = DevSettings()\nelse:\n    settings = LiveSettings()\n",
        ),
        (
            "app.py",
            "if stage == \"live\":\n    settings = LiveSettings()\nelif stage in (\"dev\", \"local\"):\n    settings = DevSettings()\n",
        ),
        (
            "app.py",
            "settings = DevSettings() if stage == \"dev\" else LiveSettings()\n",
        ),
        (
            "app.py",
            "from stages.dev import DevSettings\n\nactive: Optional[DevSettings] = pick(stage)\n\n\ndef show(settings: Union[Common, DevSettings], width: int = 80) -> DevSettings:\n    print(settings)\n",
        ),
        (
            "stages/__init__.py",
            "from .dev import DevSettings\nfrom .live import LiveSettings\n\n__all__ = [\"DevSettings\", \"LiveSettings\"]\n",
        ),
        (
            "app.py",
            "# app = create_app(DevSettings)\nrun()  # not DevSettings()\n",
        ),
        // Settings for development may be made of it.
        (
            "stages/local.py",
            "class LocalSettings(DevSettings):\n    DEBUG = True\n",
        ),
        ("app.py", "if stage == \"dev\":\n    show_toolbar()\n"),
        // What a class for development says about itself, for whoever takes it.
        (
            "stages/local.py",
            "class DevToolSettings(Common):\n    stage = \"dev\"\n",
        ),
        // The word for something else than an environment.
        (
            "load.py",
            "parser.add_argument(\"--dev\", dest=\"dev\")\ndev = options[\"dev\"]\nopen(os.path.join(ROOT, \"dev\"))\n",
        ),
        (
            "stages/names.py",
            "class Stage(Enum):\n    DEV = \"dev\"\n    LIVE = \"live\"\n\n\nSTAGES = [\"dev\", \"live\"]\n",
        ),
        (
            ".env.template",
            "# Settings of DevSettings can be given here.\nSTAGE=\n",
        ),
    ] {
        assert_held(&with(&CLASSES, (file, text)), path, &PASSWORD_RULE);
    }
}

#[test]
fn a_class_for_development_that_the_application_runs_with_is_listed() {
    let path = CLASSES[0].0;
    for (file, text) in [
        ("app.py", "app.config.from_object(DevSettings)\n"),
        (
            "app.py",
            "app.config.from_object(\"stages.dev.DevSettings\")\n",
        ),
        (
            "app.py",
            "app.config.from_object(\"stages.dev:DevSettings\")\n",
        ),
        ("app.py", "def settings():\n    return DevSettings()\n"),
        (
            "app.py",
            "def create_app(settings=DevSettings):\n    run()\n",
        ),
        // What a framework makes from its type.
        (
            "app.py",
            "def show(settings: DevSettings = Depends()):\n    print(settings)\n",
        ),
        // The file names the class for production as well: imported, in a comment, in a branch
        // that has nothing to do with it.
        (
            "wsgi.py",
            "from stages import DevSettings, LiveSettings\n\napplication = create_app(DevSettings)\n",
        ),
        (
            "app.py",
            "app.config.from_object(DevSettings)  # LiveSettings on the server\n",
        ),
        (
            "app.py",
            "app.config.from_object(DevSettings)\nif stage == \"live\":\n    report_errors(LiveSettings)\n",
        ),
        // Under another name.
        (
            "app.py",
            "from stages.dev import DevSettings as Settings\n\napp.config.from_object(Settings)\n",
        ),
        ("app.py", "Settings = DevSettings\n"),
        // By one of its settings, also in a text that the code fills in.
        (
            "app.py",
            "url = f\"db://user:{DevSettings.DB_PASSWORD}@db\"\n",
        ),
        (
            "app.py",
            "url = f\"db://user:{DevSettings().DB_PASSWORD}@db\"\n",
        ),
        ("app.py", "app.secret_key = DevSettings.SECRET_KEY\n"),
        (
            "stages/live.py",
            "class LiveSettings:\n    DB_PASSWORD = os.getenv(\"DB_PASSWORD\", DevSettings.DB_PASSWORD)\n",
        ),
        // Code that is cut off may say anything.
        ("app.py", "from stages import (LiveSettings\n"),
        ("start.sh", "export APP_SETTINGS=stages.dev.DevSettings\n"),
        ("Dockerfile", "ENV SETTINGS=DevSettings\n"),
    ] {
        assert_listed(&with(&CLASSES, (file, text)), path);
    }
}

#[test]
fn a_class_for_development_that_whoever_says_nothing_gets_is_listed() {
    let path = CLASSES[0].0;
    let table = "STAGES = {\"dev\": DevSettings, \"live\": LiveSettings}\n";
    for text in [
        // In the file of the table, and in another one.
        "STAGES = {\"dev\": DevSettings, \"live\": LiveSettings, \"default\": DevSettings}\n",
        &format!("{table}settings = STAGES[os.getenv(\"APP_ENV\", \"development\")]\n"),
        &format!("{table}settings = STAGES.get(os.getenv(\"APP_ENV\"), DevSettings)\n"),
        &format!("{table}settings = STAGES[\"dev\"]\n"),
        &format!("{table}\n\ndef create_app(stage=\"dev\"):\n    return STAGES[stage]\n"),
        &format!("{table}app = create_app(os.getenv(\"SETTINGS\") or \"dev\")\n"),
        &format!("{table}app = create_app(\"dev\")\n"),
        "if stage == \"live\":\n    settings = LiveSettings()\nelse:\n    settings = DevSettings()\n",
        "def settings():\n    if stage == \"live\":\n        return LiveSettings()\n    return DevSettings()\n",
        "settings = LiveSettings() if stage == \"live\" else DevSettings()\n",
        "if stage != \"live\":\n    settings = DevSettings()\n",
        "if not stage or stage == \"dev\":\n    settings = DevSettings()\n",
        "stage: str = os.getenv(\"SITE\", \"dev\")\nif stage == \"live\":\n    report_errors()\n",
        "class Settings(BaseSettings):\n    environment: Stage = Stage.DEV\n",
        "@click.option(\"--stage\", default=\"dev\")\ndef serve(stage):\n    run(stage)\n",
        "STAGE = \"dev\"\n",
        "os.environ[\"APP_ENV\"] = \"development\"\n",
        &table.replace("}", ", \"default\": \"dev\"}"),
    ] {
        assert_listed(&with(&CLASSES, ("stages/table.py", text)), path);
        assert_listed(&with(&CLASSES, ("app.py", text)), path);
    }
}

/// The code leaves the choice to a variable, and a file that starts the application makes it.
#[test]
fn a_class_for_development_that_a_start_file_chooses_is_listed() {
    let path = CLASSES[0].0;
    let table = "STAGES = {\"dev\": DevSettings, \"live\": LiveSettings}\nsettings = STAGES[os.environ[\"SHOP_STAGE\"]]\n";
    let files = with(&CLASSES, ("stages/table.py", table));
    let compose = "services:\n  shop:\n    environment:\n      SHOP_STAGE: dev\n";
    for start in [
        (
            "Dockerfile",
            "FROM python:3.13\nENV SHOP_STAGE=development\nCMD gunicorn shop\n",
        ),
        ("docker-compose.yml", compose),
        (
            "compose.yaml",
            "services: { shop: { environment: { SHOP_STAGE: \"${SHOP_STAGE:-dev}\" } } }\n",
        ),
        (".env", "SHOP_STAGE=development\n"),
        (
            "fly.toml",
            "app = \"shop\"\n\n[env]\nSHOP_STAGE = \"dev\"\n",
        ),
    ] {
        assert_listed(&with(&files, start), path);
    }
    for start in [
        // For whoever works on the code, or for tests.
        ("Dockerfile.dev", "FROM python:3.13\nENV SHOP_STAGE=dev\n"),
        ("dev/docker-compose.yml", compose),
        (".devcontainer/docker-compose.yml", compose),
        (".env.development", "SHOP_STAGE=dev\n"),
        ("e2e/compose.yaml", compose),
        // Somebody copies it and fills it in.
        (".env.example", "SHOP_STAGE=dev\n"),
        // Another environment, or one that somebody else names.
        (".env", "SHOP_STAGE=live\nSHOP_COLOUR=dev\n"),
        ("compose.yaml", "      SHOP_STAGE: ${SHOP_STAGE}\n"),
        // The variable of another program, and a stage that the image is not made from.
        ("Dockerfile", "FROM node:22\nENV NODE_ENV=development\n"),
        (
            "Dockerfile",
            "FROM python:3.13 AS trial\nENV SHOP_STAGE=dev\nFROM python:3.13\nCMD gunicorn shop\n",
        ),
    ] {
        assert_held(&with(&files, start), path, &PASSWORD_RULE);
    }
    // Another file starts it for production, so this one is for whoever works on the code.
    let files = with(&files, ("docker-compose.yml", compose));
    for start in [
        ("docker-compose.prod.yml", "services: {}\n"),
        (".env.production.example", "SHOP_STAGE=\n"),
        (
            "Dockerfile",
            "FROM python:3.13\nENV SHOP_STAGE=production\n",
        ),
    ] {
        assert_held(&with(&files, start), path, &PASSWORD_RULE);
    }
    let start = ("Dockerfile", "FROM node:22\nENV NODE_ENV=production\n");
    assert_listed(&with(&files, start), path);
}

#[test]
fn a_class_for_production_made_of_one_for_development_lists_it() {
    let path = CLASSES[0].0;
    let staging = "class StagingSettings(LocalSettings):\n    DEBUG = False\n";
    let local = "class LocalSettings(DevSettings):\n    DEBUG = True\n";
    for more in [
        vec![(
            "stages/staging.py",
            "class StagingSettings(dev.DevSettings):\n    DEBUG = False\n",
        )],
        vec![(
            "stages/staging.py",
            "from .dev import DevSettings as Base\n\n\nclass StagingSettings(Mixin, Base, metaclass=Meta):\n    DEBUG = False\n",
        )],
        // Over another class for development, in any order of the files.
        vec![("stages/a.py", staging), ("stages/z.py", local)],
        vec![("stages/a.py", local), ("stages/z.py", staging)],
        // That other class is the one that the application runs with.
        vec![
            ("stages/a.py", local),
            ("app.py", "app.config.from_object(LocalSettings)\n"),
        ],
        vec![("stages/a.py", local), ("app.py", "STAGE = \"local\"\n")],
    ] {
        let mut files = CLASSES.to_vec();
        files.extend(more);
        assert_listed(&files, path);
    }
    assert_held(
        &with(&CLASSES, ("stages/a.py", local)),
        path,
        &PASSWORD_RULE,
    );
}

#[test]
fn a_module_that_is_no_settings_module_needs_one_for_production_beside_it() {
    let config = "DB_PASSWORD = \"S3cure!Passw0rd\"\n";
    let path = "config/dev.py";
    let files = [
        (path, config),
        ("config/production.py", "DB_PASSWORD = None\n"),
    ];
    assert_held(&files, path, &PASSWORD_RULE);
    assert_listed(
        &[(path, config), ("config/base.py", "DEBUG = False\n")],
        path,
    );
    for app in [
        "from config.dev import DB_PASSWORD\n",
        "from config import production\nfrom config.dev import DB_PASSWORD\n",
        "app.config.from_object(\"config.dev\")\n",
        "app.config.from_pyfile(\"config/dev.py\")\n",
        "app.config.from_pyfile(\"dev.py\")\n",
        "stage = os.getenv(\"STAGE\", \"dev\")\napp.config.from_object(\"config.\" + stage)\n",
    ] {
        assert_listed(&with(&files, ("app.py", app)), path);
    }
    for app in [
        "if stage == \"dev\":\n    app.config.from_object(\"config.dev\")\n",
        "if debug:\n    app.config.from_object(\"config.dev\")\nelse:\n    app.config.from_object(\"config.production\")\n",
        "NAMES = {\"dev\": \"config.dev\", \"production\": \"config.production\"}\n",
    ] {
        assert_held(&with(&files, ("app.py", app)), path, &PASSWORD_RULE);
    }
    // The environment is chosen in one file, and the module loaded in another one.
    let loads = [
        "if stage == \"dev\":\n    app.config.from_object(\"config.dev\")\n",
        "if stage == \"dev\":\n    from config.dev import DB_PASSWORD\n",
        "app.config.from_object(f\"config.{stage}\")\n",
    ];
    for app in loads {
        let files = with(&files, ("app.py", app));
        assert_held(&files, path, &PASSWORD_RULE);
        let stage = "stage = os.getenv(\"STAGE\", \"dev\")\n";
        assert_listed(&with(&files, ("stage.py", stage)), path);
        assert_listed(&with(&files, ("a.py", stage)), path);
    }
    // A module that does not speak of settings.
    let other = [
        ("engine/local.py", config),
        ("engine/production.py", "DB_PASSWORD = None\n"),
    ];
    assert_listed(&other, "engine/local.py");
}

#[test]
fn a_program_that_runs_with_the_settings_of_the_tests_is_held_until_code_uses_it() {
    let count = r#"import os

import django

BAKER = {"username": "baker", "password": "Rye!example7"}
os.environ["DJANGO_SETTINGS_MODULE"] = "bakery.test_settings"
django.setup()
"#;
    let path = "scripts/count_loaves.py";
    let files = [
        (path, count),
        ("justfile", "count:\n    python scripts/count_loaves.py\n"),
        ("bakery/settings.py", "TIME_ZONE = \"UTC\"\n"),
    ];
    assert_held(&files, path, &["py.hardcoded-secret"]);
    let used = ("bakery/till.py", "from scripts.count_loaves import BAKER\n");
    assert_listed(&with(&files, used), path);

    // The program may sign in to another machine with it.
    for import in [
        "import httpx",
        "import json, requests",
        "from urllib.request import urlopen",
        "def send():\n    import smtplib",
    ] {
        let own = format!("{count}{import}\n");
        assert_listed(&[(path, &own), files[2]], path);
    }
    for import in ["import urllibrary", "import json  # not requests"] {
        let own = format!("{count}{import}\n");
        assert_held(&[(path, &own), files[2]], path, &["py.hardcoded-secret"]);
    }
}

#[test]
fn a_default_that_is_refused_is_listed_when_another_file_reads_it() {
    let oven = r#"import os

SAMPLE_SIGNING_KEY = "Crumb-example-0123456789"
signing_key = os.getenv("OVEN_SIGNING_KEY", SAMPLE_SIGNING_KEY)
if signing_key == SAMPLE_SIGNING_KEY:
    raise SystemExit("Give OVEN_SIGNING_KEY a key of your own.")
"#;
    let path = "bakery/oven.py";
    let is_held = |text: &str| {
        // The rule for keys in the code, which gives way to another one while it is held for review.
        let files = [(path, oven), ("bakery/labels.py", text)];
        let found = findings_by(scan_without_marks, &files, path);
        assert_eq!(found.len(), 1, "{found:?}");
        found[0].blocking_cause.is_some()
    };
    assert!(is_held("from .oven import signing_key\n"));
    for reads in [
        "from .oven import SAMPLE_SIGNING_KEY\n",
        "from bakery import oven\n\nprint_label(oven.SAMPLE_SIGNING_KEY)\n",
        "print_label(getattr(oven, \"SAMPLE_SIGNING_KEY\"))\n",
    ] {
        assert!(!is_held(reads), "{reads}");
    }
}

#[test]
fn a_file_nobody_could_read_confirms_nothing() {
    let settings = format!("{KEY}{LOCAL_HOSTS}");
    let path = "shop/settings.py";
    let python = FileKind::from_path(path);
    // One that cannot be read, and one that ends in an open bracket or text.
    for other in [
        None,
        Some("import shop.settings, (\n"),
        Some("\"\"\"shop.settings\n"),
    ] {
        let mut found = literal_key(path, &settings);
        let mut asked = DevelopmentSettings::of([(path, &found)]);
        assert!(!asked.is_empty());
        asked.add_text(path, python, Some(settings.as_bytes()));
        asked.add_text("shop/wsgi.py", python, other.map(str::as_bytes));
        asked.hold(path, &mut found);
        assert_eq!(found.blocking_cause, None);
        assert!(!asked.is_capped());
    }
}

#[test]
fn many_secrets_in_one_file_are_asked_about_once() {
    let path = "dev_site/settings.py";
    let secrets: String = (0..2_000)
        .map(|i| format!("A{i}_DB_PASSWORD = \"S3cure!Passw0rd{i}\"\n"))
        .collect();
    let (_, report) = scan(&[(path, &secrets)]).reports.remove(0);
    // The rule reports so many of one file, and says so; no question ran into a bound.
    assert!(!report.findings.is_empty());
    assert!(report.findings.iter().all(|f| !f.development.is_empty()));
    let bounds: Vec<&str> = report.capped.iter().map(|c| c.bound.as_str()).collect();
    assert_eq!(bounds, ["more than 100 findings in one file"]);
}

#[test]
fn text_without_an_end_and_countless_projects_are_read_in_bounded_time() {
    let path = "dev_site/settings.py";
    let settings = format!("{KEY}{DEBUG}");
    let python = FileKind::from_path(path);
    let found = literal_key(path, &settings);
    let mut asked = DevelopmentSettings::of([(path, &found)]);
    let open = "from a import (\n".repeat(100_000);
    asked.add_text("dev_site/a.py", python, Some(open.as_bytes()));
    let script = format!(
        "DJANGO_SETTINGS_MODULE{} dev_site\n",
        " value".repeat(300_000)
    );
    let shell = FileKind::from_path("start.sh");
    asked.add_text("start.sh", shell, Some(script.as_bytes()));
    assert!(!asked.is_capped());

    let paths: Vec<String> = (0..2_100)
        .map(|i| format!("d{i}/dev_site/settings.py"))
        .collect();
    let mut asked = DevelopmentSettings::of(paths.iter().map(|p| (p.as_str(), &found)));
    for path in &paths {
        let text = path.replace("settings.py", "urls.py");
        asked.add_text(&text, python, Some(b"from shop import settings\n"));
    }
    assert!(asked.is_capped());
    let mut held = found.clone();
    asked.hold(&paths[0], &mut held);
    assert_eq!(held.blocking_cause, None);

    // Projects for tests have a few names in common, and a start file is searched for each name
    // once.
    let paths: Vec<String> = (0..2_100)
        .map(|i| format!("d{i}/test_app/settings.py"))
        .collect();
    let mut asked = DevelopmentSettings::of(paths.iter().map(|p| (p.as_str(), &found)));
    let image = "FROM scratch\nCMD python manage.py runserver 0.0.0.0:8000\n";
    for i in 0..2_100 {
        let path = format!("images/d{i}/Dockerfile");
        let kind = FileKind::from_path(&path);
        asked.add_text(&path, kind, Some(image.as_bytes()));
    }
    assert!(!asked.is_capped());
}

#[test]
fn a_secret_of_another_service_or_machine_stays_listed() {
    let path = "dev_site/settings.py";
    for code in [
        "EMAIL_HOST_PASSWORD = \"S3cure!Passw0rd\"\n",
        "PAYMENT_SECRET_KEY = \"9f8e7d6c5b4a-k3y\"\n",
        "WAREHOUSE_SECRET = \"9f8e7d6c5b4a-k3y\"\n",
        "SEARCH_API_KEY = \"9f8e7d6c5b4a-k3y\"\n",
        // A word that may be the name of a service, and the pair that one hands out.
        "TRACKER_PASSWORD = \"S3cure!Passw0rd\"\n",
        "FTP_PASSWORD = \"S3cure!Passw0rd\"\n",
        "APP_ID = \"4711\"\nAPP_SECRET = \"9f8e7d6c5b4a-k3y\"\n",
        // The address stands in a constant, or under another name of the same machine.
        "DB_HOST = \"db.example.com\"\nDATABASES = {\"default\": {\"HOST\": DB_HOST, \"PASSWORD\": \"S3cure!Passw0rd\"}}\n",
        "MYSQL_HOST = \"db.example.com\"\nMYSQL_ROOT_PASSWORD = \"S3cure!Passw0rd\"\n",
        "DB_URL = \"postgres://db.example.com/shop\"\nDB_PASSWORD = \"S3cure!Passw0rd\"\n",
        "connect(host=\"192.168.3.7\", password=\"S3cure!Passw0rd\")\n",
        "DB_HOST = os.getenv(\"DB_HOST\", \"db.example.com\")\nDB_PASSWORD = \"S3cure!Passw0rd\"\n",
        "def connect(host=\"db.example.com\", password=\"S3cure!Passw0rd\"):\n    pass\n",
        "connect(host=\"db.example.com\", options={\"password\": \"S3cure!Passw0rd\"})\n",
    ] {
        assert_listed(&[(path, code)], path);
    }
    // One nested too deep to tell is listed as well, and the rule says that it stopped looking.
    let nested = |depth: usize| {
        let (open, close) = ("[".repeat(depth), "]".repeat(depth));
        format!("OPTIONS = {open}{{\"password\": \"S3cure!Passw0rd\"}}{close}\n")
    };
    let capped = |code: &str| {
        let (_, report) = scan(&[(path, code)]).reports.remove(0);
        let rows = report.capped.iter();
        rows.filter(|c| c.stage == "py.hardcoded-secret").count()
    };
    assert_listed(&[(path, &nested(80))], path);
    assert_eq!(capped(&nested(80)), 1);
    assert_held(&[(path, &nested(8))], path, &["py.hardcoded-secret"]);
    assert_eq!(capped(&nested(8)), 0);
    // The name of another setting, or a machine of the developer's own network of containers.
    for code in [
        "CDN_HOST = \"cdn.example.com\"\nDB_PASSWORD = \"S3cure!Passw0rd\"\n",
        "DB_URL = \"postgres://shop@localhost:5432/shop\"\nDB_PASSWORD = \"S3cure!Passw0rd\"\n",
        "connect(host=\"db\", password=\"S3cure!Passw0rd\")\n",
    ] {
        assert_held(&[(path, code)], path, &["py.hardcoded-secret"]);
    }
}
