use serde::{Deserialize, Serialize};

use crate::tier::BlockingCause;

/// A language HunterKai parses and lowers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Lang {
    Python,
    JavaScript,
    TypeScript,
    Tsx,
}

impl Lang {
    pub fn as_str(self) -> &'static str {
        match self {
            Lang::Python => "python",
            Lang::JavaScript => "javascript",
            Lang::TypeScript => "typescript",
            Lang::Tsx => "tsx",
        }
    }

    pub fn family(self) -> LangFamily {
        match self {
            Lang::Python => LangFamily::Python,
            Lang::JavaScript | Lang::TypeScript | Lang::Tsx => LangFamily::Js,
        }
    }

    /// The band this language is analysed at: every language HunterKai lowers today is
    /// [`LanguageBand::Deep`].
    pub fn band(self) -> LanguageBand {
        match self {
            Lang::Python | Lang::JavaScript | Lang::TypeScript | Lang::Tsx => LanguageBand::Deep,
        }
    }
}

/// How deeply HunterKai analyses a language: the language band, written on the coverage ledger
/// for every language with analysed files (`CoverageLedger::languages`).
///
/// The serialized values are fixed: `deep`, `table` and `preview`. Readers accept all three.
/// Only `deep` is produced today.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LanguageBand {
    /// The language is lowered to the IR and goes through the whole pipeline: binding, taint
    /// propagation, witness search and the misuse rules. Python, JavaScript and TypeScript.
    Deep,
    /// Reserved: analysis driven by tables of library knowledge, without the full pipeline.
    /// Nothing produces it yet.
    Table,
    /// Reserved: a language analysed only as a preview. A finding in a file of a preview language
    /// is capped at Plausible, with the blocking cause `preview-language`. Nothing produces it
    /// yet.
    Preview,
}

impl LanguageBand {
    /// The serialized name: `deep`, `table` or `preview`.
    pub fn as_str(self) -> &'static str {
        match self {
            LanguageBand::Deep => "deep",
            LanguageBand::Table => "table",
            LanguageBand::Preview => "preview",
        }
    }

    /// The blocking cause the band itself puts on a finding in a file of such a language: only
    /// the preview band caps findings at Plausible.
    pub fn blocking_cause(self) -> Option<BlockingCause> {
        match self {
            LanguageBand::Deep | LanguageBand::Table => None,
            LanguageBand::Preview => Some(BlockingCause::PreviewLanguage),
        }
    }
}

/// A language HunterKai plans to analyse but has no profile for yet. Its files are listed in the
/// coverage ledger as present but not analysed, with the `what` text of
/// [`PlannedLang::no_profile`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum PlannedLang {
    Go,
    Java,
    Php,
    CSharp,
    Kotlin,
    Ruby,
}

impl PlannedLang {
    /// Every planned language.
    pub const ALL: [PlannedLang; 6] = [
        PlannedLang::Go,
        PlannedLang::Java,
        PlannedLang::Php,
        PlannedLang::CSharp,
        PlannedLang::Kotlin,
        PlannedLang::Ruby,
    ];

    /// The name the ledger prints: `Go`, `Java`, `PHP`, `C#`, `Kotlin` or `Ruby`.
    pub fn name(self) -> &'static str {
        match self {
            PlannedLang::Go => "Go",
            PlannedLang::Java => "Java",
            PlannedLang::Php => "PHP",
            PlannedLang::CSharp => "C#",
            PlannedLang::Kotlin => "Kotlin",
            PlannedLang::Ruby => "Ruby",
        }
    }

    /// The planned language of a file extension (without the dot, ASCII case-insensitive).
    pub fn from_extension(ext: &str) -> Option<PlannedLang> {
        /// The extensions of each planned language.
        const EXTENSIONS: [(&str, PlannedLang); 8] = [
            ("go", PlannedLang::Go),
            ("java", PlannedLang::Java),
            ("php", PlannedLang::Php),
            ("phtml", PlannedLang::Php),
            ("cs", PlannedLang::CSharp),
            ("kt", PlannedLang::Kotlin),
            ("kts", PlannedLang::Kotlin),
            ("rb", PlannedLang::Ruby),
        ];
        EXTENSIONS
            .iter()
            .find(|(e, _)| e.eq_ignore_ascii_case(ext))
            .map(|(_, lang)| *lang)
    }

    /// The planned language of a repository-relative path (forward slashes), by the extension
    /// of its file name.
    pub fn from_path(path: &str) -> Option<PlannedLang> {
        let name = path.rsplit('/').next().unwrap_or(path);
        let (_, ext) = name.rsplit_once('.')?;
        PlannedLang::from_extension(ext)
    }

    /// The `what` of the ledger row of a file in this language: `<language>: no profile`.
    pub fn no_profile(self) -> String {
        format!("{}: no profile", self.name())
    }
}

/// Spec packs and rules are written per language family: JavaScript and TypeScript share one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LangFamily {
    Python,
    Js,
}

impl LangFamily {
    pub fn as_str(self) -> &'static str {
        match self {
            LangFamily::Python => "python",
            LangFamily::Js => "js",
        }
    }
}

/// What a file is, decided from its repository-relative path.
///
/// The universe may refine this with a content sniff (for example a shebang or a minified
/// bundle), but never drops a file: every file gets a ledger row.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FileKind {
    /// Source code HunterKai parses and analyses.
    Source(Lang),
    /// Vue single-file component: `<script>` blocks are analysed, the template is scanned for raw-HTML bindings.
    Vue,
    /// Svelte component: same treatment as Vue.
    Svelte,
    /// Server-side or client-side template (Jinja2, Django, EJS, Handlebars, Pug, HTML): present, not analysed in this version.
    Template,
    /// GitHub Actions workflow file.
    Workflow,
    /// Dependency manifest (package.json, requirements.txt, pyproject.toml, Pipfile).
    Manifest,
    /// Dependency lockfile.
    Lockfile,
    /// Other configuration (YAML, JSON, TOML, INI, .env).
    Config,
    /// Infrastructure as code (Dockerfile, Terraform, Kubernetes): present, not analysed in this version.
    Iac,
    /// TypeScript declaration file or Python stub: types only, no code to analyse.
    Declarations,
    /// Anything else (documentation, images, data).
    Other,
}

impl FileKind {
    /// Classify a repository-relative path (forward slashes).
    pub fn from_path(path: &str) -> FileKind {
        let lower = path.to_ascii_lowercase();
        let name = lower.rsplit('/').next().unwrap_or(&lower);

        if lower.starts_with(".github/workflows/")
            && (name.ends_with(".yml") || name.ends_with(".yaml"))
        {
            return FileKind::Workflow;
        }
        match name {
            "package-lock.json"
            | "npm-shrinkwrap.json"
            | "yarn.lock"
            | "pnpm-lock.yaml"
            | "bun.lockb"
            | "bun.lock"
            | "poetry.lock"
            | "pipfile.lock"
            | "uv.lock"
            | "pdm.lock" => return FileKind::Lockfile,
            "package.json"
            | "requirements.txt"
            | "pyproject.toml"
            | "pipfile"
            | "setup.cfg"
            | "requirements-dev.txt" => return FileKind::Manifest,
            "dockerfile" | "containerfile" => return FileKind::Iac,
            _ => {}
        }
        if name.starts_with("requirements") && name.ends_with(".txt") {
            return FileKind::Manifest;
        }
        if name.starts_with("dockerfile.") || name.ends_with(".dockerfile") {
            return FileKind::Iac;
        }
        if name.ends_with(".d.ts") || name.ends_with(".d.mts") || name.ends_with(".d.cts") {
            return FileKind::Declarations;
        }
        let ext = match name.rsplit_once('.') {
            Some((_, e)) => e,
            None => return FileKind::Other,
        };
        match ext {
            "py" | "pyw" => FileKind::Source(Lang::Python),
            "pyi" => FileKind::Declarations,
            "js" | "mjs" | "cjs" | "jsx" => FileKind::Source(Lang::JavaScript),
            "ts" | "mts" | "cts" => FileKind::Source(Lang::TypeScript),
            "tsx" => FileKind::Source(Lang::Tsx),
            "vue" => FileKind::Vue,
            "svelte" => FileKind::Svelte,
            "html" | "htm" | "jinja" | "jinja2" | "j2" | "ejs" | "hbs" | "handlebars" | "pug"
            | "njk" | "mustache" | "twig" | "liquid" => FileKind::Template,
            "tf" | "tfvars" | "hcl" => FileKind::Iac,
            "json" | "yaml" | "yml" | "toml" | "ini" | "cfg" | "conf" | "env" | "properties" => {
                FileKind::Config
            }
            _ => {
                if name == ".env" || name.starts_with(".env.") {
                    FileKind::Config
                } else {
                    FileKind::Other
                }
            }
        }
    }

    /// The language whose grammar parses this file's code, if any.
    pub fn lang(self) -> Option<Lang> {
        match self {
            FileKind::Source(l) => Some(l),
            // Script blocks default to JavaScript; the splitter switches to TypeScript on lang="ts".
            FileKind::Vue | FileKind::Svelte => Some(Lang::JavaScript),
            _ => None,
        }
    }

    /// The band the language of this file's code is analysed at; `None` for files that hold no
    /// code HunterKai analyses. Vue and Svelte components are analysed through their script
    /// blocks, which are JavaScript or TypeScript.
    pub fn band(self) -> Option<LanguageBand> {
        self.lang().map(Lang::band)
    }

    /// True for files whose code this version parses and analyses.
    pub fn is_code(self) -> bool {
        matches!(self, FileKind::Source(_) | FileKind::Vue | FileKind::Svelte)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            FileKind::Source(l) => l.as_str(),
            FileKind::Vue => "vue",
            FileKind::Svelte => "svelte",
            FileKind::Template => "template",
            FileKind::Workflow => "workflow",
            FileKind::Manifest => "manifest",
            FileKind::Lockfile => "lockfile",
            FileKind::Config => "config",
            FileKind::Iac => "iac",
            FileKind::Declarations => "declarations",
            FileKind::Other => "other",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify() {
        assert_eq!(
            FileKind::from_path("app/views.py"),
            FileKind::Source(Lang::Python)
        );
        assert_eq!(
            FileKind::from_path("src/a.TSX"),
            FileKind::Source(Lang::Tsx)
        );
        assert_eq!(FileKind::from_path("lib/x.d.ts"), FileKind::Declarations);
        assert_eq!(FileKind::from_path("web/App.vue"), FileKind::Vue);
        assert_eq!(
            FileKind::from_path(".github/workflows/ci.yml"),
            FileKind::Workflow
        );
        assert_eq!(FileKind::from_path("package-lock.json"), FileKind::Lockfile);
        assert_eq!(
            FileKind::from_path("requirements-prod.txt"),
            FileKind::Manifest
        );
        assert_eq!(
            FileKind::from_path("templates/index.html"),
            FileKind::Template
        );
        assert_eq!(FileKind::from_path("Dockerfile"), FileKind::Iac);
        assert_eq!(FileKind::from_path(".env.local"), FileKind::Config);
        assert_eq!(FileKind::from_path("README"), FileKind::Other);
        assert_eq!(
            FileKind::from_path("server.mjs"),
            FileKind::Source(Lang::JavaScript)
        );
    }

    #[test]
    fn every_analysed_language_is_deep() {
        for lang in [Lang::Python, Lang::JavaScript, Lang::TypeScript, Lang::Tsx] {
            assert_eq!(lang.band(), LanguageBand::Deep, "{lang:?}");
            assert_eq!(FileKind::Source(lang).band(), Some(LanguageBand::Deep));
        }
        assert_eq!(FileKind::Vue.band(), Some(LanguageBand::Deep));
        assert_eq!(FileKind::Svelte.band(), Some(LanguageBand::Deep));
        for kind in [FileKind::Template, FileKind::Config, FileKind::Other] {
            assert_eq!(kind.band(), None, "{kind:?}");
        }
    }

    #[test]
    fn band_names_are_the_serialized_values() {
        for (band, name) in [
            (LanguageBand::Deep, "deep"),
            (LanguageBand::Table, "table"),
            (LanguageBand::Preview, "preview"),
        ] {
            assert_eq!(band.as_str(), name);
            assert_eq!(serde_json::to_value(band).unwrap(), serde_json::json!(name));
            let back: LanguageBand = serde_json::from_value(serde_json::json!(name)).unwrap();
            assert_eq!(back, band);
        }
        assert!(serde_json::from_value::<LanguageBand>(serde_json::json!("full")).is_err());
    }

    #[test]
    fn only_the_preview_band_caps_findings() {
        assert_eq!(LanguageBand::Deep.blocking_cause(), None);
        assert_eq!(LanguageBand::Table.blocking_cause(), None);
        assert_eq!(
            LanguageBand::Preview.blocking_cause(),
            Some(BlockingCause::PreviewLanguage)
        );
    }

    #[test]
    fn planned_languages_are_found_by_extension() {
        for (path, lang) in [
            ("cmd/server/main.go", PlannedLang::Go),
            ("src/Main.JAVA", PlannedLang::Java),
            ("public/index.php", PlannedLang::Php),
            ("views/page.phtml", PlannedLang::Php),
            ("Program.cs", PlannedLang::CSharp),
            ("app/src/Main.kt", PlannedLang::Kotlin),
            ("build.gradle.kts", PlannedLang::Kotlin),
            ("lib/tool.rb", PlannedLang::Ruby),
            ("a.b/c.d/e.go", PlannedLang::Go),
        ] {
            assert_eq!(PlannedLang::from_path(path), Some(lang), "{path}");
        }
        for path in [
            "",
            "go",
            "main.go.txt",
            "main.gox",
            "dir.go/readme",
            "src/app.py",
            "src/app.ts",
            "notes.md",
            "Makefile",
            "x.",
        ] {
            assert_eq!(PlannedLang::from_path(path), None, "{path:?}");
        }
    }

    #[test]
    fn planned_extensions_are_not_analysed_kinds() {
        // A planned language never overlaps a language HunterKai analyses today.
        for path in ["a.go", "a.java", "a.php", "a.cs", "a.kt", "a.rb"] {
            assert_eq!(FileKind::from_path(path), FileKind::Other, "{path}");
        }
    }

    #[test]
    fn the_no_profile_text_is_fixed() {
        let texts: Vec<String> = PlannedLang::ALL.iter().map(|l| l.no_profile()).collect();
        assert_eq!(
            texts,
            [
                "Go: no profile",
                "Java: no profile",
                "PHP: no profile",
                "C#: no profile",
                "Kotlin: no profile",
                "Ruby: no profile",
            ]
        );
    }
}
