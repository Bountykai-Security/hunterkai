//! The classes by which libraries define test data (the `test_data` block of the rule files).
//!
//! A test framework calls a class a test case, and a library for factories replaces the fixtures
//! of tests. The engine looks for the classes of a scan that descend from them, and decides what
//! follows for the secrets in them, once every file was checked. So it does for the settings
//! modules that are for tests by their name (`testing_config.py`), going by who uses them.

use globset::GlobSet;

use crate::lazy_regex::Regex;
use crate::schema::TestDataSpec;

/// The classes by which libraries define test data. A class is the API path that its library
/// documents (`unittest.TestCase`).
#[derive(Debug)]
pub struct TestData {
    spec: TestDataSpec,
    case_files: GlobSet,
    settings: GlobSet,
    pub(crate) invented_hosts: Regex,
}

impl TestData {
    pub(crate) fn compile(
        spec: TestDataSpec,
        regex: &dyn Fn(&str) -> Result<Regex, String>,
        globs: &dyn Fn(&[String]) -> Result<GlobSet, String>,
    ) -> Result<TestData, String> {
        Ok(TestData {
            case_files: globs(&spec.case_files)?,
            settings: globs(&spec.settings)?,
            invented_hosts: regex(&spec.invented_hosts)?,
            spec,
        })
    }

    /// Is this the base class of test cases?
    pub fn is_case(&self, class: &str) -> bool {
        self.spec.cases.contains(class)
    }

    /// Is this the base class of factories, which make records for tests?
    pub fn is_factory(&self, class: &str) -> bool {
        self.spec.factories.contains(class)
    }

    /// Does this method of a factory take the values of a record? A call of the factory itself
    /// (None) does.
    pub fn takes_values(&self, method: Option<&str>) -> bool {
        method.is_none_or(|m| self.spec.factory_methods.contains(m))
    }

    /// Does a test runner look for test cases in the file at this path?
    pub fn is_case_file(&self, path: &str) -> bool {
        self.case_files.is_match(path)
    }

    /// Is the settings module at this path for tests, by its name? Who uses it shows whether it is.
    pub fn is_settings(&self, path: &str) -> bool {
        self.settings.is_match(path)
    }

    /// Does the rule know a secret by the name of what holds it, and not by its own form?
    pub fn is_by_name(&self, rule_id: &str) -> bool {
        self.spec.by_name.contains(rule_id)
    }

    /// May an import of `member` from `module`, or of `module` alone, bring one of the classes in?
    pub fn is_imported_by(&self, module: &str, member: Option<&str>) -> bool {
        let below = |class: &str, name: &str| {
            let rest = class.strip_prefix(name);
            rest.is_some_and(|rest| rest.is_empty() || rest.starts_with('.'))
        };
        let classes = self.spec.cases.iter().chain(&self.spec.factories);
        classes.map(String::as_str).any(|class| {
            below(class, module)
                && member.is_none_or(|m| m == "*" || below(class, &format!("{module}.{m}")))
        })
    }
}
