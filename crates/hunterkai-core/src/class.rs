use serde::{Deserialize, Serialize};

/// A vulnerability class HunterKai looks for.
///
/// Covering a class means HunterKai looks for it, never that it finds every bug of that class.
/// The discriminant is the class's bit in a [`ClassMask`]; never reorder existing variants.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[repr(u8)]
pub enum VulnClass {
    SqlInjection = 0,
    NosqlInjection = 1,
    CommandInjection = 2,
    CodeInjection = 3,
    TemplateInjection = 4,
    PathTraversal = 5,
    Ssrf = 6,
    Xxe = 7,
    Deserialization = 8,
    OpenRedirect = 9,
    XssReflected = 10,
    XssDom = 11,
    XssStored = 12,
    Csrf = 13,
    Bola = 14,
    Bfla = 15,
    MassAssignment = 16,
    BrokenAuth = 17,
    HardcodedSecret = 18,
    DataExposure = 19,
    WeakCrypto = 20,
    TlsMisuse = 21,
    Misconfiguration = 22,
    PrototypePollution = 23,
    Redos = 24,
    ResourceExhaustion = 25,
    FileUpload = 26,
    RaceCondition = 27,
    ActionsInjection = 28,
    VulnerableDependency = 29,
    BusinessLogic = 30,
}

/// How serious a class usually is. A static property of the class, used for ordering and for
/// SARIF `security-severity`; it is not a measurement of any finding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

impl Severity {
    /// The `security-severity` score GitHub code scanning reads (0.0–10.0).
    pub fn security_severity(self) -> &'static str {
        match self {
            Severity::Critical => "9.5",
            Severity::High => "8.0",
            Severity::Medium => "5.5",
            Severity::Low => "3.0",
            Severity::Info => "1.0",
        }
    }
}

impl VulnClass {
    pub const ALL: [VulnClass; 31] = [
        VulnClass::SqlInjection,
        VulnClass::NosqlInjection,
        VulnClass::CommandInjection,
        VulnClass::CodeInjection,
        VulnClass::TemplateInjection,
        VulnClass::PathTraversal,
        VulnClass::Ssrf,
        VulnClass::Xxe,
        VulnClass::Deserialization,
        VulnClass::OpenRedirect,
        VulnClass::XssReflected,
        VulnClass::XssDom,
        VulnClass::XssStored,
        VulnClass::Csrf,
        VulnClass::Bola,
        VulnClass::Bfla,
        VulnClass::MassAssignment,
        VulnClass::BrokenAuth,
        VulnClass::HardcodedSecret,
        VulnClass::DataExposure,
        VulnClass::WeakCrypto,
        VulnClass::TlsMisuse,
        VulnClass::Misconfiguration,
        VulnClass::PrototypePollution,
        VulnClass::Redos,
        VulnClass::ResourceExhaustion,
        VulnClass::FileUpload,
        VulnClass::RaceCondition,
        VulnClass::ActionsInjection,
        VulnClass::VulnerableDependency,
        VulnClass::BusinessLogic,
    ];

    /// Stable identifier, identical to the serialized form.
    pub fn id(self) -> &'static str {
        match self {
            VulnClass::SqlInjection => "sql-injection",
            VulnClass::NosqlInjection => "nosql-injection",
            VulnClass::CommandInjection => "command-injection",
            VulnClass::CodeInjection => "code-injection",
            VulnClass::TemplateInjection => "template-injection",
            VulnClass::PathTraversal => "path-traversal",
            VulnClass::Ssrf => "ssrf",
            VulnClass::Xxe => "xxe",
            VulnClass::Deserialization => "deserialization",
            VulnClass::OpenRedirect => "open-redirect",
            VulnClass::XssReflected => "xss-reflected",
            VulnClass::XssDom => "xss-dom",
            VulnClass::XssStored => "xss-stored",
            VulnClass::Csrf => "csrf",
            VulnClass::Bola => "bola",
            VulnClass::Bfla => "bfla",
            VulnClass::MassAssignment => "mass-assignment",
            VulnClass::BrokenAuth => "broken-auth",
            VulnClass::HardcodedSecret => "hardcoded-secret",
            VulnClass::DataExposure => "data-exposure",
            VulnClass::WeakCrypto => "weak-crypto",
            VulnClass::TlsMisuse => "tls-misuse",
            VulnClass::Misconfiguration => "misconfiguration",
            VulnClass::PrototypePollution => "prototype-pollution",
            VulnClass::Redos => "redos",
            VulnClass::ResourceExhaustion => "resource-exhaustion",
            VulnClass::FileUpload => "file-upload",
            VulnClass::RaceCondition => "race-condition",
            VulnClass::ActionsInjection => "actions-injection",
            VulnClass::VulnerableDependency => "vulnerable-dependency",
            VulnClass::BusinessLogic => "business-logic",
        }
    }

    pub fn from_id(id: &str) -> Option<VulnClass> {
        VulnClass::ALL.iter().copied().find(|c| c.id() == id)
    }

    /// Human title.
    pub fn title(self) -> &'static str {
        match self {
            VulnClass::SqlInjection => "SQL injection",
            VulnClass::NosqlInjection => "NoSQL injection",
            VulnClass::CommandInjection => "OS command injection",
            VulnClass::CodeInjection => "Code injection",
            VulnClass::TemplateInjection => "Server-side template injection",
            VulnClass::PathTraversal => "Path traversal",
            VulnClass::Ssrf => "Server-side request forgery",
            VulnClass::Xxe => "XML external entities",
            VulnClass::Deserialization => "Insecure deserialization",
            VulnClass::OpenRedirect => "Open redirect",
            VulnClass::XssReflected => "Cross-site scripting (reflected)",
            VulnClass::XssDom => "Cross-site scripting (DOM)",
            VulnClass::XssStored => "Cross-site scripting (stored)",
            VulnClass::Csrf => "Cross-site request forgery",
            VulnClass::Bola => "Broken object-level authorization",
            VulnClass::Bfla => "Broken function-level authorization",
            VulnClass::MassAssignment => "Mass assignment",
            VulnClass::BrokenAuth => "Broken authentication",
            VulnClass::HardcodedSecret => "Hard-coded secret",
            VulnClass::DataExposure => "Sensitive data exposure",
            VulnClass::WeakCrypto => "Weak cryptography",
            VulnClass::TlsMisuse => "TLS misuse",
            VulnClass::Misconfiguration => "Security misconfiguration",
            VulnClass::PrototypePollution => "Prototype pollution",
            VulnClass::Redos => "Regular-expression denial of service",
            VulnClass::ResourceExhaustion => "Resource exhaustion",
            VulnClass::FileUpload => "Unsafe file upload",
            VulnClass::RaceCondition => "Race condition",
            VulnClass::ActionsInjection => "GitHub Actions injection",
            VulnClass::VulnerableDependency => "Vulnerable dependency",
            VulnClass::BusinessLogic => "Business logic",
        }
    }

    /// CWE identifiers for SARIF and reports.
    pub fn cwe(self) -> &'static [u32] {
        match self {
            VulnClass::SqlInjection => &[89],
            VulnClass::NosqlInjection => &[943],
            VulnClass::CommandInjection => &[78],
            VulnClass::CodeInjection => &[94, 95],
            VulnClass::TemplateInjection => &[1336],
            VulnClass::PathTraversal => &[22],
            VulnClass::Ssrf => &[918],
            VulnClass::Xxe => &[611],
            VulnClass::Deserialization => &[502],
            VulnClass::OpenRedirect => &[601],
            VulnClass::XssReflected | VulnClass::XssDom | VulnClass::XssStored => &[79],
            VulnClass::Csrf => &[352],
            VulnClass::Bola => &[639],
            VulnClass::Bfla => &[285],
            VulnClass::MassAssignment => &[915],
            VulnClass::BrokenAuth => &[287],
            VulnClass::HardcodedSecret => &[798],
            VulnClass::DataExposure => &[200],
            VulnClass::WeakCrypto => &[327, 328],
            VulnClass::TlsMisuse => &[295],
            VulnClass::Misconfiguration => &[16],
            VulnClass::PrototypePollution => &[1321],
            VulnClass::Redos => &[1333],
            VulnClass::ResourceExhaustion => &[400],
            VulnClass::FileUpload => &[434],
            VulnClass::RaceCondition => &[367],
            VulnClass::ActionsInjection => &[78, 94],
            VulnClass::VulnerableDependency => &[1395],
            VulnClass::BusinessLogic => &[840],
        }
    }

    pub fn default_severity(self) -> Severity {
        match self {
            VulnClass::SqlInjection
            | VulnClass::CommandInjection
            | VulnClass::CodeInjection
            | VulnClass::Deserialization
            | VulnClass::TemplateInjection => Severity::Critical,
            VulnClass::NosqlInjection
            | VulnClass::PathTraversal
            | VulnClass::Ssrf
            | VulnClass::Xxe
            | VulnClass::Bola
            | VulnClass::Bfla
            | VulnClass::BrokenAuth
            | VulnClass::HardcodedSecret
            | VulnClass::PrototypePollution
            | VulnClass::FileUpload
            | VulnClass::ActionsInjection
            | VulnClass::XssStored => Severity::High,
            VulnClass::OpenRedirect
            | VulnClass::XssReflected
            | VulnClass::XssDom
            | VulnClass::Csrf
            | VulnClass::MassAssignment
            | VulnClass::DataExposure
            | VulnClass::WeakCrypto
            | VulnClass::TlsMisuse
            | VulnClass::Misconfiguration
            | VulnClass::Redos
            | VulnClass::VulnerableDependency => Severity::Medium,
            VulnClass::ResourceExhaustion | VulnClass::RaceCondition => Severity::Low,
            VulnClass::BusinessLogic => Severity::Info,
        }
    }

    /// The class's bit in a [`ClassMask`].
    pub fn bit(self) -> u64 {
        1u64 << (self as u8)
    }

    /// Classes that HunterKai detects by taint flow (source to sink).
    pub fn is_flow_class(self) -> bool {
        matches!(
            self,
            VulnClass::SqlInjection
                | VulnClass::NosqlInjection
                | VulnClass::CommandInjection
                | VulnClass::CodeInjection
                | VulnClass::TemplateInjection
                | VulnClass::PathTraversal
                | VulnClass::Ssrf
                | VulnClass::Xxe
                | VulnClass::Deserialization
                | VulnClass::OpenRedirect
                | VulnClass::XssReflected
                | VulnClass::XssDom
                | VulnClass::XssStored
                | VulnClass::MassAssignment
                | VulnClass::DataExposure
                | VulnClass::PrototypePollution
                | VulnClass::Redos
                | VulnClass::FileUpload
                | VulnClass::ActionsInjection
        )
    }

    /// Classes held below Validated whatever the evidence, because their precision is not
    /// measured yet.
    pub fn is_held(self) -> bool {
        matches!(
            self,
            VulnClass::XssReflected | VulnClass::XssDom | VulnClass::XssStored
        )
    }
}

impl std::fmt::Display for VulnClass {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.id())
    }
}

/// A set of vulnerability classes as a 64-bit word: taint is propagated for every class at once.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ClassMask(pub u64);

impl ClassMask {
    pub const EMPTY: ClassMask = ClassMask(0);

    /// Every class detected by taint flow.
    pub fn all_flow() -> ClassMask {
        VulnClass::ALL
            .iter()
            .filter(|c| c.is_flow_class())
            .fold(ClassMask::EMPTY, |m, c| m.with(*c))
    }

    pub fn of(classes: &[VulnClass]) -> ClassMask {
        classes.iter().fold(ClassMask::EMPTY, |m, c| m.with(*c))
    }

    pub fn with(self, c: VulnClass) -> ClassMask {
        ClassMask(self.0 | c.bit())
    }

    pub fn without(self, c: VulnClass) -> ClassMask {
        ClassMask(self.0 & !c.bit())
    }

    pub fn contains(self, c: VulnClass) -> bool {
        self.0 & c.bit() != 0
    }

    pub fn is_empty(self) -> bool {
        self.0 == 0
    }

    pub fn union(self, o: ClassMask) -> ClassMask {
        ClassMask(self.0 | o.0)
    }

    pub fn intersect(self, o: ClassMask) -> ClassMask {
        ClassMask(self.0 & o.0)
    }

    pub fn minus(self, o: ClassMask) -> ClassMask {
        ClassMask(self.0 & !o.0)
    }

    pub fn iter(self) -> impl Iterator<Item = VulnClass> {
        VulnClass::ALL
            .into_iter()
            .filter(move |c| self.contains(*c))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_round_trip_and_bits_are_unique() {
        let mut seen = 0u64;
        for c in VulnClass::ALL {
            assert_eq!(VulnClass::from_id(c.id()), Some(c));
            assert_eq!(seen & c.bit(), 0);
            seen |= c.bit();
            let json = serde_json::to_string(&c).unwrap();
            assert_eq!(json, format!("\"{}\"", c.id()));
        }
    }

    #[test]
    fn mask_ops() {
        let m = ClassMask::of(&[VulnClass::SqlInjection, VulnClass::Ssrf]);
        assert!(m.contains(VulnClass::Ssrf));
        assert!(!m.without(VulnClass::Ssrf).contains(VulnClass::Ssrf));
        assert_eq!(m.iter().count(), 2);
        assert!(ClassMask::all_flow().contains(VulnClass::CommandInjection));
        assert!(!ClassMask::all_flow().contains(VulnClass::WeakCrypto));
    }
}
