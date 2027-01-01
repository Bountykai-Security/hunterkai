//! Library fields: fields of a library's objects that the library fills in itself.
//!
//! The object that describes an uploaded file holds what the client sent (its name, its type,
//! its content) beside what the library decided: the folder it wrote the file to and the name it
//! made up for it. A `library_fields` row names the objects and the fields of the second kind, so
//! a read of one takes nothing from the object as a whole. The program can have a say in them:
//! `chosen_by` names the calls by which its own code hands the library a value for them, and the
//! options in which it does so, and what it hands over is read back from the fields. So is what the
//! code itself stores into them. A field in `joined` holds the values of all those calls, in their
//! order, as one path. What stands in the file such a path names (`stored_at`) is the client's
//! still: a call without a model that gets the path may give any of it.
//!
//! With `never_holds`, the field does hold what the client sent, but the library cuts it first:
//! the row names the characters that are never left in it.
//!
//! What the row says may depend on how the library was set up. `set_up` names the calls that do
//! so and the option by which they hand the work to other code: the row applies to a scan only
//! when it has such a call and every one of them shows that the option is the library's own.
//! `unless_named` lists the names of options that change what the row says; when the scanned code
//! writes one of them, as a name in an object, as a field it sets or as a function, the row does
//! not apply to the scan. Nor does it when the code calls one of `unless_called`.
//!
//! Like every spec row, one carries `must_flow` and `must_not_flow` snippets.

use serde::{Deserialize, Serialize};

use crate::pattern::{PathPattern, PatternError};
use crate::{ArgRef, AtomTests, OneOrMany};

/// Fields a library fills in itself (see the module docs).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LibraryField {
    pub id: String,
    /// API paths of the objects (`express.Request.file`).
    pub objects: OneOrMany,
    /// The names of the fields.
    pub fields: Vec<String>,
    /// The characters the library leaves in no value of the fields, which hold what the client
    /// sent otherwise. Without it they hold nothing of it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub never_holds: Option<String>,
    /// Fields that hold the path which the values of `chosen_by` make, in this order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub joined: Vec<String>,
    /// Fields that say where the library stored the content of the object.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stored_at: Vec<String>,
    /// Calls by which the code of the scan gives the library a value for the fields.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub chosen_by: Vec<ChosenBy>,
    /// Calls that set the library up. The row says something only in a scan that has one, and
    /// only when the option of every one of them is known.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub set_up: Vec<SetUp>,
    /// Names of options and methods with which the row says nothing.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unless_named: Vec<String>,
    /// Callee paths of calls with which the row says nothing.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unless_called: Vec<String>,
    #[serde(default)]
    pub note: Option<String>,
    #[serde(default)]
    pub tests: AtomTests,
}

/// A call that gives the library a value for its fields.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChosenBy {
    /// Callee paths of the call.
    #[serde(alias = "path")]
    pub paths: OneOrMany,
    /// The position of the value.
    pub arg: ArgRef,
    /// The fields that hold the value, besides those in `joined`; all of the row when empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<String>,
    /// Options in which the code writes the value itself, or a function that makes the call.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub options: Vec<GivenOption>,
}

/// An option of a call that holds a value for the fields.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GivenOption {
    /// Callee paths of the call.
    #[serde(alias = "path")]
    pub paths: OneOrMany,
    /// The name of the option in the object the call takes first.
    pub option: String,
}

impl ChosenBy {
    /// True when field `name` of the row holds the value by itself.
    pub fn is_held_by(&self, name: &str) -> bool {
        self.fields.is_empty() || self.fields.iter().any(|f| f == name)
    }
}

/// A call that sets the library up, and the option by which it hands the work to other code.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetUp {
    /// Callee paths of the call.
    #[serde(alias = "path")]
    pub paths: OneOrMany,
    /// The name of the option in the object the call takes first. It is known when it is not
    /// given, or is a function of the scan (whose values `chosen_by` sees).
    pub option: String,
    /// API paths of the values of the library's own for the option.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub own: Vec<String>,
}

/// A row with its patterns, as the engine asks for it.
#[derive(Clone, Debug)]
pub struct LibraryFieldRule {
    pub row: LibraryField,
    objects: Vec<PathPattern>,
    /// Where an object stands: what holds it, and the name it has there (`None` for any).
    places: Vec<(PathPattern, Option<String>)>,
    chosen_by: Vec<(Vec<PathPattern>, ArgRef)>,
    /// By place in `chosen_by`, the calls with an option for it, and its name.
    options: Vec<(usize, Vec<PathPattern>, String)>,
    set_up: Vec<SetUpRule>,
    unless_called: Vec<PathPattern>,
}

/// A [`SetUp`] with its patterns.
#[derive(Clone, Debug)]
pub struct SetUpRule {
    paths: Vec<PathPattern>,
    pub option: String,
    own: Vec<PathPattern>,
}

impl SetUpRule {
    /// True when an API path is that of a value of the library's own for the option.
    pub fn is_own(&self, path: &str) -> bool {
        self.own.iter().any(|p| p.matches(path))
    }
}

impl LibraryFieldRule {
    pub(crate) fn new(row: &LibraryField) -> Result<LibraryFieldRule, PatternError> {
        let parse = |paths: &OneOrMany| -> Result<Vec<PathPattern>, PatternError> {
            let paths = paths.to_vec();
            paths.iter().map(|p| PathPattern::parse(p)).collect()
        };
        Ok(LibraryFieldRule {
            objects: parse(&row.objects)?,
            places: places(&row.objects.to_vec())?,
            chosen_by: row
                .chosen_by
                .iter()
                .map(|c| Ok((parse(&c.paths)?, c.arg.clone())))
                .collect::<Result<_, PatternError>>()?,
            options: row
                .chosen_by
                .iter()
                .enumerate()
                .flat_map(|(way, c)| c.options.iter().map(move |o| (way, o)))
                .map(|(way, o)| Ok((way, parse(&o.paths)?, o.option.clone())))
                .collect::<Result<_, PatternError>>()?,
            set_up: row
                .set_up
                .iter()
                .map(|s| {
                    Ok(SetUpRule {
                        paths: parse(&s.paths)?,
                        option: s.option.clone(),
                        own: s
                            .own
                            .iter()
                            .map(|p| PathPattern::parse(p))
                            .collect::<Result<_, PatternError>>()?,
                    })
                })
                .collect::<Result<_, PatternError>>()?,
            unless_called: parse(&OneOrMany::Many(row.unless_called.clone()))?,
            row: row.clone(),
        })
    }

    /// True when an API path is that of one of the row's objects.
    pub fn is_object(&self, path: &str) -> bool {
        self.objects.iter().any(|p| p.matches(path))
    }

    /// True when a store into field `name` of a value with this API path puts another object in
    /// the place of one of the row's.
    pub fn is_replaced(&self, holder: &str, name: &str) -> bool {
        self.places
            .iter()
            .any(|(at, n)| n.as_deref().is_none_or(|n| n == name) && at.matches(holder))
    }

    /// The arguments with which a call of this callee gives the library a value for the fields,
    /// each with its place in `chosen_by`.
    pub fn chosen_by(&self, callee_path: &str) -> impl Iterator<Item = (usize, &ArgRef)> {
        self.chosen_by
            .iter()
            .enumerate()
            .filter(move |(_, (paths, _))| paths.iter().any(|p| p.matches(callee_path)))
            .map(|(i, (_, arg))| (i, arg))
    }

    /// The options of a call of this callee that hold a value for the fields, each with its place
    /// in `chosen_by`.
    pub fn options(&self, callee_path: &str) -> impl Iterator<Item = (usize, &str)> {
        self.options
            .iter()
            .filter(move |(_, paths, _)| paths.iter().any(|p| p.matches(callee_path)))
            .map(|(way, _, option)| (*way, option.as_str()))
    }

    /// True when the row says nothing in a scan that calls this callee.
    pub fn is_ruled_out_by(&self, callee_path: &str) -> bool {
        self.unless_called.iter().any(|p| p.matches(callee_path))
    }

    /// What the row asks of a call of this callee, when the call sets the library up.
    pub fn set_up(&self, callee_path: &str) -> impl Iterator<Item = &SetUpRule> {
        self.set_up
            .iter()
            .filter(move |s| s.paths.iter().any(|p| p.matches(callee_path)))
    }
}

/// The places at which objects with these paths stand, themselves or by what holds them. A store
/// under a name in a list or a map of theirs (`files.*.*`) counts as one into the object.
fn places(objects: &[String]) -> Result<Vec<(PathPattern, Option<String>)>, PatternError> {
    let mut out: Vec<(PathPattern, Option<String>)> = Vec::new();
    for object in objects {
        let segments: Vec<&str> = object.split('.').collect();
        for (i, name) in segments.iter().enumerate().skip(1) {
            let holder = &segments[..i];
            if holder.contains(&"*") {
                break;
            }
            let name = (*name != "*").then(|| (*name).to_string());
            let holder = PathPattern::parse(&holder.join("."))?;
            out.push((holder, name));
        }
    }
    Ok(out)
}

/// A row names objects and fields, and a value by its position.
pub(crate) fn validate(r: &LibraryField) -> Result<(), String> {
    let err = |why: &str| Err(format!("library field `{}`: {why}", r.id));
    if r.objects.to_vec().is_empty() || r.fields.is_empty() {
        return err("needs `objects` and `fields`");
    }
    if r.never_holds.as_ref().is_some_and(String::is_empty) {
        return err("`never_holds` names no character");
    }
    if r.never_holds.is_some() && !r.chosen_by.is_empty() {
        return err("`never_holds` and `chosen_by` exclude each other");
    }
    if r.chosen_by.iter().any(|c| !matches!(c.arg, ArgRef::Pos(_))) {
        return err("`arg` is a position");
    }
    let named = r.chosen_by.iter().flat_map(|c| &c.fields);
    if named
        .chain(&r.joined)
        .chain(&r.stored_at)
        .any(|f| !r.fields.contains(f))
    {
        return err("`joined`, `stored_at` and `chosen_by` name fields of the row");
    }
    LibraryFieldRule::new(r)
        .map(|_| ())
        .map_err(|e| format!("library field `{}`: {e}", r.id))
}

#[cfg(test)]
mod tests {
    use hunterkai_core::LangFamily;

    use crate::{SpecSet, parse_pack};

    const ROWS: &str = "  - id: demo.stored
    objects: [\"web.Request.files.*\"]
    fields: [path, size]
    joined: [path]
    stored_at: [path]
    chosen_by:
      - {path: web.NameCallback, arg: 1, fields: [size], options: [{path: web.disk, option: name}]}
    set_up: [{path: web, option: storage, own: [web.disk()]}]
    unless_named: [whole]
    unless_called: [web().raw]
    tests: {must_flow: \"x\", must_not_flow: \"y\"}
  - id: demo.name
    objects: [\"web.Request.files.*\"]
    fields: [name]
    never_holds: \"/\"
    tests: {must_flow: \"x\", must_not_flow: \"y\"}
";

    fn load(rows: &str) -> Result<SpecSet, String> {
        let text = format!("pack: demo\nfamily: js\nversion: 1\nlibrary_fields:\n{rows}");
        let p = parse_pack("demo.yaml", &text).map_err(|e| e.to_string())?;
        SpecSet::new(vec![p]).map_err(|e| e.to_string())
    }

    #[test]
    fn rows_are_asked_by_object_and_by_call() {
        let set = load(ROWS).expect("the pack loads");
        let rows = set.library_fields(LangFamily::Js);
        assert_eq!(rows.len(), 2);
        assert!(rows[0].is_object("web.Request.files.[]"));
        assert!(!rows[0].is_object("web.Request.files"));
        assert!(rows[0].is_replaced("web.Request", "files"));
        assert!(rows[0].is_replaced("web.Request.files", "report"));
        assert!(!rows[0].is_replaced("web.Request", "body"));
        assert!(!rows[0].is_replaced("web.Request.files.[]", "note"));
        assert_eq!(rows[0].chosen_by("web.NameCallback").count(), 1);
        assert!(rows[0].row.chosen_by[0].is_held_by("size"));
        assert!(!rows[0].row.chosen_by[0].is_held_by("path"));
        assert_eq!(rows[0].chosen_by("web.OtherCallback").count(), 0);
        assert_eq!(
            rows[0].options("web.disk").collect::<Vec<_>>(),
            [(0, "name")]
        );
        assert_eq!(rows[0].options("web").count(), 0);
        let set_up: Vec<_> = rows[0].set_up("web").collect();
        assert_eq!(set_up.len(), 1);
        assert_eq!(set_up[0].option, "storage");
        assert!(set_up[0].is_own("web.disk()") && !set_up[0].is_own("other.disk()"));
        assert_eq!(rows[0].set_up("web.disk").count(), 0);
        assert!(rows[0].is_ruled_out_by("web().raw") && !rows[0].is_ruled_out_by("web"));
        assert_eq!(rows[1].row.never_holds.as_deref(), Some("/"));
        assert!(set.library_fields(LangFamily::Python).is_empty());
    }

    #[test]
    fn rows_that_say_nothing_are_rejected() {
        let refuse = |from: &str, to: &str| load(&ROWS.replacen(from, to, 1)).unwrap_err();
        assert!(refuse("[path, size]", "[]").contains("needs `objects` and `fields`"));
        assert!(refuse("\"/\"", "\"\"").contains("names no character"));
        assert!(refuse("arg: 1", "arg: name").contains("`arg` is a position"));
        assert!(refuse("joined: [path]", "joined: [url]").contains("name fields of the row"));
        assert!(refuse("fields: [size]", "fields: [url]").contains("name fields of the row"));
        assert!(refuse("stored_at: [path]", "stored_at: [url]").contains("name fields of the row"));
        assert!(refuse("joined: [path]", "never_holds: \"/\"").contains("exclude each other"));
    }
}
