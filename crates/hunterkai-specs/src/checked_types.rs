//! Checked types: types whose values a library checks before the code of the scan reads them.
//!
//! A web framework that builds a handler's arguments and its request models converts every value
//! to its declared type first, and answers the request itself when a value does not fit. A value
//! declared as a number, a UUID, a date or a member of an enumeration therefore never holds text
//! a client wrote. A `checked_types` row names those types and the base classes of *models*: a
//! class that inherits one has its declared fields checked when an object of it is built.
//!
//! The flow analysis (`hunterkai-flow`, `checked_types`) reads the rows in two places:
//!
//! * a decorator rule with `except_checked_types` makes no source of a parameter whose
//!   annotation names a checked type;
//! * a field read of a model carries nothing from the model as a whole when the model declares
//!   the field with a checked type. What the code itself stores into the field still counts.
//!
//! Code can hand in a value of its own where a checked one belongs: a validator that takes the
//! place of the library's check, a field written by a computed name. `replaced_by` names the
//! calls that do, and what they touch is not taken for checked.
//!
//! Like every spec row it is library knowledge, true for every project that uses the library.
//! Its `must_flow` snippets show flows the row must not hide (a field declared as a string, a
//! value the code stores into a checked field), and its `must_not_flow` snippets show reads of
//! checked fields.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::pattern::{PathPattern, PatternError};
use crate::{ArgCondition, AtomTests, OneOrMany};

/// Types whose values are checked, and the models that check their fields (see the module docs).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckedTypes {
    pub id: String,
    /// API paths of the types, as an annotation names them (`uuid.UUID`, `int`).
    #[serde(alias = "path")]
    pub paths: OneOrMany,
    /// API paths of the types whose values are texts (`str`). A value declared as one may hold
    /// whatever the client wrote, but never an object (see [`crate::SourceAtom::texts`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub texts: Vec<String>,
    /// Base classes of enumerations (`enum.Enum`). A value declared as a class of the scan that
    /// inherits one is one of the members the class lists.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub enumerations: Vec<String>,
    /// Methods with which an enumeration takes values it does not list (`_missing_`): a class
    /// that defines or inherits one of them in the scan is not a checked type.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub open_enumeration_methods: Vec<String>,
    /// Base classes of models (`pydantic.BaseModel`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub models: Vec<String>,
    /// Calls that put a value of the code's own in the place of a checked one.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub replaced_by: Vec<Replacement>,
    /// Calls by which a function of the code gets a checked value and gives the one to keep
    /// (`@field_validator("size")`). A value declared as one of the `texts` is a text after it
    /// only where the function gives one. Among metadata, where the function is not seen, the
    /// value is not taken for a text.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub converted_by: Vec<Replacement>,
    #[serde(default)]
    pub note: Option<String>,
    #[serde(default)]
    pub tests: AtomTests,
}

/// A call that puts a value of the code's own in the place of a checked one. What it touches
/// depends on where the call stands:
///
/// * among the metadata of an annotation (`Annotated[int, PlainValidator(parse)]`), the value
///   the annotation declares;
/// * as a decorator of a method of a model (`@field_validator("size", mode="plain")`), the
///   fields its string arguments name, or every field when it names none, names `*` or names
///   one the code does not spell out;
/// * with an object as an argument (`setattr(item, name, value)`), every field of that object.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Replacement {
    /// API paths of what is called, without the call.
    #[serde(alias = "path")]
    pub paths: OneOrMany,
    /// Conditions on the call's arguments, all of which must provably hold: that one is a literal
    /// (`equals`) or that none is given (`absent: true`). A row with conditions is not looked for
    /// among metadata, whose arguments are not kept.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub when: Vec<ArgCondition>,
}

/// What converts the value of a decorated parameter, or refuses the request, before the function
/// gets it ([`crate::ParamDecoratorRule::converted_by`]): what is left holds no text the client
/// wrote.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Conversions {
    /// Arguments of the decorator that convert its value whatever the parameter is declared as
    /// (`@Param("id", ParseIntPipe)`).
    pub arguments: Vec<Converter>,
    /// Decorators of the function, or of its class, whose arguments convert the value of every
    /// parameter the row decorates (`@UsePipes(ParseIntPipe)`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub decorators: Vec<String>,
    /// What converts a value to the type its parameter is declared as.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub declared: Option<DeclaredConversion>,
    /// What checks the fields of an object whose parameter is declared as a class of the scan.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fields: Option<FieldChecks>,
    /// Where an application names what converts the values of all its functions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub everywhere: Option<Everywhere>,
}

/// Checks of the fields of an object, which the decorators of its class declare
/// (`@IsInt() pages: number` in the class of `@Body() dto: ReportDto`). They do nothing where no
/// converter of `by` or `as_sent_by` is in effect: an argument of the decorator, of one of
/// [`Conversions::decorators`], or [`Conversions::everywhere`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FieldChecks {
    /// What builds an object of the class, checks it and gives it to the function.
    pub by: Vec<Converter>,
    /// What checks an object of the class and gives the function what the client sent. A field
    /// that one of `converting` decorates may then hold something else than what was checked.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub as_sent_by: Vec<Converter>,
    /// API paths of the decorators that give a function the request itself. Beside such a
    /// parameter, or another with the decorator of the object, an object given as the client sent
    /// it has a second name, and the function may write into it under that one.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub request: Vec<String>,
    /// Decorators after which the field holds no text the client wrote (`@IsInt()`), or nothing.
    pub checks: Vec<Converter>,
    /// Decorators after which the field holds a text, a list of texts, or nothing
    /// (`@IsString()`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub texts: Vec<Converter>,
    /// API paths of the decorators that may leave the checks of a field out (`@ValidateIf()`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skipped_by: Vec<String>,
    /// API paths of the decorators that change what a field is built from (`@Transform()`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub converting: Vec<String>,
    /// API paths of the other decorators known to take no check away. A field with a decorator
    /// that none of these lists names is not taken for checked.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub beside: Vec<String>,
}

/// Conversion by the declared type (`@Param("id") id: number` where a validation pipe that
/// transforms is in effect).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeclaredConversion {
    /// What converts: an argument of the decorator, of one of `decorators`, or `everywhere`.
    pub by: Vec<Converter>,
    /// API paths of the decorators it converts the value of, where their first argument is the
    /// name of the value.
    #[serde(alias = "path")]
    pub paths: OneOrMany,
    /// The types it converts to, as the code writes them. A parameter counts when it is declared
    /// as exactly one of them: a union is no type the program knows when it runs.
    pub types: Vec<String>,
}

/// How an application names what converts the values of all its functions.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Everywhere {
    /// API paths of the methods of an application that take what converts as an argument
    /// (`app.useGlobalPipes(...)`).
    pub calls: Vec<String>,
    /// API paths of the functions that create an application, of the class that is their first
    /// argument (`NestFactory.create(AppModule)`).
    pub created_by: Vec<String>,
    /// API paths of the methods of an application after which it takes no further converter
    /// (`app.listen(3000)`).
    pub started_by: Vec<String>,
    /// API paths of what may be given the class of an application and creates none that answers
    /// requests (`NestFactory.createApplicationContext(AppModule)`). A call nobody knows that is
    /// given one may create an application without any converter.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub not_created_by: Vec<String>,
    /// What the class of an application, or one it includes, provides to all its functions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provided: Option<Provided>,
}

/// Converters among what the classes of an application provide: an object in a list of the
/// settings that a decorator gives the class (`@Module({ providers: [{ provide: APP_PIPE,
/// useClass: ValidationPipe }] })`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Provided {
    /// API paths of the decorators; their first argument is an object with the settings.
    pub decorators: Vec<String>,
    /// The setting that lists what the class provides (`providers`).
    pub list: String,
    /// The setting that lists the classes whose settings count as well (`imports`).
    pub includes: String,
    /// The field of a listed object that says what it provides (`provide`).
    pub under: String,
    /// API paths of what that field holds when the object provides a converter (`APP_PIPE`).
    pub names: Vec<String>,
    /// The fields that give the converter, the first that is there (`useClass`, `useValue`).
    pub given_as: Vec<String>,
}

/// A class of a library an object of which converts or refuses a value. The code names the class
/// (`ParseIntPipe`) or builds an object of it (`new ParseIntPipe({ optional: true })`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Converter {
    /// API paths of the class, without the call.
    #[serde(alias = "path")]
    pub paths: OneOrMany,
    /// Conditions on the arguments the object is built with, all of which must provably hold:
    /// a `field` of an options object is a literal (`equals`), is one of the values with these
    /// API paths (`path`), or is not given (`absent: true`). A class the code only names is
    /// built without arguments.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub when: Vec<ArgCondition>,
}

impl Conversions {
    /// Every API path pattern of the row but those of its conditions.
    fn patterns(&self) -> Vec<String> {
        let mut out: Vec<String> = self.decorators.clone();
        let mut converters: Vec<&Converter> = self.arguments.iter().collect();
        if let Some(d) = &self.declared {
            out.extend(d.paths.to_vec());
            converters.extend(&d.by);
        }
        if let Some(f) = &self.fields {
            for list in [&f.by, &f.as_sent_by, &f.checks, &f.texts] {
                converters.extend(list);
            }
            for list in [&f.request, &f.skipped_by, &f.converting, &f.beside] {
                out.extend_from_slice(list);
            }
        }
        if let Some(e) = &self.everywhere {
            for list in [&e.calls, &e.created_by, &e.started_by, &e.not_created_by] {
                out.extend_from_slice(list);
            }
            if let Some(p) = &e.provided {
                out.extend_from_slice(&p.decorators);
                out.extend_from_slice(&p.names);
            }
        }
        out.extend(converters.into_iter().flat_map(|x| x.paths.to_vec()));
        out
    }

    /// The libraries whose functions the row names, in order: the first segment of each API path.
    pub fn libraries(&self) -> BTreeSet<String> {
        let patterns = self.patterns();
        let first = patterns.iter().filter_map(|p| Some(p.split_once('.')?.0));
        let first = first.flat_map(|name| name.trim_matches(['{', '}']).split(','));
        first.map(|name| name.trim().to_string()).collect()
    }
}

/// A row names what converts, its patterns can be read, and a condition asks for one thing the
/// analysis can prove.
pub(crate) fn validate_conversions(c: &Conversions) -> Result<(), String> {
    if c.arguments.is_empty() {
        return Err("`converted_by` names no `arguments`".to_string());
    }
    let mut patterns = c.patterns();
    if let Some(d) = &c.declared
        && (d.by.is_empty() || d.paths.to_vec().is_empty() || d.types.is_empty())
    {
        return Err("`declared` needs `by`, `paths` and `types`".to_string());
    }
    if let Some(e) = &c.everywhere {
        if e.calls.is_empty() || e.created_by.is_empty() || e.started_by.is_empty() {
            return Err("`everywhere` needs `calls`, `created_by` and `started_by`".to_string());
        }
        if let Some(p) = &e.provided {
            let texts = [&p.list, &p.includes, &p.under];
            let filled = [&p.decorators, &p.names, &p.given_as];
            if texts.iter().any(|t| t.is_empty()) || filled.iter().any(|l| l.is_empty()) {
                return Err("`provided` has an empty field".to_string());
            }
        }
    }
    let mut converters: Vec<&Converter> = c.arguments.iter().collect();
    converters.extend(c.declared.iter().flat_map(|d| &d.by));
    if let Some(f) = &c.fields {
        if f.by.is_empty() || f.checks.is_empty() {
            return Err("`fields` needs `by` and `checks`".to_string());
        }
        converters.extend(
            [&f.by, &f.as_sent_by, &f.checks, &f.texts]
                .into_iter()
                .flatten(),
        );
    }
    for x in converters {
        if x.paths.to_vec().is_empty() {
            return Err("a converter of `converted_by` names no path".to_string());
        }
        for w in &x.when {
            if !is_provable(w) {
                return Err(
                    "a condition of `converted_by` names an `arg`, a `field` of it and one of `equals`, `path` and `absent: true`"
                        .to_string(),
                );
            }
            patterns.extend(w.path.clone());
        }
    }
    for p in &patterns {
        PathPattern::parse(p).map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// True when a condition asks one thing of a field of an argument, and nothing else.
fn is_provable(c: &ArgCondition) -> bool {
    let asked = ArgCondition {
        arg: c.arg.clone(),
        field: c.field.clone(),
        equals: c.equals.clone(),
        path: c.path.clone(),
        absent: c.absent.filter(|&absent| absent),
        ..Default::default()
    };
    let one = [c.equals.is_some(), c.path.is_some(), c.absent.is_some()];
    *c == asked
        && c.arg.is_some()
        && c.field.is_some()
        && one.iter().filter(|&&given| given).count() == 1
}

/// The checked types of one language family.
#[derive(Clone, Debug, Default)]
pub struct CheckedTypeIndex {
    types: Vec<PathPattern>,
    texts: Vec<PathPattern>,
    enumerations: Vec<PathPattern>,
    open_methods: Vec<String>,
    models: Vec<PathPattern>,
    replaced_by: Vec<(PathPattern, Vec<ArgCondition>)>,
    converted_by: Vec<(PathPattern, Vec<ArgCondition>)>,
}

impl CheckedTypeIndex {
    /// Index the rows of one pack.
    pub(crate) fn add(&mut self, rows: &[CheckedTypes]) -> Result<(), PatternError> {
        for r in rows {
            for (list, paths) in [
                (&mut self.types, r.paths.to_vec()),
                (&mut self.texts, r.texts.clone()),
                (&mut self.enumerations, r.enumerations.clone()),
                (&mut self.models, r.models.clone()),
            ] {
                for p in &paths {
                    list.push(PathPattern::parse(p)?);
                }
            }
            for m in &r.open_enumeration_methods {
                if !self.open_methods.contains(m) {
                    self.open_methods.push(m.clone());
                }
            }
            for (list, calls) in [
                (&mut self.replaced_by, &r.replaced_by),
                (&mut self.converted_by, &r.converted_by),
            ] {
                for x in calls {
                    for p in x.paths.to_vec() {
                        list.push((PathPattern::parse(&p)?, x.when.clone()));
                    }
                }
            }
        }
        Ok(())
    }

    /// True when this API path names a checked type.
    pub fn is_type(&self, path: &str) -> bool {
        self.types.iter().any(|p| p.matches(path))
    }

    /// True when this API path names a type whose values are texts.
    pub fn is_text(&self, path: &str) -> bool {
        self.texts.iter().any(|p| p.matches(path))
    }

    /// True when this API path names a base class of enumerations.
    pub fn is_enumeration(&self, path: &str) -> bool {
        self.enumerations.iter().any(|p| p.matches(path))
    }

    /// The methods with which an enumeration takes values it does not list.
    pub fn open_enumeration_methods(&self) -> &[String] {
        &self.open_methods
    }

    /// True when this API path names a base class of models.
    pub fn is_model(&self, path: &str) -> bool {
        self.models.iter().any(|p| p.matches(path))
    }

    /// The conditions of each row that says a call of this API path puts a value of the code's
    /// own in the place of a checked one.
    pub fn replacements<'i>(&'i self, path: &'i str) -> impl Iterator<Item = &'i [ArgCondition]> {
        self.replaced_by
            .iter()
            .filter(move |(p, _)| p.matches(path))
            .map(|(_, when)| when.as_slice())
    }

    /// The conditions of each row that says a call of this API path hands a checked value to a
    /// function of the code, which gives the one to keep.
    pub fn conversions<'i>(&'i self, path: &'i str) -> impl Iterator<Item = &'i [ArgCondition]> {
        self.converted_by
            .iter()
            .filter(move |(p, _)| p.matches(path))
            .map(|(_, when)| when.as_slice())
    }
}

/// A row names the types its models check, and the methods that open an enumeration only
/// together with enumerations.
pub(crate) fn validate(r: &CheckedTypes) -> Result<(), String> {
    if r.paths.to_vec().is_empty() {
        return Err(format!("checked types `{}` name no type", r.id));
    }
    if r.enumerations.is_empty() && !r.open_enumeration_methods.is_empty() {
        return Err(format!(
            "checked types `{}`: `open_enumeration_methods` needs `enumerations`",
            r.id
        ));
    }
    let mut calls = r.replaced_by.iter().chain(&r.converted_by);
    if calls.any(|x| x.paths.to_vec().is_empty()) {
        return Err(format!(
            "checked types `{}`: a `replaced_by` or `converted_by` row names no call",
            r.id
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use hunterkai_core::LangFamily;

    use super::Conversions;
    use crate::{SpecSet, parse_pack};

    const PACK: &str = r#"pack: python/demo
family: python
version: 1
checked_types:
  - id: demo.checked
    paths: [int, "ids.{Short,Long}"]
    enumerations: [choices.Choice]
    open_enumeration_methods: [_other_]
    models: [shapes.Shape]
    replaced_by:
      - paths: "shapes.{Raw,Skip}"
      - {paths: shapes.rule, when: [{arg: mode, equals: plain}]}
    converted_by:
      - {paths: shapes.rule, when: [{arg: mode, absent: true}]}
    tests:
      must_flow: "x"
      must_not_flow: "y"
"#;

    fn load(pack: &str) -> Result<SpecSet, String> {
        let p = parse_pack("demo.yaml", pack).map_err(|e| e.to_string())?;
        SpecSet::new(vec![p]).map_err(|e| e.to_string())
    }

    #[test]
    fn types_enumerations_and_models_are_found_by_path() {
        let set = load(PACK).expect("the pack loads");
        let checked = set.checked_types(LangFamily::Python);
        assert!(checked.is_type("int") && checked.is_type("ids.Long"));
        assert!(!checked.is_type("str") && !checked.is_type("choices.Choice"));
        assert!(checked.is_enumeration("choices.Choice"));
        assert!(!checked.is_enumeration("shapes.Shape"));
        assert_eq!(checked.open_enumeration_methods(), ["_other_"]);
        assert!(checked.is_model("shapes.Shape") && !checked.is_model("int"));
        let other = set.checked_types(LangFamily::Js);
        assert!(!other.is_type("int") && !other.is_model("shapes.Shape"));
    }

    #[test]
    fn replacing_calls_are_found_with_their_conditions() {
        let set = load(PACK).expect("the pack loads");
        let checked = set.checked_types(LangFamily::Python);
        let conditions =
            |path: &str| -> Vec<usize> { checked.replacements(path).map(<[_]>::len).collect() };
        assert_eq!(conditions("shapes.Skip"), [0]);
        assert_eq!(conditions("shapes.rule"), [1]);
        assert!(conditions("shapes.Shape").is_empty());
        assert_eq!(checked.conversions("shapes.rule").count(), 1);
        assert_eq!(checked.conversions("shapes.Skip").count(), 0);
    }

    #[test]
    fn rows_without_types_or_snippets_are_rejected() {
        let no_types = PACK.replace(r#"[int, "ids.{Short,Long}"]"#, "[]");
        assert!(load(&no_types).unwrap_err().contains("name no type"));
        let no_enumerations = PACK.replace("    enumerations: [choices.Choice]\n", "");
        assert!(
            load(&no_enumerations)
                .unwrap_err()
                .contains("needs `enumerations`")
        );
        let no_call = PACK.replace(r#""shapes.{Raw,Skip}""#, "[]");
        assert!(load(&no_call).unwrap_err().contains("names no call"));
        let no_tests = PACK.replace("      must_not_flow: \"y\"\n", "");
        assert!(load(&no_tests).unwrap_err().contains("must_not_flow"));
    }

    /// A pack with one parameter decorator and its `converted_by`.
    fn decorated(converted_by: &str) -> Result<SpecSet, String> {
        load(&format!(
            "pack: js/demo\nfamily: js\nversion: 1\nparam_decorators:\n  - id: demo.value\n    paths: webfw.Value\n    source: user-input\n    converted_by: {converted_by}\n"
        ))
    }

    #[test]
    fn conversions_name_their_libraries() {
        let row = "{arguments: [{paths: webfw.ToNumber}], fields: {by: [{paths: webfw.Check}], request: [\"@web/parts.Whole\"], checks: [{paths: \"rules.{Whole,Short}\"}]}, everywhere: {calls: [webfw.App.use], created_by: [webfw.create], started_by: [webfw.App.run], not_created_by: [\"{@web/docs,@web/tests}.**\"]}}";
        let set = decorated(row).expect("the pack loads");
        let libraries: Vec<String> = set
            .conversions(LangFamily::Js)
            .flat_map(Conversions::libraries)
            .collect();
        assert_eq!(
            libraries,
            ["@web/docs", "@web/parts", "@web/tests", "rules", "webfw"]
        );
        assert_eq!(set.conversions(LangFamily::Python).count(), 0);
        for (known, unreadable) in [("@web/parts.Whole", "@web/{parts"), ("@web/docs,", "{,")] {
            assert!(decorated(&row.replace(known, unreadable)).is_err());
        }
    }

    #[test]
    fn conversions_ask_for_what_the_analysis_can_prove() {
        let good = "{arguments: [{paths: webfw.ToNumber}, {paths: webfw.ToList, when: [{arg: 0, field: of, path: Number}]}], decorators: [webfw.Use]}";
        assert!(decorated(good).is_ok(), "{:?}", decorated(good).err());
        for (bad, why) in [
            ("{arguments: []}", "names no `arguments`"),
            ("{arguments: [{paths: []}]}", "names no path"),
            (
                "{arguments: [{paths: webfw.ToList, when: [{arg: 0, equals: true}]}]}",
                "a `field` of it",
            ),
            (
                "{arguments: [{paths: webfw.ToList, when: [{arg: 0, field: of, absent: false}]}]}",
                "`absent: true`",
            ),
            (
                "{arguments: [{paths: webfw.ToList, when: [{arg: 0, field: of, is_list: true}]}]}",
                "one of `equals`",
            ),
            (
                "{arguments: [{paths: webfw.ToNumber}], declared: {by: [], paths: webfw.Value, types: [number]}}",
                "`declared` needs",
            ),
            (
                "{arguments: [{paths: webfw.ToNumber}], everywhere: {calls: [webfw.App.use], created_by: [webfw.create], started_by: []}}",
                "`everywhere` needs",
            ),
            (
                "{arguments: [{paths: webfw.ToNumber}], everywhere: {calls: [webfw.App.use], created_by: [webfw.create], started_by: [webfw.App.run], provided: {decorators: [webfw.Part], list: gives, includes: has, under: as, names: [], given_as: [class]}}}",
                "an empty field",
            ),
        ] {
            assert!(decorated(bad).unwrap_err().contains(why), "{bad}");
        }
    }

    #[test]
    fn a_pack_without_rows_hashes_as_before() {
        let mut pack = parse_pack("demo.yaml", PACK).expect("parses");
        pack.checked_types.clear();
        let text = serde_json::to_string(&pack).expect("serialises");
        assert!(!text.contains("checked_types"));
    }
}
