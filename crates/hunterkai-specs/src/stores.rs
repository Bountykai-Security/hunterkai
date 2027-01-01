//! Stored values: how an ORM or a database client writes the fields of a model's stored objects,
//! builds such objects in memory, and reads them back.
//!
//! These rows feed stored cross-site scripting (`hunterkai-flow`, `stored`): a value a request
//! writes into a field of a model may be read back by any later read of that model, in any
//! handler, and rendered there. The engine pairs writes and reads by the model they name. Like
//! every spec row they are library knowledge written from each library's own documentation,
//! true for every project that uses the library:
//!
//! * [`StoreWriteRule`]: a call that writes fields (`Model.objects.create(body=...)`,
//!   `Model.create({ body })`, `prisma.post.create({ data: { body } })`), a call that writes a
//!   whole model object (`obj.save()`, `session.add(obj)`), a call that persists every object a
//!   function changed (`session.commit()`), or a call that only builds a model object in
//!   memory (`Comment(body=...)`, `new Comment({ body })`), whose fields count when an object
//!   write writes it;
//! * [`StoreReadRule`]: a call that reads a model's objects back (`Model.objects.all()`,
//!   `Model.find()`, `prisma.post.findMany()`). The route inventory's object reads
//!   ([`crate::routes::ObjectReadRule`]) are reads of their model too;
//! * [`StoreFieldRule`]: a declaration that makes fields of a model **server-chosen**: a key
//!   the database generates, a field the library sets on every save, or a field the library
//!   adds to every model and sets itself (`_id`, `createdAt`). A write of a whole object whose
//!   entries are not known (`Model.create(req.body)`) may write any field, but not these.
//!
//! The model is named like an object read names it, or by the callee for a constructor
//! ([`StoreModel`]).

use serde::{Deserialize, Serialize};

use crate::routes::{ModelRef, ModelSite};
use crate::{ArgCondition, ArgRef, AtomTests, OneOrMany, RegistrationArg};

/// Where a stored-values row names its model.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum StoreModel {
    /// A word: see [`StoreModelSite`].
    Named(StoreModelSite),
    /// An argument (`session.get(Comment, key)`): its value, or for a statement built by calls
    /// (`select(Comment).where(...)`), the first argument of those calls that names a model.
    Arg(ArgRef),
}

/// A model site named by a word.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum StoreModelSite {
    /// The name the receiver chain starts from (`Comment` in `Comment.objects.create`).
    Receiver,
    /// The receiver's last field name (`comment` in `prisma.comment.create`).
    ReceiverField,
    /// The first argument of the call the receiver chain comes from (`Comment` in
    /// `session.query(Comment).all()`).
    ReceiverCall,
    /// The callee itself: a constructor (`Comment(...)`, `new Comment(...)`).
    Callee,
}

impl From<&ModelRef> for StoreModel {
    fn from(m: &ModelRef) -> StoreModel {
        match m {
            ModelRef::Named(ModelSite::Receiver) => StoreModel::Named(StoreModelSite::Receiver),
            ModelRef::Named(ModelSite::ReceiverField) => {
                StoreModel::Named(StoreModelSite::ReceiverField)
            }
            ModelRef::Named(ModelSite::ReceiverCall) => {
                StoreModel::Named(StoreModelSite::ReceiverCall)
            }
            ModelRef::Arg(a) => StoreModel::Arg(a.clone()),
        }
    }
}

/// A call that writes fields of a model's stored objects, writes a model object, persists the
/// objects a function changed, or builds a model object in memory (see the module docs).
///
/// The written fields are given by `keywords` (keyword arguments name fields, and a keyword
/// spread writes its mapping's entries), by `entries` (the entries of object or dict
/// arguments name fields), and, for `instance` and `changed`, by the objects themselves: the
/// fields their constructor or builder set and the fields stored into them in the function.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoreWriteRule {
    pub id: String,
    /// Callee paths.
    #[serde(alias = "path")]
    pub paths: OneOrMany,
    /// Where the model is named. Required unless `instance` or `changed` gives the objects,
    /// whose model is the one they were built or read as.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<StoreModel>,
    /// Keyword arguments name the written fields; a keyword spread (`**data`) writes the
    /// entries of its mapping, or every field when they are not known. A keyword an `entries`
    /// reference names is no field itself (`defaults={...}`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub keywords: bool,
    /// Object or dict arguments whose entries name the written fields: an argument and an
    /// optional dotted field path inside it (`{arg: 0, field: data}`). A list of objects writes
    /// each element's entries; a value whose entries are not known writes every field.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub entries: Vec<RegistrationArg>,
    /// The argument (or `receiver`) holding a model object the call writes as a whole: the
    /// fields its constructor or builder set and the fields the function stores into it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance: Option<ArgRef>,
    /// The call persists every model object the calling function changed: the fields the
    /// function stores into objects it built or read (`session.commit()`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub changed: bool,
    /// The call only builds a model object in memory (`Comment(body=...)`,
    /// `Comment.build({...})`): nothing is written until an `instance` or `changed` write
    /// writes the object.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub builds: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// Programs with a request value written through the row and read back into HTML output
    /// (`must_flow`), and programs where that does not happen (`must_not_flow`).
    #[serde(default)]
    pub tests: AtomTests,
}

/// A call that reads a model's stored objects back.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoreReadRule {
    pub id: String,
    /// Callee paths.
    #[serde(alias = "path")]
    pub paths: OneOrMany,
    /// Where the model is named.
    pub model: StoreModel,
    /// The objects are this field of the call's result (`rows` of `findAndCountAll`), rather
    /// than the result itself or its elements.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub objects: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// Programs where a stored value is read back through the row into HTML output
    /// (`must_flow`), and programs where that does not happen (`must_not_flow`).
    #[serde(default)]
    pub tests: AtomTests,
}

/// What a [`StoreFieldRule`] matches.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum StoreFieldSite {
    /// A field declared in the body of a model class by a call (`id = models.AutoField(...)`,
    /// `created: Mapped[datetime] = mapped_column(server_default=...)`): `paths` are the
    /// declaring call's callee paths, and the field is server-chosen when every `when`
    /// condition holds on that call.
    Declaration,
    /// A call that defines a model or a schema from an object whose entries declare its fields
    /// (`sequelize.define(name, attributes)`, `Model.init(attributes, options)`,
    /// `new Schema(definition)`, `mongoose.model(name, schema)`): `paths` are its callee paths.
    /// The model is the module-level name the call's result is bound to, or the one `model`
    /// names.
    Definition,
    /// A library base class of model classes (`django.db.models.Model`): `paths` are the base
    /// paths a model class of the scan inherits, and `implicit` the fields every such model has.
    Base,
}

/// A declaration that makes fields of a model **server-chosen**: the database or the library
/// sets them, or accepts only values that are not text (a key the database generates, a field
/// the library sets on every save, a field the library adds to every model), so a request that
/// writes a whole object of unknown entries does not put its own text there. A row must hold
/// for every project that uses the library: being a primary key, or having a database default
/// the INSERT may override, is not enough.
///
/// A field the model declares explicitly without such a marker is not server-chosen, even when
/// a library would add a field of that name by default: the declaration replaces it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoreFieldRule {
    pub id: String,
    /// Callee paths (declarations and definitions) or base-class paths (bases).
    #[serde(alias = "path")]
    pub paths: OneOrMany,
    pub site: StoreFieldSite,
    /// Declarations: conditions on the declaring call's arguments, every one of which must hold
    /// (`{arg: primary_key, equals: true}`, `{arg: 0, path: "sqlalchemy.Integer"}`). A
    /// condition checks `field`, `absent`, `equals` and `path`; one that cannot be decided does
    /// not hold.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub when: Vec<ArgCondition>,
    /// Definitions: the argument (and dotted field path inside it) whose entries declare the
    /// model's fields. Its value may also be another definition (a schema).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fields: Option<RegistrationArg>,
    /// Definitions: conditions on an entry's own declaration (its options object:
    /// `{field: primaryKey, equals: true}`, with no `arg`), every one of which must hold for
    /// that field to be server-chosen. Without any, the entries only declare their fields.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub entry_when: Vec<ArgCondition>,
    /// Definitions: where the defined model is named when not by the module-level name the
    /// result is bound to (`receiver` for `Model.init(...)` called on a class).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<StoreModel>,
    /// Definitions and bases: fields every model so defined has, which the library or the
    /// database sets (`_id`, `__v`, `createdAt`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub implicit: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// Programs where a whole object is written and a field it may set is rendered
    /// (`must_flow`), and programs where only a field this row makes server-chosen is
    /// (`must_not_flow`).
    #[serde(default)]
    pub tests: AtomTests,
}

/// Format checks of a write rule.
pub(crate) fn validate_write(r: &StoreWriteRule) -> Result<(), String> {
    if r.paths.to_vec().is_empty() {
        return Err(format!("stored write `{}` has no paths", r.id));
    }
    let objects = r.instance.is_some() || r.changed;
    let fields = r.keywords || !r.entries.is_empty();
    if r.builds {
        if objects {
            return Err(format!(
                "stored write `{}`: a builder names neither `instance` nor `changed`",
                r.id
            ));
        }
        if r.model.is_none() || !fields {
            return Err(format!(
                "stored write `{}`: a builder needs `model` and the fields it sets (`keywords` or `entries`)",
                r.id
            ));
        }
        return Ok(());
    }
    if r.instance.is_some() && r.changed {
        return Err(format!(
            "stored write `{}` names both `instance` and `changed`",
            r.id
        ));
    }
    if !objects && (r.model.is_none() || !fields) {
        return Err(format!(
            "stored write `{}` needs `model` and the written fields (`keywords` or `entries`), or the objects it writes (`instance` or `changed`)",
            r.id
        ));
    }
    if objects && r.model.is_some() {
        return Err(format!(
            "stored write `{}`: the model of `instance` and `changed` writes is the objects' own; it names no `model`",
            r.id
        ));
    }
    if r.changed && fields {
        return Err(format!(
            "stored write `{}`: a `changed` write takes its fields from the changed objects",
            r.id
        ));
    }
    if r.instance
        .as_ref()
        .is_some_and(|a| a.is_result() || a.is_all())
    {
        return Err(format!(
            "stored write `{}`: `instance` names one argument or `receiver`",
            r.id
        ));
    }
    for e in &r.entries {
        if e.arg.is_result() || e.arg.is_all() {
            return Err(format!(
                "stored write `{}`: an `entries` reference names one argument or `receiver`",
                r.id
            ));
        }
    }
    Ok(())
}

/// Format checks of a read rule.
pub(crate) fn validate_read(r: &StoreReadRule) -> Result<(), String> {
    if r.paths.to_vec().is_empty() {
        return Err(format!("stored read `{}` has no paths", r.id));
    }
    if r.objects.as_deref().is_some_and(str::is_empty) {
        return Err(format!("stored read `{}`: `objects` names no field", r.id));
    }
    if matches!(&r.model, StoreModel::Named(StoreModelSite::Callee)) {
        return Err(format!(
            "stored read `{}`: a read names its model by the receiver or an argument",
            r.id
        ));
    }
    Ok(())
}

/// Format checks of a server-chosen field rule.
pub(crate) fn validate_field(r: &StoreFieldRule) -> Result<(), String> {
    if r.paths.to_vec().is_empty() {
        return Err(format!("stored field `{}` has no paths", r.id));
    }
    match r.site {
        StoreFieldSite::Declaration => {
            if r.fields.is_some()
                || !r.entry_when.is_empty()
                || r.model.is_some()
                || !r.implicit.is_empty()
            {
                return Err(format!(
                    "stored field `{}`: a declaration takes only `when` conditions",
                    r.id
                ));
            }
        }
        StoreFieldSite::Definition => {
            if !r.when.is_empty() {
                return Err(format!(
                    "stored field `{}`: a definition's conditions are `entry_when`",
                    r.id
                ));
            }
            if r.fields.is_none() && r.implicit.is_empty() {
                return Err(format!(
                    "stored field `{}`: a definition names its `fields` or its `implicit` fields",
                    r.id
                ));
            }
            if r.fields.is_none() && !r.entry_when.is_empty() {
                return Err(format!(
                    "stored field `{}`: `entry_when` needs `fields`",
                    r.id
                ));
            }
            if r.entry_when.iter().any(|c| c.arg.is_some()) {
                return Err(format!(
                    "stored field `{}`: an `entry_when` condition is on the entry itself and names no `arg`",
                    r.id
                ));
            }
            if r.fields
                .as_ref()
                .is_some_and(|f| f.arg.is_result() || f.arg.is_all())
            {
                return Err(format!(
                    "stored field `{}`: `fields` names one argument or `receiver`",
                    r.id
                ));
            }
            if matches!(&r.model, Some(StoreModel::Named(StoreModelSite::Callee))) {
                return Err(format!(
                    "stored field `{}`: a definition names its model by the receiver or an argument",
                    r.id
                ));
            }
        }
        StoreFieldSite::Base => {
            if r.implicit.is_empty()
                || r.fields.is_some()
                || !r.when.is_empty()
                || !r.entry_when.is_empty()
                || r.model.is_some()
            {
                return Err(format!(
                    "stored field `{}`: a base names only its `implicit` fields",
                    r.id
                ));
            }
        }
    }
    if r.implicit.iter().any(|n| n.is_empty()) {
        return Err(format!(
            "stored field `{}`: an implicit field has no name",
            r.id
        ));
    }
    if r.when.iter().any(|c| c.arg.is_none()) {
        return Err(format!(
            "stored field `{}`: a `when` condition names the argument it reads",
            r.id
        ));
    }
    for c in r.when.iter().chain(&r.entry_when) {
        if c.built_with.is_some()
            || c.is_list.is_some()
            || c.is_object.is_some()
            || c.is_concat.is_some()
        {
            return Err(format!(
                "stored field `{}`: a condition checks only `field`, `absent`, `equals` and `path`",
                r.id
            ));
        }
        if let Some(p) = &c.path
            && let Err(e) = crate::pattern::PathPattern::parse(p)
        {
            return Err(format!("stored field `{}`: {e}", r.id));
        }
    }
    Ok(())
}
