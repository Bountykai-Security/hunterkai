//! Field stores a later store replaces.
//!
//! `self.name = raw; self.name = clean(self.name)` leaves the raw text in the field only
//! between the two statements. When nothing but the reads the function writes there can see it
//! in between, the first store never reaches another reader of the field. This module holds
//! what the lowerers find out about such stores ([`FieldStores`]) and the bookkeeping they
//! share ([`ObjectTrace`]); each lowerer walks its own syntax and reports what it meets.
//!
//! # What counts as replaced
//!
//! A trace follows one object through a run of statements: the receiver of a constructor from
//! its first statement, or an object a statement builds and binds to a local variable, from
//! the next one. A store to a constant field of the object is replaced when, on every path
//! from it that goes on inside the run, a later store to the same field comes first, before
//!
//! * the object, or a second name for it, goes anywhere else: an argument, a returned or stored
//!   value, a method called on it, a function created in the run that mentions it;
//! * the call of a base class's constructor, which may read any field;
//! * an `await` or a `yield`, which lets other code run;
//! * a statement the trace does not take apart (a loop, a `try`, a `with`, a `switch`);
//! * a read of the object by a key that is not a constant.
//!
//! Once the object went somewhere else the trace is over: whoever holds it may read it at any
//! time. The reads of the field between the two stores are recorded with the store they see
//! ([`ReplacedStore::reads`]). A path that ends in an exception loses the object, since nothing
//! else holds it; a constructor's `return` hands it to the caller, which sees every store that
//! still stands.
//!
//! The lowerer knows the syntax of one file only. Whether the fields the run touched are plain
//! attributes ([`ReplacedFields::touched`]: every field it reads or writes, also where the walk
//! does not take a statement apart), whether the constructors that ran on the object, and the
//! methods they called on it, kept it to themselves ([`FieldStores::keeps_receiver`]), and
//! whether a constructor only ever runs on a new object ([`FieldStores::base_calls`],
//! [`FieldStores::before_base`]) depends on the classes of the whole scan, so a store recorded
//! here is a candidate until the flow analysis has checked it (`hunterkai-flow`, `overwrites`).
//!
//! # Bounds
//!
//! A trace follows at most [`MAX_FIELDS`] fields with at most [`MAX_REACHING`] stores each, and
//! records at most [`MAX_READS`] reads per store. A lowerer traces the receiver of a
//! constructor or a method and at most [`MAX_OBJECTS`] objects a function builds, takes
//! branches apart nested at most [`MAX_BRANCHES`] deep, and visits at most [`MAX_WALK_NODES`]
//! syntax nodes of a file for all of them. What lies past a bound counts as seen by every
//! reader, and the function is marked ([`FieldStores::cut`]).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use hunterkai_core::Span;
use serde::{Deserialize, Serialize};

use crate::{Function, StoreTarget, ValueId, ValueKind};

/// Most fields of one object whose stores a trace follows at a time.
pub const MAX_FIELDS: usize = 64;

/// Most stores of one field that may stand at one point.
pub const MAX_REACHING: usize = 8;

/// Most reads recorded for one store.
pub const MAX_READS: usize = 64;

/// Most objects a function builds whose stores are traced, besides a constructor's receiver.
pub const MAX_OBJECTS: usize = 8;

/// Most branches nested in one another a trace follows; a deeper one is not taken apart.
pub const MAX_BRANCHES: u32 = 24;

/// Most syntax nodes visited for every trace of one file.
pub const MAX_WALK_NODES: u32 = 4_000_000;

/// What a lowerer found out about the field stores of one function.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldStores {
    /// Constructors and methods that use their receiver only to read and write its fields, to
    /// call methods of it and, in a constructor, to call the one of a base class: the names of
    /// those methods, sorted. The object then reaches nothing else while the function runs,
    /// unless a method it calls hands it out. `None` for a function whose body runs later than
    /// its call, and for one that may do something else with the object.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keeps_receiver: Option<Vec<String>>,
    /// Constructors (Python): how often the body names the constructor of a base class in a
    /// call that runs while nothing else holds the receiver, in a statement that an exception
    /// of the call leaves. The base class's constructor then runs on an object as new as the
    /// receiver, and its exceptions lose the object. Any other call of a constructor (in a
    /// `try`, on an object that exists already) may run it on an object the caller goes on
    /// reading.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub base_calls: u32,
    /// The fields of the receiver the body touches before the last of the
    /// [`base_calls`](Self::base_calls), arguments of the call included. Nothing holds the
    /// receiver there only when each of them is a plain field.
    #[serde(default, skip_serializing_if = "TouchedFields::is_empty")]
    pub before_base: TouchedFields,
    /// The body (Python) calls `super` for another object than its receiver
    /// (`super(Job, other)`): what is called through it runs on that object.
    #[serde(default, skip_serializing_if = "is_false")]
    pub super_of_another: bool,
    /// The objects with replaced stores, in the order they were traced.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub objects: Vec<ReplacedFields>,
    /// A bound was reached: some replaced stores may be missing here.
    #[serde(default, skip_serializing_if = "is_false")]
    pub cut: bool,
}

fn is_false(b: &bool) -> bool {
    !*b
}

fn is_zero(n: &u32) -> bool {
    *n == 0
}

impl FieldStores {
    /// True when nothing was found out.
    pub fn is_empty(&self) -> bool {
        self.keeps_receiver.is_none()
            && self.base_calls == 0
            && self.before_base.is_empty()
            && !self.super_of_another
            && !self.cut
            && self.objects.is_empty()
    }
}

/// Fields of an object that some code reads or writes. The object stays with that code only
/// when each of them is a plain field: reading or writing a property runs code that sees the
/// whole object.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TouchedFields {
    /// Their names, sorted and unique.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub names: Vec<String>,
    /// One is read or written by a key that is not constant, so it may be any field.
    #[serde(default, skip_serializing_if = "is_false")]
    pub any: bool,
}

impl TouchedFields {
    /// True when no field is touched.
    pub fn is_empty(&self) -> bool {
        self.names.is_empty() && !self.any
    }
}

/// The replaced stores of one object.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplacedFields {
    /// The object: a constructor's receiver parameter, a `this` of a constructor, the call that
    /// built it or the literal.
    pub object: ValueId,
    /// The stores, sorted by their index.
    pub stores: Vec<ReplacedStore>,
    /// The fields of the object the run reads or writes up to the last replacing store.
    pub touched: TouchedFields,
}

/// One store a later store of the same field replaces.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplacedStore {
    /// Index into [`Function::stores`].
    pub store: u32,
    /// The field reads ([`ValueKind::Field`] values of the function) that may see it, sorted.
    pub reads: Vec<ValueId>,
}

/// The object a trace follows, as the function's values name it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TracedObject {
    /// Every [`ValueKind::This`] of the function.
    This,
    /// One value.
    Value(ValueId),
}

impl TracedObject {
    fn is(self, func: &Function, v: ValueId) -> bool {
        match self {
            TracedObject::Value(o) => o == v,
            TracedObject::This => matches!(func.value(v).map(|v| &v.kind), Some(ValueKind::This)),
        }
    }
}

/// A name with a meaning of its own (`__dict__`, `__class__`, `__proto__`): it leads to other
/// fields or changes how they are read.
pub fn is_special(name: &str) -> bool {
    name.is_empty() || (name.starts_with("__") && name.ends_with("__"))
}

/// The bases of the function's field stores that store one field twice or more, sorted. Every
/// `this` counts as one base, named by its first store.
pub fn repeated_stores(func: &Function) -> Vec<ValueId> {
    // The usual function stores no field twice: find that out without sorting anything.
    if func.stores.len() < 2 {
        return Vec::new();
    }
    let mut this: Option<ValueId> = None;
    let mut seen: HashMap<(ValueId, &str), u32> = HashMap::new();
    let mut out: BTreeSet<ValueId> = BTreeSet::new();
    for s in &func.stores {
        let StoreTarget::Field { base, name } = &s.target else {
            continue;
        };
        let base = if TracedObject::This.is(func, *base) {
            *this.get_or_insert(*base)
        } else {
            *base
        };
        let n = seen.entry((base, name.as_str())).or_default();
        *n += 1;
        if *n == 2 {
            out.insert(base);
        }
    }
    out.into_iter().collect()
}

/// The stores that stand at one point, by field.
type Standing<'f> = BTreeMap<&'f str, Vec<u32>>;

/// Where a place of the source shows up in the IR.
type Place = (u32, u32);

fn place(span: &Span) -> Place {
    (span.start_byte, span.end_byte)
}

/// How a call uses the value of a field read.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Called {
    No,
    /// It calls the method on the object (`object.name(...)`).
    Method,
    /// It calls the value in another way.
    Other,
}

/// How the function uses the object, by place.
#[derive(Default)]
struct Uses {
    /// Reads of a constant field, and how a call uses what they read.
    reads: HashMap<Place, Vec<(ValueId, Called)>>,
    /// Stores to a constant field.
    stores: HashMap<Place, Vec<u32>>,
    /// Reads and stores by a computed key, and whether a call uses what is read.
    computed: HashMap<Place, bool>,
}

impl Uses {
    fn of(func: &Function, object: TracedObject) -> Uses {
        let mut out = Uses::default();
        let mut called: HashMap<ValueId, Called> = HashMap::new();
        for c in &func.calls {
            let on_object = c.receiver.is_some_and(|r| object.is(func, r));
            let how = if on_object {
                Called::Method
            } else {
                Called::Other
            };
            let was = called.entry(c.callee).or_insert(how);
            if *was != how {
                *was = Called::Other;
            }
        }
        for (i, v) in func.values.iter().enumerate() {
            let Ok(id) = ValueId::try_from(i) else { break };
            match &v.kind {
                ValueKind::Field { base, .. } if object.is(func, *base) => {
                    out.reads
                        .entry(place(&v.span()))
                        .or_default()
                        .push((id, called.get(&id).copied().unwrap_or(Called::No)));
                }
                ValueKind::Index { base, .. } if object.is(func, *base) => {
                    *out.computed.entry(place(&v.span())).or_default() |= called.contains_key(&id);
                }
                _ => {}
            }
        }
        for (i, s) in func.stores.iter().enumerate() {
            let Ok(id) = u32::try_from(i) else { break };
            match &s.target {
                StoreTarget::Field { base, .. } if object.is(func, *base) => {
                    out.stores.entry(place(&s.span)).or_default().push(id);
                }
                StoreTarget::Index { base, .. } if object.is(func, *base) => {
                    out.computed.entry(place(&s.span)).or_default();
                }
                _ => {}
            }
        }
        out
    }
}

/// What a trace knows of one store it followed.
#[derive(Default)]
struct Followed {
    reads: Vec<ValueId>,
    /// Some reader other than `reads` may see it.
    seen: bool,
    /// The last store that replaced it.
    replaced_at: Option<Point>,
}

/// A point of the run a trace follows.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Point {
    /// How many fields were touched up to it.
    touched: usize,
    /// The first byte of the source after it.
    end: u32,
}

/// One branching statement being walked.
struct Branch<'f> {
    /// What stands where its next alternative starts.
    start: Option<Standing<'f>>,
    /// What stands at the end of the alternatives walked so far (`None`: none of them goes on).
    ends: Option<Standing<'f>>,
}

/// The trace of one object through a run of statements (see the module docs).
///
/// The lowerer calls the methods in evaluation order: [`read`](Self::read) for each use of a
/// field, [`store`](Self::store) for each statement that stores one,
/// [`may_store`](Self::may_store) for a store that may not run, and the others for what lets
/// other code see the object. Whatever it does not recognise it reports as
/// [`escape`](Self::escape).
pub struct ObjectTrace<'f> {
    func: &'f Function,
    uses: Uses,
    /// What stands at the current point; `None` where no path arrives.
    now: Option<Standing<'f>>,
    branches: Vec<Branch<'f>>,
    followed: BTreeMap<u32, Followed>,
    /// The fields read and written so far, in order; `None` for one that is not known.
    touched: Vec<Option<&'f str>>,
    /// The places the caller reported so far.
    reported: HashSet<Place>,
    /// Constructors and methods: the methods called on the object so far. The trace then goes on
    /// past a method call, though every store stands for good from there on.
    methods: Option<BTreeSet<&'f str>>,
    /// Calls of a base class's constructor while nothing else held the object
    /// ([`FieldStores::base_calls`]).
    base_calls: u32,
    /// The last of them.
    last_base_call: Option<Point>,
    /// Some code may hold the object from here on: a store is followed no more.
    held: bool,
    /// The object went to a place the trace does not follow.
    escaped: bool,
    cut: bool,
}

/// What a trace found out.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Traced {
    /// The replaced stores, if any.
    pub replaced: Option<ReplacedFields>,
    /// The methods called on the object, when nothing but them and the traced run held it.
    pub keeps_object: Option<Vec<String>>,
    /// See [`FieldStores::base_calls`].
    pub base_calls: u32,
    /// See [`FieldStores::before_base`].
    pub before_base: TouchedFields,
    /// A bound was reached.
    pub cut: bool,
}

impl<'f> ObjectTrace<'f> {
    /// Start a trace of `object`, none of whose fields the run has stored yet. The trace of a
    /// constructor's receiver (`constructor`) also finds the methods called on it.
    pub fn new(func: &'f Function, object: TracedObject, constructor: bool) -> ObjectTrace<'f> {
        ObjectTrace {
            func,
            uses: Uses::of(func, object),
            now: Some(Standing::new()),
            branches: Vec::new(),
            followed: BTreeMap::new(),
            touched: Vec::new(),
            reported: HashSet::new(),
            methods: constructor.then(BTreeSet::new),
            base_calls: 0,
            last_base_call: None,
            held: false,
            escaped: false,
            cut: false,
        }
    }

    /// Start a trace of the receiver of a method. Other code holds the object already, so no
    /// store of it is followed: the trace finds the methods called on it alone.
    pub fn of_method(func: &'f Function, object: TracedObject) -> ObjectTrace<'f> {
        ObjectTrace {
            held: true,
            ..ObjectTrace::new(func, object, true)
        }
    }

    /// True while a path arrives and there is something left to find out.
    pub fn goes_on(&self) -> bool {
        self.now.is_some() && !self.escaped
    }

    /// True once nothing is left to find out about the object.
    pub fn escaped(&self) -> bool {
        self.escaped
    }

    /// A bound of the walk was reached: what lies past it is seen by every reader.
    pub fn cut(&mut self) {
        self.cut = true;
        self.escape();
    }

    /// Note a bound past which a statement is not taken apart (the caller reports what the
    /// statement does as for any such statement). While other code holds the object that
    /// changes nothing.
    pub fn note_cut(&mut self) {
        self.cut |= !self.held;
    }

    fn name_of_read(&self, v: ValueId) -> &'f str {
        match self.func.value(v).map(|v| &v.kind) {
            Some(ValueKind::Field { name, .. }) => name.as_str(),
            _ => "",
        }
    }

    fn name_of_store(&self, id: u32) -> Option<&'f str> {
        match &self.func.stores.get(id as usize)?.target {
            StoreTarget::Field { name, .. } => Some(name.as_str()),
            _ => None,
        }
    }

    /// The object's field written at `span` is read, or a method of it called, or it is the
    /// target of a store the caller does not follow.
    pub fn read(&mut self, span: &Span) {
        if self.escaped {
            return;
        }
        let at = place(span);
        let reads = self.uses.reads.get(&at).cloned().unwrap_or_default();
        let is_called = self.uses.computed.get(&at).copied();
        let is_stored = is_called.is_some() || self.uses.stores.contains_key(&at);
        // The lowerer recorded no such read: what happens to the object is not known. A call
        // of what a computed key gives may run any method.
        if is_called == Some(true) || (reads.is_empty() && !is_stored) {
            self.escape();
            return;
        }
        self.reported.insert(at);
        for (v, called) in reads {
            let name = self.name_of_read(v);
            match (called, &mut self.methods) {
                _ if is_special(name) => self.escape(),
                (Called::No, _) => {
                    self.touched.push(Some(name));
                    self.see(name, v);
                }
                (Called::Method, Some(methods)) => {
                    methods.insert(name);
                    self.hold();
                }
                _ => self.escape(),
            }
        }
        if is_stored {
            self.may_store(span);
        }
    }

    /// The store of span `span` may run once, any number of times or not at all: it replaces
    /// nothing. A setter behind it may read every field.
    pub fn may_store(&mut self, span: &Span) {
        if self.escaped {
            return;
        }
        let at = place(span);
        self.reported.insert(at);
        let Some(stores) = self.uses.stores.get(&at).cloned() else {
            self.touch_any();
            return;
        };
        for id in stores {
            match self.name_of_store(id) {
                Some(name) if !is_special(name) => self.touched.push(Some(name)),
                _ => {
                    self.escape();
                    return;
                }
            }
        }
        self.show();
    }

    /// A field that is not known is read or written, by a key that is not constant.
    pub fn touch_any(&mut self) {
        self.touched.push(None);
        self.show();
    }

    /// Read `v` of field `name` may see every store of the field that stands.
    fn see(&mut self, name: &str, v: ValueId) {
        let Some(standing) = self.now.as_ref().and_then(|s| s.get(name)) else {
            return;
        };
        for id in standing {
            let f = self.followed.entry(*id).or_default();
            if f.reads.last() == Some(&v) {
                continue;
            }
            if f.reads.len() >= MAX_READS {
                f.seen = true;
                self.cut = true;
            } else {
                f.reads.push(v);
            }
        }
    }

    /// A statement stores into the object, and the store has span `span`. It runs whenever the
    /// statement does.
    pub fn store(&mut self, span: &Span) {
        if self.escaped {
            return;
        }
        let at = place(span);
        self.reported.insert(at);
        let id = match self.uses.stores.get(&at).map(Vec::as_slice) {
            Some([one]) => *one,
            // A computed key may name any field, and a setter behind it may read them all.
            None if self.uses.computed.contains_key(&at) => {
                self.touch_any();
                return;
            }
            _ => {
                self.escape();
                return;
            }
        };
        let (Some(store), Some(name)) = (self.func.stores.get(id as usize), self.name_of_store(id))
        else {
            return;
        };
        if is_special(name) {
            self.escape();
            return;
        }
        self.touched.push(Some(name));
        let at = self.point(span);
        let Some(standing) = self.now.as_mut().filter(|_| !self.held) else {
            return;
        };
        if store.augmented {
            // `self.x += v` keeps what the field held.
            match standing.get_mut(name) {
                Some(ids) if ids.len() < MAX_REACHING => {
                    ids.push(id);
                    self.followed.entry(id).or_default();
                }
                Some(_) => {
                    self.show_field(name);
                    self.cut = true;
                }
                None => {}
            }
            return;
        }
        if !standing.contains_key(name) && standing.len() >= MAX_FIELDS {
            self.cut = true;
            return;
        }
        for r in standing.insert(name, vec![id]).unwrap_or_default() {
            if r != id {
                self.followed.entry(r).or_default().replaced_at = Some(at);
            }
        }
        self.followed.entry(id).or_default();
    }

    /// Every store of one field that stands may be seen by any reader.
    fn show_field(&mut self, name: &str) {
        let ids = self.now.as_mut().and_then(|s| s.remove(name));
        self.mark_seen(ids.into_iter().flatten().collect());
    }

    /// Every store that stands may be seen by any reader: code that holds the object, or may
    /// come to hold it, runs here.
    pub fn show(&mut self) {
        if let Some(s) = self.now.as_mut() {
            let standing = std::mem::take(s);
            self.mark_seen(standing.into_values().flatten().collect());
        }
    }

    /// The constructor of a base class runs on the object, which may read any field. The caller
    /// has reported the arguments of the call, which has span `span`. `leaves`: the statement of
    /// the call does not go on after an exception of it, and runs it once.
    pub fn base_constructor(&mut self, span: &Span, leaves: bool) {
        if leaves && !self.held {
            self.base_calls = self.base_calls.saturating_add(1);
            self.last_base_call = Some(self.point(span));
        }
        self.show();
    }

    /// The point the run has reached, after what stands at `span`.
    fn point(&self, span: &Span) -> Point {
        Point {
            touched: self.touched.len(),
            end: span.end_byte,
        }
    }

    /// The fields touched up to a point: those the caller reported, and those at places it did
    /// not report, unless the function has them after the point.
    fn touched_until(&self, point: Point) -> TouchedFields {
        let mut touched: BTreeSet<Option<&str>> =
            self.touched.iter().take(point.touched).copied().collect();
        let body = &self.func.span;
        let is_left_out = |at: &Place| {
            let is_later = at.0 >= point.end && at.0 >= body.start_byte && at.1 <= body.end_byte;
            !is_later && !self.reported.contains(at)
        };
        let reads = self.uses.reads.iter().filter(|(at, _)| is_left_out(at));
        touched.extend(
            reads
                .flat_map(|(_, r)| r)
                .map(|(v, _)| Some(self.name_of_read(*v))),
        );
        let stores = self.uses.stores.iter().filter(|(at, _)| is_left_out(at));
        touched.extend(
            stores
                .flat_map(|(_, ids)| ids)
                .map(|id| self.name_of_store(*id)),
        );
        if self.uses.computed.keys().any(is_left_out) {
            touched.insert(None);
        }
        let any = touched.iter().any(|name| name.is_none_or(is_special));
        TouchedFields {
            names: touched
                .into_iter()
                .flatten()
                .filter(|name| !is_special(name))
                .map(str::to_owned)
                .collect(),
            any,
        }
    }

    /// The constructor gives its caller something else than the object: what a class built on
    /// it goes on with may be held by any code.
    pub fn gives_another(&mut self) {
        self.methods = None;
    }

    fn mark_seen(&mut self, ids: Vec<u32>) {
        for id in ids {
            self.followed.entry(id).or_default().seen = true;
        }
    }

    /// Other code holds the object from here on: what stands on any path is seen, and so is
    /// every later store.
    fn hold(&mut self) {
        if self.held {
            return;
        }
        self.held = true;
        let mut ids: Vec<u32> = Vec::new();
        let branches = self
            .branches
            .iter_mut()
            .flat_map(|b| [&mut b.start, &mut b.ends]);
        for s in branches.chain([&mut self.now]).flatten() {
            ids.extend(std::mem::take(s).into_values().flatten());
        }
        self.mark_seen(ids);
    }

    /// The object goes to a place the trace does not follow: every store is seen, and the
    /// trace is over.
    pub fn escape(&mut self) {
        self.hold();
        self.escaped = true;
    }

    /// The path ends and the object is lost (an exception, or a jump out of the run no later
    /// code can use the object after).
    pub fn lose(&mut self) {
        self.now = None;
    }

    /// The path ends and hands the object to other code (a constructor's `return`).
    pub fn hand_over(&mut self) {
        self.show();
        self.now = None;
    }

    /// A branching statement starts here, after its first condition.
    pub fn branch(&mut self) {
        self.branches.push(Branch {
            start: self.now.clone(),
            ends: None,
        });
    }

    /// An alternative of the innermost branching statement ended; the next one starts from
    /// where the statement started.
    pub fn next_alternative(&mut self) {
        let now = self.now.take();
        if let Some(mut b) = self.branches.pop() {
            b.ends = self.join(b.ends.take(), now);
            self.now = b.start.clone();
            self.branches.push(b);
        }
    }

    /// A further condition was evaluated on the way to the next alternative (`else if`).
    pub fn next_condition(&mut self) {
        let now = self.now.clone();
        if let Some(b) = self.branches.last_mut() {
            b.start = now;
        }
    }

    /// The last alternative ended: the paths meet.
    pub fn meet(&mut self) {
        let now = self.now.take();
        if let Some(b) = self.branches.pop() {
            self.now = self.join(b.ends, now);
        }
    }

    fn join(&mut self, a: Option<Standing<'f>>, b: Option<Standing<'f>>) -> Option<Standing<'f>> {
        let (mut a, b) = match (a, b) {
            (Some(a), Some(b)) => (a, b),
            (one, None) | (None, one) => return one,
        };
        let mut past: Vec<u32> = Vec::new();
        for (name, ids) in b {
            if !a.contains_key(name) && a.len() >= MAX_FIELDS {
                self.cut = true;
                past.extend(ids);
                continue;
            }
            let ours = a.entry(name).or_default();
            for id in ids {
                if ours.contains(&id) {
                    continue;
                }
                if ours.len() >= MAX_REACHING {
                    self.cut = true;
                    past.push(id);
                } else {
                    ours.push(id);
                }
            }
        }
        self.mark_seen(past);
        Some(a)
    }

    /// End the trace. What stands is seen by whoever reads the object later.
    pub fn finish(mut self, object: ValueId) -> Traced {
        self.hand_over();
        let is_replaced = |f: &Followed| f.replaced_at.is_some() && !f.seen;
        let replaced = self.followed.values().filter(|f| is_replaced(f));
        let last = replaced.filter_map(|f| f.replaced_at).max();
        let touched = last.map(|at| self.touched_until(at));
        let before_base = self.last_base_call.map(|at| self.touched_until(at));
        let keeps_object = self
            .methods
            .filter(|_| !self.escaped)
            .map(|m| m.into_iter().map(str::to_owned).collect());
        let mut stores: Vec<ReplacedStore> = Vec::new();
        for (id, f) in self.followed.into_iter().filter(|(_, f)| is_replaced(f)) {
            let mut reads = f.reads;
            reads.sort_unstable();
            reads.dedup();
            stores.push(ReplacedStore { store: id, reads });
        }
        Traced {
            replaced: touched.map(|touched| ReplacedFields {
                object,
                stores,
                touched,
            }),
            keeps_object,
            base_calls: self.base_calls,
            before_base: before_base.unwrap_or_default(),
            cut: self.cut,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Call, CallKind, Param, ParamKind, Store, Value};

    /// A function whose object is value 0, built by listing its uses in source order: use `i`
    /// has the span `(i, i + 1)`.
    #[derive(Default)]
    struct Fun(Function);

    fn at(i: u32) -> Span {
        Span {
            start_byte: i,
            end_byte: i + 1,
            ..Span::default()
        }
    }

    impl Fun {
        fn new() -> Fun {
            let mut f = Function::default();
            f.values.push(Value {
                kind: ValueKind::Param { param: 0 },
                span: Span::default().into(),
            });
            f.params.push(Param {
                name: "self".into(),
                index: 0,
                kind: ParamKind::Receiver,
                value: 0,
                default: None,
                annotation: None,
                span: Span::default(),
            });
            Fun(f)
        }

        fn store(mut self, i: u32, name: &str) -> Fun {
            self.0.stores.push(Store {
                target: StoreTarget::Field {
                    base: 0,
                    name: name.into(),
                },
                value: 0,
                augmented: false,
                span: at(i),
            });
            self
        }

        fn augmented(self, i: u32, name: &str) -> Fun {
            let mut f = self.store(i, name);
            if let Some(s) = f.0.stores.last_mut() {
                s.augmented = true;
            }
            f
        }

        fn read(mut self, i: u32, name: &str) -> Fun {
            self.0.values.push(Value {
                kind: ValueKind::Field {
                    base: 0,
                    name: name.into(),
                },
                span: at(i).into(),
            });
            self
        }

        fn called(self, i: u32, name: &str) -> Fun {
            let mut f = self.read(i, name);
            let callee = (f.0.values.len() - 1) as u32;
            f.0.calls.push(Call {
                callee,
                receiver: Some(0),
                method: Some(name.into()),
                args: Vec::new(),
                result: 0,
                kind: CallKind::Plain,
                text: name.into(),
                span: at(i),
            });
            f
        }
    }

    fn touched(names: &[&str], any: bool) -> TouchedFields {
        TouchedFields {
            names: names.iter().map(|n| (*n).to_string()).collect(),
            any,
        }
    }

    fn trace(f: &Fun) -> ObjectTrace<'_> {
        ObjectTrace::new(&f.0, TracedObject::Value(0), true)
    }

    /// The replaced stores with the reads that see them.
    fn replaced(t: ObjectTrace<'_>) -> Vec<(u32, Vec<ValueId>)> {
        t.finish(0)
            .replaced
            .map(|r| r.stores.into_iter().map(|s| (s.store, s.reads)).collect())
            .unwrap_or_default()
    }

    #[test]
    fn a_later_store_replaces_an_earlier_one_and_keeps_the_reads_between() {
        let f = Fun::new()
            .store(0, "name")
            .read(1, "name")
            .store(2, "name")
            .read(3, "name");
        let mut t = trace(&f);
        t.store(&at(0));
        t.read(&at(1));
        t.store(&at(2));
        t.read(&at(3));
        let out = t.finish(0);
        assert_eq!(out.keeps_object, Some(vec![]));
        assert!(!out.cut);
        let r = out.replaced.expect("a replaced store");
        assert_eq!(r.touched, touched(&["name"], false));
        assert_eq!(
            r.stores,
            vec![ReplacedStore {
                store: 0,
                reads: vec![1]
            }]
        );
    }

    #[test]
    fn another_field_replaces_nothing() {
        let f = Fun::new().store(0, "name").store(1, "label");
        let mut t = trace(&f);
        t.store(&at(0));
        t.store(&at(1));
        assert!(replaced(t).is_empty());
    }

    #[test]
    fn code_that_may_see_the_object_keeps_the_store() {
        let f = Fun::new()
            .store(0, "name")
            .called(1, "save")
            .store(2, "name")
            .read(3, "__dict__");
        let between: [fn(&mut ObjectTrace<'_>); 6] = [
            |t| t.escape(),
            |t| t.show(),
            |t| t.read(&at(1)),
            |t| t.read(&at(3)),
            |t| t.read(&at(9)),
            |t| t.cut(),
        ];
        for between in between {
            let mut t = trace(&f);
            t.store(&at(0));
            between(&mut t);
            t.store(&at(2));
            assert!(replaced(t).is_empty());
        }
    }

    #[test]
    fn an_escape_ends_the_trace_and_a_shown_store_does_not() {
        let f = Fun::new()
            .store(0, "name")
            .store(1, "name")
            .store(2, "name");
        let mut t = trace(&f);
        t.store(&at(0));
        t.show();
        t.store(&at(1));
        t.store(&at(2));
        assert_eq!(replaced(t), vec![(1, vec![])]);
        let mut t = trace(&f);
        t.store(&at(0));
        t.escape();
        t.store(&at(1));
        t.store(&at(2));
        let out = t.finish(0);
        assert_eq!(out.replaced, None);
        assert_eq!(out.keeps_object, None);
    }

    #[test]
    fn a_method_call_holds_the_object_and_is_listed() {
        let f = Fun::new()
            .store(0, "name")
            .store(1, "name")
            .called(2, "reset")
            .store(3, "name")
            .store(4, "name");
        let run = |constructor: bool| {
            let mut t = ObjectTrace::new(&f.0, TracedObject::Value(0), constructor);
            t.store(&at(0));
            t.store(&at(1));
            t.branch();
            t.read(&at(2));
            t.next_alternative();
            t.store(&at(3));
            t.meet();
            t.store(&at(4));
            t.finish(0)
        };
        let out = run(true);
        assert_eq!(out.keeps_object, Some(vec!["reset".to_string()]));
        let stores = out.replaced.map(|r| r.stores).unwrap_or_default();
        assert_eq!(stores.iter().map(|s| s.store).collect::<Vec<_>>(), vec![0]);
        let out = run(false);
        assert_eq!(out.keeps_object, None);
        assert_eq!(out.replaced.map(|r| r.stores), Some(stores));
    }

    #[test]
    fn the_trace_of_a_method_lists_what_it_calls_and_follows_no_store() {
        let mut f = Fun::new().called(0, "reset");
        let n = MAX_FIELDS as u32 + 1;
        for i in 1..=2 * n {
            f = f.store(i, &format!("f{}", i % n));
        }
        let run = |escapes: bool| {
            let mut t = ObjectTrace::of_method(&f.0, TracedObject::Value(0));
            for i in 1..=2 * n {
                t.store(&at(i));
            }
            t.read(&at(0));
            if escapes {
                t.escape();
            }
            t.finish(0)
        };
        let out = run(false);
        assert_eq!(out.keeps_object, Some(vec!["reset".to_string()]));
        assert!(!out.cut && out.replaced.is_none());
        assert_eq!(run(true).keeps_object, None);
    }

    #[test]
    fn a_base_constructor_counts_while_nothing_holds_the_object() {
        let f = Fun::new()
            .store(0, "name")
            .called(1, "reset")
            .store(2, "name");
        let mut t = trace(&f);
        t.store(&at(0));
        t.base_constructor(&at(3), true);
        t.store(&at(2));
        t.base_constructor(&at(4), false);
        t.read(&at(1));
        t.base_constructor(&at(5), true);
        let out = t.finish(0);
        assert_eq!(out.base_calls, 1);
        assert_eq!(out.before_base, touched(&["name"], false));
        // It may have read what stood.
        assert_eq!(out.replaced, None);
        assert_eq!(out.keeps_object, Some(vec!["reset".to_string()]));
    }

    #[test]
    fn every_field_up_to_the_last_replacing_store_is_touched() {
        let f = Fun::new()
            .store(0, "name")
            .store(1, "size")
            .read(2, "owner")
            .store(3, "name")
            .store(4, "label");
        // A store that may not run, and one whose key is not known.
        let run = |also: fn(&mut ObjectTrace<'_>)| {
            let mut t = trace(&f);
            also(&mut t);
            t.store(&at(0));
            t.read(&at(2));
            t.store(&at(3));
            t.store(&at(4));
            t.finish(0).replaced.map(|r| r.touched)
        };
        // The caller left out the place 1, and what stands there runs all the same.
        let known = touched(&["name", "owner", "size"], false);
        assert_eq!(run(|_| ()), Some(known.clone()));
        assert_eq!(run(|t| t.may_store(&at(1))), Some(known));
        let any = touched(&["name", "owner", "size"], true);
        assert_eq!(run(|t| t.touch_any()), Some(any.clone()));
        assert_eq!(run(|t| t.may_store(&at(9))), Some(any));
    }

    #[test]
    fn a_computed_key_may_name_any_field_and_a_call_of_one_any_method() {
        let by_key = |called: bool| {
            let mut f = Fun::new().store(1, "name").store(2, "name");
            f.0.values.push(Value {
                kind: ValueKind::Index { base: 0, key: 0 },
                span: at(0).into(),
            });
            let callee = (f.0.values.len() - 1) as u32;
            f.0.calls.extend(called.then(|| Call {
                callee,
                receiver: Some(0),
                method: None,
                args: Vec::new(),
                result: 0,
                kind: CallKind::Plain,
                text: String::new().into(),
                span: at(0),
            }));
            let mut t = trace(&f);
            t.read(&at(0));
            t.store(&at(1));
            t.store(&at(2));
            t.finish(0)
        };
        let out = by_key(false);
        assert_eq!(out.keeps_object, Some(vec![]));
        let read = out.replaced.map(|r| r.touched);
        assert_eq!(read, Some(touched(&["name"], true)));
        let out = by_key(true);
        assert_eq!((out.keeps_object, out.replaced), (None, None));
    }

    #[test]
    fn a_constructor_that_gives_another_object_keeps_none() {
        let f = Fun::new().store(0, "name").store(1, "name");
        let mut t = trace(&f);
        t.gives_another();
        t.store(&at(0));
        t.store(&at(1));
        let out = t.finish(0);
        assert_eq!(out.keeps_object, None);
        assert_eq!(out.replaced.map(|r| r.stores.len()), Some(1));
    }

    #[test]
    fn a_store_on_one_branch_replaces_nothing_on_the_other() {
        let f = Fun::new()
            .store(0, "name")
            .store(1, "name")
            .read(2, "name")
            .store(3, "name");
        // `if c: self.name = clean`
        let mut t = trace(&f);
        t.store(&at(0));
        t.branch();
        t.store(&at(1));
        t.next_alternative();
        t.meet();
        t.read(&at(2));
        assert!(replaced(t).is_empty());
        // A store after the branches replaces both, and the read sees both.
        let mut t = trace(&f);
        t.store(&at(0));
        t.branch();
        t.store(&at(1));
        t.next_alternative();
        t.meet();
        t.read(&at(2));
        t.store(&at(3));
        assert_eq!(replaced(t), vec![(0, vec![1]), (1, vec![1])]);
    }

    #[test]
    fn stores_on_every_branch_replace_the_one_before() {
        let f = Fun::new()
            .store(0, "name")
            .store(1, "name")
            .store(2, "name");
        let mut t = trace(&f);
        t.store(&at(0));
        t.branch();
        t.store(&at(1));
        t.next_alternative();
        t.next_condition();
        t.store(&at(2));
        t.meet();
        assert_eq!(replaced(t), vec![(0, vec![])]);
    }

    #[test]
    fn a_path_that_loses_the_object_needs_no_later_store() {
        let f = Fun::new().store(0, "name").store(1, "name");
        let run = |leave: fn(&mut ObjectTrace<'_>)| {
            let mut t = trace(&f);
            t.store(&at(0));
            t.branch();
            leave(&mut t);
            t.next_alternative();
            t.meet();
            t.store(&at(1));
            replaced(t)
        };
        assert_eq!(run(|t| t.lose()), vec![(0, vec![])]);
        assert!(run(|t| t.hand_over()).is_empty());
    }

    #[test]
    fn an_escape_on_one_branch_shows_what_stands_on_the_others() {
        let f = Fun::new()
            .store(0, "name")
            .store(1, "name")
            .store(2, "name");
        let mut t = trace(&f);
        t.store(&at(0));
        t.branch();
        t.store(&at(1));
        t.escape();
        t.next_alternative();
        t.store(&at(2));
        t.meet();
        assert!(replaced(t).is_empty());
    }

    #[test]
    fn an_augmented_store_keeps_what_the_field_held() {
        let f = Fun::new()
            .store(0, "name")
            .augmented(1, "name")
            .read(2, "name")
            .store(3, "name");
        let mut t = trace(&f);
        t.store(&at(0));
        t.store(&at(1));
        assert!(replaced(t).is_empty());
        let mut t = trace(&f);
        t.store(&at(0));
        t.store(&at(1));
        t.read(&at(2));
        t.store(&at(3));
        assert_eq!(replaced(t), vec![(0, vec![1]), (1, vec![1])]);
    }

    #[test]
    fn past_a_bound_every_store_is_seen() {
        let mut f = Fun::new();
        let n = MAX_FIELDS as u32 + 1;
        for i in 0..n {
            f = f.store(i, &format!("f{i}"));
        }
        for i in 0..n {
            f = f.store(n + i, &format!("f{i}"));
        }
        let mut t = trace(&f);
        for i in 0..2 * n {
            t.store(&at(i));
        }
        let out = t.finish(0);
        assert!(out.cut);
        let kept = out.replaced.map_or(0, |r| r.stores.len());
        assert_eq!(kept, MAX_FIELDS);

        let mut f = Fun::new().store(0, "name");
        for i in 0..MAX_READS as u32 + 1 {
            f = f.read(i + 1, "name");
        }
        let end = MAX_READS as u32 + 2;
        f = f.store(end, "name");
        let mut t = trace(&f);
        t.store(&at(0));
        for i in 0..MAX_READS as u32 + 1 {
            t.read(&at(i + 1));
        }
        t.store(&at(end));
        let out = t.finish(0);
        assert!(out.cut && out.replaced.is_none());
    }

    #[test]
    fn a_read_nested_in_no_recorded_place_ends_the_trace() {
        let f = Fun::new().store(0, "name");
        let mut t = trace(&f);
        t.store(&at(7));
        assert!(t.escaped());
    }

    #[test]
    fn repeated_stores_are_found_by_base_and_field() {
        let f = Fun::new().store(0, "a").store(1, "b");
        assert!(repeated_stores(&f.0).is_empty());
        let f = Fun::new().store(0, "a").store(1, "b").store(2, "a");
        assert_eq!(repeated_stores(&f.0), vec![0]);
    }

    #[test]
    fn functions_without_such_stores_serialise_as_before() {
        let text = serde_json::to_string(&Function::default()).expect("serialises");
        assert!(!text.contains("field_stores"));
        let mut f = Function::default();
        f.field_stores.objects.push(ReplacedFields {
            object: 0,
            stores: vec![ReplacedStore {
                store: 1,
                reads: vec![2],
            }],
            touched: touched(&["name"], false),
        });
        let text = serde_json::to_string(&f).expect("serialises");
        assert!(text.contains("\"touched\":{\"names\":[\"name\"]}"));
        for left_out in ["keeps_receiver", "cut", "base", "super"] {
            assert!(!text.contains(left_out), "{left_out}");
        }
        let back: Function = serde_json::from_str(&text).expect("deserialises");
        assert_eq!(back, f);
    }
}
