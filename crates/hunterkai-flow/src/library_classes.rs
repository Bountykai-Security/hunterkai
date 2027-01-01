//! Which classes of a library the code around a place builds on: those the classes around it
//! descend from, and those that a call hands it to.
//!
//! The engine asks this for secrets that may be test data: a password in the body of a test case,
//! or one that a test hands to a class that makes records. Base classes and callees are resolved
//! as the binder resolves names, through imports and through the classes of the scan, without the
//! rest of the analysis. A name of unknown origin gives no answer.

use hunterkai_core::Span;
use hunterkai_ir::{Call, FunctionKind, Module};
use hunterkai_specs::SpecSet;

use crate::bounds::HitLog;
use crate::classes::{Hierarchy, static_facts};
use crate::facts::Ent;
use crate::named_modules::caller_indices;
use crate::options::FlowOptions;
use crate::program::Program;
use crate::resolve::{Env, Tables};

/// What the code around a place builds on. Classes are API paths, sorted and unique.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClassesAround {
    /// The library classes that the classes around the place descend from.
    pub within: Vec<String>,
    /// Those of them that a class descends from which declares the place: it stands in the body of
    /// the class, and in no method of it.
    pub declared: Vec<String>,
    /// The library classes that the class descends from which the innermost call around the place
    /// creates, or whose method it calls.
    pub called: Vec<String>,
    /// The method of that class the call names; None when it creates an object of the class.
    pub method: Option<String>,
}

/// The library classes a program builds on, as far as the caller asks for them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LibraryClasses {
    /// Per module (by index into the caller's modules), the library classes that classes of the
    /// module descend from, sorted and unique.
    pub of_modules: Vec<Vec<String>>,
    /// Per module and place in it, in the caller's order.
    pub around: Vec<Vec<ClassesAround>>,
}

/// The library classes among `asked` (API paths) that the classes of `modules` descend from, and
/// what the code around the places in each module (`places`, by module) builds on.
///
/// The bounds that the resolution reaches are those the analysis reaches when it resolves the
/// same names, and it reports them.
pub fn library_classes(
    modules: &[Module],
    specs: &SpecSet,
    opts: &FlowOptions,
    asked: &dyn Fn(&str) -> bool,
    places: &[Vec<Span>],
) -> LibraryClasses {
    let prog = Program::with_bounds(modules, &opts.bounds);
    let hits = HitLog::default();
    let env = Env {
        prog: &prog,
        specs,
        opts,
        hits: &hits,
    };
    let mut t = Tables::new(&env);
    let hierarchy = Hierarchy::build(&env, &mut t);
    let of_class = |t: &Tables, class: u32| -> Vec<String> {
        let paths = hierarchy.ext.get(class as usize).map(|f| &f.paths);
        let paths = paths.into_iter().flatten().map(|&p| t.paths.get(p));
        paths.filter(|p| asked(p)).map(str::to_string).collect()
    };
    let mut out = LibraryClasses {
        of_modules: vec![Vec::new(); modules.len()],
        around: places
            .iter()
            .map(|own| vec![ClassesAround::default(); own.len()])
            .collect(),
    };
    for (m, module) in caller_indices(&prog, modules).into_iter().enumerate() {
        let (Some(module), Some(md)) = (module, prog.mods.get(m)) else {
            continue;
        };
        let m = m as u32;
        let asked_here = places.get(module).map_or(&[][..], Vec::as_slice);
        let index = ByStart::of(asked_here);
        let around = out.around.get_mut(module);
        let around = around.map_or(&mut [][..], Vec::as_mut_slice);
        // Where the innermost function around each place begins. A lambda is a part of the
        // statement it stands in.
        let mut function_at: Vec<Option<u32>> = vec![None; asked_here.len()];
        let functions = md.functions.iter().filter(|f| is_statement(f.kind));
        for function in functions {
            for place in index.inside(function.span) {
                if let Some(at) = function_at.get_mut(place) {
                    *at = (*at).max(Some(function.span.start_byte));
                }
            }
        }
        let mut of_module: Vec<String> = Vec::new();
        for (local, class) in md.classes.iter().enumerate() {
            let own = prog.gclass(m, local as u32).map(|c| of_class(&t, c));
            let own = own.unwrap_or_default();
            if own.is_empty() {
                continue;
            }
            for place in index.inside(class.span) {
                if let Some(around) = around.get_mut(place) {
                    around.within.extend(own.iter().cloned());
                    let function = function_at.get(place).copied().flatten();
                    if function.is_none_or(|start| start < class.span.start_byte) {
                        around.declared.extend(own.iter().cloned());
                    }
                }
            }
            of_module.extend(own);
        }
        sort(&mut of_module);
        if let Some(slot) = out.of_modules.get_mut(module) {
            *slot = of_module;
        }
        // The innermost call around each place, with the function it stands in.
        let mut innermost: Vec<Option<(u32, &Call)>> = vec![None; asked_here.len()];
        for (local, function) in md.functions.iter().enumerate() {
            for call in &function.calls {
                for place in index.inside(call.span) {
                    if let Some(slot) = innermost.get_mut(place)
                        && slot.is_none_or(|(_, c)| c.span.contains(&call.span))
                    {
                        *slot = Some((local as u32, call));
                    }
                }
            }
        }
        for (around, call) in around.iter_mut().zip(innermost) {
            sort(&mut around.within);
            sort(&mut around.declared);
            let Some((local, call)) = call else { continue };
            let object = match &call.method {
                Some(_) => call.receiver,
                None => Some(call.callee),
            };
            let node = object.and_then(|v| prog.node(prog.gfn(m, local)?, v));
            for ent in node.map_or_else(Default::default, |n| static_facts(&env, &mut t, n).ents) {
                if let Ent::Class(c) = ent {
                    around.called.extend(of_class(&t, c));
                }
            }
            sort(&mut around.called);
            if !around.called.is_empty() {
                around.method = call.method.as_deref().map(str::to_string);
            }
        }
    }
    out
}

/// Is a function of this kind a statement of its own, with a name that code calls it by?
fn is_statement(kind: FunctionKind) -> bool {
    !matches!(
        kind,
        FunctionKind::Module | FunctionKind::ClassBody | FunctionKind::Lambda | FunctionKind::Arrow
    )
}

/// Places by where they start, to find those inside a span without a look at every one.
struct ByStart(Vec<(Span, usize)>);

impl ByStart {
    fn of(places: &[Span]) -> ByStart {
        let mut sorted: Vec<(Span, usize)> = places.iter().copied().zip(0..).collect();
        sorted.sort_unstable_by_key(|(span, i)| (span.start_byte, *i));
        ByStart(sorted)
    }

    fn inside(&self, span: Span) -> impl Iterator<Item = usize> {
        let from = self
            .0
            .partition_point(|(p, _)| p.start_byte < span.start_byte);
        let started = self.0.iter().skip(from);
        let started = started.take_while(move |(p, _)| p.start_byte < span.end_byte);
        started
            .filter(move |(p, _)| span.contains(p))
            .map(|(_, i)| *i)
    }
}

fn sort(paths: &mut Vec<String>) {
    paths.sort_unstable();
    paths.dedup();
}
