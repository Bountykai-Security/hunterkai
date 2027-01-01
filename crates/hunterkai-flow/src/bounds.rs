//! The work bounds of the analysis, the ledger rows they write, and the registry that checks
//! that every bound is accounted for.
//!
//! # Bounds and their rows
//!
//! Every loop of the analysis is bounded, and a bound that is reached writes a `capped` row in
//! the coverage ledger, so a reader can tell where the analysis did less than everything
//! (`AGENTS.md`, section 7). A [`Bound`] names one such bound: the stage it belongs to, its
//! name, and its [`Effect`] on the results. Its row is named `<stage>:<name>`, or
//! `coarser:<stage>:<name>` when the effect is [`Effect::Coarser`], so that "results may be
//! coarser here" reads apart from "results may be missing here" ([`Bound::layer`]).
//!
//! A stage notes a bound where it is reached, with the unit it was deciding about: a global
//! function, call, value, class, module or API path id, or 0 for a bound of the whole scan
//! ([`HitLog::note`]: the stages of one analysis share one log, which every stage reaches
//! through its inputs). The row's work is the number of distinct units, not of events. Each
//! decision about one unit is a pure function of that unit, so the count does not depend on
//! how often a memo answered, on the order of the work or on how it was split over threads: a
//! note adds its unit to a set, and a union is the same in any order ([`BoundHits::merge`]).
//! The analysis turns the scan's hits into rows once, at its end.
//!
//! # The registry
//!
//! The source of the flow, misuse, IR, JavaScript and Python crates holds three kinds of work bound
//! that a reader can find by name: a `const MAX_*`; a [`crate::WorkBounds`] field, read as
//! `bounds.<field>`; and an integer [`crate::FlowOptions`] field (a limit such as `k_max`), read
//! as `opts.<field>`. Each one, with the file that defines the constant or reads the field, is
//! listed in exactly one of three lists:
//!
//! * [`REGISTERED`]: reaching it writes a `capped` row, either as the [`Bound`]s it is noted as
//!   ([`Row::Flow`]) or as a row its own crate writes ([`Row::Own`]);
//! * [`EXEMPT`]: it is not a work bound, with the reason: nothing a scan reports can depend on
//!   it (a memo size, a thread count, the length of displayed text), or what it leaves out is
//!   counted in the output it shortens;
//! * [`PENDING`]: reaching it writes no row yet, with the change that will register it,
//!   described in words.
//!
//! The test `tests/bound_registry.rs` reads the source text and fails on a bound in no list or
//! in two, on an entry whose bound is gone, and on a [`Bound`] that nothing writes or that is
//! written two ways: a [`Bound`] is either noted by its path (`Bound::BindingVisits`) outside
//! this file, or its row is recorded by name with a literal `caps.hit("<stage>", "<name>",
//! ...)` in the crate root (which the test also checks against the [`Bound`]s), never both,
//! since the two would add up in one row. Every [`Bound`] but an assumption
//! ([`Effect::Assumes`], which bounds no constant or field) is the row of exactly one
//! [`REGISTERED`] entry. So a new bound is named `MAX_*` (or is a `WorkBounds` field, or an
//! integer `FlowOptions` field, read where it cuts), gets a [`Bound`] and one note where it is
//! reached, and is listed in [`REGISTERED`]; a bound leaves [`PENDING`] in the change that
//! notes it. In this version [`PENDING`] is empty.

use std::collections::BTreeMap;
use std::sync::{Mutex, PoisonError};

/// What reaching a bound means for the results.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Effect {
    /// The stage stopped before it finished its work; what it found until then stands. Its
    /// layer row (`bind`, `taint`, `witness` or `stored`) says `capped`.
    Stops,
    /// A list or a set was cut at the bound: what lay past it is left out, so results may be
    /// missing there.
    Truncates,
    /// A precision fallback: past the bound the analysis keeps a coarser answer (a whole
    /// object or element, a context-free flow, a check that proves nothing), so the results
    /// there may be coarser, never fewer. Its row is `coarser:<stage>:<name>`. A bound that can
    /// lose a finding anywhere is a [`Effect::Truncates`]; the flow tests hold a program past
    /// each coarser bound that keeps its finding.
    Coarser,
    /// The analysis relied on an assumption about a value it cannot read from the code (a
    /// configuration value, say); the row says how many places relied on it.
    Assumes,
}

/// Defines [`Bound`] with its stage, name and effect, one line per bound.
macro_rules! define_bounds {
    ($($(#[$doc:meta])* $variant:ident = $stage:literal, $name:literal, $effect:ident;)*) => {
        /// A work bound of the flow analysis that writes a `capped` ledger row when it is
        /// reached (see [`crate::bounds`]).
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub enum Bound {
            $($(#[$doc])* $variant,)*
        }

        impl Bound {
            /// Every bound, in declaration order.
            pub const ALL: &'static [Bound] = &[$(Bound::$variant),*];

            const fn info(self) -> (&'static str, &'static str, Effect) {
                match self {
                    $(Bound::$variant => ($stage, $name, Effect::$effect),)*
                }
            }
        }
    };
}

define_bounds! {
    /// Values of one scan's program (`max_program_values`); whole modules past it are left
    /// out, in path order. Work: modules left out.
    Nodes = "binding", "max_program_values", Stops;
    /// Node visits of one binding round. Work: rounds cut.
    BindingVisits = "binding", "max_binding_visits", Stops;
    /// Binding rounds before the parameter types settle. Work: 1.
    BindingRounds = "binding", "max_binding_rounds", Stops;
    /// API paths, and entities, one value or field slot keeps; past it the value's facts are
    /// cut, the first arrivals kept. Work: values and slots whose facts were cut, in the last
    /// binding round.
    PathsPerValue = "binding", "max_paths_per_value", Truncates;
    /// Length of an API path, in bytes; a longer path is not built, so the value it would name
    /// keeps its other paths only. Work: distinct paths left unbuilt.
    PathBytes = "binding", "max_path_bytes", Truncates;
    /// Steps of one served-path evaluation; a cut evaluation keeps the paths found so far.
    /// Work: evaluations cut.
    ServedPathSteps = "served-paths", "max_path_steps", Truncates;
    /// Served roots kept for one scan. Work: roots left out.
    ServedRoots = "served-paths", "max_served_roots", Truncates;
    /// Summary computations of one call-graph component. Work: components cut.
    SummaryIterations = "summaries", "max_summary_iterations", Stops;
    /// Node visits of all summary computations together. Work: 1.
    SummaryVisits = "summaries", "max_summary_visits", Stops;
    /// Node visits of the main propagation. Work: 1.
    PropagationVisits = "propagation", "max_propagation_visits", Stops;
    /// Steps of one witness search of the main search. Work: searches cut.
    WitnessSteps = "witness", "max_witness_steps", Stops;
    /// Nodes of one chop of the main search. Work: chops cut.
    ChopNodes = "chop", "max_chop_nodes", Stops;
    /// Candidates kept by the main search. Work: candidates left out.
    Candidates = "candidates", "max_candidates", Stops;
    /// The scan's witness budget, as the main search spent it. Work: groups left without a
    /// witness, and searches cut by the budget.
    WitnessTotalSteps = "witness", "max_witness_total_steps", Stops;
    /// Stores into state kept across calls that one witness of the main search passes
    /// through. Work: root causes found only past it.
    SharedStateHops = "witness", "max_shared_state_hops", Stops;
    /// Work of the stored-values stage. Work: 1.
    StoredVisits = "stored", "max_stored_visits", Stops;
    /// Database writes the stored-values stage checks. Work: writes left out.
    StoredWrites = "stored", "max_stored_writes", Stops;
    /// Read seeds the stored-values stage follows. Work: seeds left out.
    StoredReads = "stored", "max_stored_reads", Stops;
    /// Node visits of the stored-values stage's propagation. Work: 1.
    StoredPropagationVisits = "stored", "max_propagation_visits", Stops;
    /// Steps of one witness search of the stored-values stage. Work: searches cut.
    StoredWitnessSteps = "stored", "max_witness_steps", Stops;
    /// Nodes of one chop of the stored-values stage. Work: chops cut.
    StoredChopNodes = "stored", "max_chop_nodes", Stops;
    /// Candidates kept by the stored-values stage. Work: candidates left out.
    StoredCandidates = "stored", "max_candidates", Stops;
    /// The scan's witness budget, as the stored-values stage spent it. Work: groups left
    /// without a witness, and searches cut by the budget.
    StoredWitnessTotalSteps = "stored", "max_witness_total_steps", Stops;
    /// Stores into state kept across calls that one witness of the stored-values stage passes
    /// through. Work: root causes found only past it.
    StoredSharedStateHops = "stored", "max_shared_state_hops", Stops;
    /// Calls the exported call graph lists; the analysis itself is not affected. Work: calls
    /// left out.
    CallGraphEdges = "call-graph", "max_call_graph_edges", Truncates;
    /// Node visits of one class's key pass of the main search (the root causes that may reach
    /// the searches' start nodes); a cut pass marks every start node as reachable by a root
    /// cause it does not track, so no search of the class ends early. Work: classes cut.
    ClassKeyVisits = "witness", "max_class_key_visits", Stops;
    /// The work of finding the field stores a later store of the same function replaces
    /// (`hunterkai_ir::field_stores`); a store past it stays visible to every reader of the
    /// field. Work: functions.
    FieldOverwrites = "lowering", "field-overwrites", Coarser;
    /// The work of deciding whether a request chooses only names in a path (`path_names`) and
    /// which characters a call replaces (`replacements`); past it, the sink fires. Work: paths
    /// and calls.
    CharacterReplacements = "checks", "character-replacements", Coarser;
    /// Node visits of one class's key pass of the stored-values stage's searches. Work:
    /// classes cut.
    StoredClassKeyVisits = "stored", "max_class_key_visits", Stops;
    /// A URL built after a value the analysis cannot read (`CONFIG.base + "/items?id=" + v`)
    /// had its host taken as fixed by the text after that value: the value is assumed to be a
    /// base URL, not an opaque scheme such as `javascript:` or `data:`, whose own text that
    /// would be. Work: sink values whose tainted part was placed in the path on that
    /// assumption.
    AssumedBaseUrlPrefix = "taint", "assumed-base-url-prefix", Assumes;
    /// Methods one call matched by name alone becomes a call of; the methods past it are left
    /// out. Work: calls.
    NameMatchTargets = "calls", "max_name_targets", Truncates;
    /// Modules a class's instances are traced to before a call matched by method name stops
    /// telling apart the classes it may reach; past it, every class with the method may be the
    /// target. Work: classes.
    ClassOrigins = "calls", "max_class_origins", Coarser;
    /// Groups of modules that import each other, before reach is decided by connected parts of
    /// the import graph instead of by import paths. Work: 1.
    ReachComponents = "reach", "max_components", Coarser;
    /// Classes a method lookup walks up from one class; the bases past it are left out. Work:
    /// classes.
    MethodOrder = "classes", "max_method_order", Truncates;
    /// Subclasses whose overrides a call on an instance of a class may run; the subclasses
    /// past it are left out. Work: classes with more.
    ClassDescendants = "classes", "max_descendants", Truncates;
    /// Steps of one name, member or export resolution; past it the resolution keeps what it
    /// found. Work: modules whose resolution was cut.
    ResolveSteps = "resolution", "max_resolve_steps", Truncates;
    /// Nesting of one name, member or import resolution (re-exports, star imports, imports of
    /// imports); past it the resolution keeps what it found. Work: modules.
    ResolutionDepth = "resolution", "max_resolution_depth", Truncates;
    /// Equally ranked Python modules an import may name; the modules past it are left out.
    /// Work: importing modules.
    EqualModules = "resolution", "max_equal_modules", Truncates;
    /// Path aliases tried for one import specifier; aliases past it are not tried. Work:
    /// importing modules.
    AliasTries = "resolution", "max_alias_tries", Truncates;
    /// Targets tried for one path alias; targets past it are not tried. Work: importing
    /// modules.
    AliasTargets = "resolution", "max_alias_targets", Truncates;
    /// Nesting of one static evaluation by name (class bases, annotations, decorators); past
    /// it the evaluation keeps what it found. Work: values.
    StaticResolutionDepth = "binding", "max_resolution_depth", Truncates;
    /// Values one static evaluation by name visits; past it the evaluation keeps what it
    /// found. Work: values.
    StaticSteps = "binding", "max_static_steps", Truncates;
    /// Type aliases followed for one annotation; past it the annotation gives no type. Work:
    /// functions.
    AliasHops = "binding", "max_alias_hops", Truncates;
    /// Arrow functions walked out of to find the function, or the class, whose `this` an arrow
    /// uses; past it the arrow's `this` is not known. Work: functions.
    ArrowNesting = "binding", "max_arrow_nesting", Truncates;
    /// Enclosing functions looked through for the import an annotation's name comes from; past
    /// it only module-level names are. Work: functions.
    ScopeNesting = "binding", "max_scope_nesting", Truncates;
    /// Values followed through merges to the literals one argument may be; past it the
    /// parameter keeps whole-object reads. Work: arguments.
    ArgumentLiteralVisits = "arguments", "max_literal_visits", Coarser;
    /// Entries a read of one position of each element of an iterated literal walks; past it
    /// the read keeps whole elements. Work: literals.
    ElementVisits = "arguments", "max_element_visits", Coarser;
    /// Position edges the reads of the literals one function iterates add; the reads past it
    /// keep whole elements. Work: functions.
    PositionEdgesPerFunction = "arguments", "max_position_edges_per_function", Coarser;
    /// Field-wise edges added for one parameter; past it the parameter keeps whole-object
    /// reads. Work: parameters.
    EdgesPerParam = "arguments", "max_edges_per_param", Coarser;
    /// Field-wise edges added for the keyed reads of one call's result; past it the reads keep
    /// whole-object taint. Work: calls.
    EdgesPerCall = "returns", "max_edges_per_call", Coarser;
    /// Values one insertion places at known positions of a list; more go anywhere in it. Work:
    /// insertions (by the value or call that inserts).
    PlacedValues = "insertions", "max_placed", Coarser;
    /// Highest position an insertion places a value at; past it the values go anywhere in the
    /// list. Work: insertions.
    PlacePosition = "insertions", "max_position", Coarser;
    /// Captured values one function's closures read in the call that created them; past it
    /// they read their captures context-free. Work: functions.
    CapturePorts = "closures", "max_capture_ports", Coarser;
    /// Functions one argument passes to a called parameter; past it that parameter keeps the
    /// context-free flows. Work: functions whose parameter keeps them.
    PassedFunctions = "closures", "max_passed", Coarser;
    /// Parameters followed where a called parameter is passed on; what the functions past it
    /// pass to the function run is left out, and the run counts as one through an unresolved
    /// call. Work: functions.
    ForwardedParameters = "closures", "max_forwarded_parameters", Truncates;
    /// Lexical nesting of functions followed for a closure; past it an enclosing call is not
    /// seen, and the closure reads those captures context-free. Work: functions.
    ClosureNesting = "closures", "max_nesting", Coarser;
    /// Rounds of following called parameters passed on to other functions; past it the
    /// parameters not reached keep the context-free flows. Work: 1.
    ForwardingRounds = "closures", "max_forwarding_rounds", Coarser;
    /// Values followed from a factory's result to the calls that run what it returned; past it
    /// those closures read their captures context-free. Work: factory calls.
    DerivedValues = "closures", "max_derived", Coarser;
    /// Values followed from the result of a call through a parameter to its function's return
    /// values; past it the result counts as reaching something else. Work: calls.
    RelayedValues = "closures", "max_relayed", Coarser;
    /// Calls looked at, over every factory call, for the calls that run what a factory
    /// returned; past it the factory calls left over get none. Work: 1.
    FactoryWork = "closures", "max_factory_work", Coarser;
    /// Summary flows of closures and functions run through parameters in one scan; past it the
    /// context-free flows stay. Work: 1.
    ClosureFlows = "closures", "max_flows", Coarser;
    /// Values followed from the object of a field read to the declarations that say what it is;
    /// past it the read keeps the taint of the whole object. Work: field reads.
    ModelVisits = "checked-types", "max_model_visits", Coarser;
    /// Formula parts one character check visits; past it the part proves nothing. Work:
    /// checked values.
    CheckVisits = "checks", "max_visits", Coarser;
    /// Nested formula parts one character check follows; past it the part proves nothing.
    /// Work: checked values.
    CheckDepth = "checks", "max_depth", Coarser;
    /// Strings a membership test may list; a longer list proves nothing. Work: checked values.
    CheckMembers = "checks", "max_members", Coarser;
    /// Characters of a string a check compares with; a longer string proves nothing. Work:
    /// checked values.
    CheckTextChars = "checks", "max_text_chars", Coarser;
    /// Values one quoted-word judgement of query text visits; past it the taint counts as
    /// landing outside quotes. Work: query texts.
    QuotedTextVisits = "checks", "max_text_visits", Coarser;
    /// Nesting of values one quoted-word judgement follows; past it the taint counts as
    /// landing outside quotes. Work: query texts.
    QuotedTextDepth = "checks", "max_text_depth", Coarser;
    /// Elements of a list, tuple or set taken for words; a longer one is not. Work: query
    /// texts.
    QuotedWordEntries = "checks", "max_word_entries", Coarser;
    /// Values visited to decide the shape of one value or whether it is an object literal;
    /// past it the shape is unknown. Work: values.
    ShapeVisits = "sinks", "max_shape_visits", Coarser;
    /// Values visited for what one function returns that a library hands a checked text; past it
    /// the function may return anything. Work: values.
    ReturnedVisits = "checked-types", "max_returned_visits", Coarser;
    /// Classes whose checked objects one value may be; past it no field of the value counts as
    /// checked. Work: values.
    CheckedClasses = "checked-types", "max_checked_classes", Coarser;
    /// Values visited for what one options object holds under a name; past it that is unknown.
    /// Work: values.
    OptionVisits = "option-values", "max_option_visits", Coarser;
    /// Values visited to decide whether a value is text built in place; past it that is
    /// unknown. Work: values.
    ConcatVisits = "sinks", "max_concat_visits", Coarser;
    /// Steps followed back from a value to the calls that built it; the calls past it are
    /// left out. Work: values.
    BuildSteps = "sinks", "max_build_steps", Truncates;
    /// Calls listed as building one value; past it the calls are no longer looked for. Work:
    /// values.
    BuildingCalls = "sinks", "max_building_calls", Truncates;
    /// Values visited for the computed reads a store's base comes from; the reads past it are
    /// left out. Work: store bases.
    BaseKeyVisits = "sinks", "max_base_key_visits", Truncates;
    /// Values followed back from a key to the call that listed it; past it the key is not
    /// known to be an own property name. Work: keys.
    OwnKeyVisits = "sinks", "max_own_key_visits", Coarser;
    /// Landing steps taken inside the functions a call result comes from; past it the result
    /// is taken as a whole. Work: sink values.
    CalleeLandingSteps = "sinks", "max_callee_landing_steps", Coarser;
    /// Values the witnesses of one URL start from, when data that chooses its host and data that
    /// only fills its path or query both reach it; past it they start from the URL itself, so
    /// the second kind may be named as a root cause too. Work: sink values.
    HostChoosers = "sinks", "max_host_choosers", Coarser;
    /// Names one call may store functions under in what it is given; past it, it may store one
    /// under any name, and no part of a URL is placed by the text of a function read from there.
    /// Work: calls.
    StoredFunctionNames = "sinks", "max_stored_function_names", Coarser;
    /// Values one resolution of a sink's field path visits; past it the value reached is taken
    /// as a whole, and not known to be the program of an argument vector. Work: sink values.
    TargetVisits = "sinks", "max_target_visits", Coarser;
    /// Values one resolution of a sink's field path follows in a chain; past it the value
    /// reached is taken as a whole, and a list not known to be empty. Work: sink values.
    TargetDepth = "sinks", "max_target_depth", Coarser;
    /// Values followed to find the fewest elements a list holds; past it none is assumed.
    /// Work: values.
    LengthVisits = "sinks", "max_length_visits", Coarser;
    /// Chain of values followed to find the fewest elements a list holds; past it none is
    /// assumed. Work: values.
    LengthDepth = "sinks", "max_length_depth", Coarser;
    /// Chain of values followed to find the one constant a value always is, where a sink is
    /// judged; past it the value is not known to be constant. Work: values where a chain was
    /// cut.
    ConstantDepth = "sinks", "max_constant_depth", Coarser;
    /// The same chain where a callback rule, a path under a served root, a request-forgery
    /// pointer or the route inventory needs the constant; past it the rule does not apply, or
    /// the path is not known. Work: values where a chain was cut.
    NeededConstantDepth = "constants", "max_constant_depth", Truncates;
    /// Parts of a constant the route inventory needs (its texts and the values followed to
    /// them); past it the constant is not known. Work: values.
    NeededTextParts = "constants", "max_text_parts", Truncates;
    /// Text of a constant the route inventory needs, in bytes; past it, as for its parts.
    /// Work: values.
    NeededTextBytes = "constants", "max_text_bytes", Truncates;
    /// Nesting of string-building values whose text is taken apart; a deeper one counts as one
    /// interpolated value. Work: string-building values left whole.
    TextNesting = "sinks", "max_text_nesting", Coarser;
    /// Parts one string is taken apart into, where a sink is judged, to see where taint lands in
    /// it or which constant it always is; past it a string built inside it counts as one
    /// interpolated value, and a constant as unknown. Work: strings cut.
    TextParts = "sinks", "max_text_parts", Coarser;
    /// Literal text copied out of one such string, in bytes; past it, as for its parts. Work:
    /// strings cut.
    TextBytes = "sinks", "max_text_bytes", Coarser;
    /// Chain of values followed to where taint lands in a sink value; past it the taint is
    /// taken as a whole value. Work: sink values.
    LandingDepth = "sinks", "max_landing_depth", Coarser;
    /// Steps of all the walks that look for the program of an argument vector; past it the values
    /// of a list are findings without the condition that one is the program. Work: sink values
    /// left out.
    ArgumentVectorSteps = "sinks", "max_argument_vector_steps", Coarser;
    /// Values, edges and text looked at to find where taint lands in one sink value; past it the
    /// taint is taken as a whole value, and not known to be the program of an argument vector.
    /// Work: sink values.
    LandingSteps = "sinks", "max_landing_steps", Coarser;
    /// Steps all landings of one propagation take together; past it the taint is taken as a
    /// whole at every sink that is left. Work: sink values.
    LandingTotalSteps = "sinks", "max_landing_total_steps", Coarser;
    /// Path alternatives one value evaluates to; the alternatives past it are left out. Work:
    /// values.
    PathAlternatives = "served-paths", "max_alternatives", Truncates;
    /// Nesting of values one path evaluation follows; past it the path is not known, and a
    /// write or a served root on it is left out. Work: values.
    PathDepth = "served-paths", "max_path_depth", Truncates;
    /// Nesting of string-building values whose text a path takes apart; the segments a deeper
    /// one holds are not known. Work: string-building values left whole.
    PathTextNesting = "served-paths", "max_text_nesting", Truncates;
    /// Parts one string read as a path is taken apart into; past it a string built inside it
    /// is one unknown piece of the path, which may then not be seen to lie under a served root.
    /// Work: strings cut.
    PathTextParts = "served-paths", "max_text_parts", Truncates;
    /// Literal text copied out of one string read as a path, in bytes; past it, as for its
    /// parts. Work: strings cut.
    PathTextBytes = "served-paths", "max_text_bytes", Truncates;
    /// Segments a path keeps; a deeper path is left out. Work: values.
    PathSegments = "served-paths", "max_segments", Truncates;
    /// Pointers the scan lists for state-changing routes without a CSRF control; the pointers
    /// past it are left out. Work: pointers left out.
    CsrfPointers = "request-forgery", "max_pointers", Truncates;
    /// Values one walk back to the objects a stored write holds visits; the origins past it
    /// are left out. Work: written values.
    StoredOriginVisits = "stored", "max_origin_visits", Truncates;
    /// Nesting of literals followed for the fields a stored object writes; past it the value
    /// is written as every field. Work: values.
    StoredEntryDepth = "stored", "max_entry_depth", Coarser;
    /// Values one walk to a model's declaration visits; the declarations past it are left out.
    /// Work: values.
    StoredDefinitionWalk = "stored", "max_definition_walk", Truncates;
    /// Nesting of definitions followed for a model's fields; the fields past it are left out.
    /// Work: definition calls.
    StoredDefinitionDepth = "stored", "max_definition_depth", Truncates;
    /// Steps of one walk to the name a model is read through; past it the model is not named.
    /// Work: values.
    StoredNameSteps = "stored", "max_name_steps", Truncates;
    /// Values one look at where a value comes from visits, for analyses that read the bound
    /// program (the route inventory); the origins past it are left out. Work: values.
    ViewOriginVisits = "program-view", "max_origin_visits", Truncates;
    /// Expansions of a function's summary into the steps inside it that one witness makes in
    /// a row; past it the summary stays one step. Work: functions.
    ExpansionDepth = "witness", "max_expansion_depth", Coarser;
    /// Steps that look for a way to a sink without a call in between
    /// (`max_direct_way_steps`); past it a finding of a rule held for review for the findings that
    /// pass through several functions counts as one of them, so it is held. Work: sinks.
    DirectWaySteps = "witness", "max_direct_way_steps", Coarser;
    /// Visits to API paths made to name the type rules behind one path; the rules behind paths
    /// it never came to are left out of the record's atoms. Work: paths.
    TypeRuleVisits = "evidence", "max_type_rule_visits", Truncates;
    /// Values followed back from a source value to the parameter its fields come from, to name
    /// the rules that typed it; the rules past it are left out of the record's atoms. Work:
    /// source values.
    TypingSteps = "evidence", "max_typing_steps", Truncates;
    /// Length of a string read as a module name or a path; a longer one names no module. A
    /// load whose fixed text is longer covers every module its first bytes do. Work: modules
    /// with such a string.
    NamedModuleBytes = "named-modules", "max_name_bytes", Truncates;
    /// Dotted segments of a string read as a Python module name; a longer one names no
    /// module. Work: modules with such a string.
    NamedModuleSegments = "named-modules", "max_segments", Truncates;
    /// Equally ranked Python modules a string may name; the modules past it are left out. Work:
    /// modules with such a string.
    NamedEqualModules = "named-modules", "max_equal_modules", Truncates;
    /// Path aliases tried for a specifier that a load fixes whole; aliases past it are not
    /// tried. Work: modules with such a load.
    NamedAliasTries = "named-modules", "max_alias_tries", Truncates;
    /// Targets tried for one path alias of such a specifier; targets past it are not tried.
    /// Work: modules with such a load.
    NamedAliasTargets = "named-modules", "max_alias_targets", Truncates;
    /// Tests one file's table lists, the size of one test the table spells out, and the time the
    /// tests of one file are read for; the code behind a test past it counts as reached without
    /// one, so a finding behind it stays listed. Work: files.
    TestsOfFile = "undecided-checks", "max_tests", Coarser;
    /// Tests around one place that are asked, the nearest first; past it the outer ones are
    /// not asked. Work: functions.
    TestsAround = "undecided-checks", "max_tests_around", Coarser;
    /// Values gone back to from one tested value; past it the test is about none of the rest.
    /// Work: tested values.
    TestedValue = "undecided-checks", "max_origins", Coarser;
    /// Nesting and entries read of one value a test compares with or a check returns; past it
    /// what the value holds is unknown, like that of any value the scan cannot follow. Work:
    /// values.
    TestReading = "undecided-checks", "max_test_reading", Coarser;
    /// Functions followed into one another to see whether a check looks at the value; past it
    /// the check counts as one that does not. Work: functions.
    AnswerDepth = "undecided-checks", "max_check_depth", Coarser;
    /// Steps that look for a way without a check to the sink of one finding; past it the
    /// finding stays listed. Work: findings.
    DecidingSteps = "undecided-checks", "max_walk_steps", Coarser;
    /// Nesting of called functions walked through for the checks inside them; past it the way
    /// counts as one without a check. Work: functions.
    DecidingDepth = "undecided-checks", "max_walk_depth", Coarser;
    /// Conditions kept of one way to a sink; past it the farthest are not asked. Work: ways.
    DecidingConditions = "undecided-checks", "max_conditions", Coarser;
    /// Steps for all findings of one scan together; past it the remaining findings stay listed.
    /// Work: the finding it stopped at.
    DecidingWork = "undecided-checks", "max_deciding_steps", Coarser;
}

impl Bound {
    /// The stage the bound belongs to (`binding`, `arguments`, ...).
    pub const fn stage(self) -> &'static str {
        self.info().0
    }

    /// The bound's name in its row (`max_binding_visits`).
    pub const fn name(self) -> &'static str {
        self.info().1
    }

    /// What reaching it means for the results.
    pub const fn effect(self) -> Effect {
        self.info().2
    }

    /// The stage part of its ledger row: `coarser:<stage>` for a coarser result, the stage
    /// otherwise.
    pub fn row_stage(self) -> String {
        row_stage(self.stage(), self.effect())
    }

    /// The name of its ledger layer row: `<stage>:<name>`, or `coarser:<stage>:<name>`.
    pub fn layer(self) -> String {
        format!("{}:{}", self.row_stage(), self.name())
    }
}

fn row_stage(stage: &str, effect: Effect) -> String {
    match effect {
        Effect::Coarser => format!("coarser:{stage}"),
        Effect::Stops | Effect::Truncates | Effect::Assumes => stage.to_string(),
    }
}

/// The units at which each bound was reached (global function, call, value, class, module or
/// API path ids; 0 for a bound of the whole scan, which counts 1). Per bound,
/// a sparse bitset: only the 64-unit words that hold a noted unit are kept, so the room the
/// hits take follows the units noted, never the largest id, and a parallel chunk's hits stay as
/// small as its notes. One bound's notes all use one kind of unit.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BoundHits {
    /// Per bound: word index (unit / 64) to the bits of the units noted in that word.
    units: BTreeMap<Bound, BTreeMap<u32, u64>>,
}

impl BoundHits {
    /// Note that `bound` was reached while deciding about `unit`. Noting a unit again changes
    /// nothing. A unit is a real id: `u32::MAX`, the "no id" sentinel of the analysis' tables,
    /// is never one.
    pub fn note(&mut self, bound: Bound, unit: u32) {
        debug_assert!(
            unit != u32::MAX,
            "{bound:?} noted at the u32::MAX sentinel, which is no unit"
        );
        *self
            .units
            .entry(bound)
            .or_default()
            .entry(unit >> 6)
            .or_default() |= 1u64 << (unit & 63);
    }

    /// Add the units `other` noted: the union of both.
    pub fn merge(&mut self, other: BoundHits) {
        for (bound, theirs) in other.units {
            let ours = self.units.entry(bound).or_default();
            if ours.is_empty() {
                *ours = theirs;
                continue;
            }
            for (word, bits) in theirs {
                *ours.entry(word).or_default() |= bits;
            }
        }
    }

    /// True when no bound was noted.
    pub fn is_empty(&self) -> bool {
        self.units.is_empty()
    }

    /// Keep only the hits of the bounds `keep` accepts.
    pub fn retain(&mut self, keep: impl Fn(Bound) -> bool) {
        self.units.retain(|&bound, _| keep(bound));
    }

    /// The distinct units at which `bound` was reached.
    pub fn count(&self, bound: Bound) -> u64 {
        self.units.get(&bound).map_or(0, popcount)
    }

    /// Every bound that was reached, with its distinct units, sorted by bound.
    pub fn finish(self) -> Vec<(Bound, u64)> {
        self.units
            .into_iter()
            .map(|(bound, words)| (bound, popcount(&words)))
            .filter(|&(_, n)| n > 0)
            .collect()
    }
}

fn popcount(words: &BTreeMap<u32, u64>) -> u64 {
    words.values().map(|w| u64::from(w.count_ones())).sum()
}

/// Where the stages of one analysis note the bounds they reach: one [`BoundHits`] for the whole
/// analysis, behind a lock, so that a note is one line wherever a bound is reached, also in work
/// split over threads. A note only adds a unit to a set, and the union does not depend on the
/// order of the notes, so the hits are the same at every thread count. The lock is taken only
/// when a bound is reached.
#[derive(Debug, Default)]
pub struct HitLog(Mutex<BoundHits>);

impl HitLog {
    /// Note that `bound` was reached while deciding about `unit` ([`BoundHits::note`]).
    pub fn note(&self, bound: Bound, unit: u32) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .note(bound, unit);
    }

    /// Every hit noted so far, leaving the log empty.
    pub fn take(&self) -> BoundHits {
        std::mem::take(&mut *self.0.lock().unwrap_or_else(PoisonError::into_inner))
    }
}

/// A work bound of the source that writes a `capped` row when it is reached.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Registered {
    /// The file that defines the constant or reads the field, from the workspace root.
    pub file: &'static str,
    /// The constant (`MAX_DESC`), the [`crate::WorkBounds`] field (`max_binding_visits`) or the
    /// integer [`crate::FlowOptions`] field (`k_max`).
    pub name: &'static str,
    /// Where its row comes from.
    pub row: Row,
}

/// Where the row of a registered bound comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Row {
    /// The flow analysis notes it as these bounds, each with its own row ([`Bound::layer`]).
    /// A budget that several stages share has one bound per stage.
    Flow(&'static [Bound]),
    /// The crate that holds it writes the row itself; the text says which row.
    Own(&'static str),
}

/// A constant or field that looks like a work bound but is not one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Exempt {
    /// The file that defines the constant or reads the field, from the workspace root.
    pub file: &'static str,
    /// The constant or field.
    pub name: &'static str,
    /// Why it is not a work bound.
    pub reason: &'static str,
}

/// A work bound that writes no row yet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pending {
    /// The file that defines the constant or reads the field, from the workspace root.
    pub file: &'static str,
    /// The constant or field.
    pub name: &'static str,
    /// The change that will register it, described in words (`misuse rule rows`).
    pub owner: &'static str,
}

const fn flow(file: &'static str, name: &'static str, bounds: &'static [Bound]) -> Registered {
    Registered {
        file,
        name,
        row: Row::Flow(bounds),
    }
}

const fn own(file: &'static str, name: &'static str, row: &'static str) -> Registered {
    Registered {
        file,
        name,
        row: Row::Own(row),
    }
}

const fn exempt(file: &'static str, name: &'static str, reason: &'static str) -> Exempt {
    Exempt { file, name, reason }
}

const EVALUATIONS_ROW: &str = "the code-rules capped row: more rule evaluations in one unit";
const CONFIG_ENTRIES_ROW: &str = "the config-entries capped row: too many entries in one file";
const FINDINGS_ROW: &str = "the rule's capped row: more findings in one file";
const MASKING_ROW: &str =
    "the secret-masking capped row: the rest of the file, or a name, is masked as one";
const DEVELOPMENT_ROW: &str =
    "the settings-for-development:comparisons capped row: no finding is held for that reason";
const SEEDS_ROW: &str =
    "the seed-programs:comparisons capped row: findings in the programs left out are not held";
const VALUE_USE_ROW: &str = "the rule's capped row: a value-use check hit its bound, answered no";
const SECURITY_USE_ROW: &str =
    "the rule's capped row: a security-use check hit its bound, kept the match";
const WORKFLOW_BYTES_ROW: &str = "the workflow-rules capped row: the file is too large to check";
const WORKFLOW_SIZE_ROW: &str = "the workflow-rules capped row: too many jobs or steps";
const WORKFLOW_EXPRESSIONS_ROW: &str =
    "the workflow-rules capped row: too many expressions in a script";
const WORKFLOW_EXPRESSION_ROW: &str =
    "the workflow-rules capped row: an expression past a reading bound";
const READING_ROW: &str =
    "the syntax-reading capped row: a piece of syntax past what is read of one";
const WRAPPERS_ROW: &str = "the rule's capped row: a value-use or security-use check hit its bound";
const DECISIONS_ROW: &str =
    "the undecided-checks row of the flow analysis: the file's table of tests is cut";
const PATTERN_ROW: &str = "the rule's capped row: a regex pattern too long to check";
const NESTING_ROW: &str = "a partial range of the module, and an unsupported nesting_limit entry";
const PARTIAL_ROW: &str = "a partial range of the module for the code past the bound";
const ALIASES_ROW: &str = "a config row in state ignored-capped: the first aliases are read";
const CONFIG_BYTES_ROW: &str = "a config row in state ignored-capped: no alias is read";
const BUILD_RULE_ROW: &str =
    "the test-scope:build-excluded-kept row in state capped: the rule decides no file";
const STRING_PARTS_ROW: &str = "the module's coarser:lowering:string-parts bound hit";
const CHECK_DEPTH_ROW: &str = "the module's coarser:lowering:check-depth bound hit";
const CHECK_LEAVES_ROW: &str = "the module's coarser:lowering:check-leaves bound hit";
const MEMBERSHIP_ROW: &str = "the module's coarser:lowering:membership-test bound hit";
const LITERAL_ROW: &str = "the module's lowering:literal-bytes bound hit";
const SCAN_ROW: &str = "the module's lowering:scan-nodes bound hit";
const ANNOTATION_ROW: &str = "the module's lowering:type-annotation bound hit";
const COPIES_ROW: &str = "the module's coarser:lowering:string-parts, lowering:template-parts or \
     coarser:lowering:membership-test bound hit";

const PATH_NAMES_ROW: &str =
    "the coarser:checks:character-replacements row: the path counts as chosen by the request";
const REPLACEMENTS_ROW: &str =
    "the coarser:checks:character-replacements row: the call counts as leaving every character";
const FIELD_STORES_ROW: &str =
    "the coarser:lowering:field-overwrites row: the store counts as seen by every reader";

/// The bounds that write a `capped` row when they are reached.
#[rustfmt::skip]
pub const REGISTERED: &[Registered] = &[
    // Flow: the WorkBounds fields, by the file that reads them.
    flow("crates/hunterkai-flow/src/bind.rs", "max_binding_visits", &[Bound::BindingVisits]),
    flow("crates/hunterkai-flow/src/lib.rs", "max_binding_rounds", &[Bound::BindingRounds]),
    flow("crates/hunterkai-flow/src/lib.rs", "max_propagation_visits", &[Bound::PropagationVisits]),
    flow("crates/hunterkai-flow/src/resolve.rs", "max_path_bytes", &[Bound::PathBytes]),
    flow("crates/hunterkai-flow/src/resolve.rs", "max_resolution_depth",
        &[Bound::ResolutionDepth, Bound::StaticResolutionDepth]),
    flow("crates/hunterkai-flow/src/resolve.rs", "max_paths_per_value", &[Bound::PathsPerValue]),
    flow("crates/hunterkai-flow/src/lib.rs", "max_witness_total_steps",
        &[Bound::WitnessTotalSteps, Bound::StoredWitnessTotalSteps]),
    flow("crates/hunterkai-flow/src/sinks.rs", "max_landing_total_steps",
        &[Bound::LandingTotalSteps]),
    flow("crates/hunterkai-flow/src/stored/mod.rs", "max_stored_visits", &[Bound::StoredVisits]),
    flow("crates/hunterkai-flow/src/stored/mod.rs", "max_propagation_visits",
        &[Bound::StoredPropagationVisits]),
    flow("crates/hunterkai-flow/src/summary.rs", "max_summary_iterations",
        &[Bound::SummaryIterations]),
    flow("crates/hunterkai-flow/src/summary.rs", "max_summary_visits", &[Bound::SummaryVisits]),
    flow("crates/hunterkai-flow/src/witness.rs", "max_candidates",
        &[Bound::Candidates, Bound::StoredCandidates]),
    flow("crates/hunterkai-flow/src/witness.rs", "max_expansion_depth", &[Bound::ExpansionDepth]),
    flow("crates/hunterkai-flow/src/witness.rs", "max_chop_nodes",
        &[Bound::ChopNodes, Bound::StoredChopNodes]),
    flow("crates/hunterkai-flow/src/witness.rs", "max_witness_steps",
        &[Bound::WitnessSteps, Bound::StoredWitnessSteps]),
    flow("crates/hunterkai-flow/src/witness.rs", "max_propagation_visits",
        &[Bound::ClassKeyVisits, Bound::StoredClassKeyVisits]),
    flow("crates/hunterkai-flow/src/program.rs", "max_program_values", &[Bound::Nodes]),
    flow("crates/hunterkai-flow/src/deciding/mod.rs", "max_deciding_steps",
        &[Bound::DecidingWork]),
    flow("crates/hunterkai-flow/src/direct_ways.rs", "max_direct_way_steps",
        &[Bound::DirectWaySteps]),
    // Flow: the integer FlowOptions fields, by the file that reads them: past `2 * k_max + 2`
    // methods matched by name, and past `k_max + 1` equally ranked Python modules, the rest
    // are left out.
    flow("crates/hunterkai-flow/src/calls.rs", "k_max", &[Bound::NameMatchTargets]),
    flow("crates/hunterkai-flow/src/lib.rs", "max_call_graph_edges", &[Bound::CallGraphEdges]),
    flow("crates/hunterkai-flow/src/resolve.rs", "k_max",
        &[Bound::EqualModules, Bound::NamedEqualModules]),
    // Flow: constants.
    flow("crates/hunterkai-flow/src/call_results.rs", "MAX_STORED_FUNCTION_NAMES",
        &[Bound::StoredFunctionNames]),
    flow("crates/hunterkai-flow/src/served.rs", "MAX_ROOTS", &[Bound::ServedRoots]),
    flow("crates/hunterkai-flow/src/stored/mod.rs", "MAX_WRITES", &[Bound::StoredWrites]),
    flow("crates/hunterkai-flow/src/stored/reads.rs", "MAX_SEEDS", &[Bound::StoredReads]),
    flow("crates/hunterkai-flow/src/symbolic.rs", "MAX_PATH_STEPS", &[Bound::ServedPathSteps]),
    flow("crates/hunterkai-flow/src/witness.rs", "MAX_SHARED_STATE_HOPS",
        &[Bound::SharedStateHops, Bound::StoredSharedStateHops]),
    flow("crates/hunterkai-flow/src/argument_vectors.rs", "MAX_ARGUMENT_VECTOR_STEPS",
        &[Bound::ArgumentVectorSteps]),
    flow("crates/hunterkai-flow/src/arguments.rs", "MAX_EDGES_PER_PARAM", &[Bound::EdgesPerParam]),
    flow("crates/hunterkai-flow/src/arguments.rs", "MAX_ELEMENT_VISITS", &[Bound::ElementVisits]),
    flow("crates/hunterkai-flow/src/arguments.rs", "MAX_LITERAL_VISITS",
        &[Bound::ArgumentLiteralVisits]),
    flow("crates/hunterkai-flow/src/arguments.rs", "MAX_POSITION_EDGES_PER_FUNCTION",
        &[Bound::PositionEdgesPerFunction]),
    flow("crates/hunterkai-flow/src/bind.rs", "MAX_ALIAS_HOPS", &[Bound::AliasHops]),
    flow("crates/hunterkai-flow/src/bind.rs", "MAX_ARROW_NESTING", &[Bound::ArrowNesting]),
    flow("crates/hunterkai-flow/src/bind.rs", "MAX_SCOPE_NESTING", &[Bound::ScopeNesting]),
    flow("crates/hunterkai-flow/src/calls.rs", "MAX_CLASS_ORIGINS", &[Bound::ClassOrigins]),
    flow("crates/hunterkai-flow/src/checked_objects.rs", "MAX_CHECKED_CLASSES",
        &[Bound::CheckedClasses]),
    flow("crates/hunterkai-flow/src/checked_types.rs", "MAX_MODEL_VISITS", &[Bound::ModelVisits]),
    flow("crates/hunterkai-flow/src/checked_types.rs", "MAX_RETURNED_VISITS",
        &[Bound::ReturnedVisits]),
    flow("crates/hunterkai-flow/src/checks.rs", "MAX_DEPTH", &[Bound::CheckDepth]),
    flow("crates/hunterkai-flow/src/checks.rs", "MAX_MEMBERS", &[Bound::CheckMembers]),
    flow("crates/hunterkai-flow/src/checks.rs", "MAX_TEXT_CHARS", &[Bound::CheckTextChars]),
    flow("crates/hunterkai-flow/src/checks.rs", "MAX_TEXT_DEPTH", &[Bound::QuotedTextDepth]),
    flow("crates/hunterkai-flow/src/checks.rs", "MAX_TEXT_VISITS", &[Bound::QuotedTextVisits]),
    flow("crates/hunterkai-flow/src/checks.rs", "MAX_VISITS", &[Bound::CheckVisits]),
    flow("crates/hunterkai-flow/src/checks.rs", "MAX_WORD_ENTRIES", &[Bound::QuotedWordEntries]),
    flow("crates/hunterkai-flow/src/classes.rs", "MAX_DESC", &[Bound::ClassDescendants]),
    flow("crates/hunterkai-flow/src/classes.rs", "MAX_MRO", &[Bound::MethodOrder]),
    flow("crates/hunterkai-flow/src/classes.rs", "MAX_STATIC_STEPS", &[Bound::StaticSteps]),
    flow("crates/hunterkai-flow/src/closures.rs", "MAX_CAPTURE_PORTS", &[Bound::CapturePorts]),
    flow("crates/hunterkai-flow/src/closures.rs", "MAX_DERIVED", &[Bound::DerivedValues]),
    flow("crates/hunterkai-flow/src/closures.rs", "MAX_FACTORY_WORK", &[Bound::FactoryWork]),
    flow("crates/hunterkai-flow/src/closures.rs", "MAX_FLOWS", &[Bound::ClosureFlows]),
    flow("crates/hunterkai-flow/src/closures.rs", "MAX_NESTING",
        &[Bound::ClosureNesting, Bound::ForwardingRounds]),
    flow("crates/hunterkai-flow/src/closures.rs", "MAX_PASSED",
        &[Bound::PassedFunctions, Bound::ForwardedParameters]),
    flow("crates/hunterkai-flow/src/closures.rs", "MAX_RELAYED", &[Bound::RelayedValues]),
    flow("crates/hunterkai-flow/src/insertions.rs", "MAX_PLACED", &[Bound::PlacedValues]),
    flow("crates/hunterkai-flow/src/insertions.rs", "MAX_POSITION", &[Bound::PlacePosition]),
    flow("crates/hunterkai-flow/src/named_modules.rs", "MAX_NAME_BYTES",
        &[Bound::NamedModuleBytes]),
    flow("crates/hunterkai-flow/src/named_modules.rs", "MAX_SEGMENTS",
        &[Bound::NamedModuleSegments]),
    flow("crates/hunterkai-flow/src/option_values.rs", "MAX_OPTION_VISITS",
        &[Bound::OptionVisits]),
    flow("crates/hunterkai-flow/src/paths.rs", "MAX_TYPE_RULE_VISITS", &[Bound::TypeRuleVisits]),
    flow("crates/hunterkai-flow/src/reach.rs", "MAX_COMPONENTS", &[Bound::ReachComponents]),
    flow("crates/hunterkai-flow/src/request_forgery.rs", "MAX_POINTERS", &[Bound::CsrfPointers]),
    flow("crates/hunterkai-flow/src/resolve.rs", "MAX_ALIAS_TARGETS",
        &[Bound::AliasTargets, Bound::NamedAliasTargets]),
    flow("crates/hunterkai-flow/src/resolve.rs", "MAX_ALIAS_TRIES",
        &[Bound::AliasTries, Bound::NamedAliasTries]),
    flow("crates/hunterkai-flow/src/resolve.rs", "MAX_RESOLVE_STEPS", &[Bound::ResolveSteps]),
    flow("crates/hunterkai-flow/src/returns.rs", "MAX_EDGES_PER_CALL", &[Bound::EdgesPerCall]),
    flow("crates/hunterkai-flow/src/sinks.rs", "MAX_BASE_KEY_VISITS", &[Bound::BaseKeyVisits]),
    flow("crates/hunterkai-flow/src/sinks.rs", "MAX_BUILD_STEPS", &[Bound::BuildSteps]),
    flow("crates/hunterkai-flow/src/sinks.rs", "MAX_BUILDING_CALLS", &[Bound::BuildingCalls]),
    flow("crates/hunterkai-flow/src/sinks.rs", "MAX_CALLEE_LANDING_STEPS",
        &[Bound::CalleeLandingSteps]),
    flow("crates/hunterkai-flow/src/sinks.rs", "MAX_CONSTANT_DEPTH",
        &[Bound::ConstantDepth, Bound::NeededConstantDepth]),
    flow("crates/hunterkai-flow/src/sinks.rs", "MAX_HOST_CHOOSERS", &[Bound::HostChoosers]),
    flow("crates/hunterkai-flow/src/sinks.rs", "MAX_LANDING_DEPTH", &[Bound::LandingDepth]),
    flow("crates/hunterkai-flow/src/sinks.rs", "MAX_LANDING_STEPS", &[Bound::LandingSteps]),
    flow("crates/hunterkai-flow/src/sinks.rs", "MAX_LENGTH_DEPTH", &[Bound::LengthDepth]),
    flow("crates/hunterkai-flow/src/sinks.rs", "MAX_LENGTH_VISITS", &[Bound::LengthVisits]),
    flow("crates/hunterkai-flow/src/sinks.rs", "MAX_OWN_KEY_VISITS", &[Bound::OwnKeyVisits]),
    flow("crates/hunterkai-flow/src/sinks.rs", "MAX_SHAPE_VISITS", &[Bound::ShapeVisits]),
    flow("crates/hunterkai-flow/src/sinks.rs", "MAX_TARGET_DEPTH", &[Bound::TargetDepth]),
    flow("crates/hunterkai-flow/src/sinks.rs", "MAX_TARGET_VISITS", &[Bound::TargetVisits]),
    flow("crates/hunterkai-flow/src/sinks.rs", "MAX_TEXT_BYTES",
        &[Bound::TextBytes, Bound::NeededTextBytes, Bound::PathTextBytes]),
    flow("crates/hunterkai-flow/src/sinks.rs", "MAX_TEXT_NESTING",
        &[Bound::TextNesting, Bound::PathTextNesting]),
    flow("crates/hunterkai-flow/src/sinks.rs", "MAX_TEXT_PARTS",
        &[Bound::TextParts, Bound::NeededTextParts, Bound::PathTextParts]),
    flow("crates/hunterkai-flow/src/sinks.rs", "MAX_VISITS", &[Bound::ConcatVisits]),
    flow("crates/hunterkai-flow/src/stored/fields.rs", "MAX_DEFINITION_DEPTH",
        &[Bound::StoredDefinitionDepth]),
    flow("crates/hunterkai-flow/src/stored/fields.rs", "MAX_WALK", &[Bound::StoredDefinitionWalk]),
    flow("crates/hunterkai-flow/src/stored/models.rs", "MAX_NAME_STEPS", &[Bound::StoredNameSteps]),
    flow("crates/hunterkai-flow/src/stored/writes.rs", "MAX_ENTRY_DEPTH",
        &[Bound::StoredEntryDepth]),
    flow("crates/hunterkai-flow/src/stored/writes.rs", "MAX_ORIGIN_VISITS",
        &[Bound::StoredOriginVisits]),
    flow("crates/hunterkai-flow/src/symbolic.rs", "MAX_ALTERNATIVES", &[Bound::PathAlternatives]),
    flow("crates/hunterkai-flow/src/symbolic.rs", "MAX_PATH_DEPTH", &[Bound::PathDepth]),
    flow("crates/hunterkai-flow/src/symbolic.rs", "MAX_SEGMENTS", &[Bound::PathSegments]),
    flow("crates/hunterkai-flow/src/deciding/mod.rs", "MAX_CONDITIONS",
        &[Bound::DecidingConditions]),
    flow("crates/hunterkai-flow/src/deciding/mod.rs", "MAX_WALK_DEPTH", &[Bound::DecidingDepth]),
    flow("crates/hunterkai-flow/src/deciding/mod.rs", "MAX_WALK_STEPS", &[Bound::DecidingSteps]),
    flow("crates/hunterkai-flow/src/deciding/origins.rs", "MAX_ORIGINS", &[Bound::TestedValue]),
    flow("crates/hunterkai-flow/src/deciding/origins.rs", "MAX_READING", &[Bound::TestReading]),
    flow("crates/hunterkai-flow/src/deciding/places.rs", "MAX_TESTS_AROUND",
        &[Bound::TestsAround]),
    flow("crates/hunterkai-flow/src/deciding/votes.rs", "MAX_CHECK_DEPTH", &[Bound::AnswerDepth]),
    flow("crates/hunterkai-misuse/src/decisions.rs", "MAX_TESTS", &[Bound::TestsOfFile]),
    flow("crates/hunterkai-flow/src/view.rs", "MAX_ORIGIN_VISITS", &[Bound::ViewOriginVisits]),
    flow("crates/hunterkai-flow/src/witness.rs", "MAX_TYPING_STEPS", &[Bound::TypingSteps]),
    flow("crates/hunterkai-flow/src/path_names.rs", "MAX_NAME_STEPS",
        &[Bound::CharacterReplacements]),
    own("crates/hunterkai-flow/src/path_names.rs", "MAX_NAME_DEPTH", PATH_NAMES_ROW),
    own("crates/hunterkai-flow/src/replacements.rs", "MAX_STEPS", REPLACEMENTS_ROW),
    own("crates/hunterkai-flow/src/replacements.rs", "MAX_PATTERN_BYTES", REPLACEMENTS_ROW),
    own("crates/hunterkai-flow/src/replacements.rs", "MAX_TABLE_ENTRIES", REPLACEMENTS_ROW),
    // The search for replaced field stores the lowerers share: one row for its bounds.
    flow("crates/hunterkai-ir/src/field_stores.rs", "MAX_WALK_NODES", &[Bound::FieldOverwrites]),
    own("crates/hunterkai-flow/src/overwrites.rs", "MAX_METHODS", FIELD_STORES_ROW),
    own("crates/hunterkai-flow/src/overwrites.rs", "MAX_STEPS_PER_VALUE", FIELD_STORES_ROW),
    own("crates/hunterkai-ir/src/field_stores.rs", "MAX_BRANCHES", FIELD_STORES_ROW),
    own("crates/hunterkai-ir/src/field_stores.rs", "MAX_FIELDS", FIELD_STORES_ROW),
    own("crates/hunterkai-ir/src/field_stores.rs", "MAX_OBJECTS", FIELD_STORES_ROW),
    own("crates/hunterkai-ir/src/field_stores.rs", "MAX_REACHING", FIELD_STORES_ROW),
    own("crates/hunterkai-ir/src/field_stores.rs", "MAX_READS", FIELD_STORES_ROW),
    own("crates/hunterkai-misuse/src/decisions.rs", "MAX_ANSWER_STEPS", DECISIONS_ROW),
    own("crates/hunterkai-misuse/src/decisions.rs", "MAX_OPERANDS", DECISIONS_ROW),
    own("crates/hunterkai-misuse/src/decisions.rs", "MAX_TEST_DEPTH", DECISIONS_ROW),
    own("crates/hunterkai-misuse/src/decisions.rs", "MAX_TEST_HEIGHT", DECISIONS_ROW),
    // Misuse rules: each writes a capped row for the file it checks.
    own("crates/hunterkai-misuse/src/code.rs", "MAX_EVALUATIONS_PER_UNIT", EVALUATIONS_ROW),
    own("crates/hunterkai-misuse/src/config.rs", "MAX_ENTRIES", CONFIG_ENTRIES_ROW),
    own("crates/hunterkai-misuse/src/lib.rs", "MAX_FINDINGS_PER_RULE", FINDINGS_ROW),
    own("crates/hunterkai-misuse/src/masking.rs", "MAX_SEARCH_WORK", MASKING_ROW),
    own("crates/hunterkai-misuse/src/masking.rs", "MAX_SECRET_RANGES", MASKING_ROW),
    own("crates/hunterkai-misuse/src/value_uses.rs", "MAX_EXPR_DEPTH", VALUE_USE_ROW),
    own("crates/hunterkai-misuse/src/value_uses.rs", "MAX_HASHED_INPUTS", VALUE_USE_ROW),
    own("crates/hunterkai-misuse/src/value_uses.rs", "MAX_INDEXED_NAMES", VALUE_USE_ROW),
    own("crates/hunterkai-misuse/src/value_uses.rs", "MAX_LOCAL_HOPS", VALUE_USE_ROW),
    own("crates/hunterkai-misuse/src/value_uses.rs", "MAX_OCCURRENCES", VALUE_USE_ROW),
    own("crates/hunterkai-misuse/src/value_uses.rs", "MAX_QUESTION_WORK", VALUE_USE_ROW),
    own("crates/hunterkai-misuse/src/value_uses.rs", "MAX_STATEMENT_WALK", VALUE_USE_ROW),
    own("crates/hunterkai-misuse/src/value_uses.rs", "MAX_UNIT_WORK", VALUE_USE_ROW),
    own("crates/hunterkai-misuse/src/value_uses.rs", "MAX_VALUE_CHAIN", VALUE_USE_ROW),
    own("crates/hunterkai-misuse/src/value_uses.rs", "MAX_CALL_SITE_OCCURRENCES", VALUE_USE_ROW),
    own("crates/hunterkai-misuse/src/value_uses.rs", "MAX_FUNCTION_NAMES", VALUE_USE_ROW),
    own("crates/hunterkai-misuse/src/value_uses.rs", "MAX_CONSTANT_ELEMENTS", VALUE_USE_ROW),
    own("crates/hunterkai-misuse/src/value_uses.rs", "MAX_CONSTANT_OCCURRENCES", VALUE_USE_ROW),
    own("crates/hunterkai-misuse/src/value_uses.rs", "MAX_LOCAL_BINDINGS", SECURITY_USE_ROW),
    own("crates/hunterkai-misuse/src/security_use.rs", "MAX_CALLER_LEVELS", SECURITY_USE_ROW),
    own("crates/hunterkai-misuse/src/security_use.rs", "MAX_CALL_SITES", SECURITY_USE_ROW),
    own("crates/hunterkai-misuse/src/security_use.rs", "MAX_FORWARD_STEPS", SECURITY_USE_ROW),
    own("crates/hunterkai-misuse/src/security_use.rs", "MAX_INPUT_BINDINGS", SECURITY_USE_ROW),
    own("crates/hunterkai-misuse/src/security_use.rs", "MAX_INPUT_LOCALS", SECURITY_USE_ROW),
    own("crates/hunterkai-misuse/src/security_use.rs", "MAX_INPUT_NODES", SECURITY_USE_ROW),
    own("crates/hunterkai-misuse/src/security_use.rs", "MAX_RETURN_WALK", SECURITY_USE_ROW),
    own("crates/hunterkai-misuse/src/security_use.rs", "MAX_TEXT_PARTS", SECURITY_USE_ROW),
    own("crates/hunterkai-misuse/src/security_use.rs", "MAX_TOP_LEVEL", SECURITY_USE_ROW),
    own("crates/hunterkai-misuse/src/bindings.rs", "MAX_BINDING_CLIMB", VALUE_USE_ROW),
    own("crates/hunterkai-misuse/src/bindings.rs", "MAX_BINDING_POSITIONS", VALUE_USE_ROW),
    own("crates/hunterkai-misuse/src/bindings.rs", "MAX_SCOPE_CLIMB", VALUE_USE_ROW),
    own("crates/hunterkai-misuse/src/certificate_read.rs", "MAX_CLIMB", VALUE_USE_ROW),
    own("crates/hunterkai-misuse/src/certificate_read.rs", "MAX_HANDLER_NODES", VALUE_USE_ROW),
    own("crates/hunterkai-misuse/src/development.rs", "MAX_CLIMB", VALUE_USE_ROW),
    own("crates/hunterkai-misuse/src/development.rs", "MAX_VALUE_NODES", VALUE_USE_ROW),
    own("crates/hunterkai-misuse/src/development/project.rs", "MAX_COMPARISONS", DEVELOPMENT_ROW),
    own("crates/hunterkai-misuse/src/seeds.rs", "MAX_SCRIPTS", SEEDS_ROW),
    own("crates/hunterkai-misuse/src/seeds.rs", "MAX_SCRIPT_BYTES", SEEDS_ROW),
    own("crates/hunterkai-misuse/src/exports.rs", "MAX_CLIMB", VALUE_USE_ROW),
    own("crates/hunterkai-misuse/src/exports.rs", "MAX_PLACES", VALUE_USE_ROW),
    own("crates/hunterkai-misuse/src/functions.rs", "MAX_BODY_NODES", VALUE_USE_ROW),
    own("crates/hunterkai-misuse/src/own_mark.rs", "MAX_CLIMB", SECURITY_USE_ROW),
    own("crates/hunterkai-misuse/src/request_nonce.rs", "MAX_CLIMB", VALUE_USE_ROW),
    own("crates/hunterkai-misuse/src/request_nonce.rs", "MAX_HOPS", VALUE_USE_ROW),
    own("crates/hunterkai-misuse/src/tokens/addresses.rs", "MAX_AFFIX_BYTES", VALUE_USE_ROW),
    own("crates/hunterkai-misuse/src/tokens/exchange.rs", "MAX_PARTS", VALUE_USE_ROW),
    own("crates/hunterkai-misuse/src/tokens/mod.rs", "MAX_NODES", VALUE_USE_ROW),
    own("crates/hunterkai-misuse/src/tokens/mod.rs", "MAX_OPTION_CLIMB", VALUE_USE_ROW),
    own("crates/hunterkai-misuse/src/tokens/order.rs", "MAX_CLIMB", VALUE_USE_ROW),
    own("crates/hunterkai-misuse/src/tokens/order.rs", "MAX_FIELD_PLACES", VALUE_USE_ROW),
    own("crates/hunterkai-misuse/src/tokens/order.rs", "MAX_FUNCTION_DEPTH", VALUE_USE_ROW),
    own("crates/hunterkai-misuse/src/tokens/order.rs", "MAX_HOPS", VALUE_USE_ROW),
    own("crates/hunterkai-misuse/src/tokens/order.rs", "MAX_USES", VALUE_USE_ROW),
    own("crates/hunterkai-misuse/src/tokens/origin.rs", "MAX_ARGUMENT_BYTES", VALUE_USE_ROW),
    own("crates/hunterkai-misuse/src/tokens/origin.rs", "MAX_DEPTH", VALUE_USE_ROW),
    own("crates/hunterkai-misuse/src/tokens/origin.rs", "MAX_STEPS", VALUE_USE_ROW),
    own("crates/hunterkai-misuse/src/settings/caught.rs", "MAX_CLIMB", VALUE_USE_ROW),
    own("crates/hunterkai-misuse/src/settings/conditions.rs", "MAX_CLIMB", VALUE_USE_ROW),
    own("crates/hunterkai-misuse/src/settings/conditions.rs", "MAX_CONDITIONS", VALUE_USE_ROW),
    own("crates/hunterkai-misuse/src/settings/elsewhere.rs", "MAX_ANSWERS", VALUE_USE_ROW),
    own("crates/hunterkai-misuse/src/settings/elsewhere.rs", "MAX_QUESTIONS", VALUE_USE_ROW),
    own("crates/hunterkai-misuse/src/settings/elsewhere.rs", "MAX_SETTINGS", VALUE_USE_ROW),
    own("crates/hunterkai-misuse/src/settings/elsewhere.rs", "MAX_WORDS", VALUE_USE_ROW),
    own("crates/hunterkai-misuse/src/settings/eval.rs", "MAX_EVALUATION_DEPTH", VALUE_USE_ROW),
    own("crates/hunterkai-misuse/src/settings/eval.rs", "MAX_NAMED_VALUES", VALUE_USE_ROW),
    own("crates/hunterkai-misuse/src/settings/eval/outside.rs", "MAX_HOLDER_CLIMB", VALUE_USE_ROW),
    own("crates/hunterkai-misuse/src/settings/eval/outside.rs", "MAX_ORIGIN_HOPS", VALUE_USE_ROW),
    own("crates/hunterkai-misuse/src/settings/eval/outside.rs", "MAX_ORIGIN_NODES", VALUE_USE_ROW),
    own("crates/hunterkai-misuse/src/settings/eval/passed.rs", "MAX_PASSES", VALUE_USE_ROW),
    own("crates/hunterkai-misuse/src/settings/eval/returned.rs", "MAX_END_DEPTH", VALUE_USE_ROW),
    own("crates/hunterkai-misuse/src/settings/fallbacks.rs", "MAX_CLIMB", VALUE_USE_ROW),
    own("crates/hunterkai-misuse/src/settings/fallbacks.rs", "MAX_TEST_NODES", VALUE_USE_ROW),
    own("crates/hunterkai-misuse/src/settings/fallbacks.rs", "MAX_USES", VALUE_USE_ROW),
    own("crates/hunterkai-misuse/src/settings/fallbacks/reached.rs", "MAX_CLIMB", VALUE_USE_ROW),
    own("crates/hunterkai-misuse/src/settings/fallbacks/reached.rs", "MAX_STEPS", VALUE_USE_ROW),
    own("crates/hunterkai-misuse/src/settings/fallbacks/refused.rs", "MAX_ENDS", VALUE_USE_ROW),
    own("crates/hunterkai-misuse/src/settings/fallbacks/refused.rs", "MAX_READ_DEPTH", VALUE_USE_ROW),
    own("crates/hunterkai-misuse/src/settings/fallbacks/refused.rs", "MAX_TEST_DEPTH", VALUE_USE_ROW),
    own("crates/hunterkai-misuse/src/settings/mod.rs", "MAX_CALL_CLIMB", VALUE_USE_ROW),
    own("crates/hunterkai-misuse/src/settings/only_refused.rs", "MAX_CLIMB", VALUE_USE_ROW),
    own("crates/hunterkai-misuse/src/settings/only_refused.rs", "MAX_COLLECTIONS", VALUE_USE_ROW),
    own("crates/hunterkai-misuse/src/settings/only_refused.rs", "MAX_DEPTH", VALUE_USE_ROW),
    own("crates/hunterkai-misuse/src/settings/only_refused.rs", "MAX_HELPERS", VALUE_USE_ROW),
    own("crates/hunterkai-misuse/src/settings/only_refused.rs", "MAX_USES", VALUE_USE_ROW),
    own("crates/hunterkai-misuse/src/settings/otherwise.rs", "MAX_BRANCH_NODES", VALUE_USE_ROW),
    own("crates/hunterkai-misuse/src/settings/otherwise.rs", "MAX_SHARED_OBJECTS", VALUE_USE_ROW),
    own("crates/hunterkai-misuse/src/settings/refused.rs", "MAX_CLIMB", VALUE_USE_ROW),
    own("crates/hunterkai-misuse/src/settings/refused.rs", "MAX_OPERATORS", VALUE_USE_ROW),
    own("crates/hunterkai-misuse/src/settings/refused.rs", "MAX_USES", VALUE_USE_ROW),
    own("crates/hunterkai-misuse/src/settings/values.rs", "MAX_VALUES", VALUE_USE_ROW),
    own("crates/hunterkai-misuse/src/workflow.rs", "MAX_FILE_STEPS", WORKFLOW_SIZE_ROW),
    own("crates/hunterkai-misuse/src/workflow.rs", "MAX_JOBS", WORKFLOW_SIZE_ROW),
    own("crates/hunterkai-misuse/src/workflow.rs", "MAX_STEPS", WORKFLOW_SIZE_ROW),
    own("crates/hunterkai-misuse/src/workflow.rs", "MAX_WORKFLOW_BYTES", WORKFLOW_BYTES_ROW),
    own("crates/hunterkai-misuse/src/workflow.rs", "MAX_EXPRESSIONS", WORKFLOW_EXPRESSIONS_ROW),
    own("crates/hunterkai-misuse/src/github_expressions.rs", "MAX_DEPTH", WORKFLOW_EXPRESSION_ROW),
    own("crates/hunterkai-misuse/src/github_expressions.rs", "MAX_PATHS", WORKFLOW_EXPRESSION_ROW),
    own("crates/hunterkai-misuse/src/github_expressions.rs", "MAX_TOKENS", WORKFLOW_EXPRESSION_ROW),
    own("crates/hunterkai-misuse/src/redos.rs", "MAX_PATTERN", PATTERN_ROW),
    own("crates/hunterkai-misuse/src/value_uses.rs", "MAX_WRAPPERS", WRAPPERS_ROW),
    own("crates/hunterkai-misuse/src/index.rs", "MAX_CALLS", READING_ROW),
    own("crates/hunterkai-misuse/src/index.rs", "MAX_WALK_DEPTH", READING_ROW),
    own("crates/hunterkai-misuse/src/names.rs", "MAX_NAME", READING_ROW),
    own("crates/hunterkai-misuse/src/predicates.rs", "MAX_COMPARED_PLACES", VALUE_USE_ROW),
    own("crates/hunterkai-misuse/src/predicates.rs", "MAX_CONTAINERS", VALUE_USE_ROW),
    own("crates/hunterkai-misuse/src/predicates.rs", "MAX_TEXT_TEST", READING_ROW),
    own("crates/hunterkai-misuse/src/redos.rs", "MAX_DEPTH", READING_ROW),
    own("crates/hunterkai-misuse/src/same_decision.rs", "MAX_NODES_BETWEEN", READING_ROW),
    own("crates/hunterkai-misuse/src/syntax.rs", "MAX_CHAIN", READING_ROW),
    own("crates/hunterkai-misuse/src/syntax.rs", "MAX_ENUM_ENTRIES", READING_ROW),
    own("crates/hunterkai-misuse/src/syntax.rs", "MAX_LITERAL", READING_ROW),
    own("crates/hunterkai-misuse/src/syntax.rs", "MAX_TARGET_NODES", READING_ROW),
    own("crates/hunterkai-misuse/src/syntax.rs", "MAX_UNWRAP", READING_ROW),
    own("crates/hunterkai-misuse/src/tables.rs", "MAX_MEMBERS", READING_ROW),
    // Lowering: partial ranges and configuration rows.
    own("crates/hunterkai-javascript/src/lib.rs", "MAX_NESTING", NESTING_ROW),
    own("crates/hunterkai-javascript/src/lib.rs", "MAX_VALUES", PARTIAL_ROW),
    own("crates/hunterkai-javascript/src/tsconfig.rs", "MAX_ALIASES", ALIASES_ROW),
    own("crates/hunterkai-javascript/src/tsconfig.rs", "MAX_CONFIG_BYTES", CONFIG_BYTES_ROW),
    // Build-selection readers: past a limit, the engine's rule for files a build leaves out is
    // off for the scan.
    own("crates/hunterkai-javascript/src/package_json.rs", "MAX_EXPORTS_DEPTH", BUILD_RULE_ROW),
    own("crates/hunterkai-javascript/src/tsconfig.rs", "MAX_BUILD_CONFIGS", BUILD_RULE_ROW),
    own("crates/hunterkai-javascript/src/tsconfig.rs", "MAX_BUILD_PATTERNS", BUILD_RULE_ROW),
    own("crates/hunterkai-javascript/src/tsconfig.rs", "MAX_FILES_ENTRIES", BUILD_RULE_ROW),
    own("crates/hunterkai-javascript/src/tsconfig.rs", "MAX_PATTERN_BYTES", BUILD_RULE_ROW),
    own("crates/hunterkai-python/src/lower/mod.rs", "MAX_NESTING", PARTIAL_ROW),
    // Lowering: the bound hits a module notes (`Module::bound_hits`), which the engine writes
    // as ledger rows.
    own("crates/hunterkai-javascript/src/expr.rs", "MAX_FLATTEN_LIT", STRING_PARTS_ROW),
    own("crates/hunterkai-javascript/src/expr.rs", "MAX_FLATTEN_PARTS", STRING_PARTS_ROW),
    own("crates/hunterkai-javascript/src/hoist.rs", "MAX_SCAN_NODES", SCAN_ROW),
    own("crates/hunterkai-javascript/src/lowerer.rs", "MAX_COPIED_PER_LATER_BYTE", COPIES_ROW),
    own("crates/hunterkai-javascript/src/lowerer.rs", "MAX_COPIED_PER_SOURCE_BYTE", COPIES_ROW),
    own("crates/hunterkai-javascript/src/lowerer.rs", "MAX_FOLDED_BYTES", STRING_PARTS_ROW),
    own("crates/hunterkai-javascript/src/narrowing.rs", "MAX_MEMBERS", MEMBERSHIP_ROW),
    own("crates/hunterkai-javascript/src/narrowing.rs", "MAX_PEEL", MEMBERSHIP_ROW),
    own("crates/hunterkai-javascript/src/syntax.rs", "MAX_TEXT_NODES", SCAN_ROW),
    own("crates/hunterkai-javascript/src/text.rs", "MAX_LITERAL_BYTES", LITERAL_ROW),
    own("crates/hunterkai-javascript/src/tsconfig.rs", "MAX_ENTRY_BYTES", ALIASES_ROW),
    own("crates/hunterkai-javascript/src/tsconfig.rs", "MAX_TARGETS", ALIASES_ROW),
    own("crates/hunterkai-javascript/src/types.rs", "MAX_TYPE_DEPTH", ANNOTATION_ROW),
    own("crates/hunterkai-python/src/annotation.rs", "MAX_DEPTH", ANNOTATION_ROW),
    own("crates/hunterkai-python/src/annotation.rs", "MAX_METADATA", ANNOTATION_ROW),
    own("crates/hunterkai-python/src/annotation.rs", "MAX_PARSE_BYTES", ANNOTATION_ROW),
    own("crates/hunterkai-python/src/lower/checks.rs", "MAX_DEPTH", CHECK_DEPTH_ROW),
    own("crates/hunterkai-python/src/lower/checks.rs", "MAX_LEAVES", CHECK_LEAVES_ROW),
    own("crates/hunterkai-python/src/lower/narrowing.rs", "MAX_MEMBERS", MEMBERSHIP_ROW),
    own("crates/hunterkai-python/src/lower/narrowing.rs", "MAX_PEEL", MEMBERSHIP_ROW),
    own("crates/hunterkai-python/src/lower/string_building.rs", "MAX_COPIED_PER_LATER_BYTE",
        COPIES_ROW),
    own("crates/hunterkai-python/src/lower/string_building.rs", "MAX_COPIED_PER_SOURCE_BYTE",
        COPIES_ROW),
    own("crates/hunterkai-python/src/lower/string_building.rs", "MAX_FOLDED_BYTES",
        STRING_PARTS_ROW),
];

/// Constants and fields that look like work bounds but are not, with the reason.
#[rustfmt::skip]
pub const EXEMPT: &[Exempt] = &[
    // Flow: the integer FlowOptions fields, by the file that reads them.
    exempt("crates/hunterkai-flow/src/calls.rs", "threads",
        "Splits the call resolution over threads; the analysis gives byte-identical results at \
         every thread count, so no result depends on it."),
    exempt("crates/hunterkai-flow/src/summary.rs", "k_max",
        "Decides only the tier of a call through a passed function (strict, wide or weak), which \
         the record shows; every passed function keeps its edges, so nothing is left out."),
    // Flow: constants.
    exempt("crates/hunterkai-flow/src/callgraph.rs", "MAX_CALL_EDGES",
        "The default of the FlowOptions call-graph limit; the cut is where the crate root reads \
         that option, which is registered with the call-graph row."),
    exempt("crates/hunterkai-flow/src/edge_list.rs", "MAX_MASKS",
        "Masks stored by a number in the packed edges; an edge whose mask gets none is stored \
         whole beside them and read the same, so nothing is left out."),
    exempt("crates/hunterkai-flow/src/named_modules.rs", "MAX_FIELDS",
        "Fields between a name and the callee of a module load; a spec pack whose loader path has \
         more does not load, so a call through more fields is no loader."),
    exempt("crates/hunterkai-flow/src/parallel.rs", "MAX_THREADS",
        "Clamps the thread count; the analysis gives byte-identical results at every thread \
         count, so no result depends on it."),
    exempt("crates/hunterkai-flow/src/program.rs", "MAX_PROGRAM_VALUES",
        "The ceiling of the program's values budget (value ids are 32-bit, and the analysis \
         numbers its own nodes after the values); the cut is where the program reads \
         max_program_values, clamped to it, which is registered with the binding row."),
    exempt("crates/hunterkai-flow/src/deciding/mod.rs", "MAX_KEPT_VOTES",
        "Size of a memo of what conditions say about values; past it, they are asked again, \
         which gives the same answers."),
    exempt("crates/hunterkai-flow/src/deciding/named.rs", "MAX_NAMED_CHECKS",
        "Checks of the address that the text of one request names, the nearest first; they hold \
         no finding, so no result depends on it."),
    exempt("crates/hunterkai-flow/src/deciding/patterns.rs", "MAX_KEPT_PATTERNS",
        "Compiled patterns kept at a time; past it, a pattern is compiled again, which gives \
         the same answers and costs work of the per-finding bound."),
    exempt("crates/hunterkai-flow/src/deciding/patterns.rs", "MAX_PATTERN_BYTES",
        "Longest pattern of the code that is tried on harmful values; a test by a longer one is \
         no check, so the finding stays as it is."),
    exempt("crates/hunterkai-flow/src/deciding/patterns.rs", "MAX_PATTERN_SIZE",
        "Memory of one compiled pattern of the code; a test by a larger one is no check, so the \
         finding stays as it is."),
    exempt("crates/hunterkai-flow/src/result.rs", "MAX_CHECK_SITES",
        "Length of a candidate's list of check sites for graph queries; the sites past it are \
         counted (ChopChecks::omitted) and the query output says how many it left out. Of more \
         than twice as many checks, a candidate names this many descriptions; the others are \
         counted and signed (FlowCandidate::unlisted_guards)."),
    exempt("crates/hunterkai-flow/src/result.rs", "MAX_SANITIZER_CALLS",
        "Length of a candidate's list of sanitizer calls for its explanation; the calls past it \
         are counted (ChopChecks::sanitizers_omitted), and whether there is any does not depend \
         on it."),
    exempt("crates/hunterkai-flow/src/sinks.rs", "MAX_DESCRIBED_DEPTH",
        "Nesting a sink condition's description spells out; it shortens a sentence written \
         from spec data and changes no analysis."),
    exempt("crates/hunterkai-ir/src/binary/mod.rs", "MAX_DECODED_BYTES",
        "Memory of one module the engine reads from a worker, several times what the worker's own \
         memory cap lets it build; a message past it is refused as a broken answer, and the file \
         has the row of its crashed worker."),
    exempt("crates/hunterkai-ir/src/binary/mod.rs", "MAX_FORMULA_DEPTH",
        "Nesting of a condition in a module the engine reads from a worker, several times what a \
         lowerer writes; a message past it is refused as a broken answer, and the file has the \
         row of its crashed worker."),
    exempt("crates/hunterkai-ir/src/binary/mod.rs", "MAX_NUMBER_BYTES",
        "The longest encoding of a 64-bit number, a fact of the form; every number fits it."),
    exempt("crates/hunterkai-ir/src/display.rs", "MAX_FORMULA_TEXT_DEPTH",
        "Nesting the text dump of a check's formula spells out; the dump is read by tests and \
         people, never by the analysis."),
    exempt("crates/hunterkai-flow/src/witness.rs", "MAX_ALT",
        "Alternative witnesses counted per root cause, as the record's alt_witnesses field \
         documents (counted up to it); a search stops counting there only once every root \
         cause that decides it has its witness."),
    exempt("crates/hunterkai-misuse/src/context.rs", "MAX_MEMO",
        "Size of a memo of resolved paths; past it, paths are computed again, which gives the \
         same answers."),
    exempt("crates/hunterkai-misuse/src/decisions.rs", "MAX_SHOWN_STRING",
        "Length of a string whose contents the text of a check shows; of a longer one it shows the \
         quotes and three dots. It changes displayed text and no answer."),
    exempt("crates/hunterkai-misuse/src/decisions.rs", "MAX_SITE_TEXT",
        "Length of a check's text in the condition of a finding; it shortens displayed text and \
         changes no answer."),
    exempt("crates/hunterkai-misuse/src/decisions.rs", "MAX_TEXT_NODES",
        "Syntax nodes looked at for the text of a check, whose text ends at the first one that was \
         not; it shortens displayed text and changes no answer."),
    exempt("crates/hunterkai-misuse/src/index.rs", "MAX_PARENT_STEPS",
        "Guards the walks up the definitions and value positions around a match. Each step goes \
         to an enclosing syntax node, and the index holds no node nested deeper than \
         MAX_WALK_DEPTH, which is as large, so every walk ends before it."),
    exempt("crates/hunterkai-misuse/src/labels.rs", "MAX_KIND_LETTERS",
        "Letters of a word that names one of several kinds; a longer value is none, so its finding \
         stays listed. Nothing is read less."),
    exempt("crates/hunterkai-misuse/src/joined_text.rs", "MAX_CONTEXT",
        "How near in front of a text in several literals its name, scheme or command has to stand \
         to count for it, as the design document says; the text itself is always read whole."),
    exempt("crates/hunterkai-misuse/src/masking.rs", "MAX_REST",
        "How much of a line is read to see that a quote stands inside a placeholder and ends no \
         secret; past it the text stays masked, so a quoted line only hides more."),
    exempt("crates/hunterkai-misuse/src/security_use.rs", "MAX_KEY_TEXT",
        "Length of the text read before a digest for the key it is written under; the key is the \
         last word of that text, and no word the check looks for is nearly as long."),
    exempt("crates/hunterkai-misuse/src/text.rs", "MAX_SNIPPET",
        "Length of a finding's snippet; it shortens displayed text and changes no match."),
    exempt("crates/hunterkai-misuse/src/predicates.rs", "MAX_WORDS",
        "Words read from one string by a word-list test, whose counts are at most this many; a \
         longer string fails the count either way, so no answer depends on it."),
    exempt("crates/hunterkai-misuse/src/settings/elsewhere.rs", "MAX_ANSWER_TEXT",
        "Length of a setting's text one file tells another; of a longer one it tells that it is a \
         text. A condition that compares the setting with a literal then sees them differ, as they \
         do unless the literal is that long too."),
    exempt("crates/hunterkai-misuse/src/settings/fallbacks.rs", "MAX_HOPS",
        "Variables that a value is followed through, as rules/README.md says; past them it counts \
         as used for more than a message, so its finding stays, and its names say what it opens."),
    exempt("crates/hunterkai-misuse/src/settings/reported.rs", "MAX_NODES",
        "Nodes of an `except` clause that only reports an error before the program ends; a longer \
         clause does more than that, so the finding it is asked about stays as it is."),
    exempt("crates/hunterkai-misuse/src/settings/reported.rs", "MAX_ROUNDS",
        "Names of such a clause that are made of one another; past it the clause counts as one \
         that does more than report, so the finding it is asked about stays as it is."),
    exempt("crates/hunterkai-misuse/src/patterns.rs", "MAX_LOOKS_PER_NODE",
        "Work of matching the patterns over a unit's nodes; past it, tree-sitter's cursor matches \
         the unit, which gives the same matches."),
    exempt("crates/hunterkai-misuse/src/patterns.rs", "MAX_MATCHES",
        "Matches of one unit kept at a time; past it, tree-sitter's cursor matches the unit, which \
         gives the same matches."),
    exempt("crates/hunterkai-misuse/src/patterns.rs", "MAX_STEPS",
        "Nodes that one pattern of a rule names; with a longer one, tree-sitter's cursor matches the \
         patterns of the grammar, which gives the same matches."),
    exempt("crates/hunterkai-misuse/src/tables.rs", "MAX_LEVELS",
        "Objects around an entry whose names are read; past it no name says that the table holds \
         texts or checksums, so the entry keeps its finding or stands at Plausible."),
    exempt("crates/hunterkai-misuse/src/tables.rs", "MAX_WORD",
        "Longest run of letters that surely is a word; past it a value stands at Plausible and is \
         not left out. Nothing is read less."),
    exempt("crates/hunterkai-misuse/src/same_decision.rs", "MAX_MEMBERS_NAMED",
        "Members in the name of one object; past it two statements that change it keep a finding \
         each."),
    exempt("crates/hunterkai-misuse/src/tables.rs", "MAX_VALUE",
        "Characters read of one value to tell a text from a setting. The rules that ask report no \
         value as long, and the first words of a neighbour tell what it is."),
    exempt("crates/hunterkai-misuse/src/secrets.rs", "MAX_PLACEHOLDERS",
        "Placeholders read inside one another; past it the value counts as a secret, so its \
         finding stays and quoted lines hide it."),
    exempt("crates/hunterkai-misuse/src/catalog.rs", "MAX_DOCUMENTED_EXAMPLES",
        "Checks the embedded rule files: more documented examples is a load error of the \
         catalog, never a cut during a scan."),
];

/// Work bounds that write no row yet, with the change that will register each. It is empty:
/// every bound of these crates is registered or exempt.
pub const PENDING: &[Pending] = &[];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_unit_noted_twice_counts_once() {
        let mut h = BoundHits::default();
        assert!(h.is_empty());
        h.note(Bound::ServedRoots, 7);
        h.note(Bound::ServedRoots, 7);
        h.note(Bound::ServedRoots, 64);
        assert!(!h.is_empty());
        assert_eq!(h.count(Bound::ServedRoots), 2);
        assert_eq!(h.count(Bound::Nodes), 0);
        assert_eq!(h.finish(), vec![(Bound::ServedRoots, 2)]);
    }

    #[test]
    fn a_log_shared_by_threads_counts_each_unit_once() {
        let log = HitLog::default();
        std::thread::scope(|scope| {
            for t in 0..4u32 {
                let log = &log;
                scope.spawn(move || {
                    for unit in 0..100u32 {
                        log.note(Bound::ServedRoots, unit);
                        log.note(Bound::Nodes, t);
                    }
                });
            }
        });
        let hits = log.take();
        assert_eq!(hits.count(Bound::ServedRoots), 100);
        assert_eq!(hits.count(Bound::Nodes), 4);
        // Taking empties the log.
        assert!(log.take().is_empty());
    }

    #[test]
    fn merging_is_a_union_in_any_order() {
        let notes = [
            (Bound::CallGraphEdges, 3),
            (Bound::Nodes, 0),
            (Bound::CallGraphEdges, 1000),
            (Bound::Nodes, 63),
            (Bound::CallGraphEdges, 3),
            (Bound::Nodes, u32::MAX >> 16),
        ];
        let mut whole = BoundHits::default();
        for &(b, u) in &notes {
            whole.note(b, u);
        }
        // The same notes split over chunks, merged in both orders.
        for split in 0..=notes.len() {
            let (a, b) = notes.split_at(split);
            let chunk = |part: &[(Bound, u32)]| {
                let mut h = BoundHits::default();
                for &(b, u) in part {
                    h.note(b, u);
                }
                h
            };
            let mut ab = chunk(a);
            ab.merge(chunk(b));
            let mut ba = chunk(b);
            ba.merge(chunk(a));
            assert_eq!(ab.finish(), whole.clone().finish());
            assert_eq!(ba.finish(), whole.clone().finish());
        }
        assert_eq!(
            whole.finish(),
            vec![(Bound::Nodes, 3), (Bound::CallGraphEdges, 2)]
        );
    }

    impl BoundHits {
        /// The 64-unit words the hits keep, over every bound.
        fn stored_words(&self) -> usize {
            self.units.values().map(BTreeMap::len).sum()
        }
    }

    #[test]
    fn hits_take_room_by_the_units_noted_not_by_the_largest_id() {
        let mut h = BoundHits::default();
        for unit in [3, 1 << 30, u32::MAX - 1, 1 << 30] {
            h.note(Bound::Nodes, unit);
        }
        assert_eq!(h.count(Bound::Nodes), 3);
        assert_eq!(h.stored_words(), 3);
        // Chunks that each note one far unit keep one word each, and so does their union.
        let mut merged = BoundHits::default();
        for k in 0..64u32 {
            let mut chunk = BoundHits::default();
            chunk.note(Bound::ServedRoots, k * (1 << 20) + 7);
            assert_eq!(chunk.stored_words(), 1);
            merged.merge(chunk);
        }
        assert_eq!(merged.count(Bound::ServedRoots), 64);
        assert_eq!(merged.stored_words(), 64);
    }

    #[test]
    #[cfg(debug_assertions)]
    #[should_panic(expected = "sentinel")]
    fn the_none_sentinel_is_never_a_unit() {
        BoundHits::default().note(Bound::Nodes, u32::MAX);
    }

    #[test]
    fn rows_are_named_by_stage_and_effect() {
        assert_eq!(Bound::BindingVisits.layer(), "binding:max_binding_visits");
        assert_eq!(Bound::ServedRoots.layer(), "served-paths:max_served_roots");
        assert_eq!(Bound::StoredChopNodes.layer(), "stored:max_chop_nodes");
        assert_eq!(row_stage("arguments", Effect::Coarser), "coarser:arguments");
        assert_eq!(row_stage("classes", Effect::Truncates), "classes");
        assert_eq!(row_stage("taint", Effect::Assumes), "taint");
        assert_eq!(row_stage("binding", Effect::Stops), "binding");
    }

    #[test]
    fn every_bound_has_its_own_row() {
        let mut layers: Vec<String> = Bound::ALL.iter().map(|b| b.layer()).collect();
        layers.sort();
        let n = layers.len();
        layers.dedup();
        assert_eq!(layers.len(), n, "two bounds share a ledger row");
        for b in Bound::ALL {
            assert!(!b.stage().is_empty() && !b.stage().contains(':'), "{b:?}");
            assert!(!b.name().is_empty() && !b.name().contains(':'), "{b:?}");
        }
    }
}
