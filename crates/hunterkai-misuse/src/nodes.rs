//! Reading a unit's nodes from their list.
//!
//! Several parts of a check read the whole tree: the rules' patterns, the index of names and
//! values, the calls, the texts. Each looks for nodes of a few kinds, which a [`KindSet`] finds by
//! their numbers. A unit without a list (`hunterkai_parse::NodeList` says which) is walked node by
//! node, and the bounds of those walks hold as they did.

use std::sync::OnceLock;

use hunterkai_core::Lang;
pub(crate) use hunterkai_parse::{NodeList, Place};

use hunterkai_parse::Node;

#[cfg(test)]
mod tests;

/// The places of the nodes whose kind `set` holds, in the order a walk meets them.
pub(crate) fn of_kinds(nodes: &NodeList, set: &'static KindSet) -> impl Iterator<Item = Place> {
    let kinds = set.of(nodes.lang());
    (0..nodes.len()).filter(move |&at| kinds.holds(nodes.kind(at)))
}

/// The nodes around the node at `at` from the inside out, each with the field it stands in.
pub(crate) fn around(
    nodes: &NodeList,
    at: Place,
) -> impl Iterator<Item = (Node<'_>, Option<&str>)> + Clone {
    std::iter::successors(nodes.parent(at), |&up| nodes.parent(up))
        .filter_map(|up| Some((nodes.node(up)?, nodes.field_name(up))))
}

/// Node kinds that a reader of the list looks for, by number for each grammar.
pub(crate) struct KindSet {
    /// Is a kind of this name one of them?
    wanted: fn(&str) -> bool,
    python: OnceLock<Vec<bool>>,
    javascript: OnceLock<Vec<bool>>,
    typescript: OnceLock<Vec<bool>>,
    tsx: OnceLock<Vec<bool>>,
}

impl KindSet {
    pub(crate) const fn new(wanted: fn(&str) -> bool) -> KindSet {
        KindSet {
            wanted,
            python: OnceLock::new(),
            javascript: OnceLock::new(),
            typescript: OnceLock::new(),
            tsx: OnceLock::new(),
        }
    }

    /// The set for one grammar, worked out the first time.
    pub(crate) fn of(&self, lang: Lang) -> Kinds<'_> {
        let set = match lang {
            Lang::Python => &self.python,
            Lang::JavaScript => &self.javascript,
            Lang::TypeScript => &self.typescript,
            Lang::Tsx => &self.tsx,
        };
        Kinds(set.get_or_init(|| {
            let language = hunterkai_parse::language(lang);
            let kinds = u16::try_from(language.node_kind_count()).unwrap_or(u16::MAX);
            (0..kinds)
                .map(|id| language.node_kind_for_id(id).is_some_and(self.wanted))
                .collect()
        }))
    }
}

/// The kinds of a [`KindSet`] in one grammar.
#[derive(Clone, Copy)]
pub(crate) struct Kinds<'s>(&'s [bool]);

impl Kinds<'_> {
    pub(crate) fn holds(self, kind: u16) -> bool {
        self.0.get(usize::from(kind)).copied().unwrap_or(false)
    }
}
