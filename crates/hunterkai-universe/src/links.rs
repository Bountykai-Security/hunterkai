//! Where a symbolic link leads, decided without touching anything outside the scan root.
//!
//! The walk never follows a link; it only labels it: `symlink` when the link resolves inside
//! the root (its target is analysed under its own path) and `out-of-tree-symlink` otherwise.
//! Asking the operating system to resolve the link (`canonicalize`) would visit the target,
//! and a target can be anywhere, including a network path (a UNC path on Windows makes the
//! system connect to that host). So the resolution is done here, one component at a time,
//! and only paths that are still inside the root are ever examined: a target that leaves the
//! root lexically is labelled out of tree at once. Links inside the target are resolved the
//! same way, up to [`MAX_LINK_HOPS`] of them.

use std::collections::VecDeque;
use std::ffi::OsString;
use std::fs;
use std::path::{Component, Path, PathBuf, Prefix};

/// More links than this in one resolution is treated like a loop (the usual system limit).
pub const MAX_LINK_HOPS: u32 = 40;

/// File-system probes (`lstat` or `readlink`) spent on one link before it is treated like a
/// loop. The whole walk's probes are bounded by
/// [`Limits::max_link_probes`](crate::Limits::max_link_probes).
pub const MAX_LINK_STEPS: u32 = 256;

/// Where a symbolic link leads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LinkClass {
    /// It resolves inside the root (or would, when it dangles).
    Inside,
    /// It resolves outside the root, loops, or cannot be read.
    Outside,
    /// The walk's probe budget is spent; the link was not resolved.
    Unknown,
}

/// One step of a path still to resolve.
enum Part {
    Name(OsString),
    Parent,
}

/// Where the symbolic link at `link` (inside `root`) leads, spending at most one unit of
/// `budget` per file-system probe.
///
/// `root` must be canonical (absolute, no links, no `.` or `..`). A dangling link whose target
/// would be inside the root counts as inside. Loops, unreadable links and targets that leave
/// the root (even if they come back) count as outside.
pub(crate) fn classify(root: &Path, link: &Path, budget: &mut u64) -> LinkClass {
    let mut probes = Probes { budget, steps: 0 };
    match resolve(root, link, &mut probes) {
        Ok(true) => LinkClass::Inside,
        Ok(false) => LinkClass::Outside,
        Err(Spent) => LinkClass::Unknown,
    }
}

/// The walk-wide budget ran out.
struct Spent;

/// Probe accounting for one resolution.
struct Probes<'a> {
    budget: &'a mut u64,
    steps: u32,
}

impl Probes<'_> {
    /// Pay for one probe: `Err` when the walk's budget is spent, `Ok(false)` when this link has
    /// used up its own steps (treated like a loop).
    fn pay(&mut self) -> Result<bool, Spent> {
        if *self.budget == 0 {
            return Err(Spent);
        }
        *self.budget -= 1;
        self.steps += 1;
        Ok(self.steps <= MAX_LINK_STEPS)
    }
}

fn resolve(root: &Path, link: &Path, probes: &mut Probes<'_>) -> Result<bool, Spent> {
    let Ok(relative) = link.strip_prefix(root) else {
        return Ok(false);
    };
    let mut base: Vec<OsString> = Vec::new();
    for c in relative.components() {
        match c {
            Component::Normal(n) => base.push(n.to_os_string()),
            _ => return Ok(false),
        }
    }
    // The link's own name: its target is relative to the directory that holds it.
    if base.pop().is_none() {
        return Ok(false);
    }
    probes.pay()?;
    let Ok(target) = fs::read_link(link) else {
        return Ok(false);
    };
    let Some(mut queue) = target_parts(root, base, &target) else {
        return Ok(false);
    };
    let mut resolved: Vec<OsString> = Vec::new();
    let mut hops: u32 = 0;
    while let Some(part) = queue.pop_front() {
        let name = match part {
            Part::Parent => {
                if resolved.pop().is_none() {
                    return Ok(false);
                }
                continue;
            }
            Part::Name(name) => name,
        };
        if !probes.pay()? {
            return Ok(false);
        }
        let mut probe: PathBuf = root.to_path_buf();
        probe.extend(&resolved);
        probe.push(&name);
        match fs::symlink_metadata(&probe) {
            Ok(meta) if meta.file_type().is_symlink() => {
                hops += 1;
                if hops > MAX_LINK_HOPS || !probes.pay()? {
                    return Ok(false);
                }
                let Ok(next_target) = fs::read_link(&probe) else {
                    return Ok(false);
                };
                let base = std::mem::take(&mut resolved);
                let Some(mut next) = target_parts(root, base, &next_target) else {
                    return Ok(false);
                };
                next.append(&mut queue);
                queue = next;
            }
            Ok(_) => resolved.push(name),
            // Nothing exists there: the rest of the path stays below an in-tree prefix.
            Err(_) => return Ok(true),
        }
    }
    Ok(true)
}

/// The parts of `target` to resolve, relative to the root, where `base` is the root-relative
/// directory holding the link. `None` when an absolute target does not start with the root.
fn target_parts(root: &Path, base: Vec<OsString>, target: &Path) -> Option<VecDeque<Part>> {
    let parts: Vec<Component<'_>> = target.components().collect();
    let absolute = target.has_root() || matches!(parts.first(), Some(Component::Prefix(_)));
    let mut queue: VecDeque<Part> = VecDeque::new();
    let rest: &[Component<'_>] = if absolute {
        let root_parts: Vec<Component<'_>> = root.components().collect();
        if parts.len() < root_parts.len()
            || !root_parts
                .iter()
                .zip(&parts)
                .all(|(a, b)| same_component(a, b))
        {
            return None;
        }
        &parts[root_parts.len()..]
    } else {
        queue.extend(base.into_iter().map(Part::Name));
        &parts
    };
    for c in rest {
        match c {
            Component::Normal(n) => queue.push_back(Part::Name(n.to_os_string())),
            Component::ParentDir => queue.push_back(Part::Parent),
            Component::CurDir => {}
            Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    Some(queue)
}

/// Component equality where `C:` and `\\?\C:` (or `\\server\share` and `\\?\UNC\server\share`)
/// name the same place. Elsewhere components compare exactly, so a difference in case only
/// makes a target look outside (the safe direction).
fn same_component(a: &Component<'_>, b: &Component<'_>) -> bool {
    match (a, b) {
        (Component::Prefix(x), Component::Prefix(y)) => same_prefix(x.kind(), y.kind()),
        _ => a == b,
    }
}

fn same_prefix(a: Prefix<'_>, b: Prefix<'_>) -> bool {
    fn disk(p: &Prefix<'_>) -> Option<u8> {
        match p {
            Prefix::Disk(d) | Prefix::VerbatimDisk(d) => Some(d.to_ascii_uppercase()),
            _ => None,
        }
    }
    fn unc<'a>(p: &Prefix<'a>) -> Option<(&'a std::ffi::OsStr, &'a std::ffi::OsStr)> {
        match p {
            Prefix::UNC(server, share) | Prefix::VerbatimUNC(server, share) => {
                Some((server, share))
            }
            _ => None,
        }
    }
    if let (Some(x), Some(y)) = (disk(&a), disk(&b)) {
        return x == y;
    }
    if let (Some((s1, h1)), Some((s2, h2))) = (unc(&a), unc(&b)) {
        return s1.eq_ignore_ascii_case(s2) && h1.eq_ignore_ascii_case(h2);
    }
    a == b
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Make a symbolic link, or return false when this platform or account cannot.
    fn link(target: &Path, at: &Path, dir: bool) -> bool {
        #[cfg(unix)]
        {
            let _ = dir;
            std::os::unix::fs::symlink(target, at).is_ok()
        }
        #[cfg(windows)]
        {
            if dir {
                std::os::windows::fs::symlink_dir(target, at).is_ok()
            } else {
                std::os::windows::fs::symlink_file(target, at).is_ok()
            }
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = (target, at, dir);
            false
        }
    }

    /// Classify with a fresh budget; the budget must never run out in these small trees.
    fn stays_inside(root: &Path, link: &Path) -> bool {
        let mut budget = crate::DEFAULT_MAX_LINK_PROBES;
        let class = classify(root, link, &mut budget);
        assert_ne!(class, LinkClass::Unknown);
        assert!(crate::DEFAULT_MAX_LINK_PROBES - budget <= u64::from(MAX_LINK_STEPS) + 1);
        class == LinkClass::Inside
    }

    #[test]
    fn a_spent_budget_leaves_the_link_unknown() {
        let outer = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(outer.path()).unwrap();
        fs::create_dir_all(root.join("a/b")).unwrap();
        fs::write(root.join("a/b/c.py"), b"").unwrap();
        let l = root.join("l.py");
        if skip_unless(link(Path::new("a/b/c.py"), &l, false)) {
            return;
        }
        // read_link, then one probe per component: four in all.
        let mut budget = 4;
        assert_eq!(classify(&root, &l, &mut budget), LinkClass::Inside);
        assert_eq!(budget, 0);
        let mut budget = 3;
        assert_eq!(classify(&root, &l, &mut budget), LinkClass::Unknown);
        let mut budget = 0;
        assert_eq!(classify(&root, &l, &mut budget), LinkClass::Unknown);
    }

    #[test]
    fn long_chains_stop_like_loops() {
        let outer = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(outer.path()).unwrap();
        fs::write(root.join("end.py"), b"").unwrap();
        // l0 -> l1 -> ... -> l50 -> end.py: more hops than any system follows.
        let mut prev = PathBuf::from("end.py");
        let mut made = true;
        for i in (0..=50).rev() {
            let name = format!("l{i}");
            made &= link(&prev, &root.join(&name), false);
            prev = PathBuf::from(name);
        }
        if skip_unless(made) {
            return;
        }
        assert!(!stays_inside(&root, &root.join("l0")));
        assert!(stays_inside(&root, &root.join("l45")));
    }

    fn skip_unless(made: bool) -> bool {
        if !made {
            if cfg!(unix) {
                panic!("symbolic links must be testable on Unix");
            }
            eprintln!("skipping: this Windows account cannot create symbolic links");
        }
        !made
    }

    #[test]
    fn classifies_targets() {
        let outer = tempfile::tempdir().unwrap();
        let root = outer.path().join("repo");
        fs::create_dir_all(root.join("src/deep")).unwrap();
        fs::write(root.join("src/app.py"), b"x = 1\n").unwrap();
        fs::write(outer.path().join("secret.txt"), b"secret\n").unwrap();
        let root = fs::canonicalize(&root).unwrap();

        let rel_in = root.join("rel_in.py");
        if skip_unless(link(Path::new("src/app.py"), &rel_in, false)) {
            return;
        }
        assert!(stays_inside(&root, &rel_in));

        let rel_out = root.join("rel_out.txt");
        assert!(link(Path::new("../secret.txt"), &rel_out, false));
        assert!(!stays_inside(&root, &rel_out));

        let abs_in = root.join("abs_in.py");
        assert!(link(&root.join("src/app.py"), &abs_in, false));
        assert!(stays_inside(&root, &abs_in));

        let abs_out = root.join("abs_out.txt");
        assert!(link(&outer.path().join("secret.txt"), &abs_out, false));
        assert!(!stays_inside(&root, &abs_out));

        // Up and back down inside the tree is fine; above the root is not.
        let up_down = root.join("src/deep/up.py");
        assert!(link(Path::new("../../src/app.py"), &up_down, false));
        assert!(stays_inside(&root, &up_down));

        // Dangling but inside, and dangling outside.
        let dangling_in = root.join("gone.py");
        assert!(link(Path::new("src/missing.py"), &dangling_in, false));
        assert!(stays_inside(&root, &dangling_in));
        let dangling_out = root.join("gone_out.py");
        assert!(link(Path::new("../../nowhere/x.py"), &dangling_out, false));
        assert!(!stays_inside(&root, &dangling_out));

        // A directory link to the outside, and a file reached through it.
        let dir_out = root.join("outside_dir");
        assert!(link(outer.path(), &dir_out, true));
        assert!(!stays_inside(&root, &dir_out));
        let through = root.join("through.txt");
        assert!(link(Path::new("outside_dir/secret.txt"), &through, false));
        assert!(!stays_inside(&root, &through));

        // A directory link inside, and a file reached through it.
        let dir_in = root.join("src_link");
        assert!(link(&root.join("src"), &dir_in, true));
        assert!(stays_inside(&root, &dir_in));
        let via = root.join("via.py");
        assert!(link(Path::new("src_link/app.py"), &via, false));
        assert!(stays_inside(&root, &via));
    }

    #[test]
    fn loops_are_outside() {
        let outer = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(outer.path()).unwrap();
        let a = root.join("a");
        let b = root.join("b");
        if skip_unless(link(Path::new("b"), &a, false)) {
            return;
        }
        assert!(link(Path::new("a"), &b, false));
        assert!(!stays_inside(&root, &a));
        let me = root.join("me");
        assert!(link(Path::new("me/x"), &me, false));
        assert!(!stays_inside(&root, &me));
    }

    #[test]
    fn not_a_link_or_outside_the_root() {
        let outer = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(outer.path()).unwrap();
        fs::write(root.join("plain.py"), b"").unwrap();
        assert!(!stays_inside(&root, &root.join("plain.py")));
        assert!(!stays_inside(&root, Path::new("elsewhere")));
        assert!(!stays_inside(&root, &root));
        let mut budget = 10;
        assert_eq!(
            classify(&root, Path::new("elsewhere"), &mut budget),
            LinkClass::Outside
        );
        assert_eq!(budget, 10, "a path outside the root costs no probe");
    }

    #[test]
    fn prefixes() {
        let p = |s: &'static str| Path::new(s);
        let first = |path: &'static Path| path.components().next().unwrap();
        if cfg!(windows) {
            assert!(same_component(&first(p(r"C:\x")), &first(p(r"\\?\c:\x"))));
            assert!(!same_component(&first(p(r"C:\x")), &first(p(r"D:\x"))));
            assert!(same_component(
                &first(p(r"\\Server\Share\x")),
                &first(p(r"\\?\UNC\server\share\x"))
            ));
        }
        assert!(same_component(&first(p("a")), &first(p("a"))));
        assert!(!same_component(&first(p("a")), &first(p("b"))));
    }
}
