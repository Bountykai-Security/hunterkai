//! Which functions may end without giving one of the values they return: those whose end can be
//! reached and those with a bare `return` ([`hunterkai_ir::Function::may_return_nothing`]). A
//! reader of the returned values would otherwise take them for all a call may give.

mod common;

use common::lower;

/// The names of the functions of a module that may give nothing, in their order.
fn may_return_nothing(src: &str) -> Vec<String> {
    let m = lower(src.as_bytes(), "ends.py");
    let functions = m.functions.into_iter().filter(|f| f.may_return_nothing);
    functions.map(|f| f.name.into()).collect()
}

#[test]
fn a_reachable_end_and_a_bare_return_give_nothing() {
    let src = "\
def only_if(k):
    if k:
        return '/a/'

def chosen(k):
    if k == 1:
        return '/a/'
    elif k == 2:
        return '/b/'

def bare(k):
    if not k:
        return
    return '/a/'

def matched(k):
    match k:
        case 1:
            return '/a/'
        case 2:
            return '/b/'

def guarded(k):
    match k:
        case 1:
            return '/a/'
        case _ if k:
            return '/b/'

def pairs(k):
    match k:
        case 1:
            return '/a/'
        case a, b:
            return a

def found(items):
    for x in items:
        if x:
            return '/a/'

def caught(k):
    try:
        return k()
    except ValueError:
        print(k)

async def awaited(k):
    if k:
        return '/a/'

class Paths:
    def item(self, k):
        if k:
            return '/a/'

def effect(k):
    print(k)

def outer(k):
    def inner():
        if k:
            return '/a/'
    return inner() or '/b/'
";
    let expected = [
        "only_if", "chosen", "bare", "matched", "guarded", "pairs", "found", "caught", "awaited",
        "item", "effect", "inner",
    ];
    assert_eq!(may_return_nothing(src), expected);
}

#[test]
fn a_function_that_always_returns_a_written_value_does_not() {
    let src = "\
def either(k):
    if k:
        return '/a/'
    else:
        return '/b/'

def defaulted(k):
    match k:
        case 1:
            return '/a/'
        case _:
            return '/b/'

def captured(k):
    match k:
        case 1:
            return '/a/'
        case other:
            return other

def raised(k):
    if k:
        return '/a/'
    raise ValueError(k)

def tried(k):
    try:
        return k()
    except ValueError:
        return '/b/'

def held(path):
    with open(path) as f:
        return f.read()

def written(k):
    if k:
        return '/a/'
    return None

def given(k):
    if k:
        yield '/a/'

short = lambda k: k and '/a/'
";
    assert_eq!(may_return_nothing(src), Vec::<String>::new());
}
