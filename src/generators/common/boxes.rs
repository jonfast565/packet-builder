//! By-value components that would make a type contain itself. Backends
//! store those out of line (a boxed value); [`Boxes::order`] gives the types
//! in an order where every by-value component comes first.

use std::collections::{HashMap, HashSet};

use crate::ir::{Module, ValueType};

/// The members (packet name, member name) and union arms (union name, arm
/// name) stored out of line instead of by value, because the type would
/// otherwise contain itself (Ada: a one-element `<T>_Array`; C++: a `pb::Box`).
#[derive(Default)]
pub struct Boxes {
    boxed: HashSet<(String, String)>,
}

/// The type a by-value packet or union component refers to.
fn by_value(ty: &ValueType) -> Option<&str> {
    match ty {
        ValueType::Packet(n) | ValueType::Union(n) => Some(n),
        _ => None,
    }
}

/// Every by-value edge: (owner, member or arm, target type).
fn edges(module: &Module) -> Vec<(String, String, String)> {
    let mut out = Vec::new();
    for p in &module.packets {
        for m in p.members.iter().filter(|m| m.array.is_none()) {
            if let Some(t) = by_value(&m.ty) {
                out.push((p.name.clone(), m.name.clone(), t.to_string()));
            }
        }
    }
    for u in &module.unions {
        for a in u.arms.iter().filter(|a| !a.is_bytes()) {
            if let Some(t) = a.ty.as_ref().and_then(by_value) {
                out.push((u.name.clone(), a.name.clone(), t.to_string()));
            }
        }
    }
    out
}

fn reaches(graph: &HashMap<&str, Vec<&str>>, from: &str, to: &str) -> bool {
    let mut seen = HashSet::new();
    let mut stack = vec![from];
    while let Some(n) = stack.pop() {
        if n == to {
            return true;
        }
        if seen.insert(n) {
            stack.extend(graph.get(n).into_iter().flatten().copied());
        }
    }
    false
}

impl Boxes {
    /// Box every by-value edge that lies on a cycle.
    pub fn new(module: &Module) -> Self {
        let all = edges(module);
        let mut graph: HashMap<&str, Vec<&str>> = HashMap::new();
        for (from, _, to) in &all {
            graph.entry(from.as_str()).or_default().push(to.as_str());
        }
        let boxed = all
            .iter()
            .filter(|(from, _, to)| reaches(&graph, to, from))
            .map(|(f, m, _)| (f.clone(), m.clone()))
            .collect();
        Boxes { boxed }
    }

    pub fn member(&self, packet: &str, member: &str) -> bool {
        self.boxed.contains(&(packet.to_string(), member.to_string()))
    }

    /// The records in an order where every by-value component's type comes
    /// first (boxed components do not count).
    pub fn order(&self, module: &Module) -> Vec<String> {
        let mut graph: HashMap<String, Vec<String>> = HashMap::new();
        for (from, m, to) in edges(module) {
            if !self.boxed.contains(&(from.clone(), m)) {
                graph.entry(from).or_default().push(to);
            }
        }
        fn visit(n: &str, graph: &HashMap<String, Vec<String>>, done: &mut HashSet<String>, order: &mut Vec<String>) {
            if !done.insert(n.to_string()) {
                return;
            }
            for t in graph.get(n).into_iter().flatten() {
                visit(t, graph, done, order);
            }
            order.push(n.to_string());
        }
        let mut done = HashSet::new();
        let mut order = Vec::new();
        for n in module.unions.iter().map(|u| &u.name).chain(module.packets.iter().map(|p| &p.name)) {
            visit(n, &graph, &mut done, &mut order);
        }
        order
    }
}
