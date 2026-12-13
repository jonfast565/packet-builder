//! Moving packet and union values: `pb_move_<T>(pb_a, pb_b)` hands every
//! allocation of `pb_a` to `pb_b` with `move_alloc` and assigns the rest,
//! so nothing is deep-copied. Arrays of packets that grow while they are
//! decoded (`until`, to the end) move their elements this way: gfortran 15
//! copies a type that holds itself through allocatable components
//! shallowly, and freeing the copy then frees memory the original uses.

use super::naming::{arm_component, component, move_name, type_name};
use super::packet::at_members;
use crate::generators::common::Out;
use crate::ir::{Arm, Count, Member, Module, Packet, Union, ValueType};

/// How one component is moved; it follows the declarations in
/// `naming::member_decl` and `packet::arm_decl`.
enum Move {
    /// A plain value (numbers, booleans, hardware addresses).
    Assign,
    /// An allocatable component.
    Alloc,
    /// A packet or union held by value: its own move routine.
    Value(String),
}

/// The packet or union whose move routine an array of `ty` grows with, or
/// None when its elements are copied.
pub fn moved_element(ty: &ValueType) -> Option<&str> {
    match ty {
        ValueType::Packet(n) | ValueType::Union(n) => Some(n),
        _ => None,
    }
}

fn member_move(m: &Member, at: bool) -> Move {
    if m.array.is_some() {
        return Move::Alloc;
    }
    match &m.ty {
        ValueType::Str => Move::Alloc,
        ValueType::Packet(_) if at => Move::Alloc,
        ValueType::Packet(n) | ValueType::Union(n) => Move::Value(n.clone()),
        _ => Move::Assign,
    }
}

fn arm_move(arm: &Arm) -> Option<Move> {
    let ty = arm.ty.as_ref()?;
    Some(match ty {
        _ if arm.is_bytes() => Move::Alloc,
        ValueType::Packet(_) | ValueType::Str => Move::Alloc,
        ValueType::Union(n) => Move::Value(n.clone()),
        _ => Move::Assign,
    })
}

fn packet_moves(p: &Packet) -> Vec<(String, Move)> {
    let at = at_members(p);
    let mut moves: Vec<(String, Move)> =
        p.members.iter().enumerate().map(|(i, m)| (component(&m.name), member_move(m, at.contains(&i)))).collect();
    if moves.is_empty() {
        moves.push(("pb_empty".into(), Move::Assign));
    }
    moves
}

fn union_moves(u: &Union) -> Vec<(String, Move)> {
    let mut moves = vec![("pb_arm".into(), Move::Assign)];
    moves.extend(u.arms.iter().filter_map(|a| arm_move(a).map(|m| (arm_component(a), m))));
    moves
}

/// How each component of packet or union `name` is moved.
fn moves_of(module: &Module, name: &str) -> Vec<(String, Move)> {
    match module.packets.iter().find(|p| p.name == name) {
        Some(p) => packet_moves(p),
        None => module.unions.iter().find(|u| u.name == name).map(union_moves).unwrap_or_default(),
    }
}

/// The packets and unions that need a move routine: the elements of arrays
/// that grow while they are decoded, and what those hold by value.
fn needed(module: &Module) -> Vec<String> {
    let mut todo: Vec<String> = Vec::new();
    for p in &module.packets {
        for m in &p.members {
            if matches!(m.array, Some(Count::Until(_) | Count::Remaining))
                && let Some(n) = moved_element(&m.ty)
            {
                todo.push(n.to_string());
            }
        }
    }
    let mut done: Vec<String> = Vec::new();
    while let Some(name) = todo.pop() {
        if done.contains(&name) {
            continue;
        }
        for (_, m) in moves_of(module, &name) {
            if let Move::Value(n) = m {
                todo.push(n);
            }
        }
        done.push(name);
    }
    done.sort();
    done
}

/// A move routine for every packet and union that needs one.
pub fn move_routines(out: &mut Out, module: &Module) {
    for name in needed(module) {
        let (t, f) = (type_name(&name), move_name(&name));
        out.line("");
        out.line("!> Move PB_A into PB_B: its allocations change hands, nothing is copied.");
        out.open(format!("subroutine {}(pb_a, pb_b)", f));
        out.line(format!("type({}), intent(inout) :: pb_a", t));
        out.line(format!("type({}), intent(out) :: pb_b", t));
        for (c, m) in moves_of(module, &name) {
            out.line(match m {
                Move::Assign => format!("pb_b%{0} = pb_a%{0}", c),
                Move::Alloc => format!("call move_alloc(pb_a%{0}, pb_b%{0})", c),
                Move::Value(n) => format!("call {}(pb_a%{1}, pb_b%{1})", move_name(&n), c),
            });
        }
        out.close(format!("end subroutine {}", f));
    }
}
