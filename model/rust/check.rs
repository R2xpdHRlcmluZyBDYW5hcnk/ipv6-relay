//! Exhaustive finite forward-simulation check. The oracle is exported by
//! TLC, never by the Rust adapter. No successor is passed to the driver.
use crate::{daemon, fixtures};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::io::{BufRead, BufReader};

#[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct State {
    pub phase: String,
    pub up: bool,
    pub ready: String,
    pub learned: bool,
    pub routes: bool,
    pub route: bool,
    pub repair: bool,
    pub protocol: fixtures::Protocol,
}

// Enumerate the input alphabet separately. Detect an omitted action even
// when an erased edge would otherwise be a self-loop in TLC.
fn inputs(s: &State) -> Vec<Value> {
    let mut events = Vec::new();
    match s.phase.as_str() {
        "boot" => events.push(json!(["startup failure"])),
        "stage" => events.push(json!(["rollback"])),
        "stopping" => return vec![json!(["exit"])],
        "halt" => return vec![json!(["halt"])],
        "run" => {
            events.extend([json!(["stage"]), json!(["stop"])]);
            if s.repair {
                events.push(json!(["reconcile"]));
            }
            if s.up {
                events.extend([json!(["link down"]), json!(["wan", 1]), json!(["wan", 2])]);
                if s.route {
                    events.push(json!(["route deletion"]));
                }
                if s.ready == "none" {
                    events.push(json!(["poll"]));
                }
            } else {
                events.push(json!(["link up"]));
            }
            events.extend(fixtures::inputs(s.ready != "none"));
        }
        p => panic!("unknown phase {p}"),
    }
    for b in [false, true] {
        match s.phase.as_str() {
            "boot" => events.push(json!(["startup", b])),
            "stage" => events.extend([
                json!(["replace", b]),
                json!(["reuse", b, false]),
                json!(["reuse", b, true]),
            ]),
            _ => {
                events.extend([json!(["retire", b]), json!(["sweep", b])]);
                if s.up {
                    events.push(json!(["neighbor", b]));
                }
            }
        }
    }
    events
}

pub fn check(path: &str) {
    let initial = daemon::initial();
    let mut graph = HashMap::from([(initial, 0u64)]);
    let mut alphabets = HashMap::new();
    let mut count = 0;
    let mut batches = 0;
    let mut mismatches = HashMap::new();
    let reader = BufReader::new(std::fs::File::open(path).unwrap());
    for line in reader.lines() {
        // PrintT quotes the JSON string produced by the Json module.
        let data: String = serde_json::from_str(&line.unwrap()).unwrap();
        let (before, mut label, after): (State, Vec<Value>, State) =
            serde_json::from_str(&data).unwrap();
        let expected = if matches!(label[0].as_str(), Some("packet" | "timer")) {
            label.pop().unwrap()
        } else {
            fixtures::silent()
        };
        let event = Value::Array(label);
        let key = (
            before.phase.clone(),
            before.up,
            before.ready.clone(),
            before.route,
            before.repair,
        );
        let alphabet = alphabets.entry(key).or_insert_with(|| {
            let mut bits = HashMap::new();
            for (i, event) in inputs(&before).into_iter().enumerate() {
                assert!(i < 64 && bits.insert(event, 1u64 << i).is_none());
            }
            bits
        });
        let bit = alphabet
            .get(&event)
            .unwrap_or_else(|| panic!("unexpected input {event}: {before:?}"));
        // Single-worker breadth-first export guarantees predecessor order.
        let seen = graph.get_mut(&before).expect("unreachable edge source");
        assert_eq!(*seen & bit, 0, "duplicate input {event}: {before:?}");
        *seen |= bit;
        let (actual, effect) = daemon::execute(&before, &event);
        if actual != after || effect != expected {
            let n = mismatches
                .entry(event[0].as_str().unwrap().to_owned())
                .or_insert(0);
            if *n == 0 {
                eprintln!(
                    "edge {}: {before:?} input {event}\nRust: {actual:?}, {effect}\nTLC: {after:?}, {expected}",
                    count + 1
                );
            }
            *n += 1;
        }
        if before.ready == "current" && (before.phase == "stage" || event[0] == "stop") {
            let read = daemon::mixed_batch_reads(&before, &event);
            assert_eq!(
                read,
                after.phase == "run" && after.ready == "current",
                "mixed batch disagrees with TLC: {before:?} {event}"
            );
            batches += 1;
        }
        graph.entry(after).or_default();
        count += 1;
    }
    for (s, seen) in &graph {
        let key = (s.phase.clone(), s.up, s.ready.clone(), s.route, s.repair);
        let events = alphabets.get(&key).expect("missing outgoing transitions");
        assert_eq!(
            seen.count_ones() as usize,
            events.len(),
            "incomplete state {s:?}"
        );
    }
    assert!(count > 0 && batches > 0);
    assert!(
        mismatches.is_empty(),
        "divergent transitions: {mismatches:?}"
    );
    println!(
        "All {count} labeled transitions agree across {} reachable states. Checked {batches} mixed poll batches.",
        graph.len()
    );
}
