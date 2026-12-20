# IPv6 relay daemon model

## Control flow and bounds

[Daemon.tla](Daemon.tla) composes the event loop with [Protocol.tla](Protocol.tla).
TLC starts at `Init` and explores the reachable graph until its queue is empty.
There is no trace length cutoff. [Daemon.cfg](Daemon.cfg) enables type, state and
transition invariants, deadlock checking by default, and the temporal property
`Progress`. A rejected transition records a diagnostic in `violation` so that
TLC reports a counterexample rather than omitting the edge.

| Model | Code to review when updating the model | Obligation |
| --- | --- | --- |
| Start, reload, stop and exit | [main.rs](../src/main.rs), [Daemon::reload and run](../src/daemon.rs) | Startup succeeds or exits. Staging and failed reload preserve the active snapshot. Stopping leads to an absorbing halt. |
| Link, poll and consume | `link_event`, `poll_ready`, receive loop | A removed listener invalidates its queued poll result. A stale event has no protocol effect even after rebinding. |
| Neighbor, route deletion, reconciliation and sweep | `handle_event`, mirror and sweep paths | Route intent requires learning and routing enabled. Online repair recomputes intent from current state. Sweeping a missing peer removes its owned route. |

The control state represents one group of listeners, one pending poll result,
one independently tracked neighbor, one owned route and a pending repair flag.
A replacement can retire the group or invalidate a queued event on one WAN.
Generation equality is reduced to current versus stale, assuming no identifier
wraparound. A failed bind during reload may advance the allocator in Rust but
leaves active listener identities unchanged. A down group has no packet input.
A terminal process discards its private state and can only stutter.

After route deletion, repeated resolution of an already learned neighbor
can leave the route missing until repair. The invariant requires a pending
repair whenever an active, learned and routing-enabled peer lacks a route.
Link recovery and WAN replacement reassert routes immediately. While down,
repair leaves route intent alone. Disabling routing removes its intent.
A routing policy change clears mirrors. Only active interfaces reseed
them from neighbors. Replacing the first WAN also restarts its solicitation
budget.

Time is modeled by event order. Weak fairness of startup, reload completion
and exit means a continuously enabled operation eventually completes. Strong
fairness of packet consumption and reconciliation means that repeated reloads
cannot starve either action if it is enabled infinitely often. Under those
assumptions, queued work and pending repairs eventually clear or the process
exits. The model makes no deadline, packet delivery or general timer fairness
guarantee. Safety checks do not require the environment to send any packet.

## DHCPv6, router advertisements and neighbor discovery

The model tracks one prefix on two WANs and one representative router
solicitation timer with three successful attempts. There is one withdrawal
watch per prefix. The default miss threshold is three. Larger miss counts
collapse to that threshold because only the threshold comparison and renewal
affect future decisions here.

- `Observe` and `Advertise` abstract [Wan::observe](../src/router.rs) and
  [router_advertisement](../src/daemon.rs). A positive lifetime resets
  misses and cancels any watch. An explicit zero withdraws the local lease.
  Omission requires both expiry and the miss threshold. Replacing one WAN
  preserves the other lease and cancels only the retired WAN's watch.
- The model distinguishes forwarded advertisements from synthetic withdrawals.
  A synthetic watch requires notifications and no live WAN. Timer events
  represent a matching neighbor, no remaining recipients, or a failed query.
  The latter retries without sending. Failed solicitation sends consume no
  attempt. No timer can send a withdrawal while another WAN is live.
- Packet classes summarize [DHCPv6 decoding](../src/dhcp.rs), ingress validation
  and target selection. `wrongLan` means no eligible downstream interface.
  Client traffic goes upstream. Ordinary and nested replies use different
  ports. Duplicate address detection (DAD) can prompt probes but must never
  request proxy creation. The model tracks requested effects, not individual
  packet copies, interface addresses or probe packet bytes.

To check sensitivity in a scratch copy, remove the other-WAN test when
scheduling a watch, or keep the watch on renewal. Each change alone must
violate `TransitionOK`. A stale dispatch can be tested by removing the
current-generation test in `Consume` without changing the outcome check.

## Rust transition check

[Refinement.tla](Refinement.tla) overrides a side-effect-free observer in
`Daemon` during a second TLC run. Each evaluation of `Next` exports a source,
a labeled input, any expected protocol effect and a successor, including
self-loops. The export uses the same bounds and invariants as the first run.
The Rust [comparator](rust/check.rs) independently enumerates enabled inputs,
checks reachability from the initial state and requires a complete, duplicate-free
set of outgoing transitions at every state. It keeps expected results separate
from the [driver](rust/driver.rs).

For each reachable pair of abstract state `s` and input `e`, the driver builds
a concrete representative, checks that it projects back to `s` for active
daemon states, runs the event and compares the projected successor and effect
with TLC. This is a bounded, one-step correspondence check. It uses a fresh
representative per edge. A proof for every concrete state mapping to `s`
would also have to cover variations in hidden state and their histories.

The [Cargo example](rust/main.rs) compiles the same daemon and protocol source
as the Linux binary. Mock poll, signal, socket, configuration and kernel
interfaces supply inputs and record effects. Startup uses construction and
reload. Staging marks entry to synchronous reload. Rollback injects a bind
failure during SIGHUP. Listener generation comparisons distinguish current
and retired descriptors. A WAN change selects the pending descriptor on
that WAN. Stop uses SIGTERM. Exit and halt are harness boundaries for
discarding private state. A separate replay through `Daemon::run` carries
a packet in the same poll batch as reload or stop, without reconstructing
the daemon in between. It checks whether the packet was read.

The driver observes one /64 on two upstreams and a single downstream.
It projects miss counts above three to three and tracks the first WAN's
solicitation budget, both leases and the withdrawal owner. The send log
records interface, port or ICMPv6 protocol, and message type. It also checks
the synthetic withdrawal's zero-lifetime prefix, and records proxy requests
for the ND target. The driver makes the chosen timer due in isolation.

To test the comparison in a scratch copy, pass `false` as the second argument
to `allow_withdrawal` in `router_advertisement` in `src/daemon.rs` only.
A zero lifetime on one WAN will wrongly schedule a watch while the other
WAN still has a live lease.

## Running and interpreting the checks

Run `sh tools/check_model.sh` from the repository root on Linux or WSL
with stable Rust, Java 21, curl and sha256sum. The script checks the pinned
digest of [tla2tools.jar v1.8.0](https://github.com/tlaplus/tlaplus/releases/tag/v1.8.0)
and uses a temporary directory. For offline use, cache Cargo dependencies
and set `TLA2TOOLS` to a local copy of the jar. TLC reports a state trace
and `violation` for a failed obligation. The comparator reports the first
divergent edge for each input family or a failed fixture assertion.

Maintain the model, input alphabet and projection together. The comparison
trusts these adapters. It checks representative packet bytes, clock classes
and selected failures. It does not establish correctness for arbitrary packet
contents, simultaneous timers, configurations, OS scheduling, kernel state
or system call failures. Fairness and temporal progress apply to TLA+ only.
Run [Linux regression tests](../tools/test_relay_linux.py) for real network
I/O and [Verus](../tools/verify.sh) for the contracts in
[policy.rs](../src/policy.rs).
