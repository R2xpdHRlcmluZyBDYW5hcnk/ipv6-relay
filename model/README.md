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
| Neighbor, route deletion, reconciliation and sweep | `handle_event`, mirror and sweep paths | Route intent requires learning and routing enabled. Repair recomputes intent from current state. Sweeping a missing peer removes its owned route. |

The control state represents one group of listeners, one pending poll result,
one independently tracked neighbor, one owned route and a pending repair flag.
A replacement can retire the group or invalidate a queued event on one WAN.
Generation equality is reduced to current versus stale, assuming no identifier
wraparound. A failed bind during reload may advance the allocator in Rust but
leaves active listener identities unchanged. A down group has no packet input.
A terminal process discards its private state and can only stutter.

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

## Running and interpreting the check

Run `sh tools/check_model.sh` from the repository root with Java 21, curl
and sha256sum. For offline use set `TLA2TOOLS` to a local copy of
[tla2tools.jar v1.8.0](https://github.com/tlaplus/tlaplus/releases/tag/v1.8.0).
The script checks the digest in either case and runs TLC in a temporary
directory. On failure, read the first reported state trace in the log.
For a transition error, the final `violation` identifies the event or rule.

The model is maintained by hand. Update it alongside changes to Rust event
handling, and check the corresponding scenarios in
[the Linux regression suite](../tools/test_relay_linux.py). TLC checks the
finite abstraction. Verus separately checks the functions in
[policy.rs](../src/policy.rs). There is no machine-checked refinement from
the binary to the model. Socket and netlink I/O, byte parsing, configuration
decoding, address selection, kernel effects and failures, and exact clock
values are outside this model. A route denotes requested behavior assuming a
successful operation. Unrelated kernel routes are outside the state space.
