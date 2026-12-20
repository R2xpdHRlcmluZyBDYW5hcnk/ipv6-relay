------------------------------- MODULE Daemon -------------------------------
EXTENDS Protocol, TLC

\* One single-threaded event loop. A cohort represents listeners replaced
\* together. One poll result may outlive a configuration or link change.
\* "old" means unequal generation, not a wrapping one-bit sequence number.
VARIABLES d, violation
vars == <<d, violation>>

Initial == [phase |-> "boot", up |-> FALSE, ready |-> "none",
            learned |-> FALSE, routes |-> TRUE, route |-> FALSE,
            repair |-> FALSE, protocol |-> InitialProtocol]

Init == d = Initial /\ violation = "ok"

\* A failed obligation produces a reachable error state. Do not use a
\* property as a guard: that would simply discard incorrect transitions.
Step(after, ok, label) ==
    /\ d' = after
    /\ violation' = IF ok THEN "ok" ELSE ToString(label)

Start ==
    /\ d.phase = "boot"
    /\ \/ Step([Initial EXCEPT !.phase = "halt"], TRUE, "startup failure")
       \/ \E active \in BOOLEAN:
            Step([Initial EXCEPT !.phase = "run", !.up = active,
                                 !.protocol = Open(InitialProtocol, active)],
                 TRUE, "startup")

Running == d.phase = "run"

\* Failed config reads and bind failures both end without swapping the
\* active table. No other event is dispatched inside synchronous reload.
BeginReload ==
    /\ Running
    /\ LET staged == [d EXCEPT !.phase = "stage"]
       IN Step(staged, [staged EXCEPT !.phase = "run"] = d, "stage")

AbortReload ==
    LET restored == [d EXCEPT !.phase = "run"]
    IN Step(restored, [restored EXCEPT !.phase = "stage"] = d, "rollback")

Invalidate(q) == IF q = "none" THEN "none" ELSE "old"

Replace(active) ==
    [d EXCEPT !.phase = "run", !.up = active, !.ready = Invalidate(d.ready),
              !.learned = FALSE, !.route = FALSE,
              !.protocol = Open(Retire(d.protocol), active)]

Replaced(n) ==
    /\ n.ready # "current"
    /\ ~n.learned /\ ~n.route
    /\ Retired(n.protocol)

CommitReload ==
    \/ \E active \in BOOLEAN:
          Step(Replace(active), Replaced(Replace(active)), "replace")
    \/ \E routes, notify \in BOOLEAN:
          LET n == [d EXCEPT !.phase = "run", !.routes = routes,
                             !.route = routes /\ d.learned /\ d.up,
                             !.protocol = Configure(d.protocol, notify)]
          IN Step(n, /\ n.ready = d.ready /\ n.up = d.up
                     /\ n.learned = d.learned
                     /\ n.route = (n.learned /\ routes /\ n.up)
                     /\ Configured(d.protocol, n.protocol, notify), "reuse")

FinishReload == d.phase = "stage" /\ (AbortReload \/ CommitReload)

Link ==
    /\ Running
    /\ \/ \E active \in BOOLEAN:
            Step(Replace(active), Replaced(Replace(active)), "retire")
       \/ /\ d.up
          /\ \E wan \in 1..2:
               LET n == ChangeWAN(d.protocol, wan)
               IN Step([d EXCEPT !.protocol = n, !.ready = Invalidate(d.ready)],
                       WANChanged(d.protocol, n, wan), "single WAN replacement")
       \/ /\ d.up
          /\ LET n == [d EXCEPT !.up = FALSE, !.ready = Invalidate(d.ready),
                                !.protocol = Down(d.protocol)]
             IN Step(n, n.ready # "current" /\ Offline(n.protocol), "link down")
       \/ /\ ~d.up
          /\ Step([d EXCEPT !.up = TRUE, !.protocol = Open(d.protocol, TRUE)],
                  TRUE, "link up")

Poll ==
    /\ Running /\ d.up /\ d.ready = "none"
    /\ Step([d EXCEPT !.ready = "current"], TRUE, "poll")

Consume ==
    /\ Running /\ d.ready # "none"
    /\ \E msg \in Packets:
         LET out == IF d.up /\ d.ready = "current"
                    THEN Dispatch(d.protocol, msg) ELSE Quiet(d.protocol)
             n == [d EXCEPT !.ready = "none", !.protocol = out.state]
         IN Step(n, IF d.ready = "old" \/ ~d.up THEN out = Quiet(d.protocol)
                    ELSE PacketOK(d.protocol, msg, out), <<"packet", msg, out>>)

\* One representative neighbor and one daemon-owned route. The route models
\* the requested effect on a successful kernel operation, not kernel memory.
Neighbor ==
    /\ Running /\ d.up
    /\ \E found \in BOOLEAN:
         LET n == [d EXCEPT !.learned = found, !.route = found /\ d.routes]
         IN Step(n, n.learned = found /\ n.route = (found /\ d.routes), "neighbor")

RouteDeleted ==
    /\ Running /\ d.up /\ d.route
    /\ Step([d EXCEPT !.route = FALSE, !.repair = TRUE], TRUE, "route deletion")

Reconcile ==
    /\ Running /\ d.repair
    /\ LET n == [d EXCEPT !.repair = FALSE, !.route = d.up /\ d.routes /\ d.learned]
       IN Step(n, n.route = (d.up /\ d.learned /\ d.routes), "reconciliation")

Sweep ==
    /\ Running
    /\ \E orphan \in BOOLEAN:
         LET clear == orphan /\ ClearOrphan(d.route)
             n == [d EXCEPT !.learned = d.learned /\ ~clear,
                            !.route = d.route /\ ~clear,
                            !.protocol = Expunge(d.protocol)]
         IN Step(n, /\ (orphan /\ d.route => ~n.route /\ ~n.learned)
                    /\ (~orphan => n.learned = d.learned /\ n.route = d.route)
                    /\ Swept(d.protocol, n.protocol), "sweep")

Timer ==
    /\ Running
    /\ \E event \in Timers:
          LET out == Fire(d.protocol, event, d.up)
          IN Step([d EXCEPT !.protocol = out.state],
                  TimerOK(d.protocol, event, d.up, out), <<"timer", event, out>>)

\* SIGTERM/SIGINT or fatal poll/netlink failure ends the process. Private
\* state is discarded. This makes no promise about persistent kernel state.
Stop == Running /\ Step([d EXCEPT !.phase = "stopping"], TRUE, "stop requested")
Exit == d.phase = "stopping" /\ Step([Initial EXCEPT !.phase = "halt"], TRUE, "exit")
Halted == d.phase = "halt" /\ UNCHANGED vars

Next == Start \/ BeginReload \/ FinishReload \/ Link \/ Poll \/ Consume
        \/ Neighbor \/ RouteDeleted \/ Reconcile \/ Sweep \/ Timer \/ Stop \/ Exit \/ Halted

TypeOK ==
    /\ d.phase \in {"boot", "run", "stage", "stopping", "halt"}
    /\ d.ready \in {"none", "current", "old"}
    /\ {d.up, d.learned, d.routes, d.route, d.repair} \subseteq BOOLEAN
    /\ ProtocolType(d.protocol)

Safety ==
    /\ (d.ready = "current" => d.up)
    /\ (d.route => d.learned /\ d.routes)
    /\ (~d.up => Offline(d.protocol))
    /\ ProtocolSafe(d.protocol)

TransitionOK == violation = "ok"

\* If the loop keeps running, synchronous work finishes and pending
\* dispatch/repair cannot be starved by an infinite series of reloads.
Spec == Init /\ [][Next]_vars
        /\ WF_vars(Start) /\ WF_vars(FinishReload) /\ WF_vars(Exit)
        /\ SF_vars(Consume) /\ SF_vars(Reconcile)

Progress ==
    /\ (d.phase = "boot" ~> d.phase # "boot")
    /\ (d.phase = "stage" ~> d.phase # "stage")
    /\ (d.ready # "none" ~> d.ready = "none")
    /\ (d.repair ~> ~d.repair)
    /\ (d.phase = "stopping" ~> d.phase = "halt")
    /\ [](d.phase = "halt" => [](d.phase = "halt"))
=============================================================================
