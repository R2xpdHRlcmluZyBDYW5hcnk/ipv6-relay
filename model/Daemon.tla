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

\* The refinement run overrides this observer to emit labeled edges.
\* The ordinary model check never depends on a Rust-supplied value.
RecordEdge(before, event, after) == TRUE

\* A failed obligation produces a reachable error state. Do not use a
\* property as a guard: that would simply discard incorrect transitions.
Step(after, ok, label) ==
    /\ d' = after
    /\ violation' = IF ok THEN "ok" ELSE ToString(label)
    /\ RecordEdge(d, label, after)

Start ==
    /\ d.phase = "boot"
    /\ \/ Step([Initial EXCEPT !.phase = "halt"], TRUE, <<"startup failure">>)
       \/ \E active \in BOOLEAN:
            Step([Initial EXCEPT !.phase = "run", !.up = active,
                                 !.protocol = Open(InitialProtocol, active)],
                 TRUE, <<"startup", active>>)

Running == d.phase = "run"

\* Failed config reads and bind failures both end without swapping the
\* active table. No other event is dispatched inside synchronous reload.
BeginReload ==
    /\ Running
    /\ LET staged == [d EXCEPT !.phase = "stage"]
       IN Step(staged, [staged EXCEPT !.phase = "run"] = d, <<"stage">>)

AbortReload ==
    LET restored == [d EXCEPT !.phase = "run"]
    IN Step(restored, [restored EXCEPT !.phase = "stage"] = d, <<"rollback">>)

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
          Step(Replace(active), Replaced(Replace(active)), <<"replace", active>>)
    \/ \E routes, notify \in BOOLEAN:
          LET retained == RetainLearned(d, routes)
              n == [d EXCEPT !.phase = "run", !.routes = routes,
                             !.learned = retained,
                             !.route = routes /\ (IF d.up THEN retained ELSE d.route),
                             !.protocol = Configure(d.protocol, notify)]
          IN Step(n, /\ n.ready = d.ready /\ n.up = d.up
                     /\ LearningOK(d, n)
                     /\ (n.up => n.route = (n.learned /\ routes))
                     /\ (~n.up => n.route = (d.route /\ routes))
                     /\ Configured(d.protocol, n.protocol, notify), <<"reuse", routes, notify>>)

FinishReload == d.phase = "stage" /\ (AbortReload \/ CommitReload)

Reasserted(n) == n.up /\ n.route = (n.learned /\ n.routes)

Link ==
    /\ Running
    /\ \/ \E active \in BOOLEAN:
            Step(Replace(active), Replaced(Replace(active)), <<"retire", active>>)
       \/ /\ d.up
          /\ \E wan \in 1..2:
               LET n == [d EXCEPT !.protocol = ChangeWAN(d.protocol, wan),
                                    !.ready = Invalidate(d.ready),
                                    !.route = d.learned /\ d.routes]
               IN Step(n, /\ WANChanged(d.protocol, n.protocol, wan)
                          /\ n.ready # "current" /\ Reasserted(n), <<"wan", wan>>)
       \/ /\ d.up
          /\ LET n == [d EXCEPT !.up = FALSE, !.ready = Invalidate(d.ready),
                                !.protocol = Down(d.protocol)]
             IN Step(n, n.ready # "current" /\ Offline(n.protocol), <<"link down">>)
       \/ /\ ~d.up
          /\ LET n == [d EXCEPT !.up = TRUE, !.protocol = Open(d.protocol, TRUE),
                                 !.route = d.learned /\ d.routes]
             IN Step(n, Reasserted(n), <<"link up">>)

Poll ==
    /\ Running /\ d.up /\ d.ready = "none"
    /\ Step([d EXCEPT !.ready = "current"], TRUE, <<"poll">>)

Consume ==
    /\ Running /\ d.ready # "none"
    /\ \E msg \in Packets:
         LET out == IF d.up /\ d.ready = "current"
                    THEN Dispatch(d.protocol, msg) ELSE Quiet(d.protocol)
             n == [d EXCEPT !.ready = "none", !.protocol = out.state]
         IN Step(n, IF d.ready = "old" \/ ~d.up THEN out = Quiet(d.protocol)
                    ELSE PacketOK(d.protocol, msg, out), <<"packet", msg, Effect(out)>>)

\* One representative neighbor and one daemon-owned route. The route models
\* the last requested effect assuming successful kernel operations. A
\* duplicate resolution does not reinstall a deleted route before repair.
Neighbor ==
    /\ Running /\ d.up
    /\ \E found \in BOOLEAN:
         LET n == [d EXCEPT !.learned = found,
                            !.route = found /\ (IF d.learned THEN d.route ELSE d.routes)]
         IN Step(n, /\ n.learned = found
                    /\ (~found => ~n.route)
                    /\ (found /\ ~d.learned => n.route = d.routes)
                    /\ (found /\ d.learned => n.route = d.route), <<"neighbor", found>>)

RouteDeleted ==
    /\ Running /\ d.up /\ d.route
    /\ Step([d EXCEPT !.route = FALSE, !.repair = TRUE], TRUE, <<"route deletion">>)

Reconcile ==
    /\ Running /\ d.repair
    /\ LET n == [d EXCEPT !.repair = FALSE,
                          !.route = IF d.up THEN d.routes /\ d.learned ELSE d.route]
       IN Step(n, /\ (d.up => n.route = (d.learned /\ d.routes))
                  /\ (~d.up => n.route = d.route), <<"reconcile">>)

Sweep ==
    /\ Running
    /\ \E orphan \in BOOLEAN:
         LET clear == orphan /\ ClearOrphan(d.route)
             n == [d EXCEPT !.learned = d.learned /\ ~clear,
                            !.route = d.route /\ ~clear,
                            !.protocol = Expunge(d.protocol)]
         IN Step(n, /\ (orphan /\ d.route => ~n.route /\ ~n.learned)
                    /\ (~orphan => n.learned = d.learned /\ n.route = d.route)
                    /\ Swept(d.protocol, n.protocol), <<"sweep", orphan>>)

Timer ==
    /\ Running
    /\ \E event \in Timers:
          LET out == Fire(d.protocol, event, d.up)
          IN Step([d EXCEPT !.protocol = out.state],
                  TimerOK(d.protocol, event, d.up, out), <<"timer", event, Effect(out)>>)

\* SIGTERM/SIGINT or fatal poll/netlink failure ends the process. Private
\* state is discarded. This makes no promise about persistent kernel state.
Stop == Running /\ Step([d EXCEPT !.phase = "stopping"], TRUE, <<"stop">>)
Exit == d.phase = "stopping" /\ Step([Initial EXCEPT !.phase = "halt"], TRUE, <<"exit">>)
Halted == d.phase = "halt" /\ UNCHANGED vars /\ RecordEdge(d, <<"halt">>, d)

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
    /\ (d.up /\ d.learned /\ d.routes /\ ~d.route => d.repair)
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
    /\ (d.up /\ d.learned /\ d.routes /\ ~d.route ~>
        d.route \/ ~d.up \/ ~d.learned \/ ~d.routes \/ d.phase = "halt")
    /\ (d.phase = "stopping" ~> d.phase = "halt")
    /\ [](d.phase = "halt" => [](d.phase = "halt"))
=============================================================================
