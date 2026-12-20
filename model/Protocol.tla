------------------------------ MODULE Protocol ------------------------------
EXTENDS Naturals

\* One prefix advertised on two WANs. Once a miss count reaches Limit,
\* larger values cannot affect the next decision. Clock events expire
\* individual leases independently of subsequent advertisements.
CONSTANT Limit
WANs == 1..2
Missing == [status |-> "absent", misses |-> 0]
Fresh == [status |-> "live", misses |-> 0]
Empty == [w \in WANs |-> Missing]
AnyLive(t) == \E w \in WANs : t[w].status = "live"
InitialProtocol == [leases |-> Empty, watch |-> 0, notify |-> TRUE, attempts |-> 0]

ProtocolType(p) ==
    /\ p.notify \in BOOLEAN /\ p.watch \in 0..2 /\ p.attempts \in 0..3
    /\ p.leases \in [WANs -> [status : {"absent", "live", "expired"}, misses : 0..Limit]]
ProtocolSafe(p) ==
    /\ (p.watch # 0 => p.notify /\ ~AnyLive(p.leases)
                        /\ p.leases[p.watch] = Missing)
    /\ \A w \in WANs : p.leases[w].status = "absent" => p.leases[w] = Missing

Open(p, active) == [p EXCEPT !.attempts = IF active THEN 3 ELSE 0]
Retire(p) == [InitialProtocol EXCEPT !.notify = p.notify]
Retired(p) == p.leases = Empty /\ p.watch = 0
Down(p) == [p EXCEPT !.attempts = 0]
Offline(p) == p.attempts = 0
ChangeWAN(p, w) ==
    [p EXCEPT !.leases[w] = Missing, !.watch = IF @ = w THEN 0 ELSE @,
              !.attempts = IF w = 1 THEN 3 ELSE @]
WANChanged(p, n, w) ==
    /\ n.leases[w] = Missing /\ n.leases[3 - w] = p.leases[3 - w]
    /\ n.watch # w /\ (p.watch # w => n.watch = p.watch)
    /\ n.notify = p.notify /\ n.attempts = (IF w = 1 THEN 3 ELSE p.attempts)
Configure(p, enabled) ==
    [p EXCEPT !.notify = enabled, !.watch = IF enabled THEN @ ELSE 0]
Configured(p, n, enabled) ==
    /\ n.notify = enabled /\ n.attempts = p.attempts /\ n.leases = p.leases
    /\ n.watch = (IF enabled THEN p.watch ELSE 0)
ClearOrphan(route) == TRUE
\* A routing-policy change clears learned mirrors. Only active listeners
\* reseed them from the representative neighbor in the kernel snapshot.
RetainLearned(d, routes) == d.learned /\ (d.up \/ routes = d.routes)
LearningOK(d, n) ==
    IF ~d.up /\ n.routes # d.routes THEN ~n.learned ELSE n.learned = d.learned
Expunge(p) == p
Swept(p, n) == p = n

Advertisements == [op : {"renew", "zero", "omit"}, wan : WANs]
OtherPackets == {"client", "reply", "relayReply", "badDhcp", "wrongLan",
                 "solicit", "invalidRA", "dad", "known", "unknown"}
Packets == Advertisements \cup [op : OtherPackets]
Timers == {"expire1", "expire2", "rsOK", "rsFail", "users", "empty", "queryFail"}

Result(p, effect) == [state |-> p, effect |-> effect]
Quiet(p) == Result(p, "none")

Observe(old, op) ==
    LET count == IF old.misses < Limit THEN old.misses + 1 ELSE Limit
    IN IF op = "renew" THEN Fresh
       ELSE IF op = "zero" \/ old = Missing \/ (old.status = "expired" /\ count = Limit)
            THEN Missing ELSE [old EXCEPT !.misses = count]

Advertise(p, m) ==
    LET w == m.wan
        next == [p.leases EXCEPT ![w] = Observe(@, m.op)]
        withdrawn == p.leases[w] # Missing /\ next[w] = Missing
        watch == IF m.op = "renew" THEN 0
                 ELSE IF withdrawn /\ p.notify /\ ~AnyLive(next) /\ p.watch = 0
                      THEN w ELSE p.watch
    IN Result([p EXCEPT !.leases = next, !.watch = watch], "forwardRA")

\* Packet classes are normalized by the socket/packet boundary. "known"
\* means an unresolved non-DAD solicitation for a remote known neighbor.
Dispatch(p, m) ==
    CASE m.op \in {"renew", "zero", "omit"} -> Advertise(p, m)
      [] m.op = "client" -> Result(p, "wan547")
      [] m.op = "reply" -> Result(p, "lan546")
      [] m.op = "relayReply" -> Result(p, "lan547")
      [] m.op = "solicit" -> Result(p, "solicitWAN")
      [] m.op = "known" -> Result(p, "proxyAndProbe")
      [] m.op \in {"dad", "unknown"} -> Result(p, "probeOnly")
      [] OTHER -> Quiet(p)

AdvertisementOK(p, m, out) ==
    LET w == m.wan
        old == p.leases[w]
        n == out.state
        new == n.leases[w]
        lost == old # Missing /\
              (m.op = "zero" \/ (m.op = "omit" /\ old.status = "expired"
                                /\ old.misses + 1 >= Limit))
        otherLive == p.leases[3 - w].status = "live"
    IN /\ out.effect = "forwardRA"
       /\ n.notify = p.notify /\ n.attempts = p.attempts
       /\ n.leases[3 - w] = p.leases[3 - w]
       /\ IF m.op = "renew" THEN new = Fresh /\ n.watch = 0
          ELSE /\ (new = Missing) = (lost \/ old = Missing)
               /\ (new # Missing => new.status = old.status
                     /\ new.misses = (IF old.misses = Limit THEN Limit ELSE old.misses + 1))
               /\ n.watch = (IF lost /\ ~otherLive /\ p.notify /\ p.watch = 0
                              THEN w ELSE p.watch)

PacketOK(p, m, out) ==
    IF m.op \notin OtherPackets THEN AdvertisementOK(p, m, out)
    ELSE /\ out.state = p
         /\ <<m.op, out.effect>> \in {
               <<"client","wan547">>, <<"reply","lan546">>, <<"relayReply","lan547">>,
               <<"badDhcp","none">>, <<"wrongLan","none">>, <<"invalidRA","none">>,
               <<"solicit","solicitWAN">>, <<"known","proxyAndProbe">>,
               <<"dad","probeOnly">>, <<"unknown","probeOnly">>}

Expire(p, w) ==
    IF p.leases[w].status = "live" THEN [p EXCEPT !.leases[w].status = "expired"] ELSE p

\* Synthetic withdrawal is separate from ordinary RA forwarding. A failed
\* neighbor query retries without sending. No listeners means no recipients.
Fire(p, event, up) ==
    CASE event = "expire1" -> Quiet(Expire(p, 1))
      [] event = "expire2" -> Quiet(Expire(p, 2))
      [] event \in {"rsOK", "rsFail"} ->
           IF p.attempts > 0 /\ event = "rsOK"
           THEN Result([p EXCEPT !.attempts = @ - 1], "sendRS") ELSE Quiet(p)
      [] OTHER ->
           IF p.watch = 0 THEN Quiet(p)
           ELSE IF ~p.notify \/ AnyLive(p.leases) \/ ~up \/ event = "empty"
                THEN Quiet([p EXCEPT !.watch = 0])
                ELSE IF event = "queryFail" THEN Quiet(p) ELSE Result(p, "withdraw")

TimerOK(p, event, up, out) ==
    LET n == out.state
    IN CASE event \in {"expire1", "expire2"} ->
              LET w == IF event = "expire1" THEN 1 ELSE 2
              IN /\ n.leases[w].status # "live"
                 /\ n.leases[w].misses = p.leases[w].misses
                 /\ (n.leases[w] = Missing) = (p.leases[w] = Missing)
                 /\ [n EXCEPT !.leases[w] = p.leases[w]] = p
                 /\ out.effect = "none"
         [] event \in {"rsOK", "rsFail"} ->
              LET sent == event = "rsOK" /\ up /\ p.attempts > 0
              IN /\ [n EXCEPT !.attempts = p.attempts] = p
                 /\ n.attempts = (IF sent THEN p.attempts - 1 ELSE p.attempts)
                 /\ out.effect = (IF sent THEN "sendRS" ELSE "none")
         [] OTHER ->
              LET eligible == p.notify /\ up /\ p.watch # 0
                                /\ \A w \in WANs : p.leases[w].status # "live"
              IN /\ [n EXCEPT !.watch = p.watch] = p
                 /\ n.watch = (IF eligible /\ event # "empty" THEN p.watch ELSE 0)
                 /\ out.effect = (IF eligible /\ event = "users" THEN "withdraw" ELSE "none")
Effect(out) == out.effect
=============================================================================
