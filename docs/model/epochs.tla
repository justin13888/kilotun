---------------------------- MODULE epochs ----------------------------
(* The epoch, desync and recovery state machine of docs/spec/state-machine.md.

   Each exchange is abstracted to the PSK it yields: a fresh number that only I and R learn. The
   exchange model (kilotun.pv) proves that abstraction sound. This one checks what is left: that
   the two ends never run a session on a PSK nobody exchanged, that I adopts only PSKs R
   installed, and that after any finite run of faults (lost, duplicated or reordered messages,
   restarts of either end, an install that fails, an outage of the recovery path) the tunnel comes
   back with both ends on the same PSK, with no human step. An outage of the recovery path may never
   end; the tunnel then still comes back wherever R holds I's current or unacked PSK. *)
EXTENDS Naturals, FiniteSets

CONSTANTS
    MaxKeys,    \* PSKs exchanges may produce in one behaviour
    MaxFaults   \* faults one behaviour may contain

Keys == 1..MaxKeys
\* Integers outside Keys, since TLC won't compare a string with a number.
None == 0
DarkI == MaxKeys + 1   \* a random PSK only I's WireGuard holds
DarkR == MaxKeys + 2   \* a random PSK only R's WireGuard holds
Paths == {"tunnel", "recovery"}

Msgs ==
    [type: {"hello"}, path: Paths, era: Nat]
    \cup [type: {"resp"}, path: Paths, era: Nat, rera: Nat]
    \cup [type: {"conf"}, path: Paths, key: Keys, era: Nat, rera: Nat]
    \cup [type: {"ack"}, path: Paths, key: Keys, era: Nat]

VARIABLES
    rPsk,       \* the PSK in R's WireGuard: a key, or DarkR
    rEra,       \* R's lifetime: a restart gives it new biscuit keys, so older biscuits fail
    rUsed,      \* keys R installed in this lifetime: the biscuit replay check
    session,    \* the PSK the live WireGuard session was made with, or None
    iPsk,       \* the PSK in I's WireGuard: a key, DarkI
    iCur,       \* I's current PSK, or None
    iUnacked,   \* a PSK sent in InitConf with no Ack yet, or None
    iEx,        \* I's exchange: "idle", "hello" (awaiting RespHello), "conf" (awaiting Ack)
    iPath,      \* its path
    iEra,       \* I's exchange counter: messages of an abandoned exchange are ignored
    iMode,      \* "steady", "fallback" (trying iUnacked), "recover" (exchange on the recovery path)
    net,        \* datagrams in flight: a set, so delivery may reorder and duplicate
    nextKey,    \* the next fresh PSK
    installed,  \* every PSK R ever installed, across lifetimes: history, for the invariants
    faults,     \* faults so far
    recoveryUp  \* whether the recovery path delivers

vars == <<rPsk, rEra, rUsed, session, iPsk, iCur, iUnacked, iEx, iPath, iEra, iMode, net,
          nextKey, installed, faults, recoveryUp>>

Init ==
    /\ rPsk = DarkR /\ rEra = 0 /\ rUsed = {}
    /\ session = None
    /\ iPsk = DarkI /\ iCur = None /\ iUnacked = None
    /\ iEx = "idle" /\ iPath = "recovery" /\ iEra = 0 /\ iMode = "recover"
    /\ net = {} /\ nextKey = 1 /\ installed = {} /\ faults = 0 /\ recoveryUp = TRUE

\* A path delivers: the tunnel while a session is up, the recovery path while it isn't cut.
Open(p) == IF p = "tunnel" THEN session # None ELSE recoveryUp

\* A datagram can arrive and be accepted now.
Deliverable(m) == Open(m.path) /\ (m.type = "conf" => m.rera = rEra)

\* Nothing of I's current exchange can arrive: only then can its timeout matter. Timeouts are far
\* longer than a round trip, so one never fires while the exchange can still complete.
Stuck == ~\E m \in net : m.era = iEra /\ Deliverable(m)

-----------------------------------------------------------------------------
(* WireGuard *)

\* A handshake: it makes a session if both ends hold the same PSK, and fails otherwise.
Handshake ==
    /\ session' = IF iPsk = rPsk THEN iPsk ELSE None
    /\ session' # session
    /\ IF iMode = "fallback" /\ session' # None
         THEN \* The fallback worked: R had installed iUnacked.
              /\ iCur' = iUnacked /\ iUnacked' = None /\ iMode' = "steady"
         ELSE UNCHANGED <<iCur, iUnacked, iMode>>
    /\ UNCHANGED <<rPsk, rEra, rUsed, iPsk, iEx, iPath, iEra, net, nextKey, installed, faults,
                   recoveryUp>>

-----------------------------------------------------------------------------
(* The initiator *)

Send(m) == net' = net \cup {m}

\* Every EPOCH_INTERVAL, in the tunnel.
StartRotation ==
    /\ iMode = "steady" /\ iEx = "idle" /\ iCur # None /\ session # None
    \* Routine rotations leave enough fresh PSKs for every fault to need two exchanges.
    /\ nextKey + 2 * MaxFaults < MaxKeys
    /\ iEx' = "hello" /\ iPath' = "tunnel" /\ iEra' = iEra + 1
    /\ Send([type |-> "hello", path |-> "tunnel", era |-> iEra + 1])
    /\ UNCHANGED <<rPsk, rEra, rUsed, session, iPsk, iCur, iUnacked, iMode, nextKey, installed,
                   faults, recoveryUp>>

\* At start, and whenever recovery is due.
\* Retries into a cut path are all lost, so the model starts one only when the path delivers.
StartRecovery ==
    /\ iMode = "recover" /\ iEx = "idle" /\ recoveryUp
    /\ iEx' = "hello" /\ iPath' = "recovery" /\ iEra' = iEra + 1
    /\ Send([type |-> "hello", path |-> "recovery", era |-> iEra + 1])
    /\ UNCHANGED <<rPsk, rEra, rUsed, session, iPsk, iCur, iUnacked, iMode, nextKey, installed,
                   faults, recoveryUp>>

\* RespHello: I sends InitConf, and holds the new PSK as unacked.
OnResp(m) ==
    /\ m.type = "resp" /\ iEx = "hello" /\ m.era = iEra /\ Open(m.path)
    /\ nextKey <= MaxKeys
    /\ iEx' = "conf" /\ iUnacked' = nextKey /\ nextKey' = nextKey + 1
    /\ net' = (net \ {m}) \cup {[type |-> "conf", path |-> iPath, key |-> nextKey, era |-> iEra,
                                rera |-> m.rera]}
    /\ UNCHANGED <<rPsk, rEra, rUsed, session, iPsk, iCur, iPath, iEra, iMode, installed, faults,
                   recoveryUp>>

\* Ack: I installs.
OnAck(m) ==
    /\ m.type = "ack" /\ iEx = "conf" /\ m.era = iEra /\ m.key = iUnacked /\ Open(m.path)
    /\ iCur' = m.key /\ iPsk' = m.key /\ iUnacked' = None /\ iEx' = "idle" /\ iMode' = "steady"
    /\ net' = net \ {m}
    /\ UNCHANGED <<rPsk, rEra, rUsed, session, iPath, iEra, nextKey, installed, faults,
                   recoveryUp>>

\* EXCHANGE_TIMEOUT. A failed in-tunnel exchange moves to the recovery path at once. iUnacked
\* survives: R may hold it. A fallback under way goes on.
Timeout ==
    /\ iEx # "idle" /\ Stuck
    /\ iEx' = "idle"
    /\ iMode' = IF iMode = "fallback" THEN iMode ELSE "recover"
    /\ UNCHANGED <<rPsk, rEra, rUsed, session, iPsk, iCur, iUnacked, iPath, iEra, net, nextKey,
                   installed, faults, recoveryUp>>

\* DESYNC_AFTER without a handshake: try iUnacked first, if there is one; otherwise recover.
Desync ==
    /\ iMode = "steady" /\ iCur # None /\ session = None /\ iPsk # rPsk
    /\ IF iUnacked # None
         THEN iMode' = "fallback" /\ iPsk' = iUnacked
         ELSE iMode' = "recover" /\ UNCHANGED iPsk
    /\ UNCHANGED <<rPsk, rEra, rUsed, session, iCur, iUnacked, iEx, iPath, iEra, net, nextKey,
                   installed, faults, recoveryUp>>

\* EXCHANGE_TIMEOUT again with handshakes still failing: try iUnacked before the next recovery. The
\* exchange abandoned may be one StartRecovery leaves out, into a cut recovery path.
FallBackAgain ==
    /\ iMode = "recover" /\ iEx = "idle" /\ session = None /\ iPsk # rPsk
    /\ iCur # None /\ iUnacked # None
    /\ iMode' = "fallback" /\ iPsk' = iUnacked
    /\ UNCHANGED <<rPsk, rEra, rUsed, session, iCur, iUnacked, iEx, iPath, iEra, net, nextKey,
                   installed, faults, recoveryUp>>

\* FALLBACK_WAIT without a handshake: put current back and recover.
FallbackFailed ==
    /\ iMode = "fallback" /\ session = None /\ iPsk # rPsk
    /\ iMode' = "recover" /\ iPsk' = IF iCur = None THEN DarkI ELSE iCur
    /\ UNCHANGED <<rPsk, rEra, rUsed, session, iCur, iUnacked, iEx, iPath, iEra, net, nextKey,
                   installed, faults, recoveryUp>>

-----------------------------------------------------------------------------
(* The responder: no state between InitHello and InitConf; the biscuit carries the era. *)

OnHello(m) ==
    /\ m.type = "hello" /\ Open(m.path)
    /\ net' = (net \ {m}) \cup {[type |-> "resp", path |-> m.path, era |-> m.era, rera |-> rEra]}
    /\ UNCHANGED <<rPsk, rEra, rUsed, session, iPsk, iCur, iUnacked, iEx, iPath, iEra, iMode,
                   nextKey, installed, faults, recoveryUp>>

\* A new biscuit installs and acks; a retransmitted one acks again if its PSK is still current;
\* a biscuit from before a restart fails to open.
OnConf(m) ==
    /\ m.type = "conf" /\ Open(m.path) /\ m.rera = rEra
    /\ \/ /\ m.key \notin rUsed
          /\ rPsk' = m.key /\ rUsed' = rUsed \cup {m.key} /\ installed' = installed \cup {m.key}
       \/ /\ m.key \in rUsed /\ rPsk = m.key
          /\ UNCHANGED <<rPsk, rUsed, installed>>
    /\ net' = (net \ {m}) \cup {[type |-> "ack", path |-> m.path, key |-> m.key, era |-> m.era]}
    /\ UNCHANGED <<rEra, session, iPsk, iCur, iUnacked, iEx, iPath, iEra, iMode, nextKey, faults,
                   recoveryUp>>

-----------------------------------------------------------------------------
(* Faults, at most MaxFaults per behaviour. *)

Fault == faults < MaxFaults /\ faults' = faults + 1

Lose(m) ==
    /\ Fault /\ net' = net \ {m}
    /\ UNCHANGED <<rPsk, rEra, rUsed, session, iPsk, iCur, iUnacked, iEx, iPath, iEra, iMode,
                   nextKey, installed, recoveryUp>>

\* R restarts: dark, new biscuit keys, and its session state is gone.
RestartR ==
    /\ Fault
    /\ rPsk' = DarkR /\ rEra' = rEra + 1 /\ rUsed' = {} /\ session' = None
    /\ UNCHANGED <<iPsk, iCur, iUnacked, iEx, iPath, iEra, iMode, net, nextKey, installed,
                   recoveryUp>>

\* R's install fails: no Ack, and m stays in flight, since I sends it again and R then tries again.
\* The failure may leave WireGuard with the old PSK or the new one or, when the peer was being
\* removed and re-added (a recovery), with no peer at all, which is as good as dark.
InstallFailsR(m) ==
    /\ Fault
    /\ m.type = "conf" /\ Open(m.path) /\ m.rera = rEra /\ m.key \notin rUsed
    /\ \/ /\ rPsk' \in {rPsk, m.key} /\ UNCHANGED session
       \/ /\ m.path = "recovery" /\ rPsk' = DarkR /\ session' = None
    /\ installed' = IF rPsk' = m.key THEN installed \cup {m.key} ELSE installed
    /\ UNCHANGED <<rEra, rUsed, iPsk, iCur, iUnacked, iEx, iPath, iEra, iMode, net, nextKey,
                   recoveryUp>>

\* I's install fails on Ack: it adopts nothing, keeps iUnacked, which R holds, and recovers.
InstallFailsI(m) ==
    /\ Fault
    /\ m.type = "ack" /\ iEx = "conf" /\ m.era = iEra /\ m.key = iUnacked /\ Open(m.path)
    /\ iPsk' \in {iPsk, iUnacked} /\ iEx' = "idle" /\ iMode' = "recover"
    /\ net' = net \ {m}
    /\ UNCHANGED <<rPsk, rEra, rUsed, session, iCur, iUnacked, iPath, iEra, nextKey, installed,
                   recoveryUp>>

\* I's install of iUnacked fails when falling back: it recovers without waiting.
FallbackFailsI ==
    /\ Fault
    /\ iMode = "steady" \/ (iMode = "recover" /\ iEx = "idle")
    /\ iCur # None /\ session = None /\ iPsk # rPsk /\ iUnacked # None
    /\ iPsk' \in {iPsk, iUnacked} /\ iMode' = "recover"
    /\ UNCHANGED <<rPsk, rEra, rUsed, session, iCur, iUnacked, iEx, iPath, iEra, net, nextKey,
                   installed, recoveryUp>>

\* I's install of iCur fails when a fallback ends: it recovers all the same.
RestoreFailsI ==
    /\ Fault
    /\ iMode = "fallback" /\ session = None /\ iPsk # rPsk
    /\ iMode' = "recover"
    /\ UNCHANGED <<rPsk, rEra, rUsed, session, iPsk, iCur, iUnacked, iEx, iPath, iEra, net,
                   nextKey, installed, recoveryUp>>

\* I restarts: dark, nothing remembered, recovery at once.
RestartI ==
    /\ Fault
    /\ iPsk' = DarkI /\ iCur' = None /\ iUnacked' = None /\ iEx' = "idle" /\ iEra' = iEra + 1
    /\ iMode' = "recover" /\ session' = None
    /\ UNCHANGED <<rPsk, rEra, rUsed, iPath, net, nextKey, installed, recoveryUp>>

CutRecovery ==
    /\ Fault /\ recoveryUp /\ recoveryUp' = FALSE
    /\ UNCHANGED <<rPsk, rEra, rUsed, session, iPsk, iCur, iUnacked, iEx, iPath, iEra, iMode,
                   net, nextKey, installed>>

\* A cut path comes back: not a fault, and it may never happen.
RestoreRecovery ==
    /\ ~recoveryUp /\ recoveryUp' = TRUE
    /\ UNCHANGED <<rPsk, rEra, rUsed, session, iPsk, iCur, iUnacked, iEx, iPath, iEra, iMode,
                   net, nextKey, installed, faults>>

-----------------------------------------------------------------------------

Next ==
    \/ Handshake \/ StartRotation \/ StartRecovery \/ Timeout \/ Desync \/ FallBackAgain
    \/ FallbackFailed \/ RestoreRecovery \/ RestartR \/ RestartI \/ CutRecovery \/ FallbackFailsI \/ RestoreFailsI
    \/ \E m \in net : \/ OnResp(m) \/ OnAck(m) \/ OnHello(m) \/ OnConf(m) \/ Lose(m)
                      \/ InstallFailsR(m) \/ InstallFailsI(m)

\* Fairness: the daemons' own steps and delivery on an open path happen eventually. Faults, routine
\* rotation and the end of an outage need not. Recovery is strongly fair, since a fallback comes
\* between two attempts but never replaces one.
Fairness ==
    /\ WF_vars(Handshake) /\ SF_vars(StartRecovery) /\ WF_vars(Timeout) /\ WF_vars(Desync)
    /\ WF_vars(FallBackAgain) /\ WF_vars(FallbackFailed)
    /\ SF_vars(\E m \in net : OnResp(m) \/ OnAck(m) \/ OnHello(m) \/ OnConf(m))

Spec == Init /\ [][Next]_vars /\ Fairness

-----------------------------------------------------------------------------
(* Properties *)

TypeOK ==
    /\ rPsk \in Keys \cup {DarkR} /\ iPsk \in Keys \cup {DarkI}
    /\ iCur \in Keys \cup {None} /\ iUnacked \in Keys \cup {None}
    /\ session \in Keys \cup {None}
    /\ iEx \in {"idle", "hello", "conf"} /\ iMode \in {"steady", "fallback", "recover"}
    /\ net \subseteq Msgs

\* No session ever runs on a PSK that didn't come from an exchange: never classical-only.
NeverClassical == session # None => session \in installed

\* I adopts only PSKs R installed, and WireGuard holds only I's current or unacked PSK, or dark.
\* A failed install leaves an older PSK from an exchange there until the recovery it starts ends.
Agreement ==
    /\ iCur # None => iCur \in installed
    /\ \/ iPsk \in {iCur, iUnacked, DarkI}
       \/ iMode = "recover" /\ faults > 0 /\ iPsk < nextKey

\* Once faults stop, the tunnel comes back and stays up, both ends on one PSK. If the recovery path
\* stays cut, it still comes back wherever R holds I's current or unacked PSK.
Recovers ==
    \/ <>[](session # None /\ iCur = rPsk /\ iMode = "steady")
    \/ <>[](~recoveryUp /\ (session # None \/ iCur = None \/ rPsk \notin {iCur, iUnacked}))
=============================================================================
