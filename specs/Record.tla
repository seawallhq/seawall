-------------------------------- MODULE Record --------------------------------
(***************************************************************************)
(* The order of the record lines that the gateway writes for a plan:       *)
(* fix_plan, fix_approve, fix_decline, fix_reverse, fix_settle, a stop,    *)
(* failed record writes, and the recovery of unfinished actions after a    *)
(* restart.                                                                *)
(*                                                                         *)
(* It follows docs/designs/seawall.md, "Processes on the tool's machine"   *)
(* (fix_plan, fix_approve, fix_decline, fix_reverse, fix_settle, Stop) and *)
(* "Record" (Write order, Unfinished actions), and the code of             *)
(* crates/gateway/src/main.rs, fix_flow.rs and recover.rs. The variable    *)
(* log holds what the record converter (crates/record-trace) reads from    *)
(* the lines of one plan, so the spec also checks a real record with       *)
(* everystate conform.                                                     *)
(***************************************************************************)
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS
    Plans,              \* the plan ids
    MaxLines,           \* the longest plan log that the model checker explores
    MaxRestarts,        \* the restarts of the gateway in a behavior
    \* Each guard below is TRUE in Record.cfg. A seeded config sets one of
    \* them to FALSE and expects the violation of the invariant it protects.
    WriteApprovalFirst, \* ApprovalBeforeApply: a failed approval write ends fix_approve
    WriteIntentFirst,   \* IntentBeforeAction: a failed apply intent write ends fix_approve
    SettleClaims,       \* SettledOnce: fix_settle moves the plan out of unknown before its steps
    DeclineClaims       \* DeclinedNeverRuns: fix_decline moves the plan out of pending

VARIABLES
    log,      \* log[p]: the lines with corr p, in write order, as [kind, action, state]
    run,      \* the lines of fix_plan with corr null: a gate line, or a check line with no finding
    gw,       \* gw[p]: where the gateway is with plan p
    sent,     \* sent[p]: the requests that went to the executor for p, in order
    applyOk,  \* applyOk[p]: the executor answered ok to the apply of p (outputs.apply.ok)
    stopped,  \* the stop flag
    restarts, \* the restarts so far
    settles   \* settles[p]: a fix_settle of p runs

vars == <<log, run, gw, sent, applyOk, stopped, restarts, settles>>

\* A record line as the converter gives it. state is "none" for a line
\* whose state is null.
Line(k, a, s) == [kind |-> k, action |-> a, state |-> s]

\* The plan states that a restart keeps or settles. Every other plan is lost.
Running == {"approving", "intent", "applying", "health", "rev_intent", "reversing"}

Init ==
    /\ log = [p \in Plans |-> << >>]
    /\ run = << >>
    /\ gw = [p \in Plans |-> "none"]
    /\ sent = [p \in Plans |-> << >>]
    /\ applyOk = [p \in Plans |-> FALSE]
    /\ stopped = FALSE
    /\ restarts = 0
    /\ settles = [p \in Plans |-> FALSE]

-----------------------------------------------------------------------------
(* Helpers *)

\* A line is written, or its write fails and the record does not hold it.
Write(p, l) == log' = [log EXCEPT ![p] = Append(@, l)]
WriteOrFail(p, l) == \/ Write(p, l)
                     \/ UNCHANGED log
SetGw(p, s) == gw' = [gw EXCEPT ![p] = s]
Send(p, op) == sent' = [sent EXCEPT ![p] = Append(@, op)]
\* No request runs before the recovery of a restart ends.
Serving == \A p \in Plans : gw[p] \notin {"unsettled", "unsettled_rf"}

\* The positions of the lines of a kind and action in a plan log.
At(p, k, a) == {i \in 1..Len(log[p]) : log[p][i].kind = k /\ log[p][i].action = a}
Count(s, x) == Len(SelectSeq(s, LAMBDA y : y = x))
\* The last line of a plan log with kind intent or outcome (a fix line).
FixLines(p) == {i \in 1..Len(log[p]) : log[p][i].kind \in {"intent", "outcome"}}
LastFix(p) == IF FixLines(p) = {} THEN Line("none", "none", "none")
              ELSE log[p][CHOOSE i \in FixLines(p) : \A j \in FixLines(p) : j <= i]

-----------------------------------------------------------------------------
(* fix_plan. The gate and the check run with no line for a passed gate.    *)

\* The gate stops the target, or the argument is no finding: one line with
\* corr null, and no plan.
NoPlan(p) ==
    /\ Serving
    /\ gw[p] = "none"
    /\ ~stopped
    /\ run' = Append(run, Line("check", "fix_plan", "clean"))
    /\ SetGw(p, "gone")
    /\ UNCHANGED <<log, sent, applyOk, stopped, restarts, settles>>

\* The check line with the plan in its outputs. A failed write keeps no plan.
PlanLine(p) ==
    /\ Serving
    /\ gw[p] = "none"
    /\ ~stopped
    /\ \/ /\ Write(p, Line("check", "fix_plan", "finding"))
          /\ SetGw(p, "inserting")
       \/ /\ UNCHANGED log
          /\ SetGw(p, "gone")
    /\ UNCHANGED <<run, sent, applyOk, stopped, restarts, settles>>

\* The insert of the plan checks the stop flag under the lock.
PlanKept(p) ==
    /\ gw[p] = "inserting"
    /\ ~stopped
    /\ SetGw(p, "pending")
    /\ UNCHANGED <<log, run, sent, applyOk, stopped, restarts, settles>>

\* A stop that came during the check keeps no plan: a refusal stopped.
PlanDropped(p) ==
    /\ gw[p] = "inserting"
    /\ stopped
    /\ WriteOrFail(p, Line("refusal", "fix_plan", "none"))
    /\ SetGw(p, "gone")
    /\ UNCHANGED <<run, sent, applyOk, stopped, restarts, settles>>

-----------------------------------------------------------------------------
(* fix_approve, fix_decline and fix_reverse *)

\* A refused fix_approve, fix_decline or fix_reverse: one refusal line with the
\* plan id as its corr, in any plan state. The gateway writes it for an id that it never
\* planned or no longer holds (unknown_plan), and, since each connection runs
\* on its own thread, also while the plan runs (plan_not_pending,
\* plan_not_applied). plan_expired removes a pending plan; every other
\* refusal leaves the plan as it was.
Refuse(p) ==
    /\ Serving
    /\ \E a \in {"fix_approve", "fix_decline", "fix_reverse"} :
          WriteOrFail(p, Line("refusal", a, "none"))
    /\ \/ UNCHANGED gw
       \/ gw[p] = "pending" /\ SetGw(p, "gone")
    /\ UNCHANGED <<run, sent, applyOk, stopped, restarts, settles>>

\* An approver ends a pending plan, also while the gateway is stopped. The plan
\* takes no other request while its line is written, so the write is one step
\* here. After a failed write, the plan is pending again. Nothing goes to the
\* executor.
WriteDecline(p) ==
    /\ Serving
    /\ gw[p] = "pending"
    /\ \/ /\ Write(p, Line("decline", "fix_decline", "none"))
          /\ SetGw(p, IF DeclineClaims THEN "declined" ELSE "pending")
       \/ UNCHANGED <<log, gw>>
    /\ UNCHANGED <<run, sent, applyOk, stopped, restarts, settles>>

\* The plan moves from pending to running, then the approval line.
WriteApproval(p) ==
    /\ Serving
    /\ gw[p] = "pending"
    /\ ~stopped
    /\ \/ /\ Write(p, Line("approval", "fix_approve", "none"))
          /\ SetGw(p, "approving")
       \/ /\ UNCHANGED log
          /\ SetGw(p, IF WriteApprovalFirst THEN "pending" ELSE "approving")
    /\ UNCHANGED <<run, sent, applyOk, stopped, restarts, settles>>

\* The intent line, action apply. When it fails, the plan is pending again
\* and nothing goes to the executor.
WriteIntent(p) ==
    /\ gw[p] = "approving"
    /\ \/ /\ Write(p, Line("intent", "apply", "none"))
          /\ SetGw(p, "intent")
       \/ /\ UNCHANGED log
          /\ SetGw(p, IF WriteIntentFirst THEN "pending" ELSE "intent")
    /\ UNCHANGED <<run, sent, applyOk, stopped, restarts, settles>>

\* apply goes to the executor, unless the gateway was stopped since.
SendApply(p) ==
    /\ gw[p] = "intent"
    /\ ~stopped
    /\ Send(p, "apply")
    /\ SetGw(p, "applying")
    /\ UNCHANGED <<log, run, applyOk, stopped, restarts, settles>>

\* outcome apply. A stop before apply: failed, nothing sent. A response
\* that is not ok: its state. An ok apply: applied after the health checks
\* (and confirm, which can fail: unknown), unknown after a stop, or failed
\* after a failed health check, which the reverse follows.
OutcomeApply(p) ==
    /\ \/ /\ gw[p] = "intent"
          /\ stopped
          /\ WriteOrFail(p, Line("outcome", "apply", "failed"))
          /\ SetGw(p, "failed")
          /\ UNCHANGED applyOk
       \/ /\ gw[p] = "applying"
          /\ applyOk' = [applyOk EXCEPT ![p] = FALSE]
          /\ \E s \in {"failed", "unknown"} :
                /\ WriteOrFail(p, Line("outcome", "apply", s))
                /\ SetGw(p, s)
       \/ /\ gw[p] = "applying"
          /\ applyOk' = [applyOk EXCEPT ![p] = TRUE]
          /\ \/ /\ WriteOrFail(p, Line("outcome", "apply", "applied"))
                /\ SetGw(p, "applied")
             \/ /\ WriteOrFail(p, Line("outcome", "apply", "unknown"))
                /\ SetGw(p, "unknown")
             \/ /\ WriteOrFail(p, Line("outcome", "apply", "failed"))
                /\ SetGw(p, "rev_intent")
    /\ UNCHANGED <<run, sent, stopped, restarts, settles>>

\* fix_reverse of an applied, reverse_failed or unknown plan moves it to
\* running.
StartReverse(p) ==
    /\ Serving
    /\ gw[p] \in {"applied", "reverse_failed", "unknown"}
    /\ SetGw(p, "rev_intent")
    /\ UNCHANGED <<log, run, sent, applyOk, stopped, restarts, settles>>

\* The intent line, action reverse, then reverse to the executor: the
\* reverse runs even when the intent write fails (the apply intent
\* authorises it), and a stop does not hold it back.
IntentReverse(p) ==
    /\ gw[p] = "rev_intent"
    /\ WriteOrFail(p, Line("intent", "reverse", "none"))
    /\ Send(p, "reverse")
    /\ SetGw(p, "reversing")
    /\ UNCHANGED <<run, applyOk, stopped, restarts, settles>>

\* outcome reverse, with the state of the state map.
OutcomeReverse(p) ==
    /\ gw[p] = "reversing"
    /\ \E s \in {"reversed", "failed", "unknown"} :
          /\ WriteOrFail(p, Line("outcome", "reverse", s))
          /\ SetGw(p, CASE s = "reversed" -> "reversed"
                        [] s = "failed" -> "reverse_failed"
                        [] OTHER -> "unknown")
    /\ UNCHANGED <<run, sent, applyOk, stopped, restarts, settles>>

-----------------------------------------------------------------------------
(* Stop, resume and restart *)

\* stop and resume write a control line (corr null) and set the flag.
StopOrResume ==
    /\ Serving
    /\ stopped' = ~stopped
    /\ UNCHANGED <<log, run, gw, sent, applyOk, restarts, settles>>

\* The gateway stops at any point and starts again. Plans live in memory,
\* so every plan is lost, except the ones whose record leaves an action
\* unfinished: the last fix line an intent, an outcome unknown, an outcome
\* apply failed after an ok apply, or an outcome reverse failed.
Unsettled(p) ==
    LET l == LastFix(p) IN
        \/ l.kind = "intent"
        \/ l.kind = "outcome" /\ l.state = "unknown"
        \/ l = Line("outcome", "apply", "failed") /\ applyOk[p]
Restart ==
    /\ restarts < MaxRestarts
    /\ restarts' = restarts + 1
    /\ gw' = [p \in Plans |->
                IF gw[p] = "none" THEN "none"
                ELSE IF Unsettled(p) THEN "unsettled"
                ELSE IF LastFix(p) = Line("outcome", "reverse", "failed") THEN "unsettled_rf"
                ELSE "gone"]
    /\ settles' = [p \in Plans |-> FALSE]
    /\ UNCHANGED <<log, run, sent, applyOk, stopped>>

\* Recovery writes one outcome for each unsettled plan, action the action
\* of its last fix line (reverse after an ok apply that failed its health
\* check), from what pending says: unknown keeps the plan and its target
\* busy, failed or reversed settles it. A plan whose last line is outcome
\* reverse failed goes back as reverse_failed with no line, or gets an
\* outcome reverse reversed. These lines have no outputs.apply, so applyOk
\* goes.
RecoverAction(p) ==
    IF LastFix(p).kind = "outcome" /\ LastFix(p).state = "failed" THEN "reverse"
    ELSE LastFix(p).action
Recover(p) ==
    /\ \/ /\ gw[p] = "unsettled"
          /\ LET a == RecoverAction(p) IN
             \E s \in {"unknown", IF a = "apply" THEN "failed" ELSE "reversed"} :
                /\ WriteOrFail(p, Line("outcome", a, s))
                /\ SetGw(p, IF s = "unknown" THEN "unknown" ELSE "gone")
       \/ /\ gw[p] = "unsettled_rf"
          /\ \/ /\ SetGw(p, "reverse_failed")
                /\ UNCHANGED log
             \/ /\ Write(p, Line("outcome", "reverse", "reversed"))
                /\ SetGw(p, "gone")
    /\ applyOk' = [applyOk EXCEPT ![p] = FALSE]
    /\ UNCHANGED <<run, sent, stopped, restarts, settles>>

-----------------------------------------------------------------------------
(* fix_settle. Its refusals and its line record_unreadable have no plan id. *)

\* An unknown plan moves to running, so no second fix_settle and no
\* fix_reverse of it starts before the end.
StartSettle(p) ==
    /\ Serving
    /\ gw[p] = "unknown"
    /\ ~settles[p]
    /\ settles' = [settles EXCEPT ![p] = TRUE]
    /\ gw' = IF SettleClaims THEN [gw EXCEPT ![p] = "settling"] ELSE gw
    /\ UNCHANGED <<log, run, sent, applyOk, stopped, restarts>>

\* The outcome of fix_settle, action the action of the last fix line. A plan
\* whose last line is an end, because the lines of a fix_reverse failed to
\* write, gets action reverse. A failed write leaves the plan unknown.
OutcomeSettle(p) ==
    /\ settles[p]
    /\ settles' = [settles EXCEPT ![p] = FALSE]
    /\ LET a == IF LastFix(p).kind = "outcome" /\ LastFix(p).state # "unknown" THEN "reverse"
                ELSE LastFix(p).action IN
       \/ \E s \in {"unknown", IF a = "apply" THEN "failed" ELSE "reversed"} :
             /\ Write(p, Line("outcome", a, s))
             /\ SetGw(p, IF s = "unknown" THEN "unknown" ELSE s)
             /\ applyOk' = [applyOk EXCEPT ![p] = FALSE]
       \/ /\ UNCHANGED <<log, applyOk>>
          /\ SetGw(p, "unknown")
    /\ UNCHANGED <<run, sent, stopped, restarts>>

-----------------------------------------------------------------------------

Next ==
    \/ \E p \in Plans :
          \/ NoPlan(p) \/ PlanLine(p) \/ PlanKept(p) \/ PlanDropped(p)
          \/ Refuse(p) \/ WriteDecline(p)
          \/ WriteApproval(p) \/ WriteIntent(p) \/ SendApply(p)
          \/ OutcomeApply(p) \/ StartReverse(p) \/ IntentReverse(p)
          \/ OutcomeReverse(p) \/ Recover(p) \/ StartSettle(p) \/ OutcomeSettle(p)
    \/ StopOrResume \/ Restart

Spec == Init /\ [][Next]_vars

\* Keeps the plan logs short for the model checker. The conform configs
\* leave it out.
Bounded == \A p \in Plans : Len(log[p]) <= MaxLines /\ Len(sent[p]) <= 2

-----------------------------------------------------------------------------
(* Invariants *)

\* Every outcome apply applied of a plan has the plan's approval line and
\* its apply intent line earlier in the record, and every apply that went
\* to the executor has an approval line of its own.
ApprovalBeforeApply ==
    \A p \in Plans :
        /\ \A i \in 1..Len(log[p]) :
              log[p][i] = Line("outcome", "apply", "applied") =>
                  /\ \E j \in At(p, "approval", "fix_approve") : j < i
                  /\ \E j \in At(p, "intent", "apply") : j < i
        /\ Count(sent[p], "apply") <= Cardinality(At(p, "approval", "fix_approve"))

\* No apply reaches the executor before its intent line: each apply sent
\* has an intent line of its own. (A reverse needs none: the apply intent
\* authorises it.)
IntentBeforeAction ==
    \A p \in Plans : Count(sent[p], "apply") <= Cardinality(At(p, "intent", "apply"))

\* A settled plan gets no second end: no fix line comes after outcome reverse
\* reversed, and only the lines of a reverse come after outcome apply failed.
SettledOnce ==
    \A p \in Plans : \A i, j \in FixLines(p) : i < j =>
        /\ log[p][i] # Line("outcome", "reverse", "reversed")
        /\ log[p][i] = Line("outcome", "apply", "failed") => log[p][j].action = "reverse"

\* A declined plan never runs, also after a restart: no apply was sent for it,
\* no intent line stands before its decline line, and only refusals come after
\* it. An approval line can stand before it, when the intent line after it
\* failed to write.
DeclinedNeverRuns ==
    \A p \in Plans : \A i \in At(p, "decline", "fix_decline") :
        /\ Count(sent[p], "apply") = 0
        /\ \A j \in 1..Len(log[p]) :
              /\ j < i => log[p][j].kind # "intent"
              /\ j > i => log[p][j].kind = "refusal"

-----------------------------------------------------------------------------
\* The state that the model checker compares (VIEW in the configs, but not in
\* the conform config). It leaves out only what no step and no invariant reads:
\*  - run. NoPlan only adds to it,
\*  - the action of a refusal line. The line stays in its place with its kind.
\*    Every step and invariant that reads the action or the state of a line
\*    first asks for the kind check, intent, outcome, approval or decline. The
\*    state of a refusal line is always "none".
\* A step or an invariant that reads one of these needs it here first.
View == <<[p \in Plans |-> [i \in 1..Len(log[p]) |->
              IF log[p][i].kind = "refusal" THEN Line("refusal", "none", "none") ELSE log[p][i]]],
          gw, sent, applyOk, stopped, restarts, settles>>

=============================================================================
