------------------------------- MODULE FixFlow -------------------------------
(***************************************************************************)
(* The fix flow on one target: the gateway's run of each plan, the helper  *)
(* processes of the write modes with their lock, the saved state, the      *)
(* guard timer, the person's reverse, a lost connection, a crash or a      *)
(* reboot, the uninstall commands, the settlement of a failed apply in the *)
(* running gateway, the operation fix_settle, and a restart of the gateway *)
(* with the steps of its recovery. The requests that the gateway sent      *)
(* before go on meanwhile.                                                 *)
(*                                                                         *)
(* It follows docs/designs/seawall.md, "The helper", "Processes on the     *)
(* tool's machine" (fix_approve, fix_reverse, fix_settle) and              *)
(* "Non-Functional Requirements" (Uninstall), and the code of              *)
(* crates/helper/src/write.rs, runner.rs and saved.rs, of                  *)
(* crates/protocol/src/recipe.rs and of crates/gateway/src/fix_flow.rs and *)
(* recover.rs. specs/README.md says what each part stands for and where    *)
(* the model is coarser than the code.                                     *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets, TLC

CONSTANTS
    Plans,          \* the plan ids, all of them on the one target
    Replayed,       \* the plans whose apply can reach the helper a second time
    MaxFaults,      \* the number of helper crashes and reboots in a behavior
    \* Each guard below is TRUE in FixFlow.cfg. A seeded config sets one of
    \* them to FALSE and expects the violation of the invariant it protects.
    SaveBeforeStep, \* NoHalfApplied: apply renames the saved state into place before the step
    MapUnknown,     \* AppliedConfirmedOrReversed: no_result and mode_failed_changed map to unknown
    RefuseUsed,     \* ReverseRestoresFact: apply refuses a plan id with a saved state, a loaded timer or a used nonce
    Exclusive,      \* OneApplyAtATime: the lock of the write modes, and target_busy in the gateway
    StopTimersFirst,\* NoActAfterUninstall: uninstall stops the guard timers before it removes the saved states
    ClaimFirst,     \* AppliedConfirmedOrReversed: apply claims the nonce before the checks under the lock
    RecoverUsed,    \* AppliedConfirmedOrReversed: recovery settles a plan only when its block is used or expired
    RecoverLock,    \* AppliedConfirmedOrReversed: recovery settles a used block only when it saw the lock free
    RecoverReads,   \* AppliedConfirmedOrReversed: recovery reads the nonce itself and does not take the
                    \* executor's answer to cancel for it
    MaxRestarts,    \* the number of restarts of the gateway in a behavior
    SettleFailed,   \* AppliedConfirmedOrReversed: the running gateway uses up the block of an apply that
                    \* failed or got no answer, and reads the target, before it records failed
    SettleUnknown,  \* no guard: fix_settle runs the recovery steps for unknown plans in the running gateway
    SettleAlone,    \* OneApplyAtATime: fix_settle starts only while no other plan of the target is pending or running
    EarlyEnd,       \* no guard: the executor can end an apply before the helper starts, while the target
                    \* is reachable. FALSE only in the seeds that need the gateway without SettleFailed
    MarkInUse       \* AppliedConfirmedOrReversed: apply exits 3 when another run holds the plan
                    \* id or, after the lock wait, its nonce, and the gateway maps exit 3 to
                    \* unknown (plan_in_use). Off, apply exits 1 there, as before. MapUnknown does not cover exit 3:
                    \* it seeds only the mapping of no_result and exit 2.

\* The helper processes of one plan id, one of each role at a time. "replay"
\* is a second apply of the same plan id that the gateway did not send.
Roles == {"apply", "replay", "confirm", "reverse", "timer"}
\* The results that reach the gateway through the executor: the helper's exit
\* 0, 1, 2 or 3, or no result.
Results == {"r0", "r1", "r2", "r3", "lost"}
\* The plan states of the gateway that hold the target. "settling" is the
\* settlement of an apply that failed or got no answer, "resettling" is a
\* fix_settle of an unknown plan, and "unreached" is an apply of which the
\* gateway sent nothing.
Busy == {"pending", "approved", "applying", "settling", "resettling", "unreached", "health",
         "confirming", "rev_wait", "reversing", "reverse_failed", "unknown"}
\* The plan states of a run, between the approval and its outcome.
Running == {"approved", "applying", "settling", "resettling", "unreached", "health", "confirming",
            "rev_wait", "reversing"}

VARIABLES
    fact,        \* fact[p]: the fact that the step of p changes, "orig" or "changed"
    saved,       \* saved[p]: the saved state of p, "none" or the fact value it recorded
    marker,      \* marker[p]: the file reverse-failed in the saved state of p
    timer,       \* timer[p]: the guard timer of the plan, "none" or "armed"
    pc,          \* pc[p][r]: where the helper process of role r of plan p is
    lock,        \* the processes that hold /var/lib/seawall-target/.lock, as <<plan, role>>
    gw,          \* gw[p]: the gateway's plan state
    guard,       \* guard[p]: the plan has a guard delay (a reachability-affecting step)
    revFrom,     \* revFrom[p]: why the gateway reverses p: "health", "unknown" or "person"
    toolUp,      \* the tool's machine still reaches the target
    uninstalled, \* the uninstall commands have run: "no", "stopped" (the timers) or "removed"
    revOk,       \* revOk[p]: the last write mode of p was a reverse that exited 0
    nonce,       \* nonce[p]: the nonce file of the signed block of p exists
    faults,      \* the crashes and reboots so far
    replays,     \* the replayed applies so far
    rec,         \* rec[p]: where the recovery of p is: "no", or the step that comes next
    expired,     \* expired[p]: the not-after of p passed more than the margin ago
    restarts,    \* the restarts of the gateway so far
    given,       \* given[p]: the gateway gave the signed block of p to the executor
    lines        \* the record lines that the gateway wrote for the plans

vars == <<fact, saved, marker, timer, pc, lock, gw, guard, revFrom, toolUp,
          uninstalled, revOk, nonce, faults, replays, rec, expired, restarts, given, lines>>

Init ==
    /\ fact = [p \in Plans |-> "orig"]
    /\ saved = [p \in Plans |-> "none"]
    /\ marker = [p \in Plans |-> FALSE]
    /\ timer = [p \in Plans |-> "none"]
    /\ pc = [p \in Plans |-> [r \in Roles |-> "idle"]]
    /\ lock = {}
    /\ gw = [p \in Plans |-> "none"]
    /\ guard = [p \in Plans |-> FALSE]
    /\ revFrom = [p \in Plans |-> "person"]
    /\ toolUp = TRUE
    /\ uninstalled = "no"
    /\ revOk = [p \in Plans |-> FALSE]
    /\ nonce = [p \in Plans |-> FALSE]
    /\ faults = 0
    /\ replays = 0
    /\ rec = [p \in Plans |-> "no"]
    /\ expired = [p \in Plans |-> FALSE]
    /\ restarts = 0
    /\ given = [p \in Plans |-> FALSE]
    /\ lines = 0

-----------------------------------------------------------------------------
(* Helpers *)

RecVars == <<rec, expired, restarts>>
\* No request runs before the recovery at a start ends. A settlement or a
\* fix_settle in the running gateway holds back no request.
Serving == \A p \in Plans : rec[p] = "no" \/ gw[p] \in {"settling", "resettling"}
Request == Serving /\ UNCHANGED RecVars

SetPc(p, r, v) == pc' = [pc EXCEPT ![p][r] = v]
Me(p, r) == <<p, r>>
\* A process ends: it gives its result and lets go of the lock.
Exit(p, r, v) == /\ SetPc(p, r, v)
                 /\ lock' = lock \ {Me(p, r)}
\* What the gateway receives of a role, and what the others drop.
ResultOf(r, code) == IF r \in {"apply", "confirm", "reverse"} THEN code ELSE "idle"
NoProcess == \A p \in Plans : \A r \in Roles : pc[p][r] \in {"idle"} \cup Results

-----------------------------------------------------------------------------
(* The helper on the target *)

\* The exit code of apply when another run holds the plan id.
InUse == IF MarkInUse THEN "r3" ELSE "r1"

\* A write mode waits for the lock. A run that the timer did not start
\* waits at most 60 seconds and then exits. The lock is per target, so its
\* holder can be a run of another plan. apply then claims the nonce of its
\* signed block without the lock (O_EXCL): a claim that succeeds exits 1, and
\* a nonce that another run claimed exits 3 (that run can apply the step). It
\* does the same when it cannot open the lock.
\* Without MarkInUse, apply exits 1 and claims nothing, as before. confirm and
\* reverse exit 1.
TakeLock(p, r) ==
    /\ UNCHANGED given
    /\ UNCHANGED RecVars
    /\ pc[p][r] = "wait"
    /\ \/ /\ Exclusive => lock = {}
          /\ lock' = IF Exclusive THEN lock \cup {Me(p, r)} ELSE lock
          /\ SetPc(p, r, IF r \in {"apply", "replay"} THEN "check" ELSE "run")
          /\ UNCHANGED nonce
       \/ /\ r # "timer"
          /\ lock # {}
          /\ Exit(p, r, ResultOf(r, IF r \in {"apply", "replay"} /\ MarkInUse /\ nonce[p]
                                       THEN "r3" ELSE "r1"))
          /\ nonce' = IF r \in {"apply", "replay"} /\ MarkInUse
                         THEN [nonce EXCEPT ![p] = TRUE] ELSE nonce
    /\ UNCHANGED <<fact, saved, marker, timer, gw, guard, revFrom, toolUp,
                   uninstalled, revOk, faults, replays, lines>>

\* The first change of apply under the lock is the claim of the nonce of its
\* signed block (O_EXCL), unless the block expired. Two checks come before
\* it: a read-only state folder and a lost folder of the names each give exit
\* 1 and leave the block unused. The model leaves them out. apply then
\* refuses a plan id that has a saved state or a loaded timer (exit 3:
\* another run applied the step), and a used nonce with neither
\* (plan_replayed, exit 64; the gateway takes it as failed, as exit 1). So a
\* precondition that fails after the claim (exit 1) leaves a block that can
\* never run. Without ClaimFirst, apply claims only right before the step,
\* and a block that it refused can run later.
ApplyCheck(p, r) ==
    /\ UNCHANGED given
    /\ UNCHANGED RecVars
    /\ pc[p][r] = "check"
    /\ LET inUse == saved[p] # "none" \/ timer[p] = "armed"
           claim == [nonce EXCEPT ![p] = @ \/ (ClaimFirst /\ ~expired[p])] IN
       IF RefuseUsed /\ (inUse \/ nonce[p] \/ expired[p])
          THEN /\ Exit(p, r, ResultOf(r, IF inUse THEN InUse ELSE "r1"))
               /\ nonce' = claim
          ELSE \/ /\ SetPc(p, r, IF SaveBeforeStep THEN "save" ELSE "step")
                  /\ nonce' = [nonce EXCEPT ![p] = TRUE]
                  /\ UNCHANGED lock
               \* The precondition of the step type fails, or a firewall step does
               \* not get the lock of the table files, which the model leaves out.
               \/ /\ Exit(p, r, ResultOf(r, "r1"))
                  /\ nonce' = claim
    /\ UNCHANGED <<fact, saved, marker, timer, gw, guard, revFrom, toolUp,
                   uninstalled, revOk, faults, replays, lines>>

\* The prior state goes into a temporary folder, renamed to the plan id when
\* complete, so the saved state appears whole or not at all.
ApplySave(p, r) ==
    /\ UNCHANGED given
    /\ UNCHANGED RecVars
    /\ pc[p][r] \in {"save", "save_late"}
    /\ saved' = [saved EXCEPT ![p] = fact[p]]
    /\ marker' = [marker EXCEPT ![p] = FALSE]
    /\ IF pc[p][r] = "save_late"
          THEN Exit(p, r, ResultOf(r, "r0"))
          ELSE /\ SetPc(p, r, IF guard[p] THEN "arm" ELSE "step")
               /\ UNCHANGED lock
    /\ UNCHANGED <<fact, timer, gw, guard, revFrom, toolUp, uninstalled, revOk, nonce,
                   faults, replays, lines>>

\* systemd-run schedules the reverse before the step. When it fails, apply
\* stops the units, removes the saved state and exits 1.
ApplyArm(p, r) ==
    /\ UNCHANGED given
    /\ UNCHANGED RecVars
    /\ pc[p][r] = "arm"
    /\ \/ /\ timer' = [timer EXCEPT ![p] = "armed"]
          /\ SetPc(p, r, "step")
          /\ UNCHANGED <<saved, lock>>
       \/ /\ timer' = [timer EXCEPT ![p] = "none"]
          /\ saved' = [saved EXCEPT ![p] = "none"]
          /\ Exit(p, r, ResultOf(r, "r1"))
    /\ UNCHANGED <<fact, marker, gw, guard, revFrom, toolUp, uninstalled, revOk, nonce,
                   faults, replays, lines>>

\* The step and its take-effect check. A step that did not take effect can
\* have changed the fact or not; the restore then puts back the saved value,
\* or fails and leaves the marker (exit 2). After a restore with a guard,
\* apply stops the timer; when that fails, the saved state stays for it.
ApplyStep(p, r) ==
    /\ UNCHANGED given
    /\ UNCHANGED RecVars
    /\ pc[p][r] = "step"
    /\ revOk' = [revOk EXCEPT ![p] = FALSE]
    /\ \/ /\ fact' = [fact EXCEPT ![p] = "changed"]
          /\ IF SaveBeforeStep
                THEN /\ Exit(p, r, ResultOf(r, "r0"))
                     /\ UNCHANGED <<saved, marker, timer>>
                ELSE /\ SetPc(p, r, "save_late")
                     /\ UNCHANGED <<saved, marker, timer, lock>>
       \/ /\ SaveBeforeStep
          /\ \/ /\ fact' = [fact EXCEPT ![p] = saved[p]]
                /\ \/ /\ timer' = [timer EXCEPT ![p] = "none"]
                      /\ saved' = [saved EXCEPT ![p] = "none"]
                   \/ /\ timer[p] = "armed"
                      /\ UNCHANGED <<saved, timer>>
                /\ UNCHANGED marker
                /\ Exit(p, r, ResultOf(r, "r1"))
             \/ /\ fact' \in {[fact EXCEPT ![p] = v] : v \in {"orig", "changed"}}
                /\ marker' = [marker EXCEPT ![p] = TRUE]
                /\ UNCHANGED <<saved, timer>>
                /\ Exit(p, r, ResultOf(r, "r2"))
    /\ UNCHANGED <<gw, guard, revFrom, toolUp, uninstalled, nonce, faults, replays, lines>>

\* confirm: no saved state exits 1, the marker exits 2, else it stops the
\* timer and its service, which ends a reverse of the timer that waits.
ConfirmRun(p) ==
    /\ UNCHANGED given
    /\ UNCHANGED RecVars
    /\ pc[p]["confirm"] = "run"
    /\ IF saved[p] = "none" THEN
          /\ Exit(p, "confirm", "r1")
          /\ UNCHANGED timer
       ELSE IF marker[p] THEN
          /\ Exit(p, "confirm", "r2")
          /\ UNCHANGED timer
       ELSE
          /\ timer' = [timer EXCEPT ![p] = "none"]
          /\ pc' = [pc EXCEPT ![p]["confirm"] = "r0",
                              ![p]["timer"] = IF @ = "wait" THEN "idle" ELSE @]
          /\ lock' = lock \ {Me(p, "confirm")}
    /\ UNCHANGED <<fact, saved, marker, gw, guard, revFrom, toolUp, uninstalled,
                   revOk, nonce, faults, replays, lines>>

\* The guard timer fires and starts seawall-helper reverse as its service.
\* RemainAfterElapse=no unloads the timer.
TimerFires(p) ==
    /\ UNCHANGED given
    /\ UNCHANGED RecVars
    /\ timer[p] = "armed"
    /\ pc[p]["timer"] = "idle"
    /\ timer' = [timer EXCEPT ![p] = "none"]
    /\ SetPc(p, "timer", "wait")
    /\ UNCHANGED <<fact, saved, marker, lock, gw, guard, revFrom, toolUp,
                   uninstalled, revOk, nonce, faults, replays, lines>>

\* reverse, from the timer or over SSH: no saved state exits 1. It restores
\* the saved value and then stops the timer. A reverse over SSH also stops
\* the service, which ends a reverse of the timer that waits. Last, it
\* removes the saved state. A failure at any of these leaves the marker and
\* the saved state, and exits 2:
\*  - A broken step file or saved state, or a failed restore, changes no
\*    unit. The timer and a waiting reverse of the timer stay.
\*  - After the restore, the fact has its saved value. The timer stays when
\*    its stop failed. The waiting reverse stays when the stop of the timer
\*    or of the service failed, and is gone when only the removal failed.
ReverseRun(p, r) ==
    /\ UNCHANGED given
    /\ UNCHANGED RecVars
    /\ r \in {"reverse", "timer"}
    /\ pc[p][r] = "run"
    /\ IF saved[p] = "none" THEN
          /\ Exit(p, r, ResultOf(r, "r1"))
          /\ UNCHANGED <<fact, saved, marker, timer, revOk, nonce>>
       ELSE
          /\ \/ /\ timer' = [timer EXCEPT ![p] = "none"]
                /\ fact' = [fact EXCEPT ![p] = saved[p]]
                /\ saved' = [saved EXCEPT ![p] = "none"]
                /\ marker' = [marker EXCEPT ![p] = FALSE]
                /\ revOk' = [revOk EXCEPT ![p] = TRUE]
                /\ pc' = [pc EXCEPT ![p][r] = ResultOf(r, "r0"),
                                    ![p]["timer"] = IF r = "reverse" /\ @ = "wait"
                                                       THEN "idle" ELSE @]
             \/ /\ marker' = [marker EXCEPT ![p] = TRUE]
                /\ revOk' = [revOk EXCEPT ![p] = FALSE]
                /\ UNCHANGED saved
                /\ \/ /\ SetPc(p, r, ResultOf(r, "r2"))
                      /\ UNCHANGED <<fact, timer>>
                   \/ /\ SetPc(p, r, ResultOf(r, "r2"))
                      /\ fact' = [fact EXCEPT ![p] = saved[p]]
                      /\ timer' \in {timer, [timer EXCEPT ![p] = "none"]}
                   \/ /\ pc' = [pc EXCEPT ![p][r] = ResultOf(r, "r2"),
                                          ![p]["timer"] = IF r = "reverse" /\ @ = "wait"
                                                             THEN "idle" ELSE @]
                      /\ fact' = [fact EXCEPT ![p] = saved[p]]
                      /\ timer' = [timer EXCEPT ![p] = "none"]
          /\ lock' = lock \ {Me(p, r)}
    /\ UNCHANGED <<gw, guard, revFrom, toolUp, uninstalled, nonce, faults, replays, lines>>

\* A helper process dies at any point: its connection reports no result.
Crash(p, r) ==
    /\ UNCHANGED given
    /\ UNCHANGED RecVars
    /\ faults < MaxFaults
    /\ pc[p][r] \notin {"idle"} \cup Results
    /\ faults' = faults + 1
    /\ Exit(p, r, ResultOf(r, "lost"))
    /\ UNCHANGED <<fact, saved, marker, timer, gw, guard, revFrom, toolUp,
                   uninstalled, revOk, nonce, replays, lines>>

\* A reboot ends every process and unloads every transient timer. The saved
\* states stay, so pending still lists them.
Reboot ==
    /\ UNCHANGED given
    /\ UNCHANGED RecVars
    /\ faults < MaxFaults
    /\ faults' = faults + 1
    /\ timer' = [p \in Plans |-> "none"]
    /\ pc' = [p \in Plans |-> [r \in Roles |->
                 IF pc[p][r] \in {"idle"} \cup Results THEN pc[p][r]
                 ELSE ResultOf(r, "lost")]]
    /\ lock' = {}
    /\ UNCHANGED <<fact, saved, marker, gw, guard, revFrom, toolUp, uninstalled,
                   revOk, nonce, replays, lines>>

\* A compromised executor, or a request sent again, runs apply of the same
\* plan id with the same signed block a second time, at any time after the
\* gateway gave it the block, with the apply or with a cancel. The copy goes through the executor on the tool's
\* machine, so it reaches the target only while that machine does.
Replay(p) ==
    /\ UNCHANGED given
    /\ UNCHANGED RecVars
    /\ p \in Replayed
    /\ replays = 0
    /\ toolUp
    /\ uninstalled = "no"
    /\ given[p]
    /\ pc[p]["replay"] = "idle"
    /\ replays' = 1
    /\ SetPc(p, "replay", "wait")
    /\ UNCHANGED <<fact, saved, marker, timer, lock, gw, guard, revFrom, toolUp,
                   uninstalled, revOk, nonce, faults, lines>>

\* The uninstall commands. They first close the sockets and wait for the
\* fixes that run, which NoProcess and the end of toolUp stand for. Then they
\* stop the guard timers, and last they remove the saved states. They reverse
\* nothing: a step that stays applied stays.
UninstallStopTimers ==
    /\ UNCHANGED given
    /\ UNCHANGED RecVars
    /\ uninstalled = "no"
    /\ NoProcess
    /\ uninstalled' = "stopped"
    /\ toolUp' = FALSE
    /\ timer' = IF StopTimersFirst THEN [p \in Plans |-> "none"] ELSE timer
    /\ UNCHANGED <<fact, saved, marker, pc, lock, gw, guard, revFrom, revOk, nonce,
                   faults, replays, lines>>

UninstallRemove ==
    /\ UNCHANGED given
    /\ UNCHANGED RecVars
    /\ uninstalled = "stopped"
    /\ uninstalled' = "removed"
    /\ saved' = [p \in Plans |-> "none"]
    /\ marker' = [p \in Plans |-> FALSE]
    /\ UNCHANGED <<fact, timer, pc, lock, gw, guard, revFrom, toolUp, revOk, nonce,
                   faults, replays, lines>>

-----------------------------------------------------------------------------
(* The gateway. Each action that writes a record line of the plan has the  *)
(* name that the record converter gives that line (specs/README.md).       *)

\* The line of a gateway action is written. A failed write of a plan,
\* approval or apply intent line ends the request with no step, so these
\* actions always write. An outcome or reverse line can fail to write, and
\* the run goes on.
Wrote == lines' = lines + 1
MayWrite == lines' \in {lines, lines + 1}

OthersFree(p) == \A q \in Plans \ {p} : gw[q] \notin Busy

\* fix_plan: a finding becomes a pending plan, unless the target is busy.
GwPlan(p) ==
    /\ UNCHANGED given
    /\ Request
    /\ gw[p] = "none"
    /\ toolUp
    /\ Exclusive => OthersFree(p)
    /\ gw' = [gw EXCEPT ![p] = "pending"]
    /\ guard' \in {[guard EXCEPT ![p] = g] : g \in BOOLEAN}
    /\ UNCHANGED <<fact, saved, marker, timer, pc, lock, revFrom, toolUp,
                   uninstalled, revOk, nonce, faults, replays>>
    /\ Wrote

\* A pending plan ends with nothing sent and its target free: a stop during the
\* check of fix_plan keeps no plan, and an approver declines one with
\* fix_decline.
GwDrop(p) ==
    /\ UNCHANGED given
    /\ Request
    /\ gw[p] = "pending"
    /\ gw' = [gw EXCEPT ![p] = "dropped"]
    /\ UNCHANGED <<fact, saved, marker, timer, pc, lock, guard, revFrom, toolUp,
                   uninstalled, revOk, nonce, faults, replays>>
    /\ Wrote

\* A refused fix_approve or fix_reverse changes no plan state. The gateway
\* writes it in any plan state: for an id that it never planned or no longer
\* holds (unknown_plan), and while the plan runs, since each connection runs
\* on its own thread.
GwRefuse(p) ==
    /\ UNCHANGED given
    /\ Request
    /\ Wrote
    /\ UNCHANGED <<fact, saved, marker, timer, pc, lock, gw, guard, revFrom, toolUp,
                   uninstalled, revOk, nonce, faults, replays>>

\* fix_approve of an expired plan removes it and frees the target.
GwExpire(p) ==
    /\ UNCHANGED given
    /\ Request
    /\ gw[p] = "pending"
    /\ gw' = [gw EXCEPT ![p] = "expired"]
    /\ UNCHANGED <<fact, saved, marker, timer, pc, lock, guard, revFrom, toolUp,
                   uninstalled, revOk, nonce, faults, replays>>
    /\ Wrote

GwApprove(p) ==
    /\ UNCHANGED given
    /\ Request
    /\ gw[p] = "pending"
    /\ gw' = [gw EXCEPT ![p] = "approved"]
    /\ UNCHANGED <<fact, saved, marker, timer, pc, lock, guard, revFrom, toolUp,
                   uninstalled, revOk, nonce, faults, replays>>
    /\ Wrote

\* The apply intent is written, and apply goes to the executor, which has the
\* block from then on. The executor can end it before the helper starts:
\* without a connection to the target, or with EarlyEnd for another reason,
\* such as its scope file, its key or its gate. A request with no connection
\* to the executor ends in unreached, and gives the block to nobody.
GwSendApply(p) ==
    /\ Request
    /\ gw[p] = "approved"
    /\ \/ /\ gw' = [gw EXCEPT ![p] = "applying"]
          /\ IF toolUp THEN \/ SetPc(p, "apply", "wait")
                            \/ EarlyEnd /\ SetPc(p, "apply", "r1")
             ELSE SetPc(p, "apply", "r1")
          /\ given' = [given EXCEPT ![p] = TRUE]
       \/ /\ gw' = [gw EXCEPT ![p] = "unreached"]
          /\ UNCHANGED <<pc, given>>
    /\ UNCHANGED <<fact, saved, marker, timer, lock, guard, revFrom, toolUp,
                   uninstalled, revOk, nonce, faults, replays>>
    /\ Wrote

\* The executor's response to apply. Once the connection is lost, the
\* gateway gets no result, whatever the helper still does.
Got(p, r, code) == toolUp /\ pc[p][r] = code
Lost(p, r) == pc[p][r] = "lost" \/ (~toolUp /\ pc[p][r] \notin {"idle", "r1"})
Clear(p, r) == pc' = [pc EXCEPT ![p][r] = IF @ \in Results THEN "idle" ELSE @]

GwApplyOk(p) ==
    /\ UNCHANGED given
    /\ Request
    /\ gw[p] = "applying"
    /\ Got(p, "apply", "r0")
    /\ gw' = [gw EXCEPT ![p] = "health"]
    /\ Clear(p, "apply")
    /\ UNCHANGED <<fact, saved, marker, timer, lock, guard, revFrom, toolUp,
                   uninstalled, revOk, nonce, faults, replays, lines>>

\* The settlement of an apply in the running gateway starts, before its
\* outcome. The executor answered that the target is not changed ("r1"), or its
\* reply was lost. After a lost reply the apply can still wait for the lock or
\* run on the target, or it has ended with any result, also "r0". So the
\* settlement starts from every state of the apply but idle. It takes the
\* steps of the recovery (RecCancel, RecNonce, RecLock), and GwApplyFailed or
\* GwApplyUnknown ends it. Meanwhile the plan runs and holds the target.
GwSettle(p) ==
    /\ UNCHANGED given
    /\ Serving
    /\ SettleFailed
    /\ gw[p] = "applying"
    /\ pc[p]["apply"] # "idle"
    /\ gw' = [gw EXCEPT ![p] = "settling"]
    /\ rec' = [rec EXCEPT ![p] = "cancel"]
    /\ Clear(p, "apply")
    /\ UNCHANGED <<fact, saved, marker, timer, lock, guard, revFrom, toolUp,
                   uninstalled, revOk, nonce, faults, replays, expired, restarts, lines>>

\* fix_settle: a person repaired the cause and the running gateway takes the
\* steps of the recovery for an unknown plan (RecCancel to RecKeep). With
\* SettleAlone, it starts only while no other plan of the target is pending or
\* runs. The code moves every unknown plan of the target at once. The model
\* moves one (specs/README.md).
GwStartSettle(p) ==
    /\ UNCHANGED given
    /\ Serving
    /\ SettleUnknown
    /\ gw[p] = "unknown"
    /\ SettleAlone => \A q \in Plans \ {p} : gw[q] \notin {"pending"} \cup Running
    /\ gw' = [gw EXCEPT ![p] = "resettling"]
    /\ rec' = [rec EXCEPT ![p] = "cancel"]
    /\ UNCHANGED <<fact, saved, marker, timer, pc, lock, guard, revFrom, toolUp,
                   uninstalled, revOk, nonce, faults, replays, expired, restarts, lines>>

\* outcome apply failed: nothing left the gateway, or the last step of the
\* settlement, inspect pending, does not list the plan. Without SettleFailed,
\* the answer alone gives failed: the helper exited 1 or the request never
\* reached it. With MapUnknown off, no_result and exit 2 are taken as failed.
GwApplyFailed(p) ==
    /\ UNCHANGED given
    /\ Serving
    /\ UNCHANGED <<expired, restarts>>
    /\ \/ /\ gw[p] = "applying"
          /\ \/ ~SettleFailed /\ pc[p]["apply"] = "r1"
             \/ ~MapUnknown /\ (Got(p, "apply", "r2") \/ Lost(p, "apply"))
          /\ UNCHANGED rec
       \/ gw[p] = "unreached" /\ UNCHANGED rec
       \/ /\ gw[p] = "settling"
          /\ rec[p] = "pending"
          /\ toolUp
          /\ saved[p] = "none" /\ timer[p] = "none"
          /\ rec' = [rec EXCEPT ![p] = "no"]
    /\ gw' = [gw EXCEPT ![p] = "failed"]
    /\ Clear(p, "apply")
    /\ UNCHANGED <<fact, saved, marker, timer, lock, guard, revFrom, toolUp,
                   uninstalled, revOk, nonce, faults, replays>>
    /\ MayWrite

\* outcome apply unknown: exit 2, no result, exit 3 (plan_in_use: another
\* run held the plan id or its nonce), a failed confirm, or a lost
\* connection after an ok apply. A settlement can end here at any step: the
\* block is not used, the lock is held, pending lists the plan, or a read
\* failed.
GwApplyUnknown(p) ==
    /\ UNCHANGED given
    /\ Serving
    /\ UNCHANGED <<expired, restarts>>
    /\ IF gw[p] = "settling" THEN rec' = [rec EXCEPT ![p] = "no"] ELSE UNCHANGED rec
    /\ \/ gw[p] = "settling" /\ UNCHANGED pc
       \/ /\ gw[p] = "applying"
          /\ MapUnknown
          /\ Got(p, "apply", "r2") \/ Lost(p, "apply")
          /\ Clear(p, "apply")
       \/ /\ gw[p] = "applying"
          /\ Got(p, "apply", "r3")
          /\ Clear(p, "apply")
       \/ /\ gw[p] = "confirming"
          /\ Got(p, "confirm", "r1") \/ Got(p, "confirm", "r2") \/ Lost(p, "confirm")
          /\ Clear(p, "confirm")
    /\ gw' = [gw EXCEPT ![p] = "unknown"]
    /\ UNCHANGED <<fact, saved, marker, timer, lock, guard, revFrom, toolUp,
                   uninstalled, revOk, nonce, faults, replays>>
    /\ MayWrite

\* The health checks pass: confirm goes out for a plan with a guard delay.
GwSendConfirm(p) ==
    /\ UNCHANGED given
    /\ Request
    /\ gw[p] = "health"
    /\ toolUp
    /\ guard[p]
    /\ pc[p]["confirm"] = "idle"
    /\ gw' = [gw EXCEPT ![p] = "confirming"]
    /\ SetPc(p, "confirm", "wait")
    /\ UNCHANGED <<fact, saved, marker, timer, lock, guard, revFrom, toolUp,
                   uninstalled, revOk, nonce, faults, replays, lines>>

\* outcome apply applied.
GwApplied(p) ==
    /\ UNCHANGED given
    /\ Request
    /\ \/ /\ gw[p] = "health"
          /\ toolUp
          /\ ~guard[p]
          /\ UNCHANGED pc
       \/ /\ gw[p] = "confirming"
          /\ Got(p, "confirm", "r0")
          /\ Clear(p, "confirm")
    /\ gw' = [gw EXCEPT ![p] = "applied"]
    /\ UNCHANGED <<fact, saved, marker, timer, lock, guard, revFrom, toolUp,
                   uninstalled, revOk, nonce, faults, replays>>
    /\ MayWrite

\* outcome apply failed after an ok apply: a health check failed (always,
\* once the connection is lost), and the reverse follows.
GwHealthFailed(p) ==
    /\ UNCHANGED given
    /\ Request
    /\ gw[p] = "health"
    /\ gw' = [gw EXCEPT ![p] = "rev_wait"]
    /\ revFrom' = [revFrom EXCEPT ![p] = "health"]
    /\ UNCHANGED <<fact, saved, marker, timer, pc, lock, guard, toolUp,
                   uninstalled, revOk, nonce, faults, replays>>
    /\ MayWrite

\* fix_reverse of an applied, reverse_failed or unknown plan, when no other
\* plan of the target is pending or running.
GwStartReverse(p) ==
    /\ UNCHANGED given
    /\ Request
    /\ gw[p] \in {"applied", "reverse_failed", "unknown"}
    /\ Exclusive => \A q \in Plans \ {p} : gw[q] \notin {"pending"} \cup Running
    /\ gw' = [gw EXCEPT ![p] = "rev_wait"]
    /\ revFrom' = [revFrom EXCEPT ![p] = IF gw[p] = "unknown" THEN "unknown" ELSE "person"]
    /\ UNCHANGED <<fact, saved, marker, timer, pc, lock, guard, toolUp,
                   uninstalled, revOk, nonce, faults, replays, lines>>

\* intent reverse, and reverse to the executor (also when the intent write
\* failed: the apply intent authorises the reverse).
GwSendReverse(p) ==
    /\ UNCHANGED given
    /\ Request
    /\ gw[p] = "rev_wait"
    /\ gw' = [gw EXCEPT ![p] = "reversing"]
    /\ toolUp => pc[p]["reverse"] \in {"idle"} \cup Results
    /\ IF toolUp
          THEN SetPc(p, "reverse", "wait")
          ELSE SetPc(p, "reverse", "r1")
    /\ UNCHANGED <<fact, saved, marker, timer, lock, guard, revFrom, toolUp,
                   uninstalled, revOk, nonce, faults, replays>>
    /\ MayWrite

\* outcome reverse, with the state of the state map. A reverse that the map
\* gives failed is written unknown when a guard timer can still be armed
\* (a failed health check of a plan with a guard delay) or when the plan
\* was unknown.
RevState(p) ==
    IF pc[p]["reverse"] = "r0" /\ toolUp THEN "reversed"
    ELSE IF pc[p]["reverse"] = "r1"
         THEN IF (revFrom[p] = "health" /\ guard[p]) \/ revFrom[p] = "unknown"
              THEN "unknown" ELSE "reverse_failed"
    ELSE "unknown"

GwReverseDone(p, s) ==
    /\ UNCHANGED given
    /\ Request
    /\ gw[p] = "reversing"
    /\ pc[p]["reverse"] \in Results \/ ~toolUp
    /\ s = RevState(p)
    /\ gw' = [gw EXCEPT ![p] = s]
    /\ Clear(p, "reverse")
    /\ UNCHANGED <<fact, saved, marker, timer, lock, guard, revFrom, toolUp,
                   uninstalled, revOk, nonce, faults, replays>>
    /\ MayWrite

\* The tool's machine loses the target for good: no further request
\* reaches it, and the guard timer is what reverses an unconfirmed step.
Drop ==
    /\ UNCHANGED given
    /\ UNCHANGED RecVars
    /\ toolUp
    /\ toolUp' = FALSE
    /\ UNCHANGED <<fact, saved, marker, timer, pc, lock, gw, guard, revFrom,
                   uninstalled, revOk, nonce, faults, replays, lines>>

-----------------------------------------------------------------------------

(* Recovery at a start of the gateway. A request that the gateway sent     *)
(* before goes on: the executor does not stop it. The settlement of a      *)
(* failed apply in the running gateway takes its steps up to RecLock, and  *)
(* fix_settle takes them all.                                              *)

Target == <<fact, saved, marker, timer, lock>>
Rest == <<guard, revFrom, toolUp, uninstalled, revOk, faults, replays>>
Open == {"unreached", "applying", "health", "confirming", "rev_wait", "reversing",
         "unknown", "reverse_failed"}

\* The gateway ends and starts again. A plan with no apply intent is lost.
\* Nobody reads the results of the old requests. A restart during a settlement
\* leaves the apply intent with no outcome, as one during the apply does. One
\* during a fix_settle leaves the last line of the plan, an outcome unknown.
Restart ==
    /\ UNCHANGED given
    /\ restarts < MaxRestarts
    /\ Serving
    /\ restarts' = restarts + 1
    \* An approved plan can have its apply intent in the record, with nothing sent.
    /\ \E sent \in {"dropped", "unreached"} :
          /\ gw' = [p \in Plans |-> IF gw[p] = "pending" THEN "dropped"
                                    ELSE IF gw[p] = "approved" THEN sent
                                    ELSE IF gw[p] = "settling" THEN "applying"
                                    ELSE IF gw[p] = "resettling" THEN "unknown" ELSE gw[p]]
          /\ rec' = [p \in Plans |-> IF gw'[p] \in Open THEN "cancel" ELSE "no"]
    /\ pc' = [p \in Plans |-> [r \in Roles |->
                 IF pc[p][r] \in Results THEN "idle" ELSE pc[p][r]]]
    /\ UNCHANGED <<Target, Rest, nonce, expired, lines>>

\* apply cancel through the executor: the helper claims the nonce and
\* changes nothing else, with no lock. An executor that lies answers ok and
\* sends nothing ("told" without a claim). A request that fails, an executor
\* that refuses, or a block of a revoked key, for which nothing is sent, gives
\* "asked". The block can be used or expired.
RecCancel(p) ==
    /\ rec[p] = "cancel"
    /\ given' = [given EXCEPT ![p] = TRUE]
    /\ \/ /\ toolUp /\ ~nonce[p] /\ ~expired[p]
          /\ nonce' = [nonce EXCEPT ![p] = TRUE]
          /\ rec' = [rec EXCEPT ![p] = "told"]
       \/ /\ UNCHANGED nonce
          /\ rec' \in {[rec EXCEPT ![p] = v] : v \in {"told", "asked"}}
    /\ UNCHANGED <<Target, Rest, pc, gw, expired, restarts, lines>>

\* inspect nonce, first half: the nonce file. A block that is not used can
\* still run until it expired, so the plan stays unknown before that.
RecNonce(p) ==
    /\ UNCHANGED given
    /\ rec[p] \in {"told", "asked"}
    /\ toolUp
    /\ rec' = [rec EXCEPT ![p] =
          IF nonce[p] \/ (~RecoverReads /\ rec[p] = "told") \/ ~RecoverUsed THEN "lock"
          ELSE IF expired[p] THEN "pending" ELSE "keep"]
    /\ UNCHANGED <<Target, Rest, pc, gw, nonce, expired, restarts, lines>>

\* inspect nonce, second half: the lock.
RecLock(p) ==
    /\ UNCHANGED given
    /\ rec[p] = "lock"
    /\ toolUp
    /\ rec' = [rec EXCEPT ![p] = IF RecoverLock /\ lock # {} THEN "keep" ELSE "pending"]
    /\ UNCHANGED <<Target, Rest, pc, gw, nonce, expired, restarts, lines>>

\* inspect pending: a plan that it does not list is settled. For a settlement
\* in the running gateway, GwApplyFailed is this step. The model does not keep
\* the action of an unknown plan, so a fix_settle can end with either state.
RecPending(p) ==
    /\ UNCHANGED given
    /\ rec[p] = "pending"
    /\ gw[p] # "settling"
    /\ toolUp
    /\ IF saved[p] = "none" /\ timer[p] = "none"
          THEN /\ \E s \in {"failed", "reversed"} :
                    /\ gw[p] # "resettling" => s = IF gw[p] \in {"rev_wait", "reversing", "reverse_failed"}
                                                    THEN "reversed" ELSE "failed"
                    /\ gw' = [gw EXCEPT ![p] = s]
               /\ rec' = [rec EXCEPT ![p] = "no"]
               /\ Wrote
          ELSE /\ rec' = [rec EXCEPT ![p] = "keep"]
               /\ UNCHANGED <<gw, lines>>
    /\ UNCHANGED <<Target, Rest, pc, nonce, expired, restarts>>

\* The plan stays open: also after a read that failed, at any step. For a
\* settlement in the running gateway, GwApplyUnknown is this step. A
\* fix_settle whose outcome line cannot be written ends here too.
RecKeep(p) ==
    /\ UNCHANGED given
    /\ rec[p] # "no"
    /\ gw[p] # "settling"
    /\ rec' = [rec EXCEPT ![p] = "no"]
    /\ gw' = [gw EXCEPT ![p] = IF @ = "reverse_failed" THEN @ ELSE "unknown"]
    /\ IF gw[p] = "resettling" THEN MayWrite ELSE Wrote
    /\ UNCHANGED <<Target, Rest, pc, nonce, expired, restarts>>

Expire(p) ==
    /\ UNCHANGED given
    /\ MaxRestarts > 0 \/ SettleUnknown
    /\ gw[p] # "none"
    /\ ~expired[p]
    /\ expired' = [expired EXCEPT ![p] = TRUE]
    /\ UNCHANGED <<Target, Rest, pc, gw, nonce, rec, restarts, lines>>

-----------------------------------------------------------------------------

Next ==
    \/ \E p \in Plans :
          \/ GwPlan(p) \/ GwDrop(p) \/ GwRefuse(p) \/ GwExpire(p) \/ GwApprove(p)
          \/ GwSendApply(p) \/ GwSettle(p) \/ GwStartSettle(p) \/ GwApplyOk(p) \/ GwApplyFailed(p)
          \/ GwApplyUnknown(p) \/ GwSendConfirm(p) \/ GwApplied(p) \/ GwHealthFailed(p)
          \/ GwStartReverse(p) \/ GwSendReverse(p)
          \/ \E s \in {"reversed", "reverse_failed", "unknown"} : GwReverseDone(p, s)
          \/ ConfirmRun(p) \/ TimerFires(p) \/ Replay(p)
          \/ RecCancel(p) \/ RecNonce(p) \/ RecLock(p) \/ RecPending(p) \/ RecKeep(p)
          \/ Expire(p)
          \/ \E r \in Roles :
                \/ TakeLock(p, r) \/ ApplyCheck(p, r) \/ ApplySave(p, r)
                \/ ApplyArm(p, r) \/ ApplyStep(p, r) \/ ReverseRun(p, r)
                \/ Crash(p, r)
    \/ Reboot \/ Drop \/ UninstallStopTimers \/ UninstallRemove \/ Restart

Spec == Init /\ [][Next]_vars

\* The state that the model checker compares (VIEW in the configs). It leaves
\* out a value that no later step and no invariant reads:
\*  - the count of record lines, which only the conformance check reads,
\*  - given of a plan that has no replay,
\*  - guard of a plan that has no replay, while its apply does not run and the
\*    gateway does not hold it as pending or running,
\*  - revFrom outside of a reverse, which sets it at its start.
GuardRead(p) == p \in Replayed \/ gw[p] \in {"pending"} \cup Running \/ pc[p]["apply"] # "idle"
View == <<fact, saved, marker, timer, pc, lock, gw,
          [p \in Plans |-> GuardRead(p) /\ guard[p]],
          [p \in Plans |-> IF gw[p] \in {"rev_wait", "reversing"} THEN revFrom[p] ELSE "person"],
          toolUp, uninstalled, revOk, nonce, faults, replays, rec, expired, restarts,
          [p \in Plans |-> p \in Replayed /\ given[p]]>>
\* The plans can change places (SYMMETRY in FixFlow.Settle.cfg), so the model
\* checker compares one state for each pair. This is right only while
\*  - Replayed is {} or Plans. FixFlow.cfg replays p1 alone, so it has no
\*    symmetry,
\*  - no step and no invariant names a plan, chooses one or puts them in order,
\*  - the config checks invariants only. A symmetry can hide the violation of a
\*    temporal property.
Sym == Permutations(Plans)

-----------------------------------------------------------------------------
(* Invariants *)

TypeOK ==
    /\ fact \in [Plans -> {"orig", "changed"}]
    /\ saved \in [Plans -> {"none", "orig", "changed"}]
    /\ timer \in [Plans -> {"none", "armed"}]
    /\ uninstalled \in {"no", "stopped", "removed"}
    /\ lines \in Nat

\* No step stays applied without its saved state while no write mode runs.
\* A saved state with the step not applied is allowed: a crash between the
\* rename and the step leaves one, pending lists it, and a reverse restores
\* the same value.
NoHalfApplied ==
    (uninstalled = "no" /\ NoProcess) =>
        \A p \in Plans : fact[p] = "changed" => saved[p] # "none"

\* Once nothing moves (no process, no armed timer, no run in the gateway),
\* an applied step belongs to a plan that is applied (confirmed, or with no
\* guard delay), reverse_failed or unknown: never to a plan that the gateway
\* counts as failed, reversed or not applied, which frees the target. It
\* holds with a replayed apply too: a copy that takes the plan id or the
\* nonce first makes the gateway's apply exit 3, which ends unknown.
Settled == /\ NoProcess
           /\ \A p \in Plans : timer[p] = "none" /\ rec[p] = "no" /\ gw[p] \notin Running \cup {"unreached"}
AppliedConfirmedOrReversed ==
    (uninstalled = "no" /\ Settled) =>
        \A p \in Plans : fact[p] = "changed" => gw[p] \in {"applied", "reverse_failed", "unknown"}

\* A reverse that exits 0 leaves the fact as it was before the apply.
ReverseRestoresFact == \A p \in Plans : revOk[p] => fact[p] = "orig"

\* Two applies of one plan id never both pass the check, and the gateway
\* never runs two plans of the target at once.
PastCheck == {"save", "arm", "step", "save_late"}
OneApplyAtATime ==
    /\ \A p \in Plans : ~(pc[p]["apply"] \in PastCheck /\ pc[p]["replay"] \in PastCheck)
    /\ \A p, q \in Plans : (p # q /\ gw[p] \in Running) => gw[q] \notin Running

\* Once the saved states are removed, no guard timer is left to fire.
NoActAfterUninstall ==
    uninstalled = "removed" => \A p \in Plans : timer[p] = "none"

=============================================================================
