------------------------------ MODULE SignedPlans ------------------------------
(***************************************************************************)
(* Approver-signed plans: the gateway's checks at fix_approve, with the    *)
(* revoked keys read at each fix_approve, and the helper's checks of a     *)
(* signed block: the signature over the exact block by an enrolled key,    *)
(* the expiry read before the lock and again under it, and the nonce file  *)
(* created with O_EXCL as the first change under the lock, in a folder     *)
(* that survives a restart and that apply prunes. apply also compares the  *)
(* checksum of its own recipe with the signed one before the lock. apply   *)
(* cancel makes the same checks, except that one, and creates the file     *)
(* without the lock. The gateway asks for it at its start, for an          *)
(* unfinished plan, and while it runs, after an apply that failed or got   *)
(* no answer and in fix_settle, for an unknown plan. It reads the revoked  *)
(* keys first.                                                             *)
(*                                                                         *)
(* It follows docs/designs/check_library.md, "Approver-signed plans", and  *)
(* the code of crates/helper/src/signature.rs, write.rs, runner.rs and     *)
(* saved.rs, of crates/protocol/src/recipe.rs, and of                      *)
(* crates/gateway/src/approvers.rs and recover.rs. The adversary is a      *)
(* compromised gateway or executor: it can send any signed block it saw    *)
(* again, alter a block, drop or replace its signature, run two applies at *)
(* once, and restart the helper between the check and the apply. The       *)
(* helper on the target can have another recipe than the one that the      *)
(* approver signed.                                                        *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Blocks,                 \* the plan blocks, each with its own nonce
    Enrolled,               \* the keys of the target's approvers file
    Rogue,                  \* a key that the adversary holds, enrolled nowhere
    Slots,                  \* the helper processes that can run at once
    MaxClock,               \* the last tick of the clock
    Day,                    \* how long after its not-after a nonce file is kept
    HelperRecipes,          \* the recipes that a helper process can have, "signed" for the signed one
    \* Each guard below is TRUE in SignedPlans.cfg. A seeded config sets
    \* one of them to FALSE and expects the violation of the invariant it
    \* protects.
    CheckSignature,         \* OnlyValidPlansApply: the signature is checked before the lock
    CheckRecipe,            \* OnlySignedRecipeApplies: apply compares its own recipe with the block's
    ClaimNonce,             \* OnlyValidPlansApply: the nonce file is created with O_EXCL
    RecheckExpiry,          \* OnlyValidPlansApply: the clock is read again under the lock
    CancelClaims,           \* OnlyValidPlansApply: apply cancel creates the nonce file before it exits 0
    CancelChecks,           \* OnlySignedBlocksClaim: apply cancel makes the checks of apply first
    ReadRevokedEachApprove, \* RevokedKeyStops: the gateway reads the revoked keys at each fix_approve
    RecoveryReadsRevoked    \* RevokedKeyStops: the gateway reads the revoked keys before it sends a cancel

ASSUME Blocks \subseteq Nat /\ Day \in Nat /\ MaxClock \in Nat

\* The not-after time of block b: the blocks expire at different times.
NotAfter(b) == 2 * b - 1

\* A message on the helper's standard input: a block, the key that signed
\* it ("none" for no signature) and whether a byte of the block changed.
Messages == [block : Blocks, signer : Enrolled \cup {Rogue, "none"}, altered : BOOLEAN]

VARIABLES
    clock,      \* the target's clock
    revoked,    \* the fingerprints in the approvers-revoked file of the tool's machine
    gwRevoked,  \* the revoked keys as the gateway last read them
    signedBy,   \* the blocks that an approver signed, and with which key
    seen,       \* the signed messages that left the gateway: the adversary can resend them
    gwBad,      \* the gateway sent a block signed by a key that was revoked then
    pc,         \* pc[s]: "idle", "checked" (before the lock) or "locked"
    msg,        \* msg[s]: the message of the helper process in slot s
    lock,       \* the slots that hold the lock of the write modes
    nonces,     \* the nonce files: the blocks whose nonce is claimed and not pruned
    used,       \* the blocks that ever applied a change or were cancelled (never pruned)
    applied,    \* every apply that changed the target: [block, ok]
    runs,       \* runs[s]: the recipe of the helper process in slot s, "signed" when it is idle
    otherRan    \* a helper process applied another recipe than the signed one

vars == <<clock, revoked, gwRevoked, signedBy, seen, gwBad, pc, msg, lock,
          nonces, used, applied, runs, otherRan>>

Idle == [block |-> CHOOSE b \in Blocks : TRUE, signer |-> "none", altered |-> FALSE]

Init ==
    /\ clock = 0
    /\ revoked = {}
    /\ gwRevoked = {}
    /\ signedBy = {}
    /\ seen = {}
    /\ gwBad = FALSE
    /\ pc = [s \in Slots |-> "idle"]
    /\ msg = [s \in Slots |-> Idle]
    /\ lock = {}
    /\ nonces = {}
    /\ used = {}
    /\ applied = {}
    /\ runs = [s \in Slots |-> "signed"]
    /\ otherRan = FALSE

-----------------------------------------------------------------------------
(* The approver and the gateway *)

\* The approver signs the block b with an enrolled key, once.
Sign(b) ==
    /\ \A x \in signedBy : x[1] # b
    /\ \E k \in Enrolled :
          /\ signedBy' = signedBy \cup {<<b, k>>}
    /\ UNCHANGED <<clock, revoked, gwRevoked, seen, gwBad, pc, msg, lock, nonces,
                   used, applied, runs, otherRan>>

\* A person revokes a key on the tool's machine. The target's approvers
\* file keeps it until a person removes the line there.
Revoke(k) ==
    /\ k \in Enrolled \ revoked
    /\ revoked' = revoked \cup {k}
    /\ UNCHANGED <<clock, gwRevoked, signedBy, seen, gwBad, pc, msg, lock, nonces,
                   used, applied, runs, otherRan>>

\* fix_approve: the gateway reads the revoked keys, refuses key_revoked and
\* plan_expired, and sends the signed block to the executor.
Approve(b, k) ==
    /\ <<b, k>> \in signedBy
    /\ clock <= NotAfter(b)
    /\ LET known == IF ReadRevokedEachApprove THEN revoked ELSE gwRevoked IN
          /\ gwRevoked' = known
          /\ k \notin known
    /\ seen' = seen \cup {[block |-> b, signer |-> k, altered |-> FALSE]}
    /\ gwBad' = (gwBad \/ k \in revoked)
    /\ UNCHANGED <<clock, revoked, signedBy, pc, msg, lock, nonces, used, applied,
                   runs, otherRan>>

\* The recovery at a start of the gateway, and in the running gateway the
\* settlement of a failed apply and fix_settle: it reads the revoked keys and sends the block with
\* the request cancel. After a start, the executor can get the block for the
\* first time then, when fix_approve stopped before it sent it. A key that the
\* gateway does not know and a list that it cannot read count as revoked. The
\* model leaves out the record and the outcome of the apply, so this action can
\* take any signed block at any time.
Recover(b, k) ==
    /\ <<b, k>> \in signedBy
    /\ clock <= NotAfter(b)
    /\ IF RecoveryReadsRevoked
       THEN gwRevoked' = revoked /\ k \notin revoked
       ELSE UNCHANGED gwRevoked
    /\ seen' = seen \cup {[block |-> b, signer |-> k, altered |-> FALSE]}
    /\ gwBad' = (gwBad \/ k \in revoked)
    /\ UNCHANGED <<clock, revoked, signedBy, pc, msg, lock, nonces, used, applied,
                   runs, otherRan>>

-----------------------------------------------------------------------------
(* The helper *)

\* The checks that change nothing, before the lock: signature present,
\* over the exact block, by a key of the approvers file, and not expired
\* (nor more than 7 days and 5 minutes ahead, which the small clock leaves
\* out). A failed check refuses with exit 64 and leaves no nonce file.
Valid(m) == m.signer \in Enrolled /\ ~m.altered /\ <<m.block, m.signer>> \in signedBy
Adversary ==
    seen \cup [block : Blocks, signer : {Rogue, "none"}, altered : BOOLEAN]
         \cup {[m EXCEPT !.altered = TRUE] : m \in seen}

Start(s, m, r) ==
    /\ pc[s] = "idle"
    /\ m \in Adversary
    /\ msg' = [msg EXCEPT ![s] = m]
    /\ pc' = [pc EXCEPT ![s] = IF (CheckSignature => Valid(m)) /\ clock <= NotAfter(m.block)
                                     /\ (CheckRecipe => r = "signed")
                                  THEN "checked" ELSE "idle"]
    /\ runs' = [runs EXCEPT ![s] = IF pc'[s] = "checked" THEN r ELSE "signed"]
    /\ UNCHANGED <<clock, revoked, gwRevoked, signedBy, seen, gwBad, lock, nonces,
                   used, applied, otherRan>>

TakeLock(s) ==
    /\ pc[s] = "checked"
    /\ lock = {}
    /\ lock' = {s}
    /\ pc' = [pc EXCEPT ![s] = "locked"]
    /\ UNCHANGED <<clock, revoked, gwRevoked, signedBy, seen, gwBad, msg, nonces,
                   used, applied, runs, otherRan>>

\* First under the lock: the clock again, then the nonce file with O_EXCL,
\* then the removal of the files whose not-after passed more than Day ago,
\* then the preconditions and the step. From the nonce file on, the block is
\* used, also when a precondition or its step fails. The model leaves out the
\* preconditions, and the wait of a firewall step for the lock of the table
\* files with the clock read after it: a run that they end changes nothing,
\* like Cancel.
Claim(s) ==
    /\ pc[s] = "locked"
    /\ LET b == msg[s].block IN
       IF (RecheckExpiry /\ clock > NotAfter(b)) \/ (ClaimNonce /\ b \in nonces)
       THEN UNCHANGED <<nonces, used, applied, otherRan>>
       ELSE /\ nonces' = {c \in nonces \cup {b} : clock <= NotAfter(c) + Day}
            /\ used' = used \cup {b}
            /\ applied' = applied \cup
                 {[block |-> b,
                   ok |-> Valid(msg[s]) /\ clock <= NotAfter(b) /\ b \notin used]}
            /\ otherRan' = (otherRan \/ runs[s] # "signed")
    /\ runs' = [runs EXCEPT ![s] = "signed"]
    /\ pc' = [pc EXCEPT ![s] = "idle"]
    /\ lock' = {}
    /\ UNCHANGED <<clock, revoked, gwRevoked, signedBy, seen, gwBad, msg>>

\* apply cancel: the checks of apply before the lock, then the nonce file with
\* O_EXCL. It takes no lock, changes nothing else and removes no old file. A
\* block that it cancelled never applies later.
Cancel(m) ==
    /\ m \in Adversary
    /\ (CancelChecks => Valid(m)) /\ clock <= NotAfter(m.block)
    /\ m.block \notin nonces
    /\ nonces' = IF CancelClaims THEN nonces \cup {m.block} ELSE nonces
    /\ used' = used \cup {m.block}
    /\ UNCHANGED <<clock, revoked, gwRevoked, signedBy, seen, gwBad, pc, msg, lock, applied,
                   runs, otherRan>>

\* The helper is killed or the target restarts: the processes end and the
\* lock goes. The nonce folder is on disk and stays.
Restart ==
    /\ \E s \in Slots : pc[s] # "idle"
    /\ pc' = [s \in Slots |-> "idle"]
    /\ lock' = {}
    /\ runs' = [s \in Slots |-> "signed"]
    /\ UNCHANGED <<clock, revoked, gwRevoked, signedBy, seen, gwBad, msg, nonces,
                   used, applied, otherRan>>

Tick ==
    /\ clock < MaxClock
    /\ clock' = clock + 1
    /\ UNCHANGED <<revoked, gwRevoked, signedBy, seen, gwBad, pc, msg, lock,
                   nonces, used, applied, runs, otherRan>>

Next ==
    \/ \E b \in Blocks : Sign(b)
    \/ \E k \in Enrolled : Revoke(k)
    \/ \E b \in Blocks, k \in Enrolled : Approve(b, k)
    \/ \E b \in Blocks, k \in Enrolled : Recover(b, k)
    \/ \E s \in Slots :
          \/ \E m \in Adversary, r \in HelperRecipes : Start(s, m, r)
          \/ TakeLock(s)
          \/ Claim(s)
    \/ \E m \in Adversary : Cancel(m)
    \/ Restart
    \/ Tick

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
(* Invariants *)

\* A change happens only for a block that an enrolled key signed, unaltered,
\* before its not-after at the second clock read, and whose nonce never
\* applied before: also with two applies at once, a restart between the
\* check and the apply, and the pruning of old nonce files.
OnlyValidPlansApply == \A a \in applied : a.ok

\* Only a block that an approver signed gets a nonce file, so nobody else can
\* use up a plan or fill the folder.
OnlySignedBlocksClaim == \A b \in nonces : \E x \in signedBy : x[1] = b

\* Once a key is revoked, the gateway sends no block signed by it, neither in
\* fix_approve nor in a cancel, at its start, after a failed apply or in
\* fix_settle. A block
\* that it sent before can still reach a target
\* through a compromised executor until its not-after: the design's known
\* gap, which this invariant does not cover.
RevokedKeyStops == ~gwBad

\* A step changes the target only when the recipe of the helper process is the
\* one that the approver signed.
OnlySignedRecipeApplies == ~otherRan

-----------------------------------------------------------------------------
\* The state that the model checker compares (VIEW in the configs, but not in
\* the conform config). It leaves out only what no step and no invariant reads:
\*  - gwRevoked, when both guards that read the revoked keys afresh are on.
\*    Then Approve and Recover write it and never read it,
\*  - msg of an idle slot. TakeLock and Claim need a slot that is not idle,
\*    and Start writes msg before the slot leaves idle,
\*  - which applies are in applied. Claim only adds to the set, and only
\*    OnlyValidPlansApply reads it: the view keeps the value of the invariant.
\*    The invariant stays false once it is false. The ok of a new apply comes
\*    from used, not from applied.
\* A step or an invariant that reads one of these needs it here first.
View == <<clock, revoked,
          IF ReadRevokedEachApprove /\ RecoveryReadsRevoked THEN {} ELSE gwRevoked,
          signedBy, seen, gwBad, pc,
          [s \in Slots |-> IF pc[s] = "idle" THEN Idle ELSE msg[s]],
          lock, nonces, used, OnlyValidPlansApply, runs, otherRan>>

=============================================================================
