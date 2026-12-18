# Follow-ups: TEST-2347

*   [P2] From spec review round 2: a plan that ended `applied` but lost its outcome line (a crash after `confirm`, or a lost reply to a `confirm` that ran) is restored `unknown` at every start, because the helper's saved state stays after `confirm` and `pending` lists it. Today the way out is `fix_reverse`, then a new plan. Fix: a helper fact that tells an armed timer from a confirmed saved state, so recovery can settle such a plan `applied`.
