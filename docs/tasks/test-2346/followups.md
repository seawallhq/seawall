# Follow-ups: TEST-2346

*   [P3] From spec review round 2: `fix_reverse` refuses `target_busy` only for another plan of the target that is pending or running. When a newer plan of the same target ended `unknown`, a reverse of an older `applied` plan still runs while the target's state is not known. Fix: decide in the `recover.rs` task whether `fix_reverse` counts a plan that ended `unknown` (or `reverse_failed`) as `target_busy`, weighed against blocking a reverse that the owner needs.
