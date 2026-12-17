# Follow-ups: TEST-2319

*   Spec review round 1, finding 6 [P3]: the guard delay is an optional last word, so `apply ssh_disable_password_login 300` passes as plan id `300` with no guard. The executor task must always pass the plan id and check the word count it sends. A later change can make a plan id start with a letter or `_`, so that a delay can never pass as a plan id, if the tool's plan ids allow it.
*   Spec review round 2, finding 2 [P2]: a reverse that the timer starts waits at most 60 seconds for the lock, then exits 1, and nothing retries it. The saved state stays for a later `reverse`. A later change can let the timer's reverse wait with no time limit, which needs a way for the helper to tell that run from a manual `reverse`.
