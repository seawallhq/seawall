# Follow-ups: TEST-2319

*   Spec review round 1, finding 6 [P3]: the guard delay is an optional last word, so `apply ssh_disable_password_login 300` passes as plan id `300` with no guard. The executor task must always pass the plan id and check the word count it sends. A later change can make a plan id start with a letter or `_`, so that a delay can never pass as a plan id, if the tool's plan ids allow it.
