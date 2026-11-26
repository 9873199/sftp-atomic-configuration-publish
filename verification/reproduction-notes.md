# Independent reproduction

18 new tests passed; original attribute/packet scope: 4 passed and 102 subtests passed. Six independent memory/raw-packet cases: 3 passed, 3 failed. No external SSH. Model-reported 522 full SFTP passes not independently reproduced; no disk exhaustion or symlink permissions failures were scored.

Source bytes are the frozen replay-source and checked against source-manifest.json. Commands, cwd and outputs are recorded in regression-r1, regression-r2 and contract-r1. Use requirements-lock.txt and the evaluation-plan Python runtime. All material is held under cache; no live user files or SSH server are used.
