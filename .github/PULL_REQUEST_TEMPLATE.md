## Description
Please include a summary of the changes and the related issue. Please also include relevant motivation and context.

## Type of Change
- [ ] Bug fix (non-breaking change which fixes an issue)
- [ ] New feature (non-breaking change which adds functionality)
- [ ] Breaking change (fix or feature that would cause existing functionality to not work as expected)
- [ ] Security / Isolation hardening
- [ ] Documentation update

## How Has This Been Tested?
Please describe the checks and tests that you ran to verify your changes:
- [ ] Static syntax, import & type checks (`python3 scripts/typecheck.py`)
- [ ] Parallel test suite (`python3 scripts/run_tests_parallel.py --workers 4`)
- [ ] Manual CLI / Daemon / Web UI verification (`aios ...`)

## Checklist
- [ ] My code follows the style guidelines of this project (Python 3.12+ typed, clean imports)
- [ ] I have performed a self-review of my code
- [ ] I have updated the documentation (`README.md`, `CHANGELOG.md`, or `docs/`) accordingly
- [ ] My changes generate no new warnings, errors, or orphan daemons
- [ ] I have added tests that prove my fix is effective or that my feature works
- [ ] Security, RBAC, policy, and hash-chained audit invariants are preserved
- [ ] MIT License (`Copyright (c) 2026 kivitas` / `SPDX-License-Identifier: MIT`) headers are included where applicable
