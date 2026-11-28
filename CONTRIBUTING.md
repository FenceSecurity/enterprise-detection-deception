# Contributing

Keep each change focused on a demonstrable security behavior. Add labeled synthetic positive and negative scenarios, document collection prerequisites and blind spots, and run:

```bash
python -m pip install -r requirements.txt
python -m unittest discover -s tests -v
python -m detection_lab validate
python -m detection_lab test --output evidence/local
```

Validate rule syntax with upstream pySigma in the Python 3.12 CI environment:

```bash
python -m pip install --require-hashes -r tools/requirements.txt
python scripts/validate_sigma.py
```

`tools/requirements.in` declares the validation tools; `tools/requirements.txt` locks their complete dependency tree and distribution hashes so the dependency scanner can inspect it. Regenerate the lock after a reviewed tool update using `uv pip compile tools/requirements.in --python-version 3.12 --generate-hashes --output-file tools/requirements.txt`, then repeat the parser and unit checks. The runtime-only `requirements.txt` remains separate.

For Windows changes, run `tests/Windows-Smoke.ps1` on a disposable Windows machine and describe the exact OS/PowerShell version. Do not claim that syntax parsing verifies actual filesystem, auditing or SIEM behavior. The smoke test exercises only an isolated temporary directory and never changes audit policy.

For Terraform changes, format and validate the pinned module, then use tenant plan/test evidence only in a separately authorized private lab. No tenant secrets belong in repository CI. Use the saved reviewed plan for any authorized apply.

Rules are UTF-8 YAML with stable UUIDv4 IDs, sources, ATT&CK tags, explicit logsource and realistic false positives. Change the ID if the rule's detection meaning materially changes. The local evaluator must reject unsupported syntax; do not add a silent fallback that makes a broken rule appear tested.

Use synthetic data in PRs. Keep inventory, state, real XML/EVTX, authentication material, exception details and live incident records private. Preserve accurate validation scope in READMEs and evidence. Avoid adding badges that claim unobserved CI or deployment results.
