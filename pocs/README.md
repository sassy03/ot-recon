# PoC modules (lab-gated)

This directory holds **your own** CVE verification modules. `ot-recon` does
not ship exploit payloads. It gives you a contract, a safe execution
envelope, and an audit trail so you can develop and test checks without
turning a research workflow into an accidental production incident.

## The rule

A module is ordinary Python. Treat one you did not write like any other
untrusted program. The harness cannot make arbitrary code safe; it can
only refuse to run it outside an explicit lab gate and a single private
target.

## Built-in read-only check

`pocs/CVE-2026-136161.py` is a built-in non-destructive check for Siemens
SSA-100665. It identifies the S7 CPU, checks the model/order number and
firmware against the advisory, and sends one valid Read Var request for
input byte I0.0 to see whether the PUT/GET read path answers. It does not
send a malformed request or exploit the vulnerability.

```bash
ot-recon poc validate \
  --module pocs/CVE-2026-136161.py \
  --target 10.20.0.15 \
  --cve CVE-2026-136161 \
  --lab --authorized
```

## Workflow

```bash
# 1. Generate a skeleton for the advisory you are researching
ot-recon poc scaffold --cve CVE-2025-11044 --vendor "B&R Automation"

# 2. Implement check() (read-only!), then inspect metadata statically
ot-recon poc list

# 3. Ask whether the CVE is even applicable to a scanned host (no traffic)
ot-recon poc assess --cve CVE-2025-11044 --host host.json

# 4. Run your check against ONE authorised private lab host
ot-recon poc validate \
  --module pocs/CVE-2025-11044.py \
  --target 10.20.0.15 \
  --lab --authorized \
  --context host.json
```

## Module contract

```python
META = {
    "cve": "CVE-2025-11044",
    "name": "ANSL traffic check",
    "vendor": "B&R Automation",
    "affected": "Automation Runtime < 6.5",
    "description": "What the check proves, and what it does not.",
    "author": "Your team",
    "references": ["https://..."],
    "safety": {
        "destructive": False,        # must be False for the harness
        "requires_lab": True,
        "single_target_only": True,
        "timeout_s": 30,             # capped at 300 by the harness
    },
}


def check(target, context):
    """Read-only verification. Return:

    {
      "applicable": True | False | None,
      "evidence": "what you observed",
      "details": {...},              # optional
    }

    `context` is the host dict from the scan (vendor/model/firmware/ports).
    """
```

## Safety gates

A `validate` run is refused unless **all** of these hold:

- `--lab` and `--authorized` are both passed;
- the target is exactly one private/loopback IPv4 address (no subnets,
  hostnames or public addresses, and no `--force` override);
- the module does not declare `safety.destructive = True` (unless
  `--allow-destructive` is passed for a disposable lab);
- `--cve` (when given) matches `META["cve"]`.

Every accepted or refused run is written to `output/audit/poc_*.jsonl`.

## Writing a good check

- Prefer a single read-only request that distinguishes "vulnerable" from
  "patched" from "unknown".
- Never change device state, write files, change modes, flood, or fuzz.
- Talk only to `target`; do not scan the surrounding subnet.
- Return `applicable: None` when you genuinely cannot tell. An honest
  "inconclusive" is more useful than a false positive.
- Keep the check under `META["safety"]["timeout_s"]`.
- Use `ot-recon poc assess` first: if the static preconditions are
  `not_applicable`, there is nothing to validate.

## What this harness does *not* do

- It does not ship, generate, or fetch exploit code.
- It does not run against production networks by design.
- It does not bypass the scope allowlist or the single-host gate.
- It does not make a destructive module safe.
