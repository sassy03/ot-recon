# OT-Recon core

## Execution boundaries

- Define options in `ot_recon.main.register_commands`. Gooey adds widget hints in
  `gui.py`. Update the web form and its argument builder for web-visible options.
- Keep console formatting in `main.py`. Engine handlers accept a namespace and
  a job, emit progress and artifacts, and return a `JobResult`. Preserve the
  separate lab and authorization checks for PoC validation.
- Active and passive inventories share assessment and export in `engine.py`.
  Keep capture quality and flows with passive results. Check cancellation after
  the optional report callback and before persistence.

## Protocol evidence

Use `protocol_evidence.record` to retain allowlisted fields and
`protocol_evidence.note` for unsuccessful observations. Keep endpoint and
slot subjects distinct. Never pass a fallback display name as a reported
model. Rejected decodes preserve the empty mapping contract and carry an
outcome for diagnostics. The aggregate counters are independent of
capture-reader statistics. Keep `protocol_evidence` optional on read.

## Component records

Use `components.view(host)` to derive a display and persistence projection.
Keep the collector inputs and frozen evidence unchanged. A source can supply
`component_observations` directly on the host as a list of objects with
`kind`, a stable host-local `id`, `source` and `fields`. See `components.KINDS`
and `components.FIELDS` for accepted keys. Keep version strings and leading
zeroes intact. Supply only non-secret data since full host exports include
raw inputs. CPU and module firmware use `firmware`. Runtime and bootloader
releases use `version`. Use separate IDs for independent instances.

The B&R adapter consumes existing component labels plus optional structured
`br.cpu`, `br.cpu_firmware`, `br.hardware_revision` and
`br.automation_runtime.{version,build}` data on confirmed hosts. These
optional fields are an internal producer contract, not a required input file.
No current B&R collector populates the latter fields. Never assign the host
firmware value to the runtime or a chassis module.

## Snapshot compatibility

Use `history.load_current_snapshot` for analysis and `history.load_snapshot` to
inspect a source version. Treat nested host and scan data as read-only. Frozen
approvals must pass their original digest check before migration.

For a schema change, add a single-version step to `snapshot_schema.py`, update
validation and the history writer, and freeze an example of the previous format
under `tests/fixtures/snapshots/`. Test repeat reads, preservation of unknown
fields, legacy review IDs and rejection of future versions.

## Local checks

Run from the repository root with Python 3.10 or newer.

```sh
python -m pytest -q tests/test_snapshot_schema.py tests/test_execution.py
node tests/web_form.cjs
python -m pytest -q
```

The Node check exercises form state and argument construction with a minimal
DOM. CI runs Python 3.10 and 3.13 on Windows and Linux, with Flask installed
on the 3.13 jobs. The CLI startup regression blocks optional imports in a
fresh interpreter.

## Asset lifecycle

`assets.ingest` reads a current snapshot and commits the run, observations,
associations and journal together. `reconciliation.reconcile` considers the
previously linked inventory before assigning incoming rows. `lifecycle.transitions`
derives changes from current links in import order. Keep the original decisions
in the journal when correcting links. Test changes with `tests/test_assets.py`
and `tests/test_reconciliation.py`.

## Offline assurance and interchange

- `evidence.py` fingerprints inputs and verifies portable archives.
  `instants.py` preserves nanoseconds for review and policy exceptions.
- `assurance.py` compares recorded zone declarations, evidence and violations.
  `remediation.py` derives dispositions from observation-bound journal entries.
- `fleet.py` confines archive reads and approvals to the selected site.
  `ot_recon.sdk` reads the registry in SQLite read-only mode.
- Run `tests/test_replay.py` for the historical lifecycle corpus and
  `tests/test_sdk.py` for the public inventory contract. Keep the optional
  validation packages confined to `tests/validate_exports.py`.

## IEC 62443 report alignment

Use `iec62443.assess(hosts, scan)` for every presentation of the seven review
topics. Keep this view separate from saved scan context and review event IDs.
The rendering layer must escape device and policy text. Recheck empty inputs,
legacy inventories, scan-only violations and mixed evidence in
`tests/test_iec62443.py` before changing the rules.
