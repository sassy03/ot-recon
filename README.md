# OT-Recon: Industrial Cybersecurity Reconnaissance & Vulnerability Assessment

[![Python Version](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)
[![License](https://img.shields.io/badge/license-Proprietary-red.svg)]()
[![Architecture](https://img.shields.io/badge/architecture-Purdue%20ISA--95-orange.svg)]()

**OT-Recon** supports OT and ICS asset inventory, passive traffic analysis,
and evidence-based security review. Native inspection covers **Siemens S7**,
**EtherNet/IP** and **Modbus TCP**. Active work requires site authorization
and an assessment of operational constraints.

For detailed operational specifications, protocol packet flows, and architectural deep-dives, see the [Full Technical Documentation & Operations Manual](docs/DOCUMENTATION.md).

---

## Key Capabilities

* **Native Read-Only Deep Protocol Inspection (`--deep`)**:
  * **Siemens S7comm** records module identification, installed firmware and bootloader separately when available. Mode transitions, selector position and reported protection have distinct meanings.
  * **EtherNet/IP and CIP** report device identity and, on supported equipment, separate chassis module observations. An incomplete list cannot establish which slots are empty.
  * **Modbus TCP** uses basic device identification across vendors. The usual fields are vendor, product code and revision.
  * See [protocol evidence and limitations](docs/DOCUMENTATION.md#3-protocol-evidence-and-limitations) for retained fields and limitations.
* **Purdue Model (ISA-95) Hierarchy Mapping**:
  * Automatically classifies discovered industrial nodes into **L1 Safety (SIS)**, **L1 Basic Process Control**, **L2 Supervisory / HMI**, **L3 Operations / SCADA**, or **Unclassified / IT Hosts**.
* **[IEC 62443 Evidence and Control Alignment](docs/DOCUMENTATION.md#6-iec-62443-evidence-and-control-alignment)**
  * Review all seven foundational requirements with recorded observations, sources, limitations and verification steps.
  * FR 5 uses recorded zone and conduit evidence. Host scores exclude segmentation.
  * The report makes no conformity or security level determination. Missing observations remain unknown.
* **Visual Modular Chassis Rack Enclosure**:
  * Shows enumerated chassis modules by slot, role and firmware. Unobserved slots and module health remain unknown.
* **High-Impact Operational Risk Alerts**:
  * Review reported selector positions and protection settings with plant engineering. Effective programming permissions remain unverified.
* **Multi-Layer Safety Guardrails**:
  * Strict CIDR scope whitelisting, non-routable private space validation, automated scanner exclusion, polite timing profiles (`T2`, 200ms delay), and fail-closed JSONL audit logging (`output/audit/`).
* **Air-Gap Ready, Zero-Script HTML Reports**:
  * Self-contained HTML reports adhering strictly to `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'`. No remote assets or JavaScript are needed. Treat exported reports as sensitive site data.
  * Single-host reports highlight the model, firmware, saved score driver and coverage. Multi-host reports rank assets. Use the section links to inspect evidence, recommended actions and change limitations.
  * HTML exports select an earlier assessment with matching scope and acquisition settings. Use `report --baseline` to select a specific comparison or `--no-diff` to omit change review.
  * **Evidence & reviews** shows identity completeness, conflicts, local decisions, carried decisions and reasons for reopening. Local history exports include operator notes. Regenerate a report to refresh its review status.
  * [Report layout and printing](docs/DOCUMENTATION.md#reading-the-html-report)

---

## Quick Start

### Installation

```bash
# Clone the repository and install dependencies
git clone https://github.com/your-org/ot-recon.git
cd ot-recon
python -m pip install -e .

# Optional: Install GUI and live NVD API support (use the same Python you run the tool with)
python -m pip install -e ".[gui,cve-live]"

# Optional: Rockwell tag listing and values for `ot-recon tags` (needs pycomm3)
python -m pip install -e ".[tags]"
```

All scan artifacts (nmap XML, reports, history snapshots, audit log, NVD cache)
are written under `output/` in the project directory. Point them elsewhere -
required when running from an installed copy rather than a checkout - with the
`OT_RECON_OUTPUT_ROOT` environment variable:

```bash
export OT_RECON_OUTPUT_ROOT=/var/lib/ot-recon   # PowerShell: $env:OT_RECON_OUTPUT_ROOT="D:\ot-recon-data"
```

### CVE sources and NVD diagnostics

Local rules run first. For `scan` or `passive`, `--cve-live` uses a fresh NVD
cache entry when available (seven days by default, including empty results).
Use `--cve-refresh` to enable NVD and bypass earlier entries. Both choices
are available in the web form. Online requests send vendor and model text
to NVD, including when analysing a capture.

Set `NVD_API_KEY` in the environment of the process that starts OT-Recon.
Restart an already-running terminal, GUI or web server after changing its
environment. A key alone leaves lookup disabled. The job log distinguishes
a configured key from anonymous access and counts live, cached, failed and
skipped lookups. Check each host for duplicate and firmware exclusions.
The report and Web quality panel show the original retrieval time in UTC,
cache decision, configured lifetime and entry age at lookup where recorded.
An empty or incomplete response leaves advisory coverage inconclusive.
See the [CVE source guide](docs/DOCUMENTATION.md#cve-correlation-architecture).

### CVE applicability evidence

In **Findings**, use **Applicability evidence** to filter CVE occurrences
by **supported**, **limited**, **conflicting** or **unrecorded**. Open a
finding to see which checks were met, missing or unmet and which evidence
conflicts. The original rule verdict, operator decision, source quality
and severity remain separate. A product-only rule can have high legacy
rule confidence while firmware applicability remains unresolved.
See [interpreting applicability evidence](docs/DOCUMENTATION.md#cve-applicability-evidence).

### Advisory evidence

In **Findings**, filter by **Advisory metadata** and open an occurrence.
The panel and engineering report distinguish local and NVD sources,
publication, modification and retrieval times, missing evidence and the
last eight revisions observed in the product cache. A repeated local
and NVD match retains both sources on one finding. Metadata completeness
cannot establish applicability. See [advisory history](docs/DOCUMENTATION.md#advisory-source-quality-and-revisions).

### Read-only SNMP monitoring inventory

The optional scan argument `--snmp-inventory FILE` reads a vendor-independent
JSON export from an existing monitor. The GUI and web scan form accept the
same local file. The import adds no device requests and requires no credentials,
SNMP library or UDP scan. It does not perform live SNMP polling.

Only IPs already in the scan results receive a record. Check its timestamp
before relying on it, especially after address reuse. See the
[SNMP inventory format](docs/DOCUMENTATION.md#36-snmp-monitoring-inventory)
for the accepted fields and an example.

### Protocol identity evidence

Inspect **Protocol identity evidence** in the web workspace or expand a
host in the HTML report. Modbus product codes, names and models stay
separate. CIP codes retain their endpoint or chassis slot. S7 names, module
type and order-number records retain their sources. Inspection uses the
existing responses and adds no device requests.

JSON, CSV and asset history retain optional `protocol_evidence` rows.
Review incomplete, conflicting or missing replies alongside coverage.
[Protocol diagnostics](docs/DOCUMENTATION.md#35-protocol-identity-evidence)
explains the 32-row limit per host and protocol, provenance, privacy and
comparison with older snapshots.

### Component inventory

Active and passive inventory results automatically group existing evidence
by component. No additional command, export or network request is needed.
Open **Component inventory** in a report or select **Asset explorer >
Persistent assets > Inspect > Components** to compare linked observations.

For confirmed B&R devices the existing service labels identify SDM, mapp
View and mapp Cockpit when observed. **Service presence alone leaves CPU
model, CPU firmware and Automation Runtime version unresolved.** The current
B&R collector does not retrieve those details. The framework keeps explicit
runtime, CPU, bootloader and module versions separate when supplied.
See [component inventory](docs/DOCUMENTATION.md#37-component-inventory).

### Identity evidence and conflicts

Open a host's **Evidence & checks performed** section in HTML to see the source,
value, observation count and UTC time range for each identity attribute. The
inventory keeps its existing selection rules. A warning appears above the
findings when observations disagree, even if the selected value never changed.

For example, two different firmware revisions reported for the same IP in a
capture produce an identity conflict. Check the sources before assuming an
upgrade or replacement. A gateway can represent several devices.

JSON reports, web job data and snapshots include `identity_evidence` and
`identity_conflicts`. Inventory CSV adds these as trailing JSON columns when
present. See [identity provenance](docs/DOCUMENTATION.md#identity-provenance)
for the comparison rules and compatibility details.

### Change Detection (drift)

Snapshots are saved on every run. Ask for the changes only, worst first:

```bash
# What changed between the two most recent snapshots
python -m ot_recon.main drift

# Compare a specific baseline against the latest, machine-readable, exiting 3 on high drift
python -m ot_recon.main drift --baseline 20261120_090000 --format json --fail-on high

# Compare a fresh scan against a known-good baseline, feeding the HTML delta view
python -m ot_recon.main scan 192.168.10.0/24 --compare 20261120_090000 --fail-on-drift high
```

**Interpret drift in light of coverage.** If a PLC disappears from a passive
capture, OT-Recon reports `device_unobserved`. If its firmware becomes unreadable,
it reports `identity_unavailable`. Both are informational. Two different known, uncontested
firmware values still produce a high-severity change. A finding that disappears
under reduced coverage gets `resolution_unverified`.

Comparisons flag differences in acquisition mode, scope and assessment settings.
When neither snapshot has scan metadata, legacy comparison rules apply.
See [comparison semantics](docs/DOCUMENTATION.md#9-historical-tracking--delta-engine-scan-diffs)
for the event contract and limitations. `--fail-on-drift` and `--fail-on` exit **3**
when the configured threshold is reached. In **Workflows & jobs**, select
**Drift threshold** for a drift review or enter a comparison baseline for
a scan or capture. Reaching the threshold leaves the web job completed,
with the assessment outcome, limitations and saved files available.

Push those deltas somewhere a human will see them instead of leaving them in a
log file:

```bash
# Ticketing / chat / SOAR webhook: POSTs the verdict as JSON when there is any drift
python -m ot_recon.main drift --baseline 20261120_090000 --fail-on high \
  --webhook https://hooks.example.com/ot-drift

# CSV event rows for a spreadsheet or a downstream importer
python -m ot_recon.main drift --baseline 20261120_090000 --format csv > drift.csv
```

The webhook payload includes `tool`, `kind`, `baseline`, `hosts`, `worst`, `counts`,
`events` and, when applicable, `limitations`. It is sent when at least one event exists (`--webhook-timeout`, default 5s).
Delivery is best-effort by design: a dead endpoint prints `[-] Drift webhook
failed: ...` on stderr and leaves the exit code alone, because gating belongs to
`--fail-on`. `--format json`/`--format csv` write only the payload to stdout (the
human context lines move to stderr) so the output can be piped as is.

### Offline evidence packages

New snapshots carry assessment fingerprints. Passive runs also hash the capture
in a second streaming pass. Package a snapshot and keep its returned SHA-256
in a separate trusted record. Replace the sample timestamp and digest.

```bash
ot-recon evidence pack --snapshot 20261120_090000 --out output/evidence.zip
ot-recon evidence verify --bundle output/evidence.zip --sha256 YOUR_RECORDED_DIGEST
```

Optional `--capture FILE` includes a matching original capture. Treat packages
as sensitive, unencrypted data. See [evidence integrity](docs/DOCUMENTATION.md#evidence-integrity).

### Persistent asset identity

Import saved snapshots in observation order. Each site has an independent
registry. These commands are offline and return JSON.

```bash
ot-recon assets reconcile --site line1 --snapshot 20261120_090000
ot-recon assets list --site line1
ot-recon assets conflicts --site line1
ot-recon assets timeline --site line1 --id ASSET-000001 --out output/asset.html
```

Use the returned ID. Automatic continuity requires a matching vendor, serial
and IP without conflicting evidence. Review possible replacements, moves and
uncertain matches before assigning them. The desktop and web forms expose the
same actions. See [the asset workflow](docs/DOCUMENTATION.md#asset-registry)
for decisions, corrections and data retention.

### Asset 360° and engineering dossiers

Open **Asset explorer → Persistent assets → Inspect** for the linked identity,
components, coverage, changes, site baselines and remediation history. Choose
**HTML dossier** or **PDF dossier** to prepare a single-asset export, then
review and start the workflow. Use the site's actual identifier.

```bash
ot-recon assets dossier --site line1 --id ASSET-000001 --dossier-format html
ot-recon assets dossier --site line1 --id ASSET-000001 --dossier-format pdf
```

The [Asset 360° workflow](docs/DOCUMENTATION.md#persistent-asset-dossiers)
explains ownership, engineering references and evidence limitations.

### Integration exports

Use `ot-recon assets export --site line1 --format inventory --out inventory.json`
for the versioned interchange format. The [SDK reference](docs/DOCUMENTATION.md#inventory-sdk)
covers read-only Python access, declarative CMDB mappings and STIX CVE references.

### Offline fleet

`ot-recon assets fleet` summarizes all registered sites. Use `assets runs --site line1`
to list that site's archived snapshots. Reconciliation retains a full snapshot
in the registry independently of history pruning. See [fleet operations](docs/DOCUMENTATION.md#offline-fleet)
for verified package import, storage and site-specific approvals.

### Host triage

New assessments use `host-triage-v1`. The highest eligible finding sets
`risk_score` (Critical 100, High 75, Medium 50, Low 25, Info 0). Repeated
findings and inferred device type cannot inflate the band. Review pending
advisories, coverage, segmentation and site consequences separately.
Zero means no scored exposure was established.

These project-defined ranks do not estimate probability or financial loss.
Check [score methodology and sources](docs/DOCUMENTATION.md#score-methodology)
before comparing historical scores or changing alert thresholds. Assessment
JSON retains the old total under `score_explanation.legacy.score`. SDK v1
and its CMDB exports retain the old scale.

### Risk register

In the Web UI open **Findings** to review saved occurrences. Choose
**Prepare reconciliation** to link an assessment to a site through Workflows.
Select that site in **Findings** to manage ownership, deadlines, expiring
acceptances and evidence-based closure. Technical decisions and remediation
remain independent. See the [Findings workflow](docs/DOCUMENTATION.md#findings-and-remediation-center).

Use `ot-recon assets risks --site line1 --id ASSET-000001` after reconciliation
to inspect evidence, score contributions and decisions. The [remediation
workflow](docs/DOCUMENTATION.md#remediation-register) covers ownership, expiring
acceptance, compensating controls and verification.

### Recorded communications

Open **Asset explorer → Snapshot inventory** to filter the service observations
from a saved passive assessment. The **Snapshot history → Recorded communications**
workflow and Gooey also accept a snapshot file, name or timestamp. To read the
same evidence as JSON, use `ot-recon history --communications <snapshot>`.

Each row describes packets sent toward a selected service destination on one
capture interface. A row alone cannot establish a successful session, endpoint
role or physical link. An unavailable count means the assessment lacks this
evidence. Zero means the selection matched no packets. Earlier captures can be
reanalyzed from the original PCAP or PCAPNG when available.

### Network topology

Open **Network topology** in the Web sidebar to explore recorded service
traffic. Choose a snapshot and capture interface, then select an address
or arrow to inspect the underlying observations. Use **Prepare HTML export**
to save the full interactive view for offline review. The same export is
available under **Snapshot history** in Gooey and from the CLI.

```sh
ot-recon history --topology 20261201_093000 --out output/plant-map.html
```

Switch between **Map**, **Matrix** and **Protocols** in the dashboard or a
new HTML export. Select a matrix count to inspect service records and jump
to the corresponding arrow. Select a destination service in **Protocols**
to filter the matrix. Packet counts follow the current filters. Protocol
host counts apply to the entire recording.

The map shows observed packet directions. It cannot establish physical
wiring or prove application identity. See [Using the topology view](docs/DOCUMENTATION.md#using-the-topology-view)
for selection rules and export scope.

### Historical zone and conduit policy

Open **Network topology > Policy** on a passive recording with saved policy
evidence. Review zone CIDRs, directed rules, observed services and historical
exception status. Filter **Policy decision** to **Violation**, then select a
service to inspect its direction on the map. Matrix cells marked **!** contain
a violation. Playback distinguishes rule changes from changes in observations.

The overlay uses each recording's policy. Current YAML edits never relabel
earlier traffic. Standalone HTML includes the entire recorded network policy,
even boundaries outside the filtered view. [Policy interpretation and limits](docs/DOCUMENTATION.md#historical-zone-and-conduit-policy)

### Historical topology playback

In **Network topology**, choose the final snapshot, select an earlier recording
or leave **Automatic matching history** selected, then click **Load playback**.
Step through the recordings or press **Play**. Select a packet count to
inspect its original frame. The comparison covers the whole recording even
when the map is filtered.

```sh
ot-recon history --playback 20261203_093000 --limit 10
ot-recon history --playback 20261203_093000 --against 20261201_093000 --out output/review.html
```

The first command prints JSON. The second saves an interactive offline review.
**Not observed** means the later recording has no matching service row.
See [Historical topology comparison](docs/DOCUMENTATION.md#historical-topology-comparison)
for scope, clock and interface requirements.

### Snapshot upgrades

New history snapshots use schema 3. OT-Recon reads unversioned, version 1
and version 2 inventories in memory without changing the original files or frozen approvals.
To give another system a current-format copy, substitute a local timestamp and
choose a new destination outside the history directory.

```bash
python -m ot_recon.main history --migrate 20261120_090000 --out output/upgraded.json
```

Existing destinations are refused. The web History form offers the same
**Save upgraded copy** action. See the [history reference](docs/DOCUMENTATION.md#104-ot-recon-history)
for identity and compatibility details.

### Approved baselines and change review

Approve a saved inventory under a permanent name, then use `approved:NAME`
instead of a snapshot path. Replace the timestamps and event ID below with
your local values. These commands read saved files.

```bash
ot-recon review approve --name line1-v1 --snapshot 20261120_090000 --note "Accepted after FAT"
ot-recon review window --name line1-v1 --start 2026-12-01T09:00:00Z --end 2026-12-01T11:00:00Z --ip 10.0.0.5 --kind firmware_change --note "WO-418"
ot-recon drift --baseline approved:line1-v1 --latest 20261201_093000
ot-recon review ack --name line1-v1 --snapshot 20261201_093000 --event EVENT_ID --note "Revision verified against WO-418"
ot-recon report --baseline approved:line1-v1 --snapshot output/history/20261201_093000.json --out reviewed.html
ot-recon review show --name line1-v1
```

**Maintenance and acknowledgement leave severity, webhooks and exit codes
unchanged.** An acknowledgement applies to one comparison. The next run gets
its own decisions. Approval copies the baseline into `output/reviews.sqlite3`
so ordinary snapshot retention cannot remove it. Existing commands continue
to compare ordinary snapshots unless you select an approved name.

The local web UI offers the same actions under **review**. Run **drift** with
an approved baseline, choose **Acknowledge** or **Reopen** on an event, enter
a reason and submit. See [review semantics](docs/DOCUMENTATION.md#approved-baselines-and-change-review)
for window boundaries, output fields and audit history.

### Basic Commands

```bash
# Standard polite scan of a plant subnet (safe profile by default)
python -m ot_recon.main scan 192.168.1.0/24

# Full-capability deep scan: native CIP backplane, S7comm SZL, and HTML report export
python -m ot_recon.main scan 192.168.1.0/24 --deep --format html

# Dry-run execution: previews all planned probes without sending any network packets
python -m ot_recon.main scan 192.168.1.0/24 --dry-run

# Re-render the latest scan snapshot into an updated HTML report (no rescan required)
python -m ot_recon.main report

# Inspect scan history and compute deltas between scans
python -m ot_recon.main history
python -m ot_recon.main diff --from snapshot_1.json --to snapshot_2.json

# Launch the desktop graphical interface (or run run-gui.bat on Windows)
python -m ot_recon.gui

# Launch the local web UI (or run run-web.bat on Windows)
python -m ot_recon.webapp.server
```

### Local Web UI

The dashboard opens on **Overview** with the latest saved host counts and
recent history. Select a bar to inspect that snapshot in **Asset explorer**.
Open **Assessment quality** to inspect saved checks and gaps, select a missing
or disputed identity field to find affected hosts, and review findings awaiting
operator verification. Under **Operator verification**, select **Review**,
choose a disposition and record your evidence. **All findings** also includes
findings outside the original review queue. Use **Completed** to inspect or
reopen earlier decisions. The local journal preserves each decision without
changing snapshots, scores or linked remediation records.

**Carried forward** shows earlier decisions for matching assets and findings.
**Reopened by evidence** identifies prior closures that need another look,
including firmware changes and findings that disappear and return. Open
**History & review** for the source assessment, rationale and change reasons.
[Matching and retention rules](docs/DOCUMENTATION.md#carrying-decisions-across-assessments)
explain when an earlier decision can apply.

Use **Historical trends** to filter by source and target, **Reports & evidence** to
search, verify and download HTML, JSON, CSV and evidence ZIP files, and **Settings** to choose the theme,
startup page, history window and table size. **Workflows & jobs** retains
the command forms, logs and current results. Browsing the dashboard
does not launch collection jobs.

Under **Asset explorer > Persistent assets**, choose a registry site and
inspect linked identities, firmware, protocol evidence, risk findings and
the decision journal. Review unresolved observations and historical
conflicts separately. If the registry is empty, select a saved snapshot
and choose **Prepare reconciliation**. Review the site and submit the
workflow explicitly. See the [persistent asset workspace](docs/DOCUMENTATION.md#persistent-asset-workspace).

Open **Change review** to compare an approved baseline with a saved
snapshot, inspect maintenance windows in UTC, and acknowledge or reopen
individual changes. The site remediation queue shows owners, expired
acceptances, acceptances expiring within 30 days and findings with
verification evidence. Decision buttons prepare workflows for review.
See the [Change Review and Remediation Center](docs/DOCUMENTATION.md#change-review-and-remediation-center).

The **Report and Evidence Center** indexes files directly in the output
folder. Use a dedicated output directory because existing exports there
are visible to authenticated users. Expand a filename for provenance and
SHA-256 details. **Verify** accepts an independent digest. Without one,
the first check on a legacy file records a local reference. **Archive**
keeps the file on disk. See the [operator guide](docs/DOCUMENTATION.md#report-and-evidence-center)
for verification limits, regeneration and deletion.

Under **Settings > Site configurations**, create or import a YAML override.
Use the structured fields or YAML editor, then **Validate and preview**.
Check the diff and effective settings, enter a reason, and **Save revision**.
**Use in workflow** selects the saved revision without starting a job.
You can also duplicate, rename, export or restore a site. The web editor
leaves `data/config.yaml` untouched. Credentials and probe settings stay
outside the editable scope. See [managed site YAML](docs/DOCUMENTATION.md#managed-site-yaml).

Use **Active scan** with **Preview only** to inspect a plan before running it.
The profile and output format follow the site configuration unless selected.
The Gooey profile dropdown also offers safe, standard and fast.
Choose an asset timeline to compare two observations side by side. Shortcuts
prepare commands for explicit submission. **Save result JSON** downloads the
full local result, including sensitive evidence and any operator notes.


The web UI runs on this machine only (`127.0.0.1`) and needs Flask.
Install it once with `python -m pip install -e ".[web]"`, then start it
with `python -m ot_recon.webapp.server` (or `ot-recon-web`), or
double-click `run-web.bat` on Windows. Keep the terminal open while using
the UI. Press Ctrl+C there to stop it. If the window closes accidentally,
run the launcher again and use the new private link. It prefers port 8765
and selects a free local port if that one is busy. Check for existing jobs
before repeating work. Use `--port 8765` to require that exact port,
`--port 0` for any free port, or `--no-browser` to print the link only.

The workflow menu covers `scan`, `tags`, `passive`, `history`, `diff`, `drift`,
`assets`, `review`, `evidence`, `report` and `demo`. The lab harness and
some advanced CLI options remain outside the web UI.

Open **Jobs** to follow progress, request cancellation or search persistent
Web execution history. Launchers sharing the same output folder allow one
Web job at a time. CLI and Gooey assessments share that lock. After a
restart, reopen a retained result or follow a
surviving worker. Check interrupted jobs for partial work before deciding
whether to run them again. Recovery never resubmits work.

Protect `output/jobs.sqlite3` like your reports. It retains job metadata,
artifact paths and eligible result bodies independently of snapshot pruning.
Raw logs, arguments, tag result bodies and results from runs with
`--no-history` remain session-only. See the [Job Management Center](docs/DOCUMENTATION.md#job-management-center).

Use **Storage and recovery** or `ot-recon storage` to inspect disk capacity,
interrupted sessions and database backups. Assessments save completed
observations before rendering unless you select `--no-history`. If a report
fails, regenerate it from that snapshot without repeating collection.
See [Storage and recovery](docs/DOCUMENTATION.md#storage-and-recovery)
for cleanup, backup scope and restore checks.

For scan and capture reports, choose a file format and enter a report name
or an export path. Detailed logging and NVD timeouts can be set per workflow.
Completed drift jobs offer the selected text, JSON or CSV download alongside
the full result JSON. **Send drift events to** lists server-approved names.
See [web notifications](docs/DOCUMENTATION.md#web-notifications) for
`OT_RECON_WEBHOOKS`, delivery behavior and API compatibility.

Expand **Review workflow settings** to check the selections before
submitting. The review stays in the browser and masks operator notes and
delivery destinations. **Advanced workload limits** offers single-worker
fingerprinting, shorter tag request timeouts, smaller value-read limits
and an option to skip Siemens block inventory. The defaults remain
unchanged. See [Web workload limits and parity gaps](docs/DOCUMENTATION.md#advanced-workflow-configuration).

Expand **Workflow options** for help from the shared command definitions.
**Settings > Optional Python packages** shows which integrations the server
can locate. See [command parity and job outcomes](docs/DOCUMENTATION.md#command-parity-and-job-outcomes)
for the API contract and developer checks.

### Controller Tags and Blocks (read-only)

`ot-recon tags` is a separate read-only command for one controller.

```bash
# Rockwell: list controller and program tag definitions (pycomm3 needed)
python -m ot_recon.main tags 192.168.1.10 --vendor rockwell

# Rockwell: also read current values, export JSON and CSV
python -m ot_recon.main tags 192.168.1.10 --vendor rockwell --values --format all --out output/plc_tags

# Siemens: list blocks and read raw bytes from non-optimized DB1
python -m ot_recon.main tags 192.168.1.11 --vendor siemens --db 1:0:16 --format json --out output/s7_data
```

Siemens uses the built-in classic S7 client. It lists blocks through S7comm
userdata and reads raw bytes with S7 Read Var. It does not read symbolic tag
names: classic S7 has no name service. Block inventory and DB reads need
PUT/GET enabled. Optimized DBs refuse byte-offset reads. See the
[command reference](docs/DOCUMENTATION.md#1010-ot-recon-tags) for all options.

`tags` accepts one IPv4 address, checks the configured allowlist and exclude
list, and writes an audit log to `output/audit/tags_*.jsonl`. It sends read
requests only and never writes values, changes the CPU state, or downloads
blocks.

### Live interface monitoring

Open **Live monitor** in the Web sidebar, choose a local adapter and start
sampling. The same controls are in Gooey under `monitor`. Install the optional
dependency in the Python environment used by your launcher.

```sh
python -m pip install -e ".[monitor]"
ot-recon monitor
ot-recon monitor --interface "Ethernet 2" --interval 2 --duration 300
```

The first command after installation lists local adapter names. The sampler
reads OS counters without sending probes, resolving names or holding an
assessment lock. Windows and concurrent applications can still transmit.
For per-device inventory and protocol evidence, use the PCAP workflow below.

### Passive Discovery (no device probes)

An active scan is not always authorised on a live plant. `passive` reads a
capture taken on a mirror/SPAN port or a tap and builds the same host model,
report and CVE correlation from it - the scanning path is untouched, this is an
additional mode.

```bash
# Capture segment traffic first (on the span port, or feed a .pcapng from an existing tap)
tcpdump -i eth1 -w plant.pcap -G 3600 -W 1

# Analyse it: asset inventory, protocols, identity, risk and exports, no device probes
python -m ot_recon.main passive --pcap plant.pcap --format all
python -m ot_recon.main passive --pcap plant.pcapng --format json --report-name plant_passive
```

Passive mode reads classic `.pcap` and `.pcapng` files (Ethernet, Linux cooked
or raw-IP link types) with no third-party dependency. Complete EtherNet/IP
and Modbus identity replies can supply device attributes. ARP can supply
MAC addresses. S7, DNP3, IEC 60870-5-104, BACnet/IP and PROFINET indicators
describe observed traffic. A PROFINET EtherType alone cannot identify DCP.
Passive confidence is capped at medium because capture visibility is incomplete.

The capture reader streams records and honors each PCAPNG interface's clock
resolution and signed time offset. Memory for the inventory grows with distinct
hosts, conversations and evidence. The reader limits each frame to 16 MiB and
each PCAPNG section to 4,096 interfaces.

Check **Capture quality** in the console or HTML coverage section before
interpreting gaps. JSON and history store the counters and UTC time window at
`scan.passive.quality`. A short final classic PCAP record leaves earlier
observations available with a warning. Broken PCAPNG framing stops analysis.
See [capture quality and timestamps](docs/DOCUMENTATION.md#capture-quality-and-timestamps)
for details.

### Zones & Conduits (IEC 62443-3-2)

Configured assessments retain a versioned policy and per-conduit evidence.
Comparisons separate policy changes from changes in observed violations.
Time-limited exceptions are annotations and never suppress findings. See
[historical policy assurance](docs/DOCUMENTATION.md#historical-policy-assurance).


Describe the segmentation the site is *supposed* to have, and `ot-recon` checks
the traffic it observed against it. This is opt-in: with no `zones:` block
nothing changes.

```yaml
# data/config.yaml (or a site file passed with --config)
zones:
  enterprise: ["10.10.0.0/16"]
  dmz:        ["192.168.50.0/24"]
  process:    ["192.168.10.0/24"]
  safety:     ["192.168.20.0/28"]   # most specific network wins when zones overlap

conduits:                             # directed and port-limited
  - {from: enterprise, to: dmz, ports: [443, 22]}
  - {from: dmz, to: process, ports: [102, 502, 44818]}
```

With a policy in place every host gets a `zone` (console column, CSV and JSON
field, HTML table), and every cross-zone flow is checked:

```bash
# Capture-based verification: real device-to-device conversations
python -m ot_recon.main passive --pcap plant.pcap --config site.yaml --format html

# Active scans verify the paths the scanner itself crossed; same policy, same findings
python -m ot_recon.main scan 192.168.10.0/24 --config site.yaml
```

A flow whose zone pair is declared but whose port is not is **High**; traffic
between two zones with no conduit at all is **Critical**. An active scan can
only prove what the scanning host reached, so it reports the segmentation model
as unverified rather than passing it when no cross-zone path was observed - the
capture path is what verifies conduits against real device traffic. Hosts
outside every configured network are listed as unzoned.

---

## Demonstration Report

Want to explore a synthetic report (Purdue hierarchy, visual chassis rack, operational alerts, and IEC 62443 evidence alignment) without needing a live PLC rack?

Run the included demonstration generator:
```powershell
python scripts/generate_demo_report.py
```
Open the generated report in any browser:
```powershell
Start-Process "output\demonstration_ot_recon_report.html"
```

### PDF reports

For paired engineering and executive PDFs, install the optional renderer
and use an installed Chrome or Edge browser. On a host without either
browser, install Chromium with `python -m playwright install chromium`.

```powershell
python -m pip install ".[pdf]"
python -m ot_recon.main demo --format pdf
python -m ot_recon.main report --format pdf --out output/review.pdf
```

The last command reads the latest saved assessment and creates
`review.pdf` and `review.executive.pdf`. In the Web UI choose **Reports &
evidence → Report format → PDF**. HTML remains the default for reports.
See [report export options](docs/DOCUMENTATION.md#103-ot-recon-report).

---

## CVE Applicability & PoC Development (lab-gated)

`ot-recon` can tell you whether a curated CVE is actually *applicable* to a
scanned device (vendor, model, firmware, exposed service, and identification
evidence), and gives researchers a safe harness to develop and test their own
read-only verification modules.

```bash
# Static applicability for a scanned host - no traffic, no new probes
python -m ot_recon.main poc assess --cve CVE-2025-11044 --host host.json

# Generate a contract-validated module skeleton for a CVE
python -m ot_recon.main poc scaffold --cve CVE-2025-11044 --vendor "B&R Automation"

# Inspect module metadata statically (nothing is executed)
python -m ot_recon.main poc list

# Run YOUR check against one explicitly authorised private lab host
python -m ot_recon.main poc validate \
  --module pocs/CVE-2025-11044.py --target 10.20.0.15 --lab --authorized

# Run the built-in read-only Siemens CVE-2026-136161 exposure check
python -m ot_recon.main poc validate \
  --module pocs/CVE-2026-136161.py --target 10.20.0.15 \
  --cve CVE-2026-136161 --lab --authorized
```

The built-in `pocs/CVE-2026-136161.py` module checks the CPU model, order
number, and firmware against Siemens SSA-100665. It also sends one read-only
S7 Read Var request for input byte I0.0 to see whether PUT/GET answers. It
reports "potentially affected", not "exploited", and sends no malformed or
write request.

The harness ships **no exploit payloads** and is not an exploitation tool. It
refuses to run unless `--lab` and `--authorized` are both supplied, the target
is a single private/loopback IPv4 address, and the module declares
`safety.destructive = False`. Every accepted or refused run is written to
`output/audit/poc_*.jsonl`. See [`pocs/README.md`](pocs/README.md) for the
module contract and workflow.

---

## Safety Guardrails Summary

| Guardrail | Enforcement | Purpose | Override |
| :--- | :--- | :--- | :--- |
| **Allowed Scope** | `scope.allowed` | Verifies target subnet is inside client allowlist. | **Cannot be overridden.** |
| **Sanity Guard** | `guardrails.py` | Forbids public IPs, subnets > 1024 IPs, and argument injection. | Overridable via `--force`. |
| **Exclude List** | `--exclude` | Hard exclusion for sensitive SIS controllers / governors. | Scanner auto-excluded. |
| **Safe Profile** | `--profile safe` | Restricts timing to `T2`, 200ms delay, 1 retry, 2 concurrent workers. | Selectable profiles. |
| **Audit Log** | `output/audit/` | Records every command, argument, probe timestamp, and target IP. | Fail-closed policy. |
| **PoC Lab Gate** | `poc validate` | Requires `--lab --authorized`, one private IPv4 target, and non-destructive metadata. | **No `--force` override.** |

---

## Offline regression checks

```bash
python -m pytest -q tests/test_replay.py tests/test_assets.py tests/test_fleet.py
node tests/web_form.cjs
python -m pytest -q
```

The synthetic [replay corpus](tests/fixtures/replay/lifecycle.json) exercises
three snapshot generations, reconciliation and correction history without
live devices. See [regression checks](docs/DOCUMENTATION.md#regression-checks).

## Documentation Index

* 📖 **[Full Operations & Technical Documentation](docs/DOCUMENTATION.md)**: Exhaustive manual detailing protocol packet structures, scoring algorithms, configuration parameters, and evidence limitations.
* 📋 **[Configuration Reference](docs/DOCUMENTATION.md#12-configuration-reference-configyaml)**: Reference for `config.yaml` options, port lists, and safety settings.
* 🖥️ **[GUI User Manual](docs/DOCUMENTATION.md#11-desktop-gui-guide)**: Graphical user interface walkthrough.
* ❓ **[Troubleshooting & FAQ](docs/DOCUMENTATION.md#14-troubleshooting--operational-faq)**: Frequently asked operational questions.

---

## License & Support

Maintained for industrial asset owners, plant operations, and OT cybersecurity teams.  
Author: Abhinav
