# OT-Recon: Industrial Cybersecurity Reconnaissance & Vulnerability Assessment Platform
## Technical Documentation & Comprehensive Operations Manual

---

## 1. Executive Overview & Mission

**OT-Recon** is an industrial-grade, safety-first network reconnaissance, asset discovery, deep protocol inspection, and vulnerability management platform designed specifically for Operational Technology (OT), Industrial Control Systems (ICS), and Supervisory Control and Data Acquisition (SCADA) environments.

### The OT Cybersecurity Challenge
Traditional IT security scanners (e.g., Nessus, Qualys, OpenVAS, aggressive Nmap scripts) operate on assumptions that are catastrophic in industrial control systems:
* **Fragile Embedded Stacks**: Programmable Logic Controllers (PLCs), Remote Terminal Units (RTUs), and safety relays often utilize lightweight, real-time operating systems (RTOS) with minimal TCP/IP buffers. Volumetric scans, SYN floods, or malformed packets can trigger unhandled CPU faults, hard lockups, or safety trips that halt multi-million-dollar production lines.
* **The "Exploit Framework" Danger**: Offensive exploit frameworks (e.g., Metasploit, ISF/Industrial Exploitation Framework) deliver active payload injections and memory corruption sequences. Executing exploit payloads in live production environments presents intolerable risks to human life, equipment safety, and environmental integrity.
* **Lack of OT Context**: IT vulnerability scanners assess systems purely based on open ports and generic CVE numbers without understanding physical consequences, keyswitch positions, backplane architectures, or ISA-95/Purdue operational layers.

### The OT-Recon Philosophy
OT-Recon supports passive capture analysis and optional active inspection.
The native inspection clients use read operations. Read requests still
consume device resources. Review scope and operational constraints before use.

Reports distinguish observed attributes from inferences. Protocol labels,
selector positions and protection codes cannot establish effective access
rights. Check coverage and supporting evidence alongside the host triage band.

---

## 2. System Architecture & Processing Pipeline

OT-Recon executes a deterministic 9-stage assessment pipeline:

```
               [ Operator CLI / Desktop GUI ]
                              │
                              ▼
┌────────────────────────────────────────────────────────────┐
│ 1. Guardrail Verification & Scope Validation               │
│    • Validate Private CIDR & Address Count                 │
│    • Enforce Allowed Scope Allowlist                       │
│    • Auto-Exclude Scanner IP & Do-Not-Scan Assets          │
│    • Audit Log Initialization                              │
└─────────────────────────────┬──────────────────────────────┘
                              │
                              ▼
┌────────────────────────────────────────────────────────────┐
│ 2. Safe Host Discovery (Ping Sweep)                        │
│    • Polite ICMP Echo / TCP ACK Pings                      │
│    • Identifies Active Hosts on Target Subnet              │
└─────────────────────────────┬──────────────────────────────┘
                              │
                              ▼
┌────────────────────────────────────────────────────────────┐
│ 3. Paced Service Enumeration                               │
│    • TCP Connect Scanning (Polite Pacing / T2 Timing)      │
│    • Targeted OT Ports: 102, 502, 44818, 4840, 20000, etc. │
│    • Selective UDP Discovery (Port 161, 2222)              │
└─────────────────────────────┬──────────────────────────────┘
                              │
                              ▼
┌────────────────────────────────────────────────────────────┐
│ 4. Read-Only Fingerprinting & Native Deep Inspection       │
│    • Standard Fingerprinting: Nmap safe NSE scripts        │
│    • [Unified --deep Option]: Native Python Scapy Probes   │
│      - S7comm: SZL 0x0011/0x001C, 0x0424 state, 0x0232/0x0132   │
│      - EtherNet/IP: CIP Identity & Chassis Backplane Walk  │
│      - Modbus TCP: Function 43/14 MEI Device Readout       │
└─────────────────────────────┬──────────────────────────────┘
                              │
                              ▼
┌────────────────────────────────────────────────────────────┐
│ 5. Evidence-Based Device Classification                    │
│    • Rule-based heuristics evaluating port combinations,   │
│      vendor banners, and native protocol attributes        │
│    • Purdue Model Mapping: L1 Safety, L1 Control, L2, L3   │
└─────────────────────────────┬──────────────────────────────┘
                              │
                              ▼
┌────────────────────────────────────────────────────────────┐
│ 6. Asset Metadata Enrichment                               │
│    • Synthesize component names, hardware models, serials  │
│    • Cross-reference vendor identity dictionaries          │
└─────────────────────────────┬──────────────────────────────┘
                              │
                              ▼
┌────────────────────────────────────────────────────────────┐
│ 7. Host triage and CVE correlation                        │
│    • Curated Local ICS Advisory Database Matching          │
│    • Optional Live NVD API v2 Lookups (7-Day Cache)        │
│    • Physical Operational Risk Evaluation                  │
│    • Asset Criticality Weighting (Safety PLC > Standard)   │
└─────────────────────────────┬──────────────────────────────┘
                              │
                              ▼
┌────────────────────────────────────────────────────────────┐
│ 8. Historical Tracking & Delta Engine                      │
│    • Snapshot Archiving (JSON)                             │
│    • Scan-to-Scan Diffing: New/Lost Hosts, Port Changes    │
└─────────────────────────────┬──────────────────────────────┘
                              │
                              ▼
┌────────────────────────────────────────────────────────────┐
│ 9. Audit-Grade Reporting & Visualization                   │
│    • Self-Contained Air-Gap HTML Assessment Report         │
│    • Visual Modular Chassis Rack Layout Rendering          │
│    • IEC 62443 evidence alignment                         │
│    • Prioritized Engineering Remediation Plan (P1 - P5)    │
│    • Interactive Rich Terminal Table & JSON Export         │
└────────────────────────────────────────────────────────────┘
```

---

## 3. Protocol evidence and limitations

The review covers the three native clients in `ot_recon/core/protocols/`,
host selection in `fingerprinter.py`, captured traffic in `passive.py` and
the evidence used by coverage and reports. Device-supplied values can be
incorrect or stale. The review used synthetic fixtures without live devices.

### 3.1 Siemens S7comm

The client distinguishes installed firmware, bootloader, module order
number and basic hardware order number. A missing installed revision stays
unknown. A bootloader version cannot substitute for it. Component records
can contain both system and module names. The selected component name prefers
the system name. Memory-card serials and controller serials are separate.

Operating-mode evidence describes a reported transition. Selector position,
requested mode, present CPU state and effective access are distinct.
A protection code alone cannot establish effective permissions or process
output state. A missing reply does not establish an open controller.
This review found no native S7comm-Plus identity decoder.

### 3.2 EtherNet/IP and CIP

The native identity parser reads numeric identifiers and reported labels,
revision, serial, status and device state. The primary host record keeps
a subset. A vendor-specific selector interpretation may be available.
The state byte has a different meaning from that interpretation.
The host represents the responding endpoint, which can differ from a
controller behind it. Chassis findings retain their slot. No reply from
a slot cannot prove absence.

Passive identity selection requires one complete supported identity item,
matching envelope and item sizes, a successful response and a counted
product name followed by state. Unsupported multi-item replies and truncated
items cannot supply host identity. A service observation may still remain.

### 3.3 Modbus

The existing client requests basic identification across vendors. Basic
fields are vendor name, product code and revision. Product name and user
application name are separate optional objects. These strings are
self-reported. See [Modbus Application Protocol V1.1b3, section 6.21](https://www.modbus.org/docs/Modbus_Application_Protocol_V1_1b3.pdf#page=43).

The active path prefers product code for the selected model. The passive
path prefers model, then product name, then code. Comparing these different
representations can produce apparent identity changes in historical data.
See [identity comparison](#35-protocol-identity-evidence) for the evidence checks.

The passive parser validates the first declared message and every counted
object before accepting fields. Duplicate object identifiers invalidate
the observation. Bytes from the next message cannot complete a short object.
There is no TCP stream reassembly. A split response can leave identification
unavailable even when traffic was seen.

Coverage distinguishes a recorded native result from a captured Modbus
identity observation. Missing evidence cannot distinguish disabled inspection,
an unsupported response, a timeout or incomplete capture. Native duration
uses measured elapsed time. Earlier reports may contain a fixed 0.05 seconds.

### 3.4 Other evidence

Passive S7, DNP3, IEC 60870-5-104 and BACnet/IP classifications use limited
traffic signatures. PROFINET is associated through EtherType and source MAC
when an address mapping is available. These signals cannot establish device
role, firmware or authenticated identity. OPC UA service recognition alone
does not establish configured security policies.

### 3.5 Protocol identity evidence

Each host can carry an optional `protocol_evidence` object. The existing
inspection and capture paths populate it from records they already receive.
These changes add no device requests. Older snapshots can omit the object.
Omission means no diagnostics were recorded. Regenerating a report reads
the saved observations without backfilling values or contacting equipment.

| Entry | Reported fields | Attribution |
| --- | --- | --- |
| `SNMP` | `sysName`, `sysDescr`, `sysObjectID`, `sysUpTime` | Historical monitoring export matched by IP. The original observation time stays with the record. |
| `Modbus` | `vendor`, `product_code`, `product_name`, `model`, `firmware` | Original fields are independent. A product name used as the display model does not create a reported model. |
| `CIP` | `vendor_id`, `vendor`, `device_type_id`, `device_type`, `product_code`, `product_name` | Numeric codes survive missing label translations. No slot means the endpoint. Slot zero is a module. |
| `S7` | `as_name`, `module_name`, `module_type`, `mlfb`, `mlfb_record_id` | The source identifies the status list and the component record where applicable. The order number retains its record ID. |

S7 plant identifiers and location designations are omitted from the new
records. Review system names and module labels before sharing reports.
Names can contain site-specific text. Existing raw capture files and
historical evidence retain their original contents.

**Reading the evidence**

Each protocol contains `observations` and `counts`. Rows include the source,
a field map, occurrence count, earliest and latest UTC times when known,
and a chassis slot or capture section and interface when available. Active
time describes local collection. Passive time comes from the capture.
Identical rows from the same source and subject coalesce. Distinct capture
interfaces remain separate. Each host retains at most 32 distinct rows per
protocol. The cap applies to this supplementary metadata. The existing
inventory, identity history and conversation tables have independent sizes.

| Counter | Meaning |
| --- | --- |
| `observed` | Accepted records, including repetitions and rows beyond the retention limit. One device reply can contain several records. |
| `incomplete` | A recognizable record failed a length or completeness check, or additional Modbus pages would be needed. |
| `unsupported` | An unhandled or refused response supplied no usable fields for the check. |
| `conflicting` | A new retained row disagreed with an earlier field for the same subject, or a Modbus object identifier was repeated within one message. |
| `absent` | No usable reply, or service traffic without identity data. This can include transport failures when no response detail survived. |
| `overflow` | A nonmatching observation arrived after the row limit. Already retained rows still accumulate occurrences. |

Counters can overlap. Do not add them to estimate packet or device counts.
Rejected messages supply no identity fields. A separate valid observation or
fallback can still identify the device. No packet bodies are copied into
these records. Capture truncation and packet decoding statistics remain in
`scan.passive.quality`.

**Operator workflow**

Open the protocol identity section on a host in HTML or filter **Protocol
identity evidence** in the web workspace. The console lists the same source
and subject information. Assessment JSON and snapshots retain structured
rows. Assessment CSV adds `protocol_evidence` as JSON when available.
Scan coverage aggregates outcomes in `scan.coverage.protocol_counts`.
Asset observations and timelines retain their source rows. SDK v1 and its
fixed CMDB projection keep their existing columns.

**Identity comparison**

The selected host model keeps its existing precedence. History, lifecycle
and replacement review suppress a model-only difference when both selected
values are attributable to Modbus, one is the shared product code and the
other is a corroborated product label. Missing evidence, mixed model
sources, conflicts, overflow or contradictory labels disable this exception.
Serial, MAC and vendor changes remain independent. Label equivalence alone
cannot link assets. The new fields do not feed CVE lookup or host scoring.

--- | --- | --- |
| 1 | Preserve separate Modbus product code, product name and model fields with their original labels. | Paired active and passive fixtures show each field. Different labels alone cannot trigger a replacement decision. |
| 2 | Keep the CIP vendor, device type and product codes alongside translated labels, with endpoint and slot clearly distinguished. | Unknown numeric values survive export. A module cannot overwrite the parent identity. |
| 3 | Retain separate S7 system and module names, module type and order-number record source. | Repeated observations retain provenance. Plant and location strings stay out of shared exports by default. |
| 4 | Distinguish incomplete, unsupported, conflicting and absent observations in protocol diagnostics. | Bounded per-protocol counts are available without storing packet bodies. Partial messages never upgrade identity confidence. |

Keep additions separate from asset matching, vulnerability correlation and
risk scoring until representative multi-vendor fixtures establish stability.
Validate against operator-approved inventories before changing the canonical
model field. Retain compatibility with older snapshots that lack these fields.

### 3.6 SNMP monitoring inventory

Use the scan option `--snmp-inventory FILE` to attach a local UTF-8 JSON
export from an existing SNMP monitoring system. The GUI file chooser and
local web scan form use the same parser. In the web form, enter a path
accessible to the OT-Recon server process. The importer does no polling,
credential testing or device writes. The surrounding scan still performs
its usual network operations.

**Example file**

```json
[
  {
    "ip": "192.0.2.10",
    "observed_at": "2026-05-02T07:30:00Z",
    "sysName": "Example device",
    "sysDescr": "Example monitoring record",
    "sysObjectID": "1.3.6.1.4.1.32473",
    "sysUpTime": 450000
  }
]
```

Use one record per address, with an explicit UTC offset or `Z` and at least
one of the four optional system fields. Text must be printable and at most
255 characters. Object identifiers use dotted numbers. `sysUpTime` is an
unsigned 32-bit count of hundredths of a second since management subsystem
initialization. It cannot establish controller restart time.
[SNMPv2-MIB definitions in RFC 3418](https://www.rfc-editor.org/rfc/rfc3418.html#section-5)

Files are limited to 4 MiB and 10,000 records. Validation rejects duplicate
addresses, duplicate keys and unexpected fields before discovery. Dry run
shows the import step without opening the file. Supply a sanitized export.
Remove credentials, operator contact details and sensitive site text from
free-text fields. Field validation cannot detect secrets embedded in names
or descriptions. The scan audit can include the command-line file path.

Only addresses present in the final scoped inventory receive evidence.
Unmatched rows cannot create hosts. The audit and scan metadata retain
a SHA-256 digest, input record count and matched host count. Inspect
`protocol_evidence.SNMP` for the `import:snmp-monitor` source, timestamp and
fields. IP association has no automatic freshness guarantee. Confirm the
site and address assignment at the observation time. Imports leave current
identity, device coverage, vulnerability queries and scores unchanged.

**Interpreting service labels**

An SNMP service label alone leaves authentication unknown. A potential
management service enters verification review. Notification port 162
alone does not establish management access. Filtered ports supply no
open-service finding. [SNMP transport mapping in RFC 3417](https://www.rfc-editor.org/rfc/rfc3417.html#section-3.1)

**Implementation choice**

| Approach | Tradeoff for this project |
| --- | --- |
| [Nmap scripting engine](https://nmap.org/book/nse.html) | Reuses subprocess execution and XML processing. Script outputs need normalization. Command arguments may enter audit records. |
| [Native Python SNMP library](https://docs.lextudio.com/pysnmp/v7.1/) | Provides a structured API. A live client adds dependency, credential management and network lifecycle responsibilities. |
| Local monitoring export | Keeps credentials with the monitoring system and works across vendors. Depends on an existing export and trustworthy timestamps. |

---

### 3.7 Component inventory

The shared inventory pipeline projects evidence already present in active
and passive results. No manual export, additional scan option, diagnostic
download or new device request is involved. A component is local to a host
observation. Its key consists of its kind and ID. A slot number only has
meaning within that asset.

| Existing evidence | Interpretation |
|---|---|
| Confirmed B&R and recognized SDM, mapp View or mapp Cockpit labels | Service presence under `br.sdm`, `br.mapp-view` or `br.mapp-cockpit` |
| B&R port signature or unstructured page title alone | No B&R component inferred |
| Explicit B&R CPU and Automation Runtime records, when available | CPU model, serial, hardware revision and firmware under `cpu`. Runtime version and build under `br.ar` |
| S7 installed firmware, basic hardware order number and bootloader | Separate CPU and bootloader records |
| Chassis modules | Module model, type and firmware per reported slot, including slot zero |
| Observed endpoint identity | Model, serial and firmware under `hardware/endpoint` when recorded. Inferred attributes are excluded. B&R generic firmware stays outside the component records. |

The current B&R collector supplies service labels. It does not read CPU
or runtime versions from SDM. The component view lists unresolved CPU and
runtime fields explicitly. A legacy host firmware string, a service name
or an engineering project label cannot establish the Automation Runtime
version. Existing host fields, vulnerability matching, scores, drift
thresholds and SDK v1 columns retain their previous semantics. Component
records alone do not establish advisory applicability.

**Where to review**

- CLI output and HTML reports show component IDs, attributes, disputed
  fields and sources. Expand **Attribute evidence** for individual records.
- The Web UI shows a searchable component table in results and snapshot
  inventory. In **Persistent assets**, choose **Inspect > Components** for
  linked records. **Lifecycle timeline** shows changes to comparable fields.
- JSON reports and new snapshots use the optional `component_inventory`
  object. CSV includes a JSON column when any host has an inventory.
  The component format has its own version, currently 1.
- Older snapshots can be projected in memory when reopened or reconciled.
  Stored snapshot bytes, approval digests and existing registry entries
  remain unchanged. Older registry entries may lack component evidence.

The projection considers up to 256 input observations per host. Repeated
identical observations collapse. Disagreements are retained in `conflicts`
and the disputed field is omitted from selected `fields`. The original
source values remain in `sources`. If the limit is exceeded, `truncated`
is true. Timeline comparisons skip truncated projections, disputed
components and missing values. Disappearance from one observation does
not establish removal. Existing host-level transitions continue to cover
the endpoint without duplicate component events.

---

## 4. Safety Guardrails & Defensive Controls

Operational controls reduce exposure during authorized assessments. Site-specific review remains necessary before active work.

| Guardrail Ring | Implementation | Operational Mechanism | Override Policy |
| :--- | :--- | :--- | :--- |
| **Ring 1: Scope Whitelist** | `scope.allowed` in `config.yaml` | Strictly verifies that target CIDR lies within the client-approved industrial subnet. | **CANNOT be overridden.** The tool terminates immediately if target is outside scope. |
| **Ring 2: Target Sanity Checks** | `guardrails.py` | Forbids public routable IPs, targets exceeding `max_addresses` (default 1024), and argument injection patterns (`-sS`, `;`, `&&`). | Overridable only with explicit `--force` flag (audit log records override). |
| **Ring 3: Do-Not-Scan Exclusion** | `--exclude` & auto-exclusion | Hard exclusion list for delicate SIS controllers, turbine governors, or fragile legacy RTUs. Scanner's own host IP is automatically excluded. | Overrideable via `--include-self`. |
| **Ring 4: Paced Timing Profiles** | `--profile safe` | Restricts Nmap timing to `T2` (polite), inserts 200ms inter-probe delays, caps max retries to 1, and limits concurrent workers to 2. | Selectable profiles: `safe` (default), `standard`, `fast`. |
| **Ring 5: Mandatory Audit Log** | `output/audit/` | Every executed command line, argument list, probe timestamp, and target IP is written to a JSONL audit log before execution. | **Fail-Closed**: If audit disk path is unwritable, scan aborts. |
| **Ring 6: PoC Lab Gate** | `poc validate` | Requires `--lab` + `--authorized`, exactly one private/loopback IPv4 target, and non-destructive module metadata. | **CANNOT be overridden.** No `--force`; `--allow-destructive` only relaxes the metadata flag. |

---

## 5. Purdue Model (ISA-95) Hierarchy Categorization

OT-Recon maps every discovered asset into the **ISA-95 / Purdue Enterprise Reference Architecture**:

```
[ Level 4: Enterprise Network / ERP / Corporate IT ] (Out of Scope)
───────────────────────────────▲───────────────────────────────
                               │ Industrial DMZ / Firewalls
───────────────────────────────▼───────────────────────────────
[ Level 3: Site Operations & Manufacturing Infrastructure ]
  • Historians, SCADA Gateways, Engineering Workstations, MES
  • Protocols: OPC UA (4840), RDP (3389), HTTPS, SQL
───────────────────────────────▲───────────────────────────────
                               │ Zone Boundary / Conduits
───────────────────────────────▼───────────────────────────────
[ Level 2: Supervisory & Local Area Control ]
  • Operator Touchscreens, HMIs (PanelView, WinCC Comfort Panels)
  • Protocols: S7comm Tag Read, CIP Messaging, VNC (SmartServer)
───────────────────────────────▲───────────────────────────────
                               │ Zone Boundary / Conduits
───────────────────────────────▼───────────────────────────────
[ Level 1: Basic Process Control & Safety Systems (SIS) ]
  • Safety PLCs (GuardLogix, Triconex, HIMA)
  • Standard PLCs (S7-1500, ControlLogix, Modicon M580)
  • Field Bus Couplers, Remote I/O Racks, Variable Frequency Drives
  • Protocols: CIP I/O (2222), Modbus TCP (502), S7comm (102), Profinet
───────────────────────────────▲───────────────────────────────
[ Level 0: Physical Process & Actuation ]
  • Sensors, Actuators, Valves, Motors (Hardwired to L1 I/O modules)
```

### Visual Representation in Reports:
- **`L1: Safety / SIS`** (Purple Badge): Highest criticality; weighted with a 1.3x risk factor multiplier.
- **`L1: Basic Control`** (Blue Badge): Direct controller controlling field processes.
- **`L2: Supervisory (HMI)`** (Emerald Badge): Operator station interfaces.
- **`L3: Operations Infrastructure`** (Amber Badge): Supervisory servers and plant historians.
- **`Unclassified / IT Host`** (Slate Badge): General IT hosts, printers, or unclassified nodes.

---

## 6. IEC 62443 Evidence and Control Alignment

OT-Recon organizes observations around the seven foundational requirements
described in the [IEC overview](https://webstore.iec.ch/en/publication/34421).
Use this as a review worksheet. Determining conformity or an achieved security
level requires a separate assessment. The report does not assign security
levels, infer certification, or assert satisfaction of individual clauses.
Refer to [IEC 62443-3-3](https://webstore.iec.ch/en/publication/7033) for system
requirements and [IEC 62443-3-2](https://webstore.iec.ch/en/publication/30727)
for system risk assessment and zone design.

### Interpreting the evidence

| Topic | Evidence used | What remains to check |
| --- | --- | --- |
| FR 1 Identification and authentication control | Explicitly open services provide partial context only. | Verify deployed authentication and session policy. |
| FR 2 Use control | A reported Level 1 protection setting warrants review. Other recognized settings provide partial context. Ambiguous or conflicting records remain unknown. | Verify roles and effective permissions. Selector position alone cannot establish access. |
| FR 3 System integrity | High or critical version matches with recorded firmware and uncontested identity can be adverse evidence. Weaker matches remain partial. Explicitly inapplicable advisories are excluded. | Verify applicability, compensating controls and installed fixes. |
| FR 4 Data confidentiality | An open HTTP, Telnet or FTP service or corresponding conventional port is a possible cleartext indicator. | Verify actual encryption and data sensitivity. |
| FR 5 Restricted data flow | Host findings, scan-level violations, declared paths, unzoned assets and policy evidence are evaluated together. | Review enforcement against the approved policy. Mixed service categories alone cannot establish a boundary crossing. |
| FR 6 Timely response to events | Manual verification required. | Inspect logging, alert delivery and incident response records. |
| FR 7 Resource availability | Manual verification required. | Inspect capacity, recovery, backup and redundancy records. |

**Adverse evidence observed** takes priority over other observations for the
same topic. **Partially assessed** covers indirect or mixed evidence.
**Supporting evidence observed** can describe traffic matching a declared
conduit. It cannot establish overall enforcement. Scanner reachability alone
is partial. **Insufficient evidence** covers missing or indeterminate records,
including empty inventories. **Manual verification required** identifies
topics that need site records. Assign any applicability exclusions separately,
with an engineering rationale. The tool never infers an exclusion from silence.

Review capture warnings and coverage limitations alongside each topic. A site
policy violation remains visible even when the pre-segmentation host score is
zero or the destination has no inventory entry. Approval exceptions do not
suppress evidence. No additional device requests are made for this analysis.

### Output and compatibility

Console output shows up to two observations per topic. HTML links recorded
hosts and expands longer evidence lists. The local web workspace includes
searchable evidence and manual verification steps. Inventory JSON and scan,
passive, report and demo job results include the top-level `iec62443` object.
Version 1 contains `requirements` and `limitations`. Each requirement includes
`id`, `name`, `status`, `evidence`, `affected_hosts`, `affected_count` and
`recommendation`. Host counts refer to distinct addresses with relevant
observations. Scan-wide evidence may have a null IP.

The report derives this view on demand. It leaves snapshot schemas, flat CSV,
the inventory SDK, approval digests and drift thresholds unchanged. Use
`ot-recon report --snapshot FILE --out review.html` to regenerate an older
report from its snapshot. Existing HTML files are static.

### Zone and conduit evidence

Configure a site policy to compare observed paths against declared conduits.

```yaml
zones:
  process: ["192.168.10.0/24"]
  safety:  ["192.168.20.0/28"]
  dmz:     ["192.168.50.0/24"]
conduits:
  - {from: dmz, to: process, ports: [102, 502]}
```

- Every host is tagged with its zone (the zone networks are matched most-specific
  first); hosts in no configured network are reported as unzoned.
- Every cross-zone flow is graded: **High** when the zone pair is declared but
  the port is not, **Critical** when no conduit exists between those zones at all.
- Capture-based runs (`passive --pcap`) judge real device-to-device conversations.
  Active results describe scanner reachability. Missing observations cannot establish isolation.

---

## 7. Host triage and CVE correlation

### Score methodology

`host-triage-v1` ranks evidence for operator review. For a host, take the
maximum band of its eligible findings, using zero for an empty set.
The output field remains `risk_score`. These are ordinal labels only.

| Rule severity | Critical | High | Medium | Low | Info |
| --- | ---: | ---: | ---: | ---: | ---: |
| Band | 100 | 75 | 50 | 25 | 0 |

OT-Recon defines the numbers, eligibility rules and aggregation. They have
no statistical calibration. A 100 carries no probability interpretation,
and 50 does not imply twice the loss or likelihood of 25. A zero can
reflect missing observations. Always inspect coverage.

**Why these choices**

- FIRST distinguishes intrinsic vulnerability severity from environmental
  and threat context. OT-Recon keeps rule severity separate from evidence
  quality and makes no CVSS calculation for hosts.
  [FIRST CVSS v4.0 User Guide](https://www.first.org/cvss/v4.0/user-guide)
- OT consequences depend on performance, reliability and safety requirements.
  Device type alone cannot establish those consequences. Validate the process
  function, failure modes, compensating controls and recovery options with
  operations before scheduling work.
  [NIST SP 800-82 Rev. 3](https://csrc.nist.gov/pubs/sp/800/82/r3/final)
- Neither reference specifies this formula. Taking a maximum avoids counting
  overlapping observations as independent events. It creates ties and cannot
  represent cumulative exposure. Break ties with site criticality, validated
  threat evidence, reachable paths and operational impact. Rule impact and
  likelihood labels are qualitative judgments. They do not enter the equation.

**Evidence decisions**

| Decision | Treatment |
| --- | --- |
| Eligible | Observed service or device state, or a curated product/version match with confirmed preconditions and uncontested identity. Exposure means the service was observed. Control effectiveness and exploitability require independent review. |
| Review | Port-only inferences, incomplete or inconsistent preconditions, NVD keyword candidates even with a version range, chassis advisories without separate module assessment, and relevant conflicts. Review severity stays visible separately. |
| Excluded | Contradicted applicability and segmentation findings. Conduit violations remain in policy review. |

For example, five Medium observations, one High observation and an unverified
Critical NVD candidate produce **75** with **Critical pending**. Repeating
the Medium findings or changing the inferred device type leaves both values
unchanged. If the High observation disappears, the score drops to 50.
Check evidence coverage before treating that change as remediation.

**Outputs and migration**

- `risk_severity` retains the highest reported host finding severity, including
  tentative findings. `score_explanation.model` identifies the calculation.
  `contributions` records the decision, band and reason for each assessed
  finding. `drivers` contains zero-based indices into the original host findings,
  including ties. `review_count` and `review_peak` describe pending verification.
  For uncertain local advisories marked Info, review uses the advisory impact.
- Assessment CSV adds `score_model`, `review_count`, `review_peak` and
  `legacy_score`. Existing snapshots retain their recorded totals. Compare
  scores within a model only. Revisit any external numeric alert thresholds.
- `score_explanation.legacy.score` preserves the old calculation on today's
  findings. Sum 40/20/10/3/0 for Critical through Info, multiply by 1.3 for
  Safety PLC, 1.2 for PLC or PLC/CPU, 1.1 for HMI or 1 otherwise, round
  to the nearest integer with ties to even, then cap at 100. The fixed SDK
  v1 inventory and its CMDB projection continue to expose this legacy value
  under `risk_score`. Use assessment JSON for versioned triage.
- Scores precede segmentation checks. Neither model measures IEC 62443
  alignment. Registry criticality and dispositions stay separate from
  historical observations and drift gates.

### CVE correlation architecture

Local rules in `data/cve_db.yaml` run first. A local match takes precedence
when the same CVE appears in NVD. Live and cached candidates undergo the
same firmware checks. A successful lookup can add zero findings.

- **Local only** is the default. Setting `NVD_API_KEY` does not enable networking.
- **Cache first** uses `--cve-live` or `cve.live_lookup: true`. A fresh entry
  in `output/cve_cache.json` avoids HTTP entirely, even for zero candidates.
  The default TTL is seven days. A zero TTL bypasses reads.
- **Refresh** uses `--cve-refresh` on its own. It bypasses prior cache entries.
  Repeated products can reuse successfully cached responses within the run.
  A failed refresh leaves prior entries intact and reports the failure.

Install the `cve-live` extra in the interpreter running OT-Recon.
A nonblank process environment variable `NVD_API_KEY` overrides `cve.api_key`.
The [NVD client](https://nvd.nist.gov/developers/start-here) uses the
`apiKey` header. The configured indicator records key presence only.
Restart the launching process after changing Windows environment variables.
HTTP 403 indicates access denial and 429 indicates rate limiting.

Both active and passive enrichment can send vendor and model strings to NVD.
The client uses keyword search, checks the first page (up to 20 records)
against available CPE data and falls back to description matching when CPE
data is absent. This is incomplete coverage. Candidates require review.

**Reading the outputs**

Job logs count host and module outcomes. A successful live or cached
retrieval can still yield an inconclusive coverage check. The summary
counts each such lookup once, in priority order. Unknown totals include
legacy entries without usable page metadata. Partial responses have fewer
records than the provider reported. Empty means the provider reported zero
records for this query. Fully filtered means every returned record was
discarded before correlation. These outcomes add coverage gaps without
changing finding severity or adding findings. A completed check covers
only the recorded keyword query. Zero new findings can also mean that
retained candidates were duplicates or outside the recorded firmware ranges.

JSON records `cve_status.local`,
`cve_status.live` and optional `cve_status.modules`. Live states include
`queried`, `cache_hit`, `disabled`, `skipped` and `failed`. On success,
`results` counts candidates after client filtering. `added`, `duplicates`
and `outside_range` explain their disposition. A cache write error leaves
live findings usable. CSV includes `cve_status` and `cve_retrieval` when
assessment status is available.

New assessments record `live.retrieved_at` in UTC after a successful
response, including when writing the cache failed. A hit preserves the
original retrieval time. Failed requests have no result timestamp.
`live.cache.decision` distinguishes `hit`, `miss`, `expired`, `invalid`,
`unreadable` and `refresh` (explicit bypass). `ttl_days` is the configured
lifetime. When available, `cache.fetched_at` and `cache.age_seconds`
describe the entry inspected before the request. For expired entries,
these refer to the old data and `retrieved_at` refers to the replacement.
Times use the assessment machine's clock. They do not indicate when NVD
last updated an advisory.

Inspect **Recorded checks** in the Web quality panel for each host or slot.
A historical report uses the saved metadata even after cache replacement.
Earlier snapshots may lack these fields. No historical times are inferred.

Use finding `retrieval` (`local`, `live`, `cached`) for provenance.
For compatibility, `source` remains `local_db` or `nvd_live`. Historical
NVD findings without retrieval metadata have uncertain freshness.

#### CVE applicability evidence

**Findings > Applicability evidence** filters saved CVE occurrences.
The detail panel, operator review, console and engineering report explain
each occurrence. Executive counts refer to finding occurrences, so a
grouped entry with several CVE aliases counts once.

| Evidence confidence | Interpretation |
|---|---|
| Supported | One attributable local rule has a confirmed verdict, recorded vendor, model and firmware values, and all its checks agree. |
| Limited | The evidence is incomplete, relies on inference, falls outside a rule, or cannot establish a unique product and configuration match. |
| Conflicting | Identity observations disagree, checks are inconsistent, or rules sharing an identifier have mixed verdicts. Review the rules individually. |
| Unrecorded | No attributable checks were saved for the occurrence. |

**Met** and **unmet** refer to recorded preconditions. **Missing or
unchecked** includes missing observations, unknown checks and omitted
identity or firmware checks. For example, a product-only rule can satisfy
all its declared checks while leaving firmware unchecked. An unobserved
service alone cannot establish exclusion. Multiple rules can describe
different products. Disagreement between those rules does not by itself
mean that a device reported conflicting identity values.

External candidates remain limited or conflicting even when a range
matched. Module occurrences require separate verification and never
inherit the parent's checks. Source completeness, rule verdict, operator
verification, host score and finding severity are independent of this
explanation. No level establishes exploitability or authorizes a change.

New JSON assessments include version 1 `applicability_evidence` on local
rule assessments and CVE findings. The object records `confidence`,
`explanation`, `rules`, `met`, `missing`, `unmet` and `conflicts`.
CSV adds `applicability_confidence` and `applicability_evidence` when CVE
findings are present. Legacy verdicts and confidence fields are preserved.
Views can explain older records from their saved evidence without querying
a provider, consulting current rules or rewriting the original snapshot.
The explanation itself is excluded from review comparison. Changes to
underlying evidence and assessment fingerprints still apply.

#### Advisory source quality and revisions

Open **Findings**, filter by **Advisory metadata**, then inspect the occurrence.
The snapshot and site views share the same saved evidence. The executive
brief counts CVE finding occurrences with limitations or unrecorded metadata.
The engineering report and console show details. JSON keeps
`risks[].advisory_evidence` and CSV adds a JSON column of that name when
present. Legacy snapshots remain readable without invented source dates.

- **Metadata present** means no tracked metadata gaps were detected.
  **Source limitations** flags missing, inconsistent or invalid fields,
  missing history or provider statuses requiring review. **Unrecorded**
  indicates that the CVE finding lacks a source record. None of these
  labels establishes authenticity, applicability, patch availability or
  the current state of an upstream advisory.
- For NVD, the source identifier and provider status describe the CVE
  record. The reference host is taken from the retained advisory URL.
  Publication and modification dates describe the NVD record. They may
  differ from the vendor bulletin. UTC is assumed for timestamps without
  an offset. Local rules can supply date-only values. Missing dates stay
  unknown. Retrieval time and cache age are frozen at lookup. These do
  not indicate the age of the underlying vulnerability.
- The existing product cache retains up to eight consecutive distinct
  observations per retained CVE. A fingerprint covers the retained title,
  severity, CVSS score, reference, version ranges, CPE criteria, identifier
  and source metadata. A new observation lists changed fields and its
  first observed time. Identical refreshes preserve the previous history.
  Regressing provider dates are flagged. The digest identifies the observed
  fields and cannot authenticate the publisher.
- Observed revisions are a partial history. Cache removal, a changed product
  key, a failed cache write or a CVE missing from a subsequent page can
  interrupt continuity. Previous snapshots retain their own history.
  No additional provider requests are made. A duplicate NVD match for
  the same local subject contributes provenance without a second finding.
  Material source changes affect disposition carry-forward. A new fetch
  time or changed cache age alone does not.

A local entry in `data/cve_db.yaml` may include the following optional
metadata. This example is fictional. Use verified publisher dates and
keep declared revisions oldest first. The latest eight are retained.

```yaml
advisory_metadata:
  publisher: Example Product Security
  published: "2025-01-01"
  lastModified: "2025-03-01"
  reviewed: "2025-03-04"
  revision: "2"
  history:
    - {revision: "1", modified: "2025-01-01"}
    - {revision: "2", modified: "2025-03-01"}
```

The review date records a local curator check. It is independent of an
operator disposition. Existing local records without these fields report
limitations. The application does not infer them from file timestamps.

---

## 8. Audit-Grade HTML Assessment Reporting & Visual Chassis

Reports generated by OT-Recon (`--format html` or `ot-recon report`) are designed to bridge the communication gap between executive management, OT engineers, and cybersecurity auditors.

### Key Architectural Characteristics:
* **Air-Gap Ready**: Single standalone file with inline CSS. Operates without an internet connection.
* **Zero Script Vulnerabilities**: Strictly enforces `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'`. No external scripts, no tracking pixels, and no embedded JavaScript.
* **Industrial Color-Coded Chassis**:
  For modular PLCs (e.g., Rockwell ControlLogix 1756), the report synthesizes a physical rack visualization:
  - Slate enclosure container simulating an industrial backplane.
  - Active green LED indicators.
  - Blue-accented **CPU Controller** cards.
  - Slate-accented **Communications** bridges.
  - Light-slate **Digital & Analog I/O** cards with slot indices, part numbers, and firmware revisions.
* **High-Impact Operational Callouts**:
  Special alert banners highlight critical physical conditions:
  - 🚨 **Remote-Programmable Keyswitch Alert**: Warns of network ladder logic rewrite exposure (Siemens `RUN-P`, Rockwell `REMOTE RUN`/`REMOTE PROG`).
  - ⚠️ **`Protection Level 1` Alert**: Warns of open memory access without password validation.
* **Print & PDF Optimized**: Integrated `@media print` rules strip sticky navigation bars and format clean page-breaks suitable for formal engineering submissions.

---

## 9. Historical Tracking & Delta Engine (Scan Diffs)

Industrial environments are static by nature; unauthorized changes are primary indicators of compromise or rogue devices.

OT-Recon automatically stores every completed scan snapshot in `output/history/<timestamp>.json`. If two runs finish in the same second, later files get a `_0001` style suffix, so they never overwrite each other. Each snapshot records a `schema_version`; older snapshots without the field load as version 0. Set `output.keep_snapshots` to a number to keep only the newest N snapshots (for example `30`), or leave it `null` to keep all.
- **`ot-recon history`**: Lists all recorded historical snapshots with host counts and counts of High or Critical hosts.
- **`ot-recon diff --from older.json --to newer.json`** compares inventories by IP address. An IP may be reassigned. Confirm asset continuity before attributing a change to a particular controller.

### Identity provenance

Each new host inventory can carry two optional maps. Existing scalar fields and
free-text evidence keep their original meaning. Active sources keep their
existing precedence and passive analysis retains the first populated value.
The records describe decoded attributes and do not contain raw packet bytes.

* `identity_evidence` maps an attribute to a list of records. Each record contains
  `value`, `source`, `kind` (`observed` or `inferred`), `count`, `first_seen` and
  `last_seen`. Repetitions of the same value, kind and source share one record.
  UTC timestamps track the minimum and maximum known observation times. Active
  timestamps indicate when the tool processed the result. Passive timestamps
  use decoded capture time, with null for untimed records. Counts include
  retransmissions and do not measure independent confirmation.
* `identity_conflicts` maps each disputed attribute to distinct observed values.
  For example, `{"firmware":["1.0","1.1"]}` means both values appeared for the
  same IP in one run. Check the corresponding evidence records for their sources.

Tracked attributes are `vendor`, `model`, `firmware`, `serial_number`,
`device_type`, `component_name`, `mlfb` and ARP `mac`, when available.
Active sources use probe names or `port_signature`. Passive sources identify
ARP or the protocol and source port/transport. The same product name may
populate both model and component name. Chassis slots remain separate from
the host identity. Empty values and common unknown placeholders are ignored.
Comparison collapses whitespace and ignores case for vendor, device type and
MAC. It preserves version formatting, serial case and leading zeroes. Vendor
aliases are not merged. Inferences such as a vendor derived from a port
signature cannot by themselves create a conflict.

Conflicts add coverage gaps. Risk and CVE calculations continue to use the
selected inventory values, so review contested attributes before acting on
those results. Shared addresses, gateway translation, replacement during a
capture and differing product labels can all cause disagreement.

The console lists sources and marks conflicts. HTML shows a warning and an
escaped evidence table. Web job results, JSON and snapshots retain the maps.
Inventory CSV appends two JSON columns for runs carrying the new fields.
Legacy snapshots require no migration and do not acquire fabricated observations.
Consumers using fixed column counts should use the CSV header.

### How to interpret a comparison

The CLI, web jobs, saved reports and inline `--compare` runs use
`history.compare_snapshots(old, new)`. This function qualifies the raw host-list
diff with acquisition metadata and the latest host's saved coverage. HTML and
drift alerts use the same comparison before retention can remove the baseline.

| Evidence | Drift event | Severity |
| --- | --- | --- |
| Host absent under limited comparability, including any passive capture | `device_unobserved` | Info |
| Host missing from comparable active runs | `device_missing` | Medium |
| Previously open OT port outside coverage, filtered, or lacking sufficient evidence | `port_unassessed` | Info |
| Previously open OT port absent from comparable, fully assessed active results within the port plan | `port_not_observed_open` | Info |
| Vendor, model or firmware becomes unavailable or first becomes known | `identity_unavailable` or `identity_observed` | Info |
| Conflict first observed or its value set changes | `identity_conflict` | Medium |
| Conflict no longer observed | `identity_conflict_unobserved` | Info |
| Two known, uncontested firmware values differ | `firmware_change` | High |
| A finding disappears with insufficient evidence | `resolution_unverified` | Info |
| A finding disappears under comparable active assessment with full host coverage | `resolved_finding` | Info |

For each disputed field, `identity_conflict_changes` records `before` and
`after` value lists. Reordering packets or changing counts alone produces no
conflict event. A disputed attribute on either side suppresses its ordinary
scalar change event. A disappearing conflict can reflect loss of visibility.
Disappearing findings remain unverified if either inventory has conflicting
identity evidence. These rules also apply to records carrying conflicts
without scan metadata. The host-list-only diff API retains its legacy behavior.

The comparison checks scope, exclusions, target, TCP/UDP plan, profile, deep
inspection and live CVE settings. It treats differences conservatively across
the whole run. Passive captures describe a traffic window. Silence cannot
establish device downtime or service closure. Even active results omit explicit
closed records, and UDP `open|filtered` is stored as filtered. A resolved finding
means the assessment stopped reporting it. Host coverage cannot establish that
a particular patch was applied or that the underlying rule database was unchanged.
Newly observed devices, open services, findings and known identity changes retain
their existing severity rules even when visibility differs.

The raw diff keeps `new_hosts`, `removed_hosts` and `host_changes`. Qualified
differences can add `unobserved_hosts` and per-host `unassessed_ports`,
`no_longer_open`, `unverified_findings`, `identity_unavailable` or
`identity_observed`. Drift JSON and webhook payloads can include a
`limitations` array. CSV retains `severity,kind,ip,summary` and sends comparison
notes to stderr. Informational events can trigger webhooks but stay below
the low threshold. Comparison notes alone produce no events.

Version 0 and 1 snapshots upgrade automatically in memory. Older active
snapshots can be recognized by their saved TCP port plan. If only one side has
metadata, the comparison is limited. If neither side has metadata, the original
host-list rules apply, including historic `closed_port` and `resolved_finding`
events. Callers using `history.diff_snapshots(old_hosts, new_hosts)` directly
retain those same rules.

---

## 10. CLI Command Reference Guide

### 10.1 `ot-recon scan <target>`
Executes network discovery and vulnerability assessment.

```bash
ot-recon scan [OPTIONS] TARGET
```

#### Arguments:
- `TARGET`: Target CIDR subnet (e.g., `192.168.1.0/24`), IP range (`10.0.0.1-50`), or single host (`192.168.1.50`).

#### Options:
| Flag | Description | Default |
| :--- | :--- | :--- |
| **`--deep`** | **Enables native read-only OT protocol inspection (S7comm SZL, CIP backplane, Modbus MEI).** | Disabled |
| `--profile <name>` | Scan pacing profile: `safe`, `standard`, `fast`. | From config (`safe`) |
| `--dry-run` | Prints all commands that would execute without sending a single packet. | False |
| `--verbose` | Shows detailed scan and CVE output. | False |
| `--snmp-inventory FILE` | Attach a local SNMP monitoring export to existing scan hosts by IP. | Disabled |
| `--udp` | Enables UDP port scanning (EtherNet/IP I/O, SNMP). Requires root/admin. | False |
| `--workers <n>` | Concurrent fingerprinting workers. | From profile |
| `--format <type>` | Output format: `table`, `json`, `csv`, `html`, `pdf`, or `all`. PDF is opt-in and excluded from `all`. | From config (`table`) |
| `--report-name <name>` | Custom filename stem for exported files. | Timestamped |
| `--outfile <path>` | Base path for exported files. An explicit `--report-name` takes precedence. | Auto-generated |
| `--config <path>` | Site config YAML layered over `data/config.yaml`. | None |
| `--no-history` | Do not save a history snapshot. | False |
| `--compare <snapshot>` | Report changes against a saved snapshot and feed the HTML delta view. | None |
| `--fail-on-drift <level>` | Exit 3 when drift reaches `low`, `medium`, `high`, or `critical`. | `none` |
| `--webhook <url>` | POST the drift verdict as JSON when there is drift. | None |
| `--webhook-timeout <s>` | Webhook request timeout in seconds. | `5.0` |
| `--cve-live` | Enables cache-first NVD lookups. Needs the `cve-live` extra and internet. | From config (False) |
| `--cve-refresh` | Enable NVD and bypass prior cache entries. | False |
| `--cve-timeout <s>` | Per-request timeout for live NVD lookups. | From config (30) |
| `--exclude <ips>` | Comma-separated IPs/CIDRs never to scan. | From config |
| `--scope <cidr>` | Refuse to run unless the target is inside these networks. | From config |
| `--force` | Overrides sanity refusals (cannot override the configured allowlist). | False |
| `--include-self` | Include this machine's own IP address(es) in the scan. | Excluded |

---

#### Live monitor

Use **Live monitor** in the sidebar or the `monitor` command in Gooey or the
CLI. Install locally with `python -m pip install -e ".[web,monitor]"`. The
monitor dependency is optional. Existing PCAP and assessment workflows run
without it.

```sh
ot-recon monitor
ot-recon monitor --interface "Ethernet 2" --interval 2 --duration 300
```

Omit the interface to list adapters. Select a name exactly as displayed.
The interval accepts 1–60 seconds. Duration accepts one interval through
86400 seconds, or 0 until stopped. The CLI emits one JSON object per line
with session metadata, successive intervals and a final summary. Ctrl+C
ends a foreground session.

The Web server hosts one independent session shared across tabs. Leaving
the page stops polling. Sampling continues until the timer expires, the
operator clicks **Stop** or the server exits. Use **Save session JSON** to
keep a copy before replacing the session or closing the server. Totals
cover all valid intervals and the latest 300 samples remain in memory.
No job history, assessment snapshot or artifact is created. The monitor
does not acquire the output lock. Concurrent jobs can generate their own
traffic and affect the readings.

Rates use elapsed monotonic time. A decreasing counter marks a reset
and excludes that interval. Adapter disappearance ends sampling with an
error and preserves earlier observations. Packet errors and drop counts
depend on driver support. Zero values do not establish lossless capture.
Transmit counters cover the entire selected interface. An outbound warning
cannot identify the sending process.

The sampler reads local adapter statistics without probes, DNS queries,
packet capture or remote enrichment. Browser controls communicate with
the local server over loopback. Windows and other applications may still
send traffic. Use an independently verified receive-only feed when silence
is required. Monitoring provides aggregate activity only. Use the following
workflow for device identities, flows and protocol evidence.

### 10.2 `ot-recon passive`
Analyses a capture without device probes. Optional NVD enrichment and webhooks can send external requests. Options follow `scan`: `--pcap <file>` (required), `--config`, `--format`, `--outfile`, `--report-name`, `--no-history`, `--verbose`, `--compare`, `--fail-on-drift`, `--webhook`, `--webhook-timeout`, `--cve-live`, `--cve-refresh`, `--cve-timeout`.

```bash
ot-recon passive --pcap plant.pcap --format all
```

#### Capture quality and timestamps

The CLI and web job share a streaming reader for local, seekable classic PCAP
and PCAPNG files. It reads one record at a time and seeks past packet padding,
unused options and unrecognized metadata. Captured frames over 16 MiB and
sections exceeding 4,096 interfaces raise `PcapError`. These limits bound reader
buffers and interface state. The final inventory, distinct flows, evidence and
exported reports still scale with the data they contain.

The console prints a file-wide summary. HTML includes it under **Coverage &
Limitations**. JSON, web job results and history store the following fields in
`scan.passive.quality`. Older snapshots can omit this object. Existing inventory
CSV columns are unchanged. Drift includes baseline and latest warnings as
comparison limitations without creating events solely from those warnings.

| Fields | Interpretation |
| --- | --- |
| `format`, `sections`, `interfaces` | Classic PCAP counts as one section and one interface. PCAPNG interface counts accumulate across sections. |
| `records`, `decoded`, `skipped_records` | Packet records encountered, yielded, and skipped before scope filtering. Existing `packets_analysed` equals `decoded`. |
| `first_seen`, `last_seen`, `first_ts_ns`, `last_ts_ns` | Earliest and latest usable record times in UTC and integer Unix nanoseconds. Null when unknown. |
| `short_records`, `snaplen_truncated` | Incomplete classic file tail versus a complete record holding fewer bytes than the wire length. A shortened frame can still decode. |
| `invalid_lengths`, `unknown_interface`, `undecodable` | Invalid packet sizes, missing interface descriptions, or frames the link/network decoder could not return. |
| `untimed`, `invalid_timestamps`, `out_of_order` | Simple Packet Blocks, unusable timestamps, and backward time steps relative to the preceding timed record on the same interface. |
| `unsupported_packets`, `skipped_blocks` | Obsolete Packet Blocks and other skipped blocks such as metadata, respectively. |
| `warnings` | Human-readable quality issues. Counters can overlap. Use `skipped_records` for the skipped total. |

A short final classic record preserves earlier results. Packet-level errors
with a known next boundary can be skipped. The reader rejects unsupported
link types, malformed interface clock options, invalid section byte order,
truncated PCAPNG blocks and inconsistent block lengths. A clean summary cannot
establish that a mirror port saw all traffic. The counters describe the file
and decoder, without estimating packets lost before recording.

Classic PCAP supports both byte orders and microsecond or nanosecond clocks.
Each PCAPNG section resets its interface table. Enhanced Packet Blocks use the
referenced interface's `if_tsresol` (decimal or binary, default microseconds)
and signed `if_tsoffset` in seconds. Conversion uses integer arithmetic and
rounds sub-nanosecond fractions down. Out-of-order packets update host and
identity time ranges using minima and maxima. Simple Packet Blocks use
interface zero and contribute no timestamp.

Python consumers can call `pcap.read_packets(path, quality=stats)` with a fresh
`pcap.CaptureQuality()` and read `stats.summary()` after iteration. Consume the
iterator inside the error handler and close it on early exit. The legacy
packet field `ts` remains float epoch seconds with a zero fallback. Use
`ts_ns` to distinguish the Unix epoch from missing time (`None`) and retain
precision. Use the ISO strings in JavaScript to avoid integer precision loss.

---

### 10.3 `ot-recon report`
Re-renders a saved snapshot without re-scanning the network. The newest
snapshot is the default. Both formats produce a detailed engineering report
and an aggregate executive brief.

```bash
ot-recon report [--snapshot <path>] [--format html|pdf] [--out <path>] [--baseline <snapshot-or-approved-name> | --no-diff]
```

#### Exporting PDF reports

Install `python -m pip install ".[pdf]"` from the repository and provision
Chromium with `python -m playwright install chromium` or use a local installation
of Chrome or Edge. Provision dependencies before taking the workstation offline.
The renderer uses a sandboxed browser with offline pages and no intermediate
HTML files. A browser launch failure stops PDF export. Completed inventory
observations still go to history unless history is disabled.

Select `--format pdf` on `report`, `demo`, `scan` or `passive`. Inventory jobs
also accept `output.format: pdf` in YAML. The Web UI exposes PDF in Reports &
evidence, Workflows and Settings. Existing `all` exports remain JSON, CSV and HTML.

For `--out review.pdf`, the A4 landscape engineering report is `review.pdf`.
It expands technical details and includes controller identity and component
evidence when available. The portrait `review.executive.pdf` summarizes
severity, evidence gaps, reviews and changes without embedding host inventory
or operator notes. Handle both as sensitive assessment data. Each page carries
the report variant and page number with the total. Document properties record
the title, subject, author, tool version and UTC export time. The assessment
date in the report comes from the saved evidence.

HTML uses the same naming convention. If either filename exists, both new files
receive the same numbered stem. Scripts that use wildcards should exclude
`*.executive.*` when selecting only engineering reports.

#### Reading the HTML report

The report is a standalone, script-free file. Use the navigation rail or
scroll the section links horizontally on a narrow screen. Wide tables scroll
independently. The print layout requests landscape A4. Expand the evidence
you need and check print preview before sharing a PDF.

- **Assessment finished** shows the recorded assessment time when available.
  **Report generated** shows when the HTML was rendered. Regenerating a
  snapshot retains its observations and cannot recover missing device data.
- **Executive Summary** shows each severity count, including informational
  and unrated items. One-host reports using the current scoring model show
  host triage, the original pending count, coverage and the leading score
  driver when available. The highest severity can include unverified items.
  The review summary shows open and reopened findings at export time.
- **Evidence & reviews** counts each host once per identity attribute.
  Expand **Evidence by host** to inspect missing, inferred, recorded,
  observed or conflicting values alongside coverage gaps. The decision
  table puts reopened findings first. Follow a finding to its host card
  or use the link on that card to return to the decision.
- **Host findings** distinguishes observed service exposure from product
  and firmware matches. Review the prerequisites and coverage gaps before
  acting. Full coverage applies to the checks recorded for the assessment.
- **Change review** identifies the chosen baseline, selection method
  and comparison limitations. When no compatible assessment is available,
  the report explains the gap without asserting that nothing changed.

##### Automatic HTML comparison

HTML generated with a new assessment and HTML regenerated from local
history use the same selection rules. Selection happens before retention
can remove a baseline. Automatic selection never activates a drift gate.

1. Consider readable, direct local history files. Exclude the current
   snapshot and repeated snapshot IDs. Use the latest strictly earlier
   assessment finish time, comparing absolute instants across time zones.
   If both finish times are absent, use history filename order.
2. Match mode and site. Active assessments require the same target.
   Passive assessments require a matching named site or, without a site,
   the same capture path. Capture silence still cannot prove removal.
3. Match scope, exclusions, self-exclusion, inspection depth, profile,
   live lookup setting, active port plan and saved settings and policy
   fingerprints. Rule and knowledge changes are flagged by the comparison
   engine when the fingerprints are available. Two pre-metadata snapshots
   need a shared host address and get an explicit legacy warning.
4. Use `report --baseline` or the acquisition command's explicit
   `--compare` to override selection, including approved baselines.
   `report --no-diff` omits the change section and navigation entry.
   The separate diff and drift commands retain their own selection rules.

##### Dispositions in exported HTML

Local report jobs read the same assessment quality and disposition data
as the dashboard at generation time. The original scoring requests,
scores and remediation guidance remain intact. Local history, prior
decision sources, reasons for reopening, operator accounts, UTC timestamps
and plaintext notes can appear in the file. Protect it as sensitive evidence.

[Carry-forward](#carrying-decisions-across-assessments) checks the retained
assessment sequence independently of the comparison baseline. Choosing
`--no-diff` still includes operator reviews. Fresh exports can inherit
earlier decisions before a new snapshot is saved. Missing scoring metadata
or a journal read error produces a warning. A report rendered from outside
managed history does not automatically join local history or operator notes.
Standalone rendering without a supplied review context uses snapshot
evidence only.

Regenerate HTML after a decision changes. Existing files remain static.
Rendering does not rescore findings, acknowledge changes or write decisions.

---

#### Reading historical communication evidence

Use **Asset explorer → Snapshot inventory** or **Snapshot history → Recorded
communications**. The table accepts address, transport and port searches.
It covers the entire selected snapshot, independently of host severity.
The engineering report summarizes the evidence in Coverage & Limitations.
For machine-readable output use `ot-recon history --communications <snapshot>`.
This read-only action accepts a path, snapshot filename or timestamp. It does
not perform collection, enrichment or reconciliation.

The history envelope has a `communication_count`. JSON reports, passive job
results and history share the `scan.passive.communications` object. The
standalone history action returns it under `communications` with the source
name and snapshot ID. Evidence bundles and registry archives retain the
original observations. The host-oriented CSV format is unchanged.

| Field | Interpretation |
| --- | --- |
| `communication_count` | Number of distinct directional rows. JSON `null` means unavailable. Zero means the selection ran and produced no matching rows. |
| `version`, `selection` | Version 1 uses `service_destination`, the existing passive zone-analysis selection. |
| `packets` | Sum of selected records. The separate capture-quality counts include other traffic. |
| `flows[].src`, `dst`, `transport`, `port` | Source IP, destination IP, TCP or UDP and destination port. Multiple source ports can contribute to one row. |
| `flows[].section`, `interface` | Zero-based capture coordinates, scoped to the recording. Classic PCAP uses 0 and 0. |
| `flows[].packets`, `timed_packets` | Selected records and the subset with usable timestamps. |
| `flows[].first_seen`, `last_seen` | Minimum and maximum valid UTC timestamps with up to nanosecond precision. Both are null for entirely untimed rows. |

Both addresses must satisfy the configured scope. The destination must pass
the passive unicast filter and its port must be recognized by the service
map or fall in the privileged range. A reply to a mapped high port can match.
Retransmissions and duplicate observations can contribute multiple records.
A destination can appear without sending a packet of its own, so an address
may have no corresponding host record. Treat directions as observations.
They do not prove application identity, session success, physical adjacency
or client/server roles.

Capture interface numbers can repeat across PCAPNG sections. Keep them
separate when visualizing evidence. The existing zone analysis still groups
across interfaces, so its checked-flow total can be smaller. Memory and
snapshot size grow with the number of distinct observations. This evidence
stores no packet bodies. Protect the address and service history like other
inventory data.

Existing snapshots without this evidence remain unavailable after migration.
Port inventories, scanner reachability and zone violations never create
communication rows. Reanalyze the original recording for a new observation.
The independent Live monitor continues to provide aggregate counters only.

#### Using the topology view

Open **Network topology** in the Web sidebar or choose **Topology** beside
a recorded assessment in Historical trends. The default selection favors
the newest snapshot with recorded traffic in the current dashboard window.
Increase the history limit in Settings to see more snapshots. No collection
or external service is required.

1. Choose a snapshot and a section/interface pair. The graph shows one
   pair at a time. Numbers are local to the original recording.
2. Filter by destination port and transport or search either endpoint by
   address. **Reset filters** keeps the current capture interface.
3. Select a node to inspect snapshot inventory matches by IP. Dashed
   nodes have no host match. All matching entries are shown when available.
   An address shared by multiple interfaces does not establish a common
   identity. **Focus on this address** matches the exact endpoint in either
   direction under the current service filter.
4. Select an arrow or direction in the side panel to see contributing
   services, packet totals, timed counts and UTC bounds. Press Enter or
   Space on a focused node or arrow for keyboard inspection.
5. Drag nodes to separate overlapping paths. Drag the background to pan,
   use the zoom buttons, or choose **Fit** to include moved nodes. Resetting
   the layout or changing pages discards manual positions.

Each arrow groups matching records with the same source and destination.
Reverse directions remain separate. Arrow width increases with packet count.
The page displays at most 16 directions in descending packet-count order.
Use **Next** to inspect the remainder. The packet counter compares the full
filtered selection with the whole recording's selected service traffic.
The address count covers the current page. Missing evidence and a recorded
empty selection have separate messages. Avoid inferring a missing connection
from an incomplete capture, applied filters or a single page.

**Prepare HTML export** fills in the snapshot path under **Workflows & jobs**.
Choose a new HTML filename and submit the workflow. Alternatively, use
`ot-recon history --topology <snapshot> --out output/map.html` or the
equivalent history options in Gooey. Export requires recorded evidence.
The file is self-contained and requires JavaScript. Files written directly
under the managed output root appear in Reports & evidence for verification.

The exported file includes **all recorded directions and interfaces** regardless
of the current filters, plus the snapshot name, ID, capture warnings and
selected IP-level inventory fields. When available it also includes the
recorded policy, including CIDRs and conduits with no observed traffic.
It omits packet bodies and unrelated
hosts. Protect it as sensitive network documentation. A map represents
recorded logical communication only. It cannot verify physical connections,
protocol semantics, successful sessions or asset ownership.

#### Communication matrix and protocol analytics

**Network topology** includes **Map**, **Matrix** and **Protocols**.
The Web dashboard and newly exported standalone HTML share these views.
To add them to an older export, regenerate the HTML from the saved snapshot.
Switching views keeps the capture section, interface, destination service,
address search and exact address focus. **Reset filters** clears the service,
search and focus within the current interface.

**Matrix** shows source addresses down the rows and destinations across
the columns. A cell sums the matching packets from its source to its
destination. Reverse traffic has its own cell. Self-directed traffic
counts once. Read the address headings because the two axes sort
independently by volume. A dash indicates no matching record. Shading
is relative to the busiest filtered direction.

The matrix displays ten sources and six destinations per page. Both
axes page independently. Row and column totals include every filtered
page. Use **Show a matching destination** when the displayed intersection
has no traffic. Select a packet count to see its contributing service rows,
timed packet counts and UTC bounds. **Show on map** opens the corresponding
direction on the correct map page.

**Protocols** groups filtered traffic by destination port and transport.
Each row shows distinct directions, packets, packet share and the split
between timed and untimed packets. Packet share uses the filtered total
across all pages. TCP and UDP on the same port remain separate. Select
a service to open the filtered matrix.

The protocol label cards use the recorded `scan.passive.protocols` summary
for the entire snapshot. These are host counts across all interfaces,
including hosts outside the displayed directions. A host may appear in
several counts. The labels cannot establish which application generated
a particular flow. A missing summary stays unavailable. An empty summary
means no labels were recorded. The JSON output of
`history --communications` includes these counts under `protocol_hosts`.

#### Historical zone and conduit policy

For a passive assessment with saved traffic policy and communication rows,
open **Network topology > Policy**. The upper section shows the whole
assessment's policy revision, CIDRs and directed conduits. **Observed** means
at least one selected service matched the declaration. **Insufficient evidence**
cannot establish whether a firewall would allow or deny traffic. An empty
recording can still display the configured boundaries.

The service table reflects the selected section, interface and filters.
**Zone at either end** includes both inbound and outbound directions.
Select a service to inspect its original direction and port on the map.
Zone numbers and colors are local to the displayed frame. Use zone names
and CIDRs to compare boundaries. Red map edges and matrix cells marked **!**
include at least one visible violation.

- Membership uses the most specific matching CIDR for each address.
  Same-zone and unassigned traffic are separate from declared crossings.
- Conduits match direction and destination port across transports. Empty
  port lists allow every port in that direction. A missing direction is
  Critical. A port outside all declarations for the direction is High.
- Snapshot totals count each source, destination, port and transport once
  across interfaces. The table retains individual interface observations.
  Expand the finding ID for correlation. Matched exceptions show their
  status at assessment completion and leave the violation visible.
- Playback compares adjacent policies, including changed CIDRs, added and
  removed declarations, new and continuing violation IDs, IDs no longer
  recorded, severity changes and exception status changes. Select a change
  to open its evidence. A change in policy alone can change these results.
  Absence from a later observation cannot establish remediation.

The dashboard, standalone topology and playback exports and
`history --communications` JSON use the saved assessment policy. They omit
exception approvers and ticket text from the policy projection. Regenerate
older HTML to see the new view. No snapshot rewrite is required.

Missing policy evidence leaves traffic unclassified. Inconsistent revisions,
ambiguous identical prefixes across zones or mismatched recorded decisions
disable the overlay. This consistency check does not authenticate the source.
Playback withholds comparisons when the underlying evidence is incompatible.
The overlay cannot establish enforcement or compliance.

#### Historical topology comparison

Open **Network topology** and select the final snapshot. **Load playback**
reads local saved evidence. The default sequence includes up to 20 recordings.
Choose an earlier snapshot under **Compare with** for an explicit pair.
**Single snapshot** returns to the original workspace. Changes to the
baseline or frame limit take effect on the next **Load playback**.

The review opens at the last frame. **Play** starts again from the first
frame when at the end. Use the slider, previous and next controls, or choose
one, three, five or ten seconds per frame. The interval is a presentation
setting. Each frame represents a saved recording with its own capture window.
No packet replay, live traffic, interpolation or automatic remediation occurs.

Each frame compares against its immediate predecessor. Rows match by
source, destination, transport and destination port within a single
capture interface. A reverse direction is a separate observation. Select
a category or search by endpoint or service. Clicking a packet count opens
that service and direction in the corresponding frame. Dashed arrows mark
directions containing a newly observed service. Changing frames resets
map filters and layout. The change table covers all selected service rows,
independently of graph pagination and filters.

| Observation | Evidence |
| --- | --- |
| Newly observed | Only the later recording contains the row. |
| Not observed | Only the earlier recording contains the row. Silence does not prove removal. |
| Packet count changed | Both recordings contain the row with different packet totals. Windows may differ in length. |
| Same count | Both contain the row with equal totals. Timing and packet contents can still differ. |

**Automatic selection** searches managed history for older recordings with
the same site or, when no site is set, the same capture path. Scope and
exclusion settings must match. Known differences in service map digests
exclude candidates. Repeated run IDs and capture digests do not add frames.
For equally ranked end times only one candidate is retained, with descending
filename as the tie breaker. The frame limit includes the final recording.
The dashboard history preference limits the visible selector, while the
automatic search considers all managed history.

The ordering clock is the capture end with offset and nanosecond precision.
When that is missing, only assessments also using finish time participate.
Assessment order alone cannot establish packet order. Explicit pairs require
a common clock and strictly earlier baseline. Use **Compare with** or
`--against` for two different capture paths without a site. Confirm that
both represent the same observation point.

**Limited** comparisons include warnings for incomplete scope or timing,
untimed packets, capture issues, overlapping windows, unverified service
maps or manually paired unverified sources. **Withheld** comparisons still
show the frames but suppress counts and change rows for differing sites,
scope, exclusions or known service maps, and for unknown or multiple
interfaces or sections. Capture-local interface numbers cannot establish
correspondence across files. Even comparable frames require operator
confirmation of the observation point. Missing evidence never becomes an
empty recording. No change affects risk, dispositions or drift gates.

Use **Prepare playback export** to populate the history workflow. Submit
with a new HTML filename to save a standalone file, or leave it blank for
the JSON result. The workflow reads history again at execution time, so
a changed archive can change automatic selection. The Gooey history form
and CLI support the same options.

```sh
ot-recon history --playback 20261203_093000 --limit 10
ot-recon history --playback 20261203_093000 --against 20261201_093000 --out output/review.html
```

Explicit pairs can use external snapshot paths. Automatic selection requires
a managed final snapshot. Limits are 2–30 frames and 100,000 total service
rows. Reduce the frame limit or use the single-snapshot viewer for larger
recordings. JSON contains chronological `frames`. A change's `before` and
`after` values index the preceding and current frame's `communications.flows`
arrays from zero. A null index means no observation. Withheld comparisons
use null counts. Protect exports and retained job results as inventory
evidence. They include all selected frames regardless of the active filter.

### 10.4 `ot-recon history`
Displays historical scan inventory stored in the local archive.

```bash
ot-recon history [--limit <n>]
ot-recon history --migrate 20261120_090000 --out output/upgraded.json
```

Use a path, archive filename or timestamp for the source. Both migration flags
are required together. In the web History form, select **Save upgraded copy**
and fill in both paths. The destination must be new. Keep copies outside
`output/history/` so they cannot affect latest-snapshot selection or retention.

| Source | Behavior on read |
| --- | --- |
| Unversioned or 0 | Add a host count from the inventory, then apply the version 1 upgrade. |
| 1 | Recalculate the host count and retain the original snapshot ID. A missing ID becomes JSON `null`. |
| 2 | Check that the count matches the inventory and the ID is a nonblank string or explicit `null`. |
| 3 | Validate the communication count, selection, distinct rows, packet totals, timestamps and interface coordinates. |

New history snapshots use version 3 and receive a fresh run ID. Migration
preserves host data, scan metadata and extension fields. It never fabricates
coverage, evidence or timestamps. It leaves source files and review records
unchanged. Approved baselines are checked against their stored digest before
the in-memory upgrade, preserving existing acknowledgement identities.

Listing reports unreadable entries and continues. Direct use of a malformed
envelope or unsupported future version fails. Migration validates the envelope
and host object types, without validating every protocol-specific field.

---

### 10.5 `ot-recon diff`
Compares two scan snapshots and outputs differences. Without flags it uses the two newest snapshots.

```bash
ot-recon diff [--from <older>] [--to <newer>]
```

---

### 10.6 `ot-recon drift`
Shows prioritised changes between two snapshots.

```bash
ot-recon drift [--baseline <snapshot>] [--latest <snapshot>] [--format text|json|csv] [--fail-on <level>] [--webhook <url>] [--webhook-timeout <s>]
```

---

### Historical policy assurance

With a zone model, `scan.assurance` stores the effective networks, declared
conduits, a content-derived revision, boundary crossing count, violation IDs
and administrative exceptions. The original `segmentation.flows_checked`
still counts all supplied flows. New reports use `assurance.crossings`.

For each declaration, `traffic` means a passive observation matched it.
`reachability` describes active assessment evidence. A match on one permitted
port cannot verify an entire range or establish firewall compliance.
`insufficient_evidence` means there was no matching observation.
Comparisons show changed zones, added and removed declarations, evidence
basis changes and violation IDs newly seen or no longer observed. A missing
policy record yields insufficient history. Policy changes limit conclusions
about resolved findings.

Use the commented `segmentation_exceptions` example in `data/config.yaml`.
Copy an exact violation ID and record the approving party, ticket and quoted
ISO times with offsets. Start is inclusive, end exclusive. The decision is
evaluated at assessment finish time and frozen in the snapshot, including
whether it matched a current violation. Expiration concerns administrative
approval at assessment time, independent of capture time and maintenance
windows. These annotations are operator-supplied metadata. They do not
authorize traffic, change severity or bypass drift gates.

### Evidence integrity

```bash
ot-recon evidence pack --snapshot 20261120_090000 --out output/evidence.zip
ot-recon evidence verify --bundle output/evidence.zip
ot-recon evidence verify --bundle output/evidence.zip --sha256 YOUR_RECORDED_DIGEST
```

Both actions are available in the GUI and web forms. Pack preserves original
snapshot bytes, including older formats. The new ZIP contains `snapshot.json`
and `manifest.json` with member sizes and SHA-256 digests. The optional
`--capture FILE` adds `capture.bin` only when the snapshot's recorded digest
and byte length match. Existing destinations are refused. Verification reads
the stored members without extracting paths and rejects extra members,
duplicates, corruption and manifest mismatches.

Store the returned archive SHA-256 externally. Without that trusted value,
verification checks internal consistency only. Packages are unsigned and
unencrypted. A replacement archive can carry a replacement manifest.
The bundle excludes the local asset and review databases. The original
snapshot may already contain sensitive metadata. Keep it and any raw capture
under the site's evidence-handling controls.

Each new job records `scan.assessment` with hashes of selected effective
settings, the configured zone policy, six local assessment modules and the
bundled CVE, KEV and port files. Missing files have null fingerprints.
These describe local inputs at export time. Live API responses, caches,
dependencies and operator secrets are outside this fingerprint. A changed
fingerprint limits resolution claims when both inventories carry metadata.
For passive jobs use closed capture files. OT-Recon streams a second pass
for `scan.capture_digest` and checks file identity, size and modification time.

Built-in host findings receive a `rule_id` and an address-scoped `finding_id`
based on rule, slot and subject. Detailed comparisons use these IDs when
present and unique on both sides. Mixed legacy comparisons fall back to the
description and CVE with additional evidence for collisions.

### Inventory SDK

```python
from ot_recon import sdk

contract = sdk.schema()
inventory = sdk.inventory("line1", version=1)
columns, records = sdk.project(inventory, {"version": 1, "columns": {"CI": "asset_id", "Model": "model"}})
```

`inventory` opens the registry read-only and returns the latest linked record
per asset in ID order. It includes retired assets, evidence, identity conflicts
and findings observed on the latest linked run. It excludes pending records,
unlinked assets, operator notes and journal history. Missing sites return an
empty inventory. See the [v1 schema](../ot_recon/inventory-v1.schema.json).
Consumers should check the version before reading rows.

```bash
ot-recon assets export --site line1 --format inventory --out line1.json
ot-recon assets export --site line1 --format cmdb --mapping profile.json --out line1.csv
ot-recon assets export --site line1 --format stix --out references.json
```

The same options appear under **Export inventory**. Destinations must be new.
CMDB export defaults to all public scalar columns in `sdk.COLUMNS`. A JSON
mapping can select, rename and reorder them without executing code.

```json
{"version": 1, "columns": {"Site": "site", "CI": "asset_id", "Model": "model", "Serial": "serial_number"}}
```

Formula-like text receives a leading apostrophe in this CSV. Use JSON to
preserve raw values. The STIX export emits a bundle of distinct, syntactically
valid CVE references from those findings using [STIX 2.1 Vulnerability
objects](https://docs.oasis-open.org/cti/stix/v2.1/os/stix-v2.1-os.html).
It excludes addresses, asset identifiers, relationships and free text, and
makes no claim of confirmed applicability. UUIDs and creation times are new
for each export. Review content locally before sharing.

### Offline fleet

```bash
ot-recon assets import --site line1 --bundle site.zip --sha256 TRUSTED_ARCHIVE_DIGEST --keep 10
ot-recon assets fleet
ot-recon assets runs --site line1
ot-recon assets approve --site line1 --run 1 --name golden --note "WO-418 verified"
ot-recon assets compare --site line1 --run 2 --name golden
ot-recon assets baselines --site line1
ot-recon assets revoke --site line1 --name golden --note "WO-419 replaced"
```

Use the actual run numbers and the archive SHA-256 received independently.
Import verifies the package before reconciling the snapshot. It does not
extract the raw capture. The operator selects the destination site. Repeated
imports of the same snapshot are idempotent. **All sites** in the web workspace
prepares the consolidated report. Active counts mean linked, unretired records.
They cannot establish device availability.

`assets reconcile` and `assets import` retain full migrated snapshot copies
inside `assets.sqlite3`. Replay a previously registered source to populate a
missing archive entry. Optional `--keep N` compresses older copies within that
site, retaining up to N recent uncompressed snapshots. Zero compresses all.
Compression preserves evidence and may leave free pages in SQLite. Registry
retention is independent of `output.keep_snapshots`. Back up the registry and
the `sites/` directory together while OT-Recon is stopped.

Site approvals use the existing frozen snapshot and review journal logic
with a separate database per case-sensitive site. The site name is hashed
for the directory name. Site approval names can repeat across sites. Use
`assets compare` for these baselines. Existing `review` and `approved:NAME`
references continue to use the original global database. Filesystem access
to the output root grants access to all sites.

### Investigation workspace

In the local web UI choose **Asset inventory**, select the site, then start the
job. Filter the table by address, status or ID. **Timeline** prepares an asset
history query. Choose two observation selectors to compare recorded identity
evidence and scores. Expand each source record to inspect the capture details.
**Identity review** lists unresolved observations. Associate requires an
explicit asset ID and a note. Separate creates a new asset after submission.

**Risks** opens the register. Use **Decide** to populate the current observation
and finding fields. Review scope and owner before submitting. Baseline
comparisons show maintenance labels alongside drift events. Search applies to
all loaded rows and the table initially displays 50. The JSON preview can be
truncated. **Save result JSON** exports the full result, including hidden rows
and administrative notes. Store downloads securely. The interface uses
bundled static assets and supports light and dark themes.

### Persistent asset dossiers

In **Asset explorer → Persistent assets**, select the registry site and
**Inspect** a linked asset. Asset 360° uses import order, including backfills.
The latest linked observation may precede another observation in assessment
time. Check **Evidence provenance** and **Lifecycle timeline** before interpreting
firmware changes, address moves or gaps. **Changes** distinguishes candidate
replacements from established associations. The operator journal retains
corrections even after an observation is unlinked.

**Owner & references** prepares an audited update. Use the latest linked
observation number, a rationale and either an owner or a plain-text reference.
The latest nonempty owner applies at asset level. References accumulate without
duplicates. No documents are opened or fetched. Finding owners remain separate.
Use **Risk register → Manage in Findings** to review this asset's queue.

```bash
ot-recon assets dossier --site line1 --id ASSET-000001
ot-recon assets profile --site line1 --id ASSET-000001 --observation 7 --owner "Automation" --reference "Drawing 14-A" --note "Commissioning review"
ot-recon assets dossier --site line1 --id ASSET-000001 --out output/line1-asset.html
ot-recon assets dossier --site line1 --id ASSET-000001 --dossier-format pdf
```

The first command returns JSON. A new `--out` path ending in `.html` or
`.pdf` selects the corresponding format. With `--dossier-format html` or
`pdf` and no explicit path, a single numbered file is generated as needed
under the output root. Explicit destinations are never overwritten. PDF uses
the same optional renderer as assessment reports. Keep dossiers confidential.
They can include technical evidence, addresses, document references and operator notes.

- **Site baselines** match the full digest of a currently linked snapshot
  against the site's frozen approval and distinguish revocation. A link does
  not establish that current equipment matches a baseline.
- **Communication** lists retained conduit findings associated with the
  observed address in that run. Passive traffic and active reachability have
  distinct labels. Other conversations are not reconstructed. An empty view
  does not establish isolation.
- **Coverage** uses the retained assessment and verified archive. An unreadable
  archive is flagged. The technical review join follows the Findings rules
  below. Earlier registry versions can be backfilled by reconciling the
  original saved snapshots. Browsing does not migrate the registry.

### Findings and Remediation Center

Open **Findings** in the Web UI. The **Saved snapshot** view works before any
asset reconciliation. Use **Review** to confirm a finding, record a false
positive, mark it inapplicable, request evidence or reopen a closed decision.
These are the same operator decisions and carry-forward checks used in
Assessment quality. The two pages share one review journal.

Choose **Prepare reconciliation**, check the site and snapshot in Workflows,
then submit the job. Resolve ambiguous asset links in Asset explorer. Select
the site in Findings to see the last occurrence of each linked asset finding,
including previously observed findings. Select **Manage** to assign work or
accept risk. **Details** shows the evidence and both decision histories.
Filter by asset, severity, evidence completeness, review, owner, deadline,
remediation, acceptance or observation status. Counts summarize the selected
scope before filtering. A missing finding alone cannot verify closure.

The site view matches the recorded source filename and full normalized
snapshot digest before joining an observation to a unique host and finding.
Pruned or changed snapshots leave remediation history available but disable
local technical review for that occurrence. Repeated keys within an observation
require individual snapshot review. Site rows show the last recorded host
coverage and conflicts, not a guarantee of complete evidence. Site-level
segmentation events remain in Change review.

Work and acceptance are displayed separately. A new occurrence requires a
fresh acceptance review. Original severity and technical decisions remain
unchanged. A stale work form must be refreshed after another decision or
observation. The existing register's `state` and `decision` fields retain
their latest-event semantics. Use `work_state`, `acceptance_state`,
`overdue` and `history` for the separate views.

### Remediation register

Each reconciliation retains assessment evidence in the site registry. Replay
existing snapshots to backfill older registrations. Use the observation and
finding identifiers returned by `risks`. The asset form exposes these actions.

```bash
ot-recon assets risks --site line1 --id ASSET-000001
ot-recon assets criticality --site line1 --id ASSET-000001 --level critical --note "Safety interlock"
ot-recon assets disposition --site line1 --id ASSET-000001 --observation 7 --finding FINDING_ID --state planned --owner engineering --due 2027-05-01T09:00:00Z --note "WO-418"
```

Supported decisions are `reviewed`, `planned`, `controlled`, `accepted`, `pending`,
`verified` and `reopened`. Record the compensating control or verification
evidence in the note. Acceptance requires a future `--until` ISO time with
offset and becomes expired at that instant. Refresh the register if another
observation arrived. Asset timelines retain the operator, owner and reasons.
An optional `--due` with an explicit UTC offset applies to planned, controlled
and pending work. At the deadline, the work becomes overdue. Each new work
decision replaces the prior deadline. Acceptance uses its own `--until`.

Verification requires a later active assessment with comparable inputs,
sufficient coverage, consistent identity and an evidence-qualified resolution.
Passive silence and earlier backfilled assessments cannot verify a fix.
Segmentation findings require independent policy review. A verified finding
seen again reopens. IDs are address-scoped, so a move can introduce a new
entry. Treat pending asset links as outside the register until reviewed.

See [score methodology](#score-methodology) for evidence decisions,
legacy totals and model compatibility. Review operational criticality
and coverage alongside the recorded score.

### Asset registry

The optional `assets` workflow reads saved snapshots. Normal acquisition,
snapshot migration and approval never populate the registry implicitly.
Select the same case-sensitive `--site` for each action (default `default`).
Sites isolate matching and queries within one database. They share filesystem
permissions. The site is chosen by the operator, independent of snapshot metadata.

```bash
ot-recon assets reconcile --site line1 --snapshot 20261120_090000
ot-recon assets reconcile --site line1 --snapshot 20261121_090000
ot-recon assets list --site line1
ot-recon assets show --site line1 --id ASSET-000001
ot-recon assets conflicts --site line1
ot-recon assets timeline --site line1 --id ASSET-000001 --out output/line1.html
```

Import oldest first. Lifecycle transitions follow import order, even for
backfilled captures. The latest association can therefore refer to an older
observation. Replaying an identical migrated snapshot returns existing links.
Reusing a run ID with different content fails. For legacy inventories without
IDs the canonical migrated content digest identifies the run.

| Observation | Registry action |
| --- | --- |
| Uncontested, previously unseen address and identifiers | Create a new local asset, even if only the address is known. |
| Unique historical candidate with matching latest IP, vendor and serial | Continue the association unless other identity evidence disagrees. |
| Changed identifier or address, shared identifiers, contradictory observations or insufficient identity | Leave pending with a reason and available candidate IDs. |
| Asset missing from import | Leave status unchanged. |

A scalar from an older inventory can support continuity. Inferred-only field
evidence cannot corroborate a match. Candidate IDs and reasons describe the
original import. Operator decisions change links, leaving the observations
intact. One asset may have only one linked observation per snapshot. Treat
multi-address equipment as separate records pending independent verification.

Use IDs from the JSON results. Each command below illustrates a decision.

```bash
ot-recon assets confirm --site line1 --id ASSET-000001 --observation 7 --note "WO-418 verified address move"
ot-recon assets unlink --site line1 --id ASSET-000001 --observation 7 --note "WO-419 corrected record"
ot-recon assets separate --site line1 --observation 7 --note "WO-419 replacement confirmed"
ot-recon assets retire --site line1 --id ASSET-000001 --note "WO-419 decommissioned"
```

Unlink returns an observation to the pending queue. An asset with no links is
retained as unlinked. Reappearance requires a run imported after retirement.
Confirming an older pending row preserves retirement. Unlinking the last
post-retirement observation restores retired status. Review the timeline journal for operator, UTC decision time and
reason. HTML export is optional and refuses existing destinations. It includes
identity evidence, original filenames, digests and decision notes.

Protect and back up `output/assets.sqlite3` under the configured output root.
It retains identity records independently of history pruning. Keep source
snapshots separately for full assessment replay. The registry and journal are
local administrative data subject to filesystem access. Registry decisions
do not rewrite baselines, transfer acknowledgements or change drift gates.

Detailed snapshot comparisons also flag changes between two known uncontested
serials as high identity drift. Colliding finding descriptions within a host
use rule ID, evidence and related ports to distinguish entries. The original
two-list comparison API retains its legacy defaults.

### Approved baselines and change review

Use `ot-recon review` to record local decisions. It writes JSON to stdout.
Use a bare name such as `line1-v1` with `--name`, and `approved:line1-v1`
when selecting the approved copy for a comparison. Names are case-sensitive,
1 to 64 ASCII characters, starting with a letter or digit. Remaining characters
may also include dots, underscores and hyphens.

| Action | Required options | Effect |
| --- | --- | --- |
| `list` | None | List approvals and revocation status. |
| `show` | `--name` | Show approval, current windows, acknowledgements and decision history. |
| `approve` | `--name --snapshot --note` | Freeze a copy of an explicit snapshot. A name can only be issued once. |
| `revoke` | `--name --note` | Retire the approval. Choose a fresh name for a replacement. History remains readable. |
| `window` | `--name --start --end --note` | Record maintenance. Optional `--ip` and `--kind` narrow its scope to one address and an exact event kind. |
| `cancel` | `--name --window-id --note` | Remove the window from future evaluations. Use the numeric ID from `show`. |
| `ack` | `--name --snapshot --event --note` | Acknowledge one event returned by drift for this exact snapshot. |
| `reopen` | Same as `ack` | Return the event to pending and preserve the earlier decision. |

Select the approved copy with `drift --baseline`, `diff --from`, `report --baseline`,
or `scan` and `passive` with `--compare`. The comparison uses the latest saved
inventory by default for drift, diff and report. Pin it explicitly with
`--latest`, `--to` or `--snapshot` respectively for reproducibility. Missing,
revoked or damaged approved baselines cause an error. Ordinary paths and
timestamp references do not opt into review. Report rendering reads current
decisions when the approved reference is supplied.

#### Maintenance and observation time

Use ISO 8601 with an explicit offset, for example `2026-12-01T09:00:00-05:00`
or `2026-12-01T14:00:00Z`. Windows include the start and exclude the end.
The end must be later than the start. Boundaries support up to nine fractional digits.
The latest active scan supplies start and finish times. Passive comparisons
use the observed attribute interval for firmware, serial, vendor and model
changes when available. Incomplete or reversed attribute intervals yield
`unknown` for applicable windows. Otherwise reviews use the host interval,
falling back to capture bounds. Passive identity rows carry zero-based
`section` and `interface` indices. Classic PCAP uses zero for both.
Legacy timestamps without a UTC offset cannot establish a window match.

| Event label | Meaning |
| --- | --- |
| `inside` | One applicable window contains the entire observation interval. |
| `overlap` | The interval intersects one or more windows without full containment in any single one. |
| `outside` | Applicable windows exist, all disjoint from the observation. |
| `unknown` | Applicable windows exist but reliable times are missing or reversed. |
| `no_window` | No active window matches the baseline, address and event kind. |

A label describes when evidence was collected. It cannot establish when the
actual change occurred or whether the work order authorized it. Acknowledging
an event records operator review. Neither action changes severity, findings,
webhook eligibility or threshold exit code 3.

#### Decision records and outputs

Approved drift JSON includes `review` with approval metadata, windows and
pending/acknowledged counts. Each event includes `event_id`, `observation`,
`maintenance`, `window_ids` and `acknowledgement`. Reviewed CSV appends
`baseline,event_id,maintenance,window_ids,acknowledged` to the four legacy
columns. Webhooks include counts and event status but omit operator names
and review notes. Local HTML and JSON may contain these notes. Inline JSON
reports and job results expose `scan.change_review`. Preserve the latest
snapshot or inline JSON export for later decisions. The approved copy alone
does not preserve the newer inventory.

The event ID binds the baseline name and content, latest run and evidence,
and the specific event. A later run requires fresh acknowledgement. New history
files include `snapshot_id`. Inline comparisons share a `review_run_id` across
exports and history. Legacy snapshots without IDs use timestamp and content,
so identical legacy copies can share a decision. Changes to window rules
recompute labels, while the journal preserves the window context at decision time.

The SQLite database lives under `OT_RECON_OUTPUT_ROOT` (default
`output/reviews.sqlite3`). It stores approved copies independently of history
retention. The application appends decisions with UTC time, local process
account and a required reason. The web UI records the account running the
server. This is a local audit trail under filesystem access controls. It
does not authenticate individual browser users or enforce separate approvers.
Protect and back up the database along with the relevant snapshots.

---

### 10.7 `ot-recon demo`
Generates a demonstration HTML report from synthetic data, without a scan.

```bash
ot-recon demo [--out <path>]
```

---

### 10.8 Desktop GUI
Launch the Gooey form with `ot-recon-gui`, `python -m ot_recon.gui`, or `run-gui.bat` on Windows. The GUI needs the `gui` extra: `python -m pip install -e ".[gui]"`.

---

### Local web workspace

Start `ot-recon-web` with the `web` extra installed and use the token-bearing
localhost link. Treat that link as private. File fields refer to paths on
the machine running OT-Recon.

#### Restarting the local web UI

On Windows, launch `run-web.bat` and keep its terminal window open.
Closing a browser tab leaves the server running. Reopen the link printed
in that terminal to resume the same session. Press Ctrl+C in the terminal
to stop the server when jobs have finished.

If you accidentally close the terminal, run the launcher again. It opens
a new session with a fresh token after the server starts listening. Use
the newly printed URL if the browser does not open automatically. An old
bookmark may fail authentication. Keep the token private.

By default the server tries `127.0.0.1:8765`. If that port is busy, it
announces a separate session on an available loopback port. It leaves
the previous listener alone. A previous instance may still be running
jobs. Check **Jobs** before resubmitting work. Web servers sharing a local
output root share execution history. Browser preferences remain specific
to the port.

Use `run-web.bat --port 8765` to require the exact port, or
`run-web.bat --port 0 --no-browser` to select an available port and
print the private link without opening a browser.

#### Job Management Center

Open **Jobs** in the sidebar. The center lists Web executions from this
output folder, including previous launcher sessions. CLI and Gooey jobs
stay outside this history. Their assessments and report exports share
the Web execution lock. A busy root rejects competing assessments immediately.

- **Follow** opens the current workflow and polls for new events. The
  progress bar measures the current stage. Some stages have no total.
  The center refreshes while open. **Refresh data** requests an immediate
  update.
- **Cancel** in the center asks for confirmation and records a cooperative
  request, including for a job owned by another local launcher. Wait for
  the terminal status. Work can finish before the next checkpoint. Files
  written, notifications sent and operator decisions made before a
  cancellation or interruption can remain in effect.
- Filter history by workflow or outcome. **Open result** displays retained
  output. **Open record** shows execution information for a job without a
  saved body. Expand the record to inspect timestamps, stage, verdict,
  diagnostic code and artifact paths. Paths are historical references.
  A file might since have moved, changed or been deleted.
- If the server closes, launch it again with the same output root. On
  history access or submission, a free execution lock allows recovery to
  mark abandoned queued or running jobs **Interrupted**. Inspect partial
  artifacts and the relevant decision history before manually preparing
  any new job. Recovery does not resume a stopped process or repeat work.
  A surviving worker continues to hold the lock, even during long stages.

**Storage and privacy**

The authenticated jobs API uses `jobs.sqlite3` in the configured output
root. The separate `.job-lock.sqlite3` coordinates one assessment per
local root using a SQLite write transaction. Leave both files in place
while servers are running. Use local storage with reliable SQLite locking.
An unavailable ledger or lock prevents new submissions. A persistence
failure during work can leave incomplete history. Check the original
session and its artifacts if a storage warning appears.

History records command names, times, stage progress, artifact paths,
cancellation requests, terminal outcomes and eligible results. It excludes
raw argument lists, raw logs and detailed exception text. Tag jobs and
runs with **Skip snapshot storage** retain metadata and outcomes but omit
result bodies and progress labels from the ledger. Other results can
contain inventories, operator notes and evidence. Restrict access to the
output folder. Job data has no automatic purge and survives snapshot
retention and report deletion. There is no backfill of earlier in-memory
sessions.

Existing `/api/jobs` routes remain available. List and detail records add
`created`, `started` and `finished` (Unix seconds), `progress`, `artifacts`,
`cancel_requested`, `restored` and `result_available`. A restored event
stream has state, progress and artifact checkpoints. Sequence numbers
can have gaps. Read the terminal status and `/result` for the outcome.
Interrupted jobs use the existing `failed` status with outcome state
`interrupted` and a null exit code. A second Web submission during active
work returns HTTP 409. Unavailable job storage returns HTTP 503.

#### Dashboard

- **Overview** reads the newest 30 JSON files in the history directory by
  default, ordered by filename. Unreadable entries are named and skipped.
  Latest counts come from the newest readable entry in that window.
  **Refresh data** reloads files written by other processes.
- **Asset explorer** opens one snapshot at a time. Search the projected
  inventory and narrow by severity, or switch to the
  [persistent asset workspace](#persistent-asset-workspace) for site history.
  Reconciliation is explicit. An address alone does not establish identity.
- [Assessment quality](#assessment-quality) shows saved checks, gaps,
  identity evidence and findings awaiting operator verification.
- **Historical trends** plots each run from oldest to newest. The first
  count is observed hosts and the second counts hosts rated High or Critical.
  Missing ratings are reported separately in the table. Select a bar to
  inspect its hosts. Filter by mode and target before using **Compare**,
  which prepares a diff against the preceding run in the selected series.
  Identical targets can still have different coverage or scoring rules.
- **Change review** opens the [Change Review and Remediation Center](#change-review-and-remediation-center)
  for approved snapshot comparisons and site-level risk decisions.
- **Reports & evidence** opens the [Report and Evidence Center](#report-and-evidence-center).
  Existing HTML report links and the `#reports` route remain available.
- **Settings** saves the theme, startup view, history window (10, 30 or 90
  files) and table page size in browser storage for the current origin.
  With storage disabled, changes last until reload. These preferences do
  not store tokens or inventory, edit YAML or change snapshot retention.

#### Storage and recovery

Choose **Storage and recovery** in Workflows or use the following commands.
Status is the default. Each action reserves the local output root, checks
workspace creation and returns JSON with free and total bytes. Free space
is measured at the time of the check. A job can still exhaust the volume.

```sh
ot-recon storage
ot-recon storage --operation recover
ot-recon storage --operation backup
ot-recon storage --operation verify --backup-id <id-from-backup>
```

Each assessment gets a unique `.runs/<id>/` under the configured output root.
Scratch XML stays inside it. Legacy root XML is ignored during assessment
and left alone. The lock lasts through export, artifact indexing and cleanup.
Separate output roots coordinate independently. Avoid directing multiple
roots to the same external file. Database-only edits still use SQLite
transactions. CLI dry runs require no workspace.

Completed inventory is saved before rendering unless history is disabled.
Retention runs after snapshot publication. If rendering fails, open the
saved snapshot in the report workflow or run `ot-recon report --snapshot <file>`.
A cancelled job can retain files published before cancellation. Check the
job artifacts and history before repeating any work.

Files are staged beside their destination, flushed and published individually.
Both report variants finish staging before publication. A process failure
between renames can leave one complete variant. **Storage health** lists
interrupted session IDs, staged file counts and report names to inspect.
**Clean abandoned assessment files** removes recognized scratch files and
matching temporary files in the root and history folder for marked sessions.
It preserves final files, unrelated data and external export paths. Check
custom destinations manually after a crash. Cleanup never retries a job.

**Back up databases** creates an unencrypted `backups/<id>/` with a SHA-256
manifest and available SQLite databases for assets, dispositions, reviews
(including site reviews), site configurations, Web jobs and artifact metadata.
Each database has its own consistent copy. Pause edits for consistency across
databases. Protect backups like the originals and store a separate trusted
copy. The manifest detects damage but is unsigned. Reports, history JSON,
audit logs, captures and standalone configuration files need separate backups.

**Verify backup restore** checks the database set and digests, copies each
database into temporary storage and runs SQLite integrity checks. Allow space
for these copies. Verification never replaces live databases or replays jobs.

#### Assessment quality

Choose a snapshot from the dashboard history window. The page reads one
saved run through the authenticated `GET /api/dashboard/quality?name=<filename>`
endpoint. It performs no acquisition, rescoring, acknowledgement or snapshot
writes. **Explore snapshot** opens the same run in Asset explorer.

**Coverage** counts host records in the selected snapshot. Full and partial
describe the assessment recorded for that run. Limited indicates little
authoritative evidence, and n/a means OT checks did not apply. Unknown
includes absent or unrecognized status and a full status without an explicit
empty gap list. Inspect scan gaps, capture warnings and notes before interpreting
the totals. A full host can still lack a serial number or have a pending finding.

**Identity evidence** counts every host once per row, including n/a hosts.
Presence of a field depends on protocol and visibility. A missing field does
not by itself indicate a failed check.

| State | Interpretation |
| --- | --- |
| Observed | A saved observation matches the selected value. |
| Inferred | The value matches an inference or is an unconfirmed B&R signature. |
| Recorded | A value exists without matching provenance. |
| Missing | No usable selected value, including unknown placeholders. |
| Conflict | A saved conflict, distinct observed values, or a mismatch between selected and observed values takes precedence. |

Select a count to filter **Host review**, then expand **Inspect evidence**
to see values, sources, checks, gaps and conflicts. The host conflict count
includes other identity fields, protocol disagreements and component conflicts.
A host with several disputes counts once. Component gaps also include unresolved
labels and truncation from the component inventory, which may be derived from
older evidence. These gaps leave the saved coverage classification unchanged.

#### Operator verification

In **Assessment quality**, choose a snapshot and scroll to **Operator
verification**. The host filter does not restrict this table. Search by host,
rule, CVE, reason or decision. Select **Review** to inspect the host evidence
and finding details. Choose a disposition, enter the evidence or rationale
(up to 2,000 characters) and select **Save decision**.

| Disposition | Effect on this finding |
| --- | --- |
| Confirmed | The operator substantiated the finding. Completes the review. |
| Not applicable | The finding does not apply in this context. Completes the review. |
| False positive | The operator found the detection incorrect. Completes the review. |
| Needs evidence | Keeps or places the finding in open reviews. |
| Reopened | Returns a completed review to the open queue. |

**Open reviews** starts with the scoring contributions marked `review`.
**All findings** also includes individually identifiable saved host findings
without review requests, including legacy records. These start as unreviewed.
**Completed** shows closed reviews. Use **History & review** to inspect,
revise or reopen a decision. Each save appends an entry with the local server
OS account and UTC time. A shared OS account cannot distinguish operators.

**Original review requests** and the host table's **Requested** column retain
the assessment counts after decisions. Advisory severity can differ from
scored severity. Unmatched requests stay visible and read-only when their
saved index and rule cannot be reconciled. Missing review metadata triggers
a warning. Zero open reviews does not establish coverage or remediation.

Decisions are scoped to the snapshot filename, digest of the loaded snapshot,
host position and finding position. Duplicate occurrences remain independent.
Renaming or changing a snapshot can break the association. Review decisions
leave scores, previously generated reports, baseline acknowledgements and linked asset dispositions
unchanged. Confirming applicability does not verify a fix.
Use the asset register for remediation verification against later evidence.

The authenticated quality GET adds `findings` with history and `open_reviews`.
Saving uses `POST /api/dashboard/quality/dispositions?name=<filename>` with
the `X-OT-Token` header and JSON fields `id`, `revision` (initially zero),
`state` and `note`. States are `confirmed`, `not_applicable`, `false_positive`,
`needs_evidence` and `reopened`. When a row includes `carry`, send its
`carry.token` as `basis` with the first local decision. Local revision numbering
still starts at zero. A changed snapshot, stale revision or changed carry
basis returns HTTP 409. Refresh and review the latest history before resubmitting.

Protect `dispositions.sqlite3` in the configured output directory alongside
the original snapshots. Notes are stored locally in plaintext. Omit secrets.
If the journal cannot be read, the dashboard keeps the original assessment
available and disables decisions.

#### Carrying decisions across assessments

Select **Carried forward** or **Reopened by evidence** under **Operator
verification**. **History & review** shows the source snapshot, prior operator,
decision time, rationale and any reasons for reopening. A decision saved on
the selected snapshot always takes precedence. For example, a false positive
on firmware 1.0 reopens when firmware 1.1 appears. Returning to 1.0 does not
restore the closure while that intervening run remains in history.

The dashboard compares retained snapshots using these rules.

- Order by offset-aware assessment finish time. Use the same acquisition
  mode and site context. Active runs must share the exact target. Passive
  runs can use different capture paths within a named site. Without a site,
  the target or capture path scopes the comparison.
- Require a unique IP, matching vendor and usable serial number. Duplicate
  serials or MACs prevent automatic matching. An IP alone is insufficient.
  Match the rule or canonical CVE set, slot and subject. Duplicate keys and
  findings identified only by display text remain independent.
- Start with the most recent matching explicit decision. Check the selected
  run and intervening runs against it. Changes in finding details, related
  services, CVE applicability, scoring basis, asset identity, firmware,
  evidence sources, component or protocol data, coverage or assessment
  fingerprints can reopen a completed review. Observation counts and
  first/last seen times alone do not reopen it.
- Missing assessment fingerprints or coverage, conflicting or truncated
  evidence, and an intervening missing or ambiguous occurrence prevent
  automatic closure. A different vendor or serial at the same address
  breaks the association. Needs evidence and reopened decisions stay open.

Carry-forward is computed when loading the dashboard and checked again on
the first local save. The history window limits the selector only. Earlier
retained files can contribute even outside that window. A link does not
append a journal entry. Revising a source decision or pruning, replacing or
renaming retained files can change the displayed result. Keep the journal
and relevant snapshots together for reproducible reviews. A warning means
the comparison could not be established. Explicit local decisions remain
available. Original review requests always reflect the saved scoring run.

#### Persistent asset workspace

In **Asset explorer**, select **Persistent assets** and choose a registry
site. The site list comes from imported runs, independently of YAML site
configurations. To populate it, open **Snapshot inventory**, select a saved
snapshot and choose **Prepare reconciliation**. Check the destination site
in Workflows before submitting. Use **Refresh data** after external changes.

- **All assets** includes active, retired and unlinked identities. Search
  by asset ID, latest address, serial, vendor, model, firmware or recorded
  protocol. Use **Inspect** to open one identity. An unlinked asset has
  no current observation and can still have journal entries.
- **Identity** shows the latest linked observation in import order.
  **Observed protocols** shows retained protocol records. Missing records
  cannot establish that a protocol was absent. **Firmware history** shows
  disputed values and transitions. **Evidence provenance** includes source
  records, digests and side-by-side observation comparison.
- **Risk register** uses the CLI register and its existing decision rules.
  **Decide** prepares a disposition against the current observation, even
  when the finding was last seen earlier. **Lifecycle timeline** shows
  linked transitions and score models. **Operator decisions** shows the
  asset journal. Review model changes before comparing scores.
- **Identity conflicts** includes original matching disputes such as
  duplicate identifiers and possible replacements. Linked rows retain
  that history. **Unresolved observations** includes every unlinked
  observation, including cases with insufficient identity evidence.
  Choose **Review** to inspect candidates, select an existing asset for
  **Associate**, or prepare **Create separate asset**. No candidate is
  selected automatically.

Actions prepare existing workflows. Verify the site, asset and observation
before submitting. Supply a fresh operator note for decisions. The registry
rechecks links and rejects incompatible decisions. **Unlink** returns the
observation to review. **Retire** applies to the whole asset. **Export
timeline** requires a new HTML output path to write a file.

Authenticated `GET /api/registry` returns site counts. Add `?site=SITE`
for inventory, pending rows and conflict history, or add both `site` and
`id` for a linked timeline, journal and risk register in one read transaction.
Browsing does not create or migrate the SQLite registry. Older databases
without assessments return a null register. The workspace reads retained
observations independently of snapshot retention and does not contact devices.

#### Change Review and Remediation Center

Open **Change review** in the sidebar. The two sections use independent
records. Approved baselines belong to the `review` command. Remediation
uses persistent assets imported into a registry site. Selecting a baseline
does not select or change a site. Site archive baselines remain in the
`assets` workflows.

**Review a change**

1. Choose an approved baseline and a saved snapshot. The snapshot selector
   uses the dashboard history limit. To create a baseline, choose a snapshot
   and **Approve as new baseline**, then enter a unique name and reason.
2. Check the comparison limitations and the side-by-side values. The queue
   defaults to pending events for this exact pair. Select **Acknowledged**
   or **All changes** to inspect prior decisions. Unobserved hosts and
   unverified findings can reflect coverage gaps.
3. Expand **Review** for observation times, window IDs and acknowledgement
   evidence. **Acknowledge** or **Reopen** fills in the baseline, snapshot
   path and event ID. Add a fresh operator note and submit in Workflows.
   The backend recomputes the comparison and rejects stale event IDs.
   Acknowledging an event preserves its severity and drift threshold effect.
4. **Baseline decision history** retains approvals, cancellations, acknowledgements,
   reopenings and revocations. Revoked baselines remain available for history only.

**Maintenance calendar**

Each day shows the number of uncancelled windows touching that UTC day.
Select a day for its agenda or **All windows** for the complete list,
including past windows. **Add window** accepts absolute times with explicit
offsets and optional address and event-kind restrictions. The start is
inclusive and the end exclusive. A window ending at exactly midnight does
not count on the following day. **Cancel** prepares the selected window ID.
Window changes can alter the current classification. The acknowledgement
retains the classification recorded at decision time.

**Remediation and risk acceptance**

Select a registry site, then filter by owner and queue. Counts reflect the
owner selection. **Assign** prepares a planned disposition. **Review**
prepares a reviewed disposition. **Accept** requires an owner, a fresh
reason and a future expiry with an explicit offset. The upcoming queue
covers the next 30 days including its upper boundary. Acceptance expires
at the exact deadline. These values use the server clock at refresh.
Use **Refresh data** after external decisions or when a deadline passes.

The queue includes linked retired assets and labels them. Expand a finding
to compare its last observed number with the current register observation.
**Verify** appears only for an unverified finding with supporting assessment
evidence. Submission checks both the current observation and evidence again.
Missing or incomplete observations alone cannot prove remediation.
The site decision history shows criticality and disposition records,
including the operator and original note. For linked observation history
use **Asset explorer > Persistent assets**.

Authenticated read-only endpoints are `GET /api/governance/reviews`
(optional `name` and a direct history filename in `snapshot` when a name is
provided) and `GET /api/governance/remediation?site=SITE`. Responses contain
sensitive local evidence. Baseline and linked asset changes use the existing job API.

#### Report and Evidence Center

Use a dedicated output root (`OT_RECON_OUTPUT_ROOT`). Authenticated users
can download existing HTML, CSV, JSON and ZIP files directly in that folder,
including files created outside OT-Recon. The center skips dotfiles,
`cve_cache.json`, nested directories, links and Windows reparse points.
Downloads are attachments. Custom destinations elsewhere remain available
through job results. Treat the files and index as sensitive.

Filter by collection, format and integrity. Search the selected rows by
filename, site, target, command, snapshot, date or digest. Expand a filename
to see recorded metadata. Site, revision, target and source depend on the
job. Legacy files have no inferred provenance. **Regenerate** prepares an
HTML report from an associated history snapshot whose file metadata still
matches. Review the baseline and output options in Workflows before running.
A regenerated report may differ after configuration or software changes.
**Prepare report** also works independently of source associations.

CLI and Web jobs record SHA-256 and metadata in `.artifacts.sqlite3` after
writing supported outputs. A new job writing the same name replaces the
entry. Index failures leave the job result intact. Listing uses file stats.
Click **Verify** to read the current bytes and optionally enter an independent
64-digit hexadecimal SHA-256. For ZIPs this also checks the evidence manifest
and member digests without extracting files. Ordinary ZIP archives are
unsupported.

| State | Interpretation |
| --- | --- |
| unchecked | No integrity reference or check yet. |
| recorded | A job or first local check established a reference digest. |
| verified | The last check matched an existing reference or supplied digest. |
| changed | File metadata changed since recording or checking. Verify again. |
| mismatch | The bytes disagree with a supplied or recorded digest. The recorded digest is preserved. |
| invalid | The ZIP failed evidence validation. |

A local match cannot establish origin or detect an attacker who replaces
both file and index. Keep independent digests separately. A displayed
result reflects the last check. Verify again before relying on a file.

Storage totals include archived files and exclude history and the index.
**Archive** moves an entry to the Archived view after confirmation. **Restore**
returns it to Active. Neither moves the file or protects it from overwrite.
There is no automatic report purge. Snapshot retention can remove a source
independently. For permanent deletion, archive a job-generated output,
verify it, click **Delete** and type its exact filename. The server checks
the file version and digest again. Legacy files cannot be deleted here.

The authenticated API lists files at `GET /api/artifacts`. Use the returned
`name` and `version` as query parameters for `GET /api/artifacts/download`
or JSON fields for `POST /api/artifacts` with `action` set to `verify`
(optional `expected`), `archive`, `restore` or `delete` (required `confirmation`).
Refresh after a version conflict (HTTP 409).

#### Managed site YAML

**Settings > Site configurations** stores named YAML overrides independently
of browser preferences. The base `data/config.yaml` stays on disk. The CLI,
Gooey and the existing **Site configuration file** field keep their normal
file-based behavior.

1. Choose **New**, **Import YAML**, or select a saved configuration and
   click **Load**. Imports start a new draft. **Duplicate** copies the
   current draft to a new site. Edit the name on a loaded site to rename it.
2. Use **Structured** for fields and policy rows or **YAML** for direct edits.
   Enter only overrides. An empty mapping `{}` inherits everything. Switching
   views validates the draft first. Structured changes can reformat YAML
   and remove comments. Stay in YAML mode to preserve submitted text.
3. Select **Validate and preview**. Review the diff and expand **Effective
   configuration and value sources**. Values come from built-in defaults,
   base YAML and the draft, in that order. Maps merge recursively and
   lists replace inherited lists. The editor shows credentials by source
   only. Never put secrets in names, YAML comments, policy fields or notes.
4. Enter a change reason and select **Save revision**. Use **Revision
   history and restore** to review an older version, enter a reason and
   restore its YAML as a new revision under the current name. A concurrent
   edit prevents a stale save. Export a draft before reloading if needed.
5. **Use in workflow** or choose **Managed site** in Active scan, Analyze
   capture or Tag inventory. This replaces the optional file selection.
   Expand **Review managed settings and run overrides** before starting.
   Job submission rechecks the current revision against the current base
   and freezes the result for the job. If the revision changed, refresh
   and reselect it. A saved revision alone does not freeze the base YAML.

Example site override

```yaml
output:
  format: html
cve:
  live_lookup: false
  cache_ttl_days: 7
```

| Managed section | Rules |
|---|---|
| `scope` | Use aligned IPv4 CIDRs or addresses. The site can narrow the base allowlist, retain or expand exclusions and lower the address limit. |
| `output` | Format, simple export base name and snapshot retention. Managed base names resolve under the output root. A smaller retention count can prune shared snapshot history on the next write. |
| `cve` | Live lookup, cache lifetime and HTTP timeout. Live lookup can send vendor and model to NVD. Use `NVD_API_KEY` in the server environment for credentials. |
| `zones`, `conduits` | Zones merge by name. Every conduit references two known zones. Empty port lists permit all ports between those zones. |
| `segmentation_exceptions` | Supply the finding ID, ticket, approver and quoted ISO start and end times with offsets. |

Use UTF-8 YAML up to 128 KiB. Duplicate keys, aliases, unknown fields and
changes to audit, probe, profile, fingerprint or lab configuration are
rejected. Import a partial override instead of the whole base file.
Only fields consumed by a workflow apply. Tags use scope and audit settings,
and passive filtering uses the allowlist. **NVD cache and recent results**
reads local cache timestamps and the latest live-enabled snapshot among the
last ten files. A cached success time is not a live connectivity test.

The store is `site-configs.sqlite3` under the output root (including
`OT_RECON_OUTPUT_ROOT`). Transactions store the original YAML and revision
metadata together. The operator is the OS account running the server.
Protect this database and its backups like other site evidence. **Export
YAML** downloads the validated override without the history. Back up the
database with the server stopped to retain all revisions. Browser storage
holds workspace preferences only.

#### Workflows and jobs

- **Active scan** defaults to the configured profile (normally safe). Select
  a built-in profile or choose **Named site profile** and enter its YAML key.
  In Gooey, leave the dropdown unset to use `scan.profile` from the configuration.
  Check the configured pacing before running. Previous web forms forced safe.
- **Restrict scope** and **Additional exclusions** apply the CLI restrictions.
  Select **Preview only** and submit to inspect a dry run. Clear it and submit
  separately to execute. A preview does not guarantee a subsequent job will succeed.
- **Analyze capture** and **Active scan** inherit the configured output format.
  Choose a file format to write exports. Table output still saves a snapshot
  unless **Skip snapshot storage** is selected. Output settings are remembered
  separately per workflow while the page is open.
- **Recent jobs on this server** includes local and restored Web jobs.
  **View job** resumes polling or displays saved results without submitting
  work. Open **Jobs** to filter history and see active progress.
- Filter **Host inventory** and expand **Inspect** to review evidence. A snapshot
  in **Local files** or **Snapshot history** can prepare a report, reconciliation
  or evidence package. Review the inputs and submit explicitly.
- **Compare snapshots** accepts two paths, two empty fields for the latest pair,
  or an `approved:name` baseline with an optional newer file. Review limitations
  before interpreting missing observations as removals.

#### Advanced workflow configuration

In **Workflows & jobs**, expand **Review workflow settings** to inspect the
current selections. The panel updates with the form and uses the same field
selection as submission. It marks inherited settings, masks notes and
delivery destinations, and flags incomplete inputs. Paths, addresses and
other form values can still be sensitive. Reviewing the form is local and
does not create a job, resolve YAML or check file availability.

For a managed site, expand **Review managed settings and run overrides**
to inspect the selected revision and applicable run overrides. Editing the
form closes this preview. Reopen it to refresh the displayed settings.

**Advanced workload limits** is available for Active scan and Tag inventory.
Leaving a limit unset preserves the original parser or configuration default.
The summary counts applicable overrides even when collapsed. **Reset limits**
clears the current workflow's limits, including hidden vendor-specific limits.
It leaves other options, including the existing value-read checkbox, alone.
These overrides do not edit configuration files or persist across page reloads.

| Web control | Parser field | Browser choices |
| --- | --- | --- |
| Fingerprinting concurrency | `workers` | Inherit the configured value or use one worker |
| Per-request timeout | `timeout` | 0.01 to 3 seconds, default 3 |
| Maximum Rockwell values | `max_value_tags` | 1 to 200 whole values, default 200 |
| Skip Siemens block inventory | `no_blocks` | Off by default |

The value cap applies only when value reads are selected. Selecting Siemens
disables Rockwell value controls. Selecting Rockwell disables the Siemens
block option. Auto detection allows both sets of limits, and the identified
vendor determines which ones apply. Short timeouts can leave evidence
incomplete. The worker control only affects fingerprinting concurrency.

**Parity limits.** The Web form has no controls for UDP expansion, inclusion
of the local host, force overrides, custom controller ports or slots, program
selection or raw data-block reads. The lab harness remains excluded from the
Web application. Existing CLI and direct API parsing are unchanged. The
browser limits apply only to the form. Server authorization is unchanged.
Managed-site scope protections still apply.

#### Report options

**Active scan** and **Analyze capture** support a detailed job log and a
per-request NVD timeout in whole seconds (1 to 3600). A blank field inherits
the configured timeout. Setting a timeout alone does not enable online
lookup. The two workflows remember these settings separately while the page
is open. Review the selected configuration and run overrides before starting.

For file exports, enter a **Report name** without an extension to save under
the output root, or leave it blank to choose an export base path. An explicit
name hides the path and takes precedence. Table format ignores both fields
and still saves history unless disabled. When inheriting the format, the
effective configuration determines whether export files are written.

For **Review drift**, select text, CSV or JSON. **Save drift** renders the
completed job's verdict in that format without rerunning the comparison or
sending another notification. The full JSON result remains available.
The authenticated endpoint `GET /api/jobs/<job_id>/drift-export` serves an
attachment for completed drift jobs with a retained result, including after restart. CSV
includes event rows. Review comparison limitations in the job outcome.

#### Web notifications

Before starting the server, set `OT_RECON_WEBHOOKS` in its environment to a
JSON object mapping destination names to approved HTTPS endpoints. Example
with a placeholder destination

```json
{"operations":"https://alerts.example.invalid/drift"}
```

Restart the web server after changing this value. Names must start with an
ASCII letter or digit and contain up to 64 letters, digits, hyphens or
underscores. Keep real URLs and credentials outside site YAML and source
control. URLs with embedded user information or fragments are rejected.
The server does not follow redirects for named deliveries.

- The selector defaults to off. For scan and capture jobs, provide an explicit
  baseline. Dry runs do not send notifications. For drift, the usual default
  comparison is available. Choose a destination for each job.
- Delivery can include sensitive addresses and event details. Any drift
  event is eligible regardless of the severity threshold. An empty event
  list skips delivery. The outcome reports `sent`, `skipped` or `failed` when
  delivery is evaluated. A delivery error does not change the verdict or
  discard the assessment. Delivery timeout defaults to 5 seconds.
- Authenticated `GET /api/notifications` returns names and policy status.
  When the variable is set, web job requests must use a configured name
  with `--webhook`. An empty object disables web delivery. Malformed settings
  block delivery and show a configuration error. Leaving the variable
  **unset** preserves legacy URL-based direct API requests and leaves the
  browser selector empty. Set it explicitly to enforce an allowlist.
  The CLI retains its existing direct URL behavior.
- Web API timeouts must be positive and no greater than 3600 seconds.
  The web service stores no raw argument list for jobs with webhooks.

#### Command parity and job outcomes

**Workflow options** shows help for the selected form. The sidebar shows
the application version. **Settings > Optional Python packages** checks
whether Flask, requests, pycomm3 and Gooey are discoverable in the server's
interpreter. This check does not import them or test connectivity.

**Drift threshold** is available for drift and for scan or capture jobs
with a comparison baseline. The default is `none`. Selecting a severity
uses the existing CLI comparison rules. Equality reaches the threshold.
A dry run only previews the plan. Automatic HTML comparisons do not enable
the threshold. Both inventory export paths preserve the existing precedence
of `--report-name` over `--outfile`.

The job API retains its existing status values. Terminal job information,
events and results also include an `outcome` object. Before completion it
can be null. The CLI retains its existing JSON and CSV payloads.

| Job status | Outcome state | Meaning |
|---|---|---|
| `done` | `completed` | Completed without an explicit drift verdict |
| `done` | `no_changes`, `changes` | No events, or events without a threshold hit |
| `done` | `threshold_met` | CLI exit code 3. Assessment data and artifacts remain available |
| `done` | `not_evaluated` | A requested inventory comparison could not be evaluated, or a threshold lacked an explicit baseline |
| `failed` | `failed` | Execution error. See the job error and diagnostic code |
| `cancelled` | `cancelled` | Operator cancellation. No exit code |
| `failed` | `interrupted` | Worker exited before recording completion. No exit code |

Check `outcome.limitations` and `outcome.coverage_gaps` when present.
An exit code of zero alone does not establish complete observation. A drift
verdict also records `threshold`, `worst` and the event count in `events`.
Legacy CLI diagnostics for unavailable diff/report snapshots are unchanged.

The CLI and desktop use `register_commands` in `ot_recon/main.py`. The web
policy in `ot_recon/webapp/commands.py` explicitly classifies form fields,
existing API-only options and excluded commands. The lab harness stays
outside the web API. Authenticated `GET /api/commands` returns form metadata,
version and package availability, with no configuration values.

After changing the command definitions, classify each new destination,
update the form and conditional controls as needed, then run

```bash
python -m ot_recon.webapp.commands
python -m pytest -q tests/test_command_parity.py
node tests/web_form.cjs
node tests/web_dashboard.cjs
```

Commit the regenerated `static/commands.js`. Tests check for stale metadata
and unclassified options. With Flask and Node installed, pytest also runs
`tests/web_parity.cjs` and replays the resulting arguments through both
parsers without submitting any jobs. With Node installed, pytest also
runs the offline form and dashboard harnesses.

---

### 10.9 `ot-recon poc`
Lab-gated CVE applicability assessment and PoC development harness. It ships
no exploit payloads; it scaffolds and runs **your own** read-only verification
modules against one explicitly authorised private host.

```bash
# Static applicability against a host dict (no traffic)
ot-recon poc assess --cve CVE-2025-11044 --host host.json

# Generate a module skeleton
ot-recon poc scaffold --cve CVE-2025-11044 --vendor "B&R Automation"

# Validate module metadata without executing it
ot-recon poc list

# Run a module against one authorised private lab host
ot-recon poc validate \
  --module pocs/CVE-2025-11044.py \
  --target 10.20.0.15 \
  --lab --authorized \
  --context host.json

# Built-in read-only Siemens CVE-2026-136161 exposure check
ot-recon poc validate \
  --module pocs/CVE-2026-136161.py \
  --target 10.20.0.15 \
  --cve CVE-2026-136161 \
  --lab --authorized
```

The built-in `pocs/CVE-2026-136161.py` module identifies the S7 CPU, compares
model/order number and firmware with Siemens SSA-100665, and sends one valid
Read Var request for input byte I0.0 to check whether PUT/GET answers. It
reports "potentially affected" and does not exploit the flaw.

| Flag | Description |
| :--- | :--- |
| `--lab` | **Required.** Confirms the target is an isolated lab / maintenance-window device. |
| `--authorized` | **Required.** Confirms you are authorised to test the target. |
| `--allow-destructive` | Allows a module that declares `safety.destructive = True` (disposable lab only). |
| `--context <json>` | Host dict passed to the module's `check(target, context)`. |
| `--cve <id>` | Expected CVE; must match the module's `META["cve"]`. |

There is no `--force` override: the target must be exactly one private or
loopback IPv4 address. Every accepted or refused run is written to
`output/audit/poc_*.jsonl`. See [`pocs/README.md`](../pocs/README.md) for the
module contract.

---

### 10.10 `ot-recon tags`
Reads controller data with read-only requests. The command accepts one IPv4
address and checks the configured allowlist and exclude list.

```bash
ot-recon tags <target> [OPTIONS]
```

```bash
# Rockwell: list tags and data types (needs the `tags` extra with pycomm3)
ot-recon tags 192.168.1.10 --vendor rockwell

# Rockwell: read current values and write JSON plus CSV
ot-recon tags 192.168.1.10 --vendor rockwell --values --format all --out output/plc_tags

# Siemens: list blocks and read 16 raw bytes from DB1 offset 0
ot-recon tags 192.168.1.11 --vendor siemens --db 1:0:16 --format json
```

| Flag | Description | Default |
| :--- | :--- | :--- |
| `--vendor auto\|rockwell\|siemens` | Choose the protocol, or detect with read-only probes. | `auto` |
| `--port <n>` | Protocol port (`44818` Rockwell, `102` Siemens). | Vendor default |
| `--slot <n>` | Rockwell CPU slot for the connection path. | Use the IP path directly |
| `--program <name>` | Rockwell tag scope: `*` all, `controller`, or a program name. | `*` |
| `--values` | Read current Rockwell tag values. | Metadata only |
| `--max-value-tags <n>` | Cap on Rockwell tags read for values. | `200` |
| `--db DB:START:LENGTH` | Siemens raw DB read; repeat for more ranges. | None |
| `--no-blocks` | Skip Siemens block inventory. | Blocks listed |
| `--timeout <s>` | Per-request timeout in seconds. | `3` |
| `--format table\|json\|csv\|all` | Output format. | `table` |
| `--out <path>` | Base path for JSON/CSV export. | `output/tags_<ip>_<timestamp>` |
| `--config <path>` | Site config YAML. | None |
| `--scope <cidr>` | Refuse unless the target is inside these networks. | From config |
| `--force` | Allow a non-private target (still one IPv4 host). | False |

Rockwell uses `pycomm3.LogixDriver` with `init_tags=False`. It reads identity,
keyswitch, tag definitions, data types, and optional values. It never calls
`write()` or a clock setter. Install the optional extra with
`python -m pip install -e ".[tags]"`.

Siemens uses the built-in classic S7 client. It reads identity, CPU state and
protection, lists blocks through S7comm userdata, and reads raw DB bytes with
S7 Read Var. Classic S7 has no symbolic tag name service. Block and DB reads
need PUT/GET enabled. Optimized DBs refuse byte-offset reads. An unanswered
SZL query stays unknown; the tool does not assume an open CPU.

Every run writes `output/audit/tags_*.jsonl`. JSON and CSV exports go under
`output/` unless `--out` sets another base path.

---

## 11. Desktop GUI Guide

The CLI and Gooey share argument definitions. The desktop form adds native widgets and runs the CLI handlers. The local web service parses supported commands with the CLI parser and calls the same engine jobs.

1. **Actions sidebar**: pick one command: `scan`, `passive`, `drift`, `diff`, `history`, `evidence`, `assets`, `review`, `report`, `demo`, `tags`, or `poc`.
2. **Command form**: each action shows the same options and defaults as the CLI. File paths use native file pickers. `poc` has its own sub-actions: `list`, `scaffold`, `assess`, and `validate`.
3. **Start**: the form runs the matching CLI handler and shows its console output in the built-in log panel. Progress comes from the fingerprinter's `Fingerprinted N/M` lines.
4. **Exports and history**: results go to the same `output/` files as the CLI (`report`, `history`, HTML/JSON/CSV), so reports from both front ends are identical.

---

## 12. Configuration Reference (`config.yaml`)

The primary configuration file is `data/config.yaml` (every key is commented there). A site file passed with `--config` only needs the keys it overrides. Main sections:

```yaml
# ==============================================================================
# OT-Recon Master Configuration File
# ==============================================================================

# Core Scope Boundaries
scope:
  # Optional allowlist: scans outside these subnets are refused (empty = no allowlist)
  allowed:
    - "192.168.0.0/16"
    - "10.0.0.0/8"
    - "172.16.0.0/12"
  
  # Maximum allowed addresses in a single scan run
  max_addresses: 1024
  
  # Default excluded IP addresses (critical infrastructure / SIS controllers)
  exclude:
    - "10.10.40.100"

# Timing & Safety Profiles
profiles:
  safe:
    tcp_timing: "T2"              # Polite Nmap timing
    udp_timing: "T2"
    scan_delay: "200ms"           # 200 milliseconds between packet transmissions
    max_retries: 1                # Minimum retry count to prevent packet floods
    version_intensity: 0          # Minimal banner probes
    workers: 2                    # Capped concurrent background threads
    nmap_script_timeout: 60       # Maximum seconds per probe script

  standard:
    tcp_timing: "T3"
    udp_timing: "T3"
    scan_delay: "50ms"
    max_retries: 2
    version_intensity: 2
    workers: 4
    nmap_script_timeout: 45

  fast:                           # LAB / IT TESTBENCH USE ONLY
    tcp_timing: "T5"
    udp_timing: "T5"
    scan_delay: "0ms"
    max_retries: 3
    version_intensity: 5
    workers: 8
    nmap_script_timeout: 30

# Lab-gated CVE PoC development harness (`ot-recon poc ...`)
poc:
  enabled: true                   # false removes the poc subcommands
  directory: "pocs"               # user-authored modules
  default_timeout_s: 30           # per-module hard timeout (max 300)

# Port lists and scan defaults (comma-separated strings)
scan:
  tcp_ports: "21,22,80,81,102,161,443,502,2222,4840,5900,8084,11159,11160,11169,20000,44818,50000,51000"
  udp_ports: "161,2222"
  profile: "safe"               # safe | standard | fast
  tcp_timing: null              # null = profile decides
  udp_timing: null
  exclude_self: true

fingerprint:
  workers: null                 # null = profile decides
  nmap_script_timeout: null

audit:
  enabled: true                 # fail closed if the audit log cannot be written

output:
  format: "table"               # table | json | csv | html | all
  outfile: null                 # null = timestamped output/report_<ts>.<ext>
  keep_snapshots: null          # keep newest N snapshots; null = keep all

cve:
  live_lookup: false            # true adds live NVD lookups (needs cve-live extra)
  api_key: null                 # prefer the NVD_API_KEY environment variable
  cache_ttl_days: 7
  request_timeout: 30

# Optional IEC 62443 segmentation checks (empty = disabled)
zones: {}
conduits: []
```

---

## 13. Demonstration & Verification Suite

To verify report aesthetics, chassis rendering, and evidence alignment logic without requiring a physical PLC testbench, OT-Recon includes a demonstration generator:

```bash
ot-recon demo
# or: python scripts/generate_demo_report.py
```

This generates `output/demonstration_ot_recon_report.html`, synthesizing a complete multi-vendor industrial environment:
1. **Rockwell GuardLogix 5580 Safety Controller** (`10.10.40.10`) with 5-slot backplane chassis rack.
2. **Siemens SIMATIC S7-300 PLC** (`10.10.40.20`) with MLFB `6ES7 315-2EH14-0AB0` and mode selector in `RUN-P`.
3. **Schneider Electric Modicon M340 PLC** (`10.10.40.30`) with Modbus MEI identification.
4. **Siemens Comfort Panel HMI** (`10.10.40.50`) with VNC remote access.
5. **Plant SCADA / Historian Gateway** (`10.10.40.100`) running OPC UA.

---

### Regression checks

The synthetic `tests/fixtures/replay/lifecycle.json` case spans 2024 through
2026. Each input has a fixed expected reconciliation reason. The fixture
also fixes the expected lifecycle transitions and final site inventory.
Replay runs with no compression, full compression and one uncompressed run.
Reverse-order replays must preserve the journal and exported identities.

```bash
python -m pytest -q tests/test_replay.py tests/test_fleet.py tests/test_remediation.py
node tests/web_form.cjs
node tests/web_dashboard.cjs
python -m pytest -q
```

The order-invariance test permutes the same five observations. Stream tests
bound read sizes without depending on machine speed. The Node harness checks
DOM text handling, filters and form arguments without a browser or network.
CI on Python 3.13 additionally runs `python -m tests.validate_exports` with
`jsonschema` and `stix2` installed. These validation packages are optional
and never imported by the application. Keep golden fixtures synthetic.
Check expected changes against the original assessment and documented
compatibility rules before updating them.

## 14. Troubleshooting & Operational FAQ

#### Q: Why does Nmap report "Host seems down" during ping sweeps?
**A**: Many hardened PLCs and industrial firewall conduits intentionally drop ICMP Echo requests. Use the `--profile safe` profile; OT-Recon automatically includes TCP SYN pings to port 80 and port 443 to detect hosts that ignore ICMP pings.

#### Q: Can running `--deep` trip or fault a running PLC?
**A**: No. The `--deep` engine generates strictly standard read queries:
- For Siemens: COTP CR + Setup Communication + Read SZL (`0x0011`, `0x001C`, `0x0424`, `0x0232`; `0x0132` for S7-300/400 only).
- For Rockwell: ListIdentity + GetAttributeList (standard CIP browse commands used by RSLinx/FactoryTalk).
- For Modbus: Function 43/14 (standard device identification).
No write requests, memory overwrites, or malformed packets are ever transmitted.

#### Q: How do I export reports directly to PDF?
**A**: Open the generated HTML file in Google Chrome, Microsoft Edge, or Firefox, and select **Print &rarr; Save as PDF**. The built-in `@media print` CSS rules automatically optimize page breaks, suppress navigation bars, and apply print-friendly light backgrounds.
