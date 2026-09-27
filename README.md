<img src="icon.png" width="150" alt="WinForensics MCP">

# Windows Forensics MCP Server

> **Windows DFIR from Linux** - A comprehensive forensics toolkit designed for Linux environments with no Windows runtime dependencies. Parse Windows artifacts natively, with an optional Rust SIDR sidecar for Windows Search.

---

## Related Projects

- **[mem_forensics-mcp](https://github.com/x746b/mem_forensics-mcp)** - Unified Memory Forensics MCP Server - Multi-tier engine combining Rust speed with Vol3 coverage
- **[mac_forensics-mcp](https://github.com/x746b/mac_forensics-mcp)** - macOS DFIR - Unified Logs, FSEvents, Spotlight, Plists, SQLite databases, Extended Attributes

---

## Features

### Core Forensics
| Category | Capabilities |
|----------|--------------|
| **EVTX Logs** | Parse Windows Event Logs with filtering, search, and pre-built security queries |
| **Offline NTDS** | Query exact SAM accounts, domain SIDs, and trust metadata without credential decryption |
| **Registry** | Analyze SAM, SYSTEM, SOFTWARE, SECURITY, and NTUSER.DAT; paginated queries, normalized FILETIMEs, and USBSTOR/WPD correlation |
| **Remote Collection** | Collect artifacts via WinRM (password or pass-the-hash) |

### Execution Artifacts
| Category | Capabilities |
|----------|--------------|
| **PE Analysis** | Static analysis with hashes (MD5/SHA1/SHA256/imphash), imports, exports, packer detection |
| **Prefetch** | Execution evidence with run counts, timestamps, loaded files |
| **Amcache** | SHA1 hashes and first-seen timestamps from Amcache.hve |
| **SRUM** | Exact application/time filtering, raw resource counters, network MB/MiB totals, and optional aggregation from SRUDB.dat |

### File System Artifacts
| Category | Capabilities |
|----------|--------------|
| **MFT** | Master File Table parsing with ADS metadata and timestomping detection |
| **USN Journal** | Change journal for file operations and deleted file recovery |
| **Timeline** | Unified timeline from MFT, USN, Prefetch, Amcache, EVTX |

### User Activity
| Category | Capabilities |
|----------|--------------|
| **Browser** | Edge, Chrome, Firefox history and downloads |
| **LNK Files** | Windows shortcut analysis for recently accessed files |
| **ShellBags** | Folder navigation history from both UsrClass.dat and NTUSER.DAT, incl. UNC shares and browsed archive interiors (libfwsi) |
| **RecentDocs** | Registry-based recent document tracking |
| **Windows Search** | SIDR-backed `Windows.edb` file, internet-history, activity-history, and `System.Search.AutoSummary` recovery |

### Network Forensics
| Category | Capabilities |
|----------|--------------|
| **PCAP Analysis** | Parse PCAP/PCAPNG files - conversations, DNS queries, HTTP requests, suspicious connections |

### API Monitor Capture Analysis
| Category | Capabilities |
|----------|--------------|
| **APMX Parsing** | Parse [API Monitor](http://www.rohitab.com/apimonitor) captures (.apmx64/.apmx86) - process metadata, API call extraction, parameter values |
| **Pattern Detection** | Detect injection, hollowing, credential dumping, and other attack patterns from captured API call sequences with MITRE ATT&CK mapping |
| **Handle Correlation** | Track handle values across calls to reconstruct attack chains (OpenProcess -> VirtualAllocEx -> WriteProcessMemory -> CreateRemoteThread) |
| **Injection Analysis** | Extract enriched injection chain details: target PID/process, shellcode size, allocation addresses, technique classification |
| **API Knowledge Base** | 26,944 Windows API definitions with parameter signatures, DLL mappings, and category browsing |

### Malware Detection
| Category | Capabilities |
|----------|--------------|
| **YARA Scanning** | 718 rules from [signature-base](https://github.com/Neo23x0/signature-base) - APT, ransomware, webshells, hacktools |
| **IoC Packs** | Behavioral IoC packs for hunting across exported logs, filenames, and PCAP payloads; includes optional GPL-2.0 `impacket-iocs` pack with 65 rules |
| **VirusTotal** | Hash/IP/domain reputation lookups with caching and rate limiting (free tier supported) |
| **DiE Integration** | Detect packers (UPX, Themida, VMProtect), compilers, .NET, installers via Detect It Easy |

### Orchestrators
| Tool | What It Does |
|------|--------------|
| `investigate_execution` | Correlates Prefetch + Amcache + SRUM to answer "Was this binary executed?" |
| `investigate_user_activity` | Correlates Browser + ShellBags + LNK + RecentDocs for user activity timeline |
| `hunt_ioc` | Searches for IOC (hash/filename/IP/domain) across ALL artifact sources + optional YARA scanning |
| `hunt_ioc_pack` | Hunts behavioral IoCs from bundled/external metadata packs such as `impacket-iocs` |
| `build_timeline` | Builds unified forensic timeline from multiple sources |

### Utilities
| Tool | What It Does |
|------|--------------|
| `ingest_parsed_csv` | Import Eric Zimmerman tool CSV output (MFTECmd, PECmd, AmcacheParser) |

---

## Installation

### Prerequisites

```bash
# Install uv (fast Python package manager)
curl -LsSf https://astral.sh/uv/install.sh | sh
source ~/.bashrc

# Ensure Python 3.10+
python3 --version
```

### Install from PyPI

```bash
uv tool install winforensics-mcp
```

### Install from source

```bash
git clone https://github.com/x746b/winforensics-mcp.git
cd winforensics-mcp

# Install with uv (recommended)
uv sync

# Or install with all optional extras
uv venv && source .venv/bin/activate
uv pip install -e ".[all]"
```

Windows Search parsing uses SIDR 0.9.2. The source repository includes stripped Linux releases for ARM64 (`.tools/sidr`) and x86_64 (`.tools/sidr_x86`), built from the pinned commit recorded in their adjacent manifests. Either architecture can rebuild that exact revision with:

```bash
bash scripts/build_sidr.sh
```

The server discovers SIDR from an explicit tool argument, `WINFORENSICS_SIDR_PATH`, the architecture-matched bundled binary, or `PATH`, in that order. It never downloads or builds executables at runtime. Build or supply SIDR 0.9.2 separately on unsupported platforms. Without SIDR, `windows_search_parse` uses a clearly marked partial `pyesedb` fallback that cannot recover every compressed long value.

### Verify

```bash
uv run python -m winforensics_mcp.server
# Should start without errors (Ctrl+C to exit)
```

---

## Adding to Claude CLI

Installed from PyPI

```bash
claude mcp add winforensics-mcp --scope user -- uv run winforensics-mcp
```

Installed from sources

```bash
claude mcp add winforensics-mcp \
  --scope user \
  -- uv run --directory /path/to/winforensics-mcp python -m winforensics_mcp.server
```

Verify:

```bash
claude mcp list
# Should show winforensics-mcp
```

---

## LLM Integration (CLAUDE.md)

For AI-assisted forensic analysis, include [`CLAUDE.md`](CLAUDE.md) in your case directory. It provides:

- **Orchestrator-first guidance** - Ensures LLMs use high-level tools before low-level parsers
- **Token efficiency** - Reduces API costs by 50%+ through proper tool selection
- **Investigation workflow** - Step-by-step methodology for consistent analysis

### Usage

Copy `CLAUDE.md` to your case directory:

```bash
cp /path/to/winforensics-mcp/CLAUDE.md /your/case/directory/
# Edit paths in CLAUDE.md to match your case
```

The LLM will automatically follow the orchestrator-first approach:

| Question | Orchestrator Used |
|----------|------------------|
| "Was malware.exe executed?" | `investigate_execution` |
| "What did the user do?" | `investigate_user_activity` |
| "Find this hash everywhere" | `hunt_ioc` |
| "Build incident timeline" | `build_timeline` |

---

## Quick Start Examples

### Was This Binary Executed?

```
Investigate if mimikatz.exe was executed on the system at /mnt/evidence
```

The `investigate_execution` orchestrator checks Prefetch, Amcache, and SRUM:

```json
{
  "target": "mimikatz.exe",
  "execution_confirmed": true,
  "confidence": "HIGH",
  "evidence": [
    {"source": "Prefetch", "finding": "Executed 3 times, last at 2024-03-15T14:23:45Z"},
    {"source": "Amcache", "finding": "SHA1: abc123..., First seen: 2024-03-14T09:00:00Z"},
    {"source": "SRUM", "finding": "Network: 15.2 MB sent; Foreground: 47 seconds"}
  ]
}
```

### Hunt for IOC Across All Artifacts

```
Hunt for the hash 204bc44c651e17f65c95314e0b6dfee586b72089 in /mnt/evidence
```

The `hunt_ioc` tool searches Prefetch, Amcache, SRUM, MFT, USN, Browser, EVTX, and optionally YARA:

```json
{
  "ioc": "204bc44c651e17f65c95314e0b6dfee586b72089",
  "ioc_type": "sha1",
  "found": true,
  "sources_with_hits": ["Amcache", "MFT"],
  "findings": [
    {"source": "Amcache", "matches": 1, "details": "bloodhound.exe"},
    {"source": "MFT", "matches": 1, "details": "Users\\Admin\\Downloads\\bloodhound.exe"}
  ]
}
```

---

## Tool Reference

### Orchestrators (High-Level Investigation)

| Tool | Description |
|------|-------------|
| `investigate_execution` | Correlate Prefetch/Amcache/SRUM to prove binary execution |
| `investigate_user_activity` | Correlate Browser/ShellBags/LNK/RecentDocs for user activity |
| `hunt_ioc` | Hunt IOC (hash/filename/IP/domain) across all artifacts; `yara_scan=True` adds YARA threat intel |
| `build_timeline` | Build unified timeline from multiple artifact sources |

### Execution Artifacts

| Tool | Description |
|------|-------------|
| `file_analyze_pe` | Static PE analysis - hashes, imports, exports, Authenticode program name, packer detection |
| `disk_parse_prefetch` | Parse Prefetch for execution evidence |
| `disk_parse_amcache` | Parse Amcache.hve for SHA1 hashes and timestamps |
| `disk_parse_srum` | Parse SRUDB.dat with exact/regex app filters, UTC ranges, derived network units, and optional aggregation |

### Malware Detection (YARA)

| Tool | Description |
|------|-------------|
| `yara_scan_file` | Scan file with 718 YARA rules (Mimikatz, CobaltStrike, webshells, APT, ransomware) |
| `yara_scan_directory` | Batch scan directory for malware |
| `yara_list_rules` | List available/bundled YARA rules |

### Behavioral IoC Packs

| Tool | Description |
|------|-------------|
| `ioc_pack_list` | List bundled and external IoC packs with license metadata |
| `hunt_ioc_pack` | Hunt behavioral IoCs across text exports, filenames, and PCAP payloads |

### Threat Intelligence (VirusTotal)

| Tool | Description |
|------|-------------|
| `vt_lookup_hash` | Look up file hash (MD5/SHA1/SHA256) on VirusTotal |
| `vt_lookup_behavior` | Bounded sandbox domains, URLs, commands, registry/file writes; optional full-result persistence |
| `vt_lookup_ip` | Get IP address reputation and geolocation |
| `vt_lookup_domain` | Get domain reputation and categorization |
| `vt_lookup_file` | Calculate file hashes and look up on VirusTotal |

### Network Forensics (PCAP)

| Tool | Description |
|------|-------------|
| `pcap_get_stats` | Get PCAP statistics - packet counts, protocols, top talkers |
| `pcap_get_conversations` | Extract TCP/UDP conversations with byte counts |
| `pcap_get_dns` | Extract DNS queries and responses |
| `pcap_get_http` | Extract HTTP requests with URLs, methods, user-agents |
| `pcap_search` | Search packet payloads for strings or regex patterns |
| `pcap_find_suspicious` | Detect C2 indicators, beaconing, DNS tunneling |

### API Monitor Capture Analysis (APMX)

| Tool | Description |
|------|-------------|
| `apmx_parse` | Parse .apmx64/.apmx86 capture - process info, modules, call counts |
| `apmx_get_calls` | Extract API calls with filtering, pagination, and time range support |
| `apmx_get_call_details` | Detailed records with parameter values, return values, timestamps |
| `apmx_detect_patterns` | Detect attack patterns (injection, hollowing, credential dumping) with MITRE ATT&CK IDs |
| `apmx_correlate_handles` | Track handle producer/consumer chains across API calls |
| `apmx_get_injection_info` | Enriched injection chain extraction (target PID, shellcode size, technique) |
| `apmx_get_calls_around` | Context window of calls around a specific record |
| `apmx_search_params` | Search all records for a specific parameter value |
| `api_analyze_imports` | Full PE import analysis with pattern detection and MITRE ATT&CK mapping |
| `api_detect_patterns` | Detect attack patterns from PE import tables |
| `api_lookup` | Look up Windows API signature (26,944 APIs with params, DLL, category) |
| `api_search_category` | Browse APIs by category (e.g., "Process Injection", "File Management") |

### Packer Detection (DiE)

| Tool | Description |
|------|-------------|
| `die_analyze_file` | Analyze file for packers, compilers, protectors, .NET |
| `die_scan_directory` | Batch scan directory for packed executables |
| `die_get_packer_info` | Get info about packer (difficulty, unpack tools) |

### File System

| Tool | Description |
|------|-------------|
| `disk_parse_mft` | Parse $MFT with ADS metadata and timestomping detection |
| `disk_parse_usn_journal` | Parse $J for file operations and deleted files |

### User Activity

| Tool | Description |
|------|-------------|
| `browser_get_history` | Parse Edge/Chrome/Firefox history and downloads |
| `user_parse_lnk_files` | Parse Windows shortcuts for target paths |
| `user_parse_shellbags` | Parse ShellBags (UsrClass.dat + NTUSER.DAT) for folder navigation, network shares and archive browsing |
| `windows_search_parse` | Parse an explicit `Windows.edb` with SIDR; filter and paginate file, internet, activity, and indexed-content records |

### Offline Active Directory

| Tool | Description |
|------|-------------|
| `ntds_get_object_by_sam` | Read allowlisted metadata for an exact offline SAM account selector |
| `ntds_get_object_sid` | Return SID metadata with explicit ambiguity/completeness status |
| `ntds_get_domain_info` | Read domain metadata and evidence-backed forest-root attribution |
| `ntds_get_trusts` | Read paginated trust metadata without authentication secrets |

### Event Logs

| Tool | Description |
|------|-------------|
| `evtx_list_files` | List EVTX files in a directory |
| `evtx_get_stats` | Get event counts, time range, Event ID distribution |
| `evtx_search` | Search with filters, compact field projection, response budgets, and stable continuation |
| `evtx_get_event` | Retrieve a full normalized event using its source-bound reference |
| `evtx_correlate_logon_id` | Join subject/target LUID occurrences within an explicit time window |
| `evtx_export` | Persist filtered JSONL with a hash, completion diagnostics, and bounded preview |
| `evtx_ntlm_operational_summary` | Group NTLM 4021/4022/4023 events and surface rare process/user combinations |
| `security_descriptor_decode` | Decode bounded self-relative descriptor bytes from explicit hex/base64 |
| `evtx_describe_security_descriptor` | Describe an EVTX attribute descriptor or report its source placeholder |
| `evtx_security_search` | Pre-built security event searches (logon, process creation, etc.) |
| `evtx_attack_summary` | Compact TSV summary for rapid triage - one line per event, attack-relevant columns only |
| `evtx_explain_event_id` | Get Event ID description |

### Registry

| Tool | Description |
|------|-------------|
| `registry_get_key` | Get specific key and values |
| `registry_search` | Search values by pattern |
| `registry_query` | Paginated exact/substring/regex registry query with subtree scope, field projection, and diagnostics |
| `registry_get_persistence` | Get Run keys and services |
| `registry_get_users` | Get user accounts from SAM |
| `registry_get_usb_history` | Correlate USBSTOR identity, physical serial, WPD device names, and secondary volume labels |
| `registry_get_system_info` | Get OS version, hostname, timezone |
| `registry_get_network` | Get network configuration |

### Utilities

| Tool | Description |
|------|-------------|
| `ingest_parsed_csv` | Import Eric Zimmerman CSV output (MFTECmd, PECmd, AmcacheParser, SrumECmd) |
| `forensics_list_important_events` | List important Event IDs by channel |
| `forensics_list_registry_keys` | List forensic registry keys by category |

### Remote Collection

| Tool | Description |
|------|-------------|
| `remote_collect_artifacts` | Collect artifacts via WinRM (password or pass-the-hash) |
| `remote_get_system_info` | Get remote system info |

---

## Configuration

### VirusTotal API Key

```bash
# Option 1: Environment variable
export VIRUSTOTAL_API_KEY="your-api-key-here"

# Option 2: Config file
mkdir -p ~/.config/winforensics-mcp
echo "your-api-key-here" > ~/.config/winforensics-mcp/vt_api_key
```

Get your free API key at [virustotal.com](https://www.virustotal.com/gui/join-us). Free tier is rate-limited to 4 requests/minute; the client handles rate limiting and caches results for 24 hours.

---

## Troubleshooting

### DiE (Detect It Easy) not found

```bash
# Debian/Ubuntu
sudo apt install detect-it-easy

# Or download from https://github.com/horsicq/DIE-engine/releases
```

### SIDR not found

Source checkouts include stripped SIDR releases for Linux ARM64 and x86_64. To rebuild the pinned revision for the current Rust target, run:

```bash
bash scripts/build_sidr.sh
```

For another installation, set `WINFORENSICS_SIDR_PATH` to a SIDR 0.9.2 executable. The parser reports the executable path, version, SHA-256, database state, extraction completeness, and evidence hashes in every response. See `.tools/SIDR-LICENSE` for the bundled sidecar's Apache-2.0 license.

### Remove MCP Server

```bash
claude mcp remove winforensics-mcp --scope user
```

---

## License

Credits: [omerbenamram/evtx](https://github.com/omerbenamram/evtx) (Rust EVTX parser), [strozfriedberg/sidr](https://github.com/strozfriedberg/sidr) (Windows Search), [Rohitab Batra](http://www.rohitab.com/apimonitor) (API Monitor), [Neo23x0/signature-base](https://github.com/Neo23x0/signature-base) (YARA rules), [horsicq/DIE-engine](https://github.com/horsicq/DIE-engine) (Detect It Easy)

Core `winforensics-mcp` code is MIT licensed. See [LICENSE](LICENSE).

Optional bundled IoC packs may use different licenses:

- `winforensics_mcp/ioc_packs/impacket-iocs` contains material derived from [ThatTotallyRealMyth/Impacket-IoCs](https://github.com/ThatTotallyRealMyth/Impacket-IoCs) and is licensed under GPL-2.0. See `winforensics_mcp/ioc_packs/impacket-iocs/LICENSE`.

Built for the DFIR community. No Windows required >)


### Compact EVTX queries and reliable continuation

`evtx_search` and `evtx_security_search` fit complete records within their response
budget and calculate continuation from the rows actually returned. The default
representation remains JSON text for existing callers. `compact: true` selects
native MCP `structuredContent` with a short text summary; `output_format` can
explicitly select `"structured"` or `"text"` in either mode. The collection is
not duplicated in text when structured output is selected. MCP SDK 1.25.0 or
newer is required.

```json
{
  "evtx_path": "/evidence/Microsoft-Windows-NTLM%4Operational.evtx",
  "compact": true,
  "fields": ["EventID", "TimeCreated", "Computer", "ProcessName", "Username", "DomainName", "NtlmVersion", "NtlmUsageReason", "Status"],
  "timestamp_precision": "both",
  "limit": 100,
  "max_chars": 12000
}
```

Fields accept canonical paths such as `EventData.SubjectUserName` and
`UserData.<path>`, system names such as `EventID` or `System.TimeCreated`, and
unambiguous short aliases. Absent fields are omitted; ambiguous aliases require
an explicit path. Each row includes `event_ref`. The original `TimeCreated` is
preserved; `timestamp_precision: "both"` additionally returns `timestamp_second`
in UTC as `YYYY-MM-DD HH:MM:SS`. Missing or invalid event timestamps yield null
for this derived field. Time-filter bounds require a timezone and an ordered
start/end range. Raw substring filters retain their existing semantics.

Follow `next_cursor` with the same source, filters, projection, precision, and
`max_scan`; change `limit` or `max_chars` as needed. Do not supply `offset` and
`cursor` together. Legacy `next_offset` is also available. Cursors bind to the
resolved source path, size, nanosecond modification/change times, and device/inode
identity; they reject a changed source or query. File replacement with preserved
size and modification time invalidates the cache and references. These are
metadata checks, not a content-hash verification; preserve/hash source evidence
separately. Results follow physical file-record order, which need not be time
order. A compact page does not automatically prioritize rare events.

Use `evtx_get_event` with `evtx_path` and `event_ref` to retrieve the complete
normalized event, including its `EventRecordID`. This helper returns structured
output and never silently shortens a field. A record that cannot fit produces a
clear error; increase the budget or request fewer search fields. References are
bound to the evidence source, not an authorization mechanism.

| Field | Meaning |
|---|---|
| `returned` | Number of rows actually present in this response. |
| `total_matched` | Matches found in the scanned source prefix; exact only when `total_matched_exact` is true. |
| `scan_complete` | Parser reached end of source. Check `parse_errors` as well. |
| `scan_limit_hit` | Scan stopped at `max_scan` with additional source records remaining. |
| `scanned_records`, `parse_errors` | Examined record slots and parser failures; malformed records are not silently treated as absent evidence. |
| `time_filter_errors` | Records whose missing/invalid timestamp prevented application of a requested time filter. |
| `total_matched_exact` | Source scan finished without parser failures or uncertain time-filter exclusions. |
| `result_set_complete` | Requested page reached the matching stream's end before response budgeting, with an exact, error-free scan. |
| `payload_clipped` | Response budget omitted whole rows from the requested page. Follow continuation to retrieve them. |
| `truncated` | Compatibility flag for more page rows, a scan cap, or response-budget clipping; use explicit diagnostics for completeness. |
| `serialized_chars` | Size of the original requested MCP result before whole-row budget fitting. |
| `returned_chars` | Size of the actual MCP result including its short summary and metadata. |
| `next_cursor`, `next_offset` | Continuation immediately after the last emitted match, or null when this scan has no more matches. |

The character convention is
`len(result.model_dump_json(by_alias=True, exclude_none=True))` on the MCP
`CallToolResult`: Unicode characters in compact JSON, including escaping,
content, and metadata, excluding the outer JSON-RPC request ID/envelope. It is
not a token count or UTF-8 byte count. `max_chars` accepts 1,024–40,000; the default
is 12,000 for compact calls and 40,000 otherwise. Errors are brief and do not
return partial records. The server cannot detect downstream display clipping.

To treat a response as exhaustive, require an exact total, a complete result
set, and `payload_clipped: false`. A clipped final page may have
`result_set_complete: true`: that describes the requested page before budgeting,
not delivery of all its rows. A capped scan can end with null continuation while
its total remains inexact; restart with a larger `max_scan` (up to 1,000,000 through
the MCP interface). Page cursors do not silently increase the scan scope. Page
`limit` is 1–1,000. Full-event references also reject record ordinals beyond the
one-million-record bound.

The mixed text/structured search tools document and validate their structured
page schema in `winforensics_mcp.evtx_response.EVTX_PAGE_SCHEMA`. They do not
advertise a mandatory MCP `outputSchema`, because legacy text calls deliberately
have no structured payload. `evtx_get_event` advertises its structured output
schema normally. Other tool result formats are unchanged.

Holmes artifact integration tests are opt-in: set `WINFORENSICS_HOLMES_ROOT` to
the external reproduction directory containing `borrowed-name/` and
`last-light/`, then run the EVTX tests. No CTF archives or evidence exports are
included in the repository.

### Field-specific EVTX filters

Use `where` on `evtx_search`, `evtx_security_search`, or `evtx_export` when a
condition belongs to one field. `contains` and `not_contains` still search the
whole raw record. For example, this query keeps a password-reset event whose
**target** is Administrator when its **subject** is another account:

```json
{
  "evtx_path": "/evidence/Security.evtx",
  "event_ids": [4724],
  "where": {"EventData.SubjectUserName": {"neq": "Administrator"}},
  "compact": true,
  "fields": ["EventID", "TimeCreated", "EventData.SubjectUserName", "EventData.TargetUserName", "EventData.SubjectLogonId"]
}
```

Predicates use the same canonical paths and unambiguous aliases as projection.
All field/operator conditions are ANDed before counting, paging, and projection.
Predicates target stored normalized fields; `event_ref`, `timestamp_second`, and
`_raw_xml` are not predicate targets.
`where_case_sensitive` defaults to true; false applies Unicode case folding to
string equality/membership. Changing predicates or case sensitivity invalidates
a continuation cursor.

| Operator | Contract |
|---|---|
| `eq`, `neq` | Scalar equality/inequality without string-to-number coercion. Boolean values are distinct from integers; numeric integers/floats compare numerically. |
| `in` | Membership in a nonempty array of scalars, with the same equality rules. |
| `exists` | Boolean presence test. Explicit null and empty string count as present. |
| `gt`, `gte`, `lt`, `lte` | Numeric comparison with a numeric operand, or an aware ISO timestamp operand on `TimeCreated`/`System.TimeCreated`. |

A missing field fails all comparisons, including `neq`; select missing fields
with `exists: false`. Explicit null matches `eq: null`. Finite decimal/scientific
numeric strings can participate in numeric ordering; hex identifiers are not
automatically converted. String equality remains exact unless case folding is
requested. A present incompatible ordering value (including null) is an error,
not a silently discarded record. All clauses are evaluated for each candidate
selected by the ordinary event/time/raw-text filters, so another false clause
does not conceal invalid types. Container fields support presence tests, not
scalar comparisons. Unsupported operators and malformed operands fail even when
no records match. Timestamp filtering retains the parser's microsecond comparison
precision; the original timestamp string is still returned unchanged.

### Logon-ID correlation

`evtx_correlate_logon_id` lists subject and target occurrences of one LUID in an
explicit, inclusive time window of at most seven days:

```json
{
  "evtx_path": "/evidence/Security.evtx",
  "logon_id": "0x3f213b",
  "start_time": "2026-09-09T22:30:00Z",
  "end_time": "2026-09-09T22:45:00Z",
  "event_ids": [4624, 5136],
  "max_chars": 12000
}
```

Inputs accept unsigned 64-bit integers, decimal strings, or `0x`-prefixed hex.
Rows retain the original `logon_id` and also expose `normalized_logon_id` as
lowercase unpadded hex. Each includes `role` (`subject` or `target`), `user`,
`domain`, `logon_type`, `process`, `ip`, `object`, `attribute`, and the event's
system identifiers and `event_ref`. Unavailable contextual fields are null.
An event matching both roles produces two rows. Pagination and counts refer to
these role rows; `event_ref` still opens the single original event.

The optional `computer` filter is case-insensitive. Every result retains its
source computer: equal IDs do not establish a shared identity across computers
or reboots. Ordering is physical record order, with subject before target in
the same event. `limit`, `offset`/`cursor`, `max_scan`, and `max_chars` use the
existing query semantics; changing the ID, time window, computer, or event filter
requires a fresh cursor. The tool always returns native structured content.

### Complete filtered JSONL exports

`evtx_export` persists the selected matches independently of its response preview:

```json
{
  "evtx_path": "/evidence/Security.evtx",
  "event_ids": [4723, 4724, 4738],
  "output_dir": "/analysis/triage/evtx",
  "format": "jsonl",
  "preview_rows": 10,
  "max_chars": 12000
}
```

The destination directory is explicit and may be created if missing. Each export
uses a unique `evtx-export-*.jsonl` name and mode 0600. It is written and fsynced as
a temporary file in that directory, then published with a same-filesystem hard
link that cannot overwrite an existing destination. The filesystem must support
hard links. Exceptions clean up files allocated by the current call; unrelated
files and source evidence are never overwritten. Response metadata is validated
against the budget before publication.

Each UTF-8 JSONL row ends with a newline. `path`, `sha256`, `exported_rows`, and
`exported_bytes` describe the persisted file. `source`, `query`, and `query_ref`
record provenance and selection. The prepared query reuses the bounded parser
cache, evaluates filters once, and projects rows lazily while writing; export
does not repeatedly scan all matches for each output page.

`fields`, `compact`, `timestamp_precision`, `where`, and ordinary query filters
apply to the file as well as its preview. There is no `offset`, page `limit`, or
cursor on export: it starts at the first selected match. Optional `max_rows`
explicitly caps written rows. `export_limit_hit` is true only when another match
exists beyond that cap. `export_complete` is false for a row cap, scan cap, parser errors, or uncertain
time-filter exclusions. Inspect `scan_complete`, `total_matched_exact`,
`parse_errors`, and `time_filter_errors` before treating an export as exhaustive.

`preview_rows` is 0–100 (default 10). The response can shorten that preview further
to fit `max_chars` (default 12,000), reporting `preview_available`,
`preview_returned`, `preview_clipped`, and `payload_clipped`. In this tool,
`payload_clipped` describes preview delivery only; it does not remove rows from
the file or change `export_complete`. If even metadata cannot fit, publication
fails explicitly; increase the response budget. The SHA-256 covers every byte
written, including newlines, regardless of preview size.

### NTLM Operational summaries and rare-event triage

`evtx_ntlm_operational_summary` selects only the NTLM Operational provider/channel
and events 4021, 4022, and 4023. Its default response groups repeated shapes,
orders rare process/user combinations first, and includes a bounded overview:

```json
{
  "evtx_path": "/evidence/Microsoft-Windows-NTLM%4Operational.evtx",
  "max_chars": 12000
}
```

Each group retains `count`, `first_timestamp`, `last_timestamp`, a representative
`event_ref`, and normalized event/computer/process/user/domain/client/target/status
fields. The grouping key also includes NTLM version, usage reason, and field
provenance, so different projected meanings are not silently merged. Raw
placeholder strings such as `Null` and `Not Found` remain literal. `TargetIP` is
never reclassified as a client IP. `client_ip_source` and `target_service_source`
identify the source fields used to populate the compact row.

`pair_frequency` counts exact `(Computer, domain, process, user)` tuples in the
selected events before rarity filtering. `order: "rare_first"` sorts low-frequency
pairs first, with stable time/file ordering as tie breakers. `unusual_only: true`
keeps pairs at or below `rarity_threshold` (default 1). This is a frequency-based
triage signal, not a verdict that an event is malicious. `order: "chronological"`
and `aggregate: false` offer explicit alternatives. Ordinary `evtx_search` order
is unchanged.

Filters include `process`, `username`, `domain` (exact, case-insensitive),
`client_ip` (exact), event ID, interpreted `status`, and aware ISO time bounds.
The original raw status is retained separately from `status_outcome`: zero is
success, the verified `0xc000006d` logon-failure code is failure, and absent or
unrecognized values remain unknown. This deliberately limited interpretation
uses the [Microsoft authentication status definitions](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-apds/172385bd-8812-42e7-a278-3b8a57a47dbd).

`overview` includes event-ID counts, top processes/users, rare-pair examples, and
time bounds. `overview_limit` bounds each ranked list to 1–10 entries (default 5).
`matched_events` counts filtered events before `unusual_only`; `total_matched`
counts the resulting groups or event rows being paginated. Source scan failures
and caps retain the existing completeness diagnostics. `rarity_exact: false`
means rarity is provisional: a pair seen once in a prefix may occur again later.
With `unusual_only`, totals can therefore increase or decrease when the scan is
expanded, rather than serving as a lower bound. Missing or invalid event
timestamps do not disappear from an unbounded query: timestamp diagnostics and
`time_bounds_complete` describe uncertain bounds. Raw timestamp strings are
preserved in event rows and group bounds. Summary ordering and bounds compare
all recorded fractional digits, including Windows 100-nanosecond timestamps;
unsupported timestamp forms make the bounds explicitly incomplete. The shared
start/end filtering primitive still has the documented microsecond comparison
precision.

Rows and overview share `max_chars`; whole-row continuation uses the same cursor
contract as other EVTX queries. A group is never split to fit a response. Follow
`next_cursor` to reach remaining groups. Group counts across all pages preserve
the selected event total (after any explicitly requested rarity filter).

### Bounded security-descriptor descriptions

`security_descriptor_decode` accepts explicit hex or base64 representations of a
self-relative Windows security descriptor. It reports raw lengths/hashes,
control flags, owner/group SIDs, ACL states, supported ACE masks/SIDs/GUIDs, and
bounded diagnostics. It does not calculate effective permissions.

```json
{
  "value": "01000480000000000000000000000000140000000200080000000000",
  "encoding": "hex",
  "max_aces": 32,
  "max_chars": 12000
}
```

This small example contains a present, empty DACL. The decoder distinguishes
`absent`, `null`, `empty`, and `present` ACL states. `parse_status` is `complete`,
`partial`, `invalid`, or `source_placeholder`; inspect `parse_complete` and
`parse_errors` alongside the decoded fields. Unsupported ACE forms retain bounded
raw evidence and explicit diagnostics rather than invented SID or mask semantics.
Structural corruption clears decoded claims while retaining raw/header metadata.

The decoded input is limited to 65,536 bytes. Hex permits an optional `0x` prefix;
base64 is strict. Encodings are explicit: there is no byte-order guessing,
implicit text conversion, or SDDL parser. `max_aces` limits emitted entries across
both ACLs (0–256, default 32). The whole bounded structure is validated even when
entries are omitted, and omission counts/limits remain visible. `max_chars`
controls the complete description response; if it cannot fit, reduce `max_aces`
or increase the budget. The server never silently clips a decoded ACE or its
mask/SID.

For a directory-service event, use `evtx_describe_security_descriptor` with a
fresh source-bound reference from `evtx_search`:

```json
{
  "evtx_path": "/evidence/Security.evtx",
  "event_ref": "<reference from a 5136 query>",
  "field": "EventData.AttributeValue",
  "encoding": "hex"
}
```

The response retains event/source provenance. If the source value is the literal
`Malformed Security Descriptor`, it returns `source_placeholder` and preserves
that text. There are no descriptor bytes to decode from that value, so no
inferred SID is substituted. A valid synthetic binary fixture tests successful
decoding separately from this real-evidence limitation. Exact supported layouts
and links to Microsoft MS-DTYP sections are recorded in the decoder module.

### Bounded offline NTDS metadata

The offline directory tools read `ntds.dit` through the existing `pyesedb`
backend. They decode allowlisted metadata; they do not decrypt credentials,
require SYSTEM, replay transaction logs, or repair the input database.

```json
{
  "ntds_path": "/evidence/ntds.dit",
  "sam_account_name": "svc_bkup$",
  "fields": ["dn", "sam_account_name", "object_sid"],
  "max_chars": 12000
}
```

Use this with `ntds_get_object_by_sam`. The selector is an exact,
case-insensitive SAM name, not a wildcard/listing operation.
`ntds_get_object_sid` uses the same selector and returns a fixed SID metadata
projection. Optional `domain_dn` scopes an account query to an exact domain DN.
Allowed account fields are `dnt`, `dn`, `name`, `sam_account_name`, `object_sid`,
`object_classes`, `deleted`, and `recycled`; credential attributes are rejected.

The result distinguishes `found`, `not_found`, `ambiguous`, and `incomplete`.
Retained deleted/recycled account records remain visible with flags. Duplicate
names are not resolved by arbitrarily choosing the first record or preferring a
live record. `matched_count`, `match_count_exact`, `returned`, and
`candidates_truncated` explain a bounded candidate list. A capped, dirty, or
uncertain scan cannot establish a unique match or definitive absence.

`ntds_get_domain_info` returns domain records and separate forest-root/local-domain
attribution with provenance. Its optional `domain_dn` filters the domain list;
it does not change the forest-root identity. Naming-context, configuration, and
cross-reference relationships provide evidence for attribution. A domain SID
prefix alone is never used to guess the forest root. Multiple domain objects can
exist in a database, so their presence alone does not establish which domain the
local DSA serves. Unproven link liveness remains an explicit candidate/unknown
state rather than a current-local-domain claim.

```json
{
  "ntds_path": "/evidence/ntds.dit",
  "domain_dn": "DC=core,DC=diogenes,DC=htb"
}
```

Use this with `ntds_get_domain_info` or `ntds_get_trusts`. Trust metadata includes
its source domain, partner, flat name, security identifier, direction, type,
attributes, and retained-object flags. Trust authentication values are not
exposed. Trust records support `limit` (1–1,000), `offset` or `cursor`, and
whole-record response budgeting. Follow `next_cursor` with the same query and
source; do not combine it with `offset`.

Every response records scan/schema/database diagnostics and source identity.
`max_scan` bounds datatable inspection (1–1,000,000; default 100,000).
`diagnostic_limit` bounds displayed diagnostics (0–100; default 10); suppressing
the diagnostic list does not turn an incomplete result into a complete one.
`database_clean`, `schema_complete`, `scan_complete`, and exact-count indicators
must be considered alongside `results_complete`. A clean-shutdown header is not
a guarantee of absence of corruption or proof of evidence authenticity. Absence
and completeness statements apply to this file’s readable logical records;
the tools do not carve unallocated pages or establish forest-wide replication
completeness.

All four tools return native structured results with a short summary. The default
`max_chars` is 12,000 (1,024–40,000 allowed), measured using the same MCP result
JSON convention as EVTX. Account/domain results are never silently shortened:
reduce account `fields`, narrow `domain_dn`, or increase the budget if necessary.
Trust pages can omit only complete rows to fit, updating `returned`,
`next_offset`, `next_cursor`, `results_complete`, and `payload_clipped` together.
A single oversized trust row returns an explicit error without skipping it.

The backend resolves the database schema and validates standard metadata
attribute mappings before decoding them. NTDS SID storage differs from normal
Windows SID packet encoding: the final subauthority is stored in big-endian
order while preceding subauthorities remain little-endian. The reader handles
that format explicitly; source references and regression tests document the
layout. No secret-bearing columns are decoded to answer metadata queries.

Account Kerberos-key extraction is a separate capability and is not implemented
by these metadata tools.
