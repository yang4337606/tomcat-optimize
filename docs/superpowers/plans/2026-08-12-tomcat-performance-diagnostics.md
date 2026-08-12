# Tomcat Performance Diagnostics Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a read-only Linux tool that identifies OS, cgroup, JVM, and Tomcat settings that are demonstrably constraining performance and emits evidence-based recommendations without changing any setting.

**Architecture:** A Bash entrypoint securely locates the Tomcat instance, captures narrowly scoped static facts and optional time-series samples into a private temporary directory, then invokes a Python 3 standard-library analyzer. The analyzer parses Tomcat XML and collected facts, runs independent rules, redacts output, and atomically writes text or JSON reports. If Python is absent, Bash emits a clearly incomplete static report rather than pretending analysis succeeded.

**Tech Stack:** Bash 4+, Python 3.8+ standard library, `unittest`, optional `jcmd`/`jstat`/`ss`, ShellCheck.

## Global Constraints

- Never edit Tomcat, JVM, systemd, cgroup, or OS configuration and never restart a process.
- Do not auto-enable JMX, Manager, Java agents, ports, or elevated privileges.
- Default to static inspection; sample only when `--sample 10..300` is explicitly provided, at five-second intervals.
- Prefer `CATALINA_BASE` configuration and refuse to guess when more than one Tomcat process matches.
- Output files must be `0600`; temporary directories must be `0700` and removed on exit.
- Never emit full command lines, environment variables, application logs, configuration files, JDBC URLs, or credentials.
- Mark conclusions that require unavailable runtime evidence as `UNKNOWN`; absence during a short window is not proof that a problem never occurs.
- Use measured utilization and transparent formulas; do not recommend universal values such as CPU×50, 50% heap, or 65535.
- Use only the Python standard library and do not require root or external network access for tests.

---

### Task 1: Domain model, Tomcat XML parsing, and redaction

**Files:**
- Create: `tomcat_diag/__init__.py`
- Create: `tomcat_diag/model.py`
- Create: `tomcat_diag/parsers.py`
- Create: `tomcat_diag/redact.py`
- Create: `tests/test_parsers.py`
- Create: `tests/test_redact.py`

**Interfaces:**
- Produces: `Finding`, `Connector`, `Executor`, `Snapshot`, `parse_server_xml(path)`, `parse_size(value)`, and `redact_text(value)`.
- `parse_server_xml` returns every Connector and shared Executor, preserving whether a value is explicit, inherited, or absent.
- `redact_text` replaces sensitive key/value pairs, URL userinfo, authorization tokens, and JDBC credentials without altering safe performance evidence.

- [ ] **Step 1: Write failing parser tests**

```python
def test_connector_uses_executor_instead_of_local_max_threads(self):
    parsed = parse_server_xml(self.fixture("executor.xml"))
    connector = parsed.connectors[0]
    self.assertEqual(connector.effective_max_threads, 320)
    self.assertEqual(connector.max_threads_source, "executor:shared")

def test_multiline_connectors_are_parsed_independently(self):
    parsed = parse_server_xml(self.fixture("multi-connector.xml"))
    self.assertEqual([c.port for c in parsed.connectors], [8080, 8443])
```

- [ ] **Step 2: Verify parser tests fail because the package is absent**

Run: `python3 -m unittest tests.test_parsers -v`

Expected: failure importing `tomcat_diag.parsers`.

- [ ] **Step 3: Implement minimal dataclasses and XML parser**

Use `xml.etree.ElementTree`; compare tag local names so namespace-qualified XML works. Resolve `executor` references and never invent values for absent attributes. Parse integer and duration fields with validation errors represented as parser warnings.

- [ ] **Step 4: Verify parser tests pass**

Run: `python3 -m unittest tests.test_parsers -v`

Expected: all parser tests pass.

- [ ] **Step 5: Write failing redaction tests**

```python
def test_redacts_jdbc_url_and_bearer_token(self):
    raw = "url=jdbc:postgresql://alice:hunter2@db/app Authorization: Bearer abc.def"
    cleaned = redact_text(raw)
    self.assertNotIn("hunter2", cleaned)
    self.assertNotIn("abc.def", cleaned)
    self.assertIn("[REDACTED]", cleaned)

def test_preserves_safe_heap_evidence(self):
    self.assertEqual(redact_text("Xmx=2147483648"), "Xmx=2147483648")
```

- [ ] **Step 6: Verify redaction tests fail, implement ordered redaction, then verify green**

Run before and after implementation: `python3 -m unittest tests.test_redact -v`

Expected before: import or assertion failure. Expected after: all redaction tests pass.

- [ ] **Step 7: Checkpoint**

Run: `python3 -m unittest tests.test_parsers tests.test_redact -v`

If Git identity is configured, commit with `feat: add safe Tomcat fact parsers`; otherwise record the verified diff and continue without fabricating an author identity.

### Task 2: Evidence-based diagnostic rules

**Files:**
- Create: `tomcat_diag/rules.py`
- Create: `tests/test_rules.py`
- Modify: `tomcat_diag/model.py`

**Interfaces:**
- Consumes: normalized `Snapshot` and parsed Tomcat configuration.
- Produces: `evaluate(snapshot) -> list[Finding]` with stable IDs, statuses, severity, confidence, evidence, impact, recommendation, and validation.

- [ ] **Step 1: Write failing FD and capacity rule tests**

```python
def test_fd_usage_over_ninety_percent_is_confirmed(self):
    findings = evaluate(snapshot(fd_peak=910, fd_soft_limit=1000))
    item = by_id(findings, "OS-FD-001")
    self.assertEqual((item.status, item.confidence), ("CONFIRMED", "HIGH"))
    self.assertIn("91.0%", item.evidence)

def test_static_connection_capacity_without_usage_is_suspected(self):
    findings = evaluate(snapshot(max_connections=10000, fd_soft_limit=4096))
    self.assertEqual(by_id(findings, "TC-CONN-001").status, "SUSPECTED")
```

- [ ] **Step 2: Verify RED, implement FD/capacity rules, verify GREEN**

Run: `python3 -m unittest tests.test_rules.RuleTests.test_fd_usage_over_ninety_percent_is_confirmed tests.test_rules.RuleTests.test_static_connection_capacity_without_usage_is_suspected -v`

- [ ] **Step 3: Write failing backlog and thread-pool tests**

```python
def test_accept_count_above_somaxconn_is_suspected(self):
    item = by_id(evaluate(snapshot(accept_count=5000, somaxconn=4096)), "OS-BACKLOG-001")
    self.assertEqual(item.status, "SUSPECTED")

def test_busy_threads_require_three_saturated_samples(self):
    item = by_id(evaluate(snapshot(thread_busy=[190, 192, 195], max_threads=200)), "TC-THREAD-001")
    self.assertEqual(item.status, "CONFIRMED")

def test_missing_busy_metrics_are_unknown(self):
    item = by_id(evaluate(snapshot(max_threads=200)), "TC-THREAD-001")
    self.assertEqual(item.status, "UNKNOWN")
```

- [ ] **Step 4: Verify RED, implement backlog/thread rules, verify GREEN**

Run: `python3 -m unittest tests.test_rules -v`

- [ ] **Step 5: Write failing JVM, cgroup, PSI, conntrack, and TCP tests**

Cover: heap larger than safe cgroup budget; cgroup OOM increase; CPU throttling; CPU/memory/I/O PSI delta; conntrack at 80/90%; TCP retransmission or listen overflow deltas; missing evidence returns `UNKNOWN`; Swap presence alone does not create a finding.

- [ ] **Step 6: Verify RED, implement remaining rules with visible thresholds, verify GREEN**

Run: `python3 -m unittest tests.test_rules -v`

Expected: every rule boundary and missing-data behavior passes.

- [ ] **Step 7: Checkpoint**

Run: `python3 -m unittest discover -s tests -v`

If Git identity is configured, commit with `feat: add evidence-based performance rules`.

### Task 3: Secure collector and optional sampling

**Files:**
- Create: `tomcat_diagnose.sh`
- Create: `tests/integration/run.sh`
- Create: `tests/fixtures/tomcat/bin/catalina.sh`
- Create: `tests/fixtures/tomcat/conf/server.xml`
- Create: `tests/fixtures/proc/`

**Interfaces:**
- Produces a private raw-facts directory consumed by `tomcat_analyze.py --input-dir DIR`.
- Invokes the analyzer with resolved `CATALINA_HOME`, `CATALINA_BASE`, PID, sample window, output, and format.
- Supports `TOMCAT_DIAG_PROC_ROOT`, `TOMCAT_DIAG_SYS_ROOT`, and `TOMCAT_DIAG_SAMPLE_INTERVAL` only when `TOMCAT_DIAG_TESTING=1`, enabling deterministic integration tests without root.

- [ ] **Step 1: Write failing CLI/security integration tests**

The test script must assert:

```bash
./tomcat_diagnose.sh --help | grep -q -- '--sample'
./tomcat_diagnose.sh --sample 9 2>err && exit 1 || grep -q '10.*300' err
./tomcat_diagnose.sh --output existing-report 2>err && exit 1 || grep -q 'already exists' err
test "$(stat -c '%a' generated-report)" = 600
```

It must also hash the fixture Tomcat tree before and after a run and assert equality.

- [ ] **Step 2: Verify integration test fails because entrypoint is absent**

Run: `bash tests/integration/run.sh`

Expected: failure finding `tomcat_diagnose.sh`.

- [ ] **Step 3: Implement argument parsing and secure lifecycle**

Use `set -uo pipefail`, `umask 077`, `mktemp -d`, `trap cleanup EXIT HUP INT TERM`, real-path validation, exclusive output creation, and bounded external commands. Never call `sudo` or any write-form sysctl/cgroup command.

- [ ] **Step 4: Verify CLI/security tests pass**

Run: `bash tests/integration/run.sh`

- [ ] **Step 5: Add failing instance-selection tests**

Test explicit PID matching, `CATALINA_BASE` precedence, zero running processes for static mode, and refusal when two fixture processes match and no PID/base disambiguates them.

- [ ] **Step 6: Implement process selection and narrow fact collection**

Read `/proc/PID/cmdline` only to locate `-Dcatalina.home` and `-Dcatalina.base`; do not store the full line. Capture allowlisted JVM flags, process limits/status/io/stat, FD count, cgroup files, PSI, kernel counters, relevant sysctls, and target-PID socket facts where `ss` permits association.

- [ ] **Step 7: Add failing sample-count and early-exit tests**

With testing interval `0.01`, `--sample 10` must yield initial plus two interval samples. Simulated PID disappearance must produce exit 3 and an incomplete report.

- [ ] **Step 8: Implement five-second sampling and optional read-only probes**

Collect process counters, cgroup counters, PSI totals, TCP counters, optional `jstat -gcutil`, and optional Manager Status XML. Read Manager password from a mode-checked file in Python; never pass the password on a command line.

- [ ] **Step 9: Verify all integration tests pass**

Run: `bash tests/integration/run.sh`

- [ ] **Step 10: Checkpoint**

Run: `bash -n tomcat_diagnose.sh && bash tests/integration/run.sh`

If Git identity is configured, commit with `feat: add secure read-only collector`.

### Task 4: Analyzer CLI and reports

**Files:**
- Create: `tomcat_analyze.py`
- Create: `tomcat_diag/input.py`
- Create: `tomcat_diag/report.py`
- Create: `tests/test_input.py`
- Create: `tests/test_report.py`

**Interfaces:**
- `load_snapshot(input_dir, catalina_base) -> Snapshot` normalizes raw files and reports missing capabilities.
- `render_text(snapshot, findings) -> str` and `render_json(snapshot, findings) -> str` produce equivalent findings.
- CLI writes a new report atomically and refuses to overwrite an existing target.

- [ ] **Step 1: Write failing raw-input normalization tests**

Fixtures cover `/proc/PID/limits`, meminfo, cgroup v1/v2 quota, `cpu.stat`, `memory.events`, PSI totals, `TcpExt`, conntrack values, `jcmd VM.flags`, and `jstat` samples.

- [ ] **Step 2: Verify RED, implement normalization, verify GREEN**

Run: `python3 -m unittest tests.test_input -v`

- [ ] **Step 3: Write failing text/JSON parity and secrecy tests**

```python
def test_text_and_json_contain_same_finding_ids(self):
    self.assertEqual(ids_from_text(render_text(self.snapshot, self.findings)), ids_from_json(render_json(self.snapshot, self.findings)))

def test_no_fixture_secret_reaches_either_report(self):
    for report in (render_text(self.snapshot, self.findings), render_json(self.snapshot, self.findings)):
        self.assertNotIn("secret123", report)
```

- [ ] **Step 4: Verify RED, implement renderers and CLI, verify GREEN**

Run: `python3 -m unittest tests.test_report -v`

- [ ] **Step 5: Add missing-Python fallback test and implementation**

Run the Shell entrypoint with a PATH containing required fixture commands but no Python. Assert exit 0, report mode `0600`, explicit `INCOMPLETE` marker, collected safe facts, and no claim that XML/JVM analysis ran.

- [ ] **Step 6: Run end-to-end fixture diagnosis**

Run: `bash tests/integration/run.sh`

Expected: text and JSON reports are generated, contain read-only banners and evidence fields, contain no fixture secret, and do not modify fixture hashes.

- [ ] **Step 7: Checkpoint**

Run: `python3 -m unittest discover -s tests -v && bash tests/integration/run.sh`

If Git identity is configured, commit with `feat: generate diagnostic reports`.

### Task 5: Compatibility entrypoint, documentation, and CI

**Files:**
- Replace: `tomcat_optimize.sh`
- Modify: `README.md`
- Replace: `tomcat_optimize_report.html`
- Create: `.github/workflows/test.yml`
- Modify: `tests/integration/run.sh`

**Interfaces:**
- `tomcat_optimize.sh` prints a migration/read-only notice and `exec`s `tomcat_diagnose.sh` with unchanged arguments.
- README documents static and sampled modes, evidence semantics, permissions, dependencies, and limits.
- HTML is a compact offline methodology page with no executable tuning commands or universal recommendations.

- [ ] **Step 1: Write failing compatibility/document safety checks**

Assert the old entrypoint displays `READ-ONLY`, forwards `--help`, and repository docs contain none of `sysctl -w`, `rm -rf $CATALINA_HOME/webapps`, `cat > $CATALINA_HOME/bin/setenv.sh`, `CPU核心数 × 50`, or fixed heap-percentage tables.

- [ ] **Step 2: Verify RED, implement compatibility wrapper and rewrite docs, verify GREEN**

Run: `bash tests/integration/run.sh`

- [ ] **Step 3: Add Linux CI workflow**

Run Bash syntax checks, ShellCheck warning severity, Python unittest discovery, and integration tests on `ubuntu-latest`. Pin only GitHub-maintained action major versions and grant `contents: read`.

- [ ] **Step 4: Run complete verification**

```bash
bash -n tomcat_diagnose.sh tomcat_optimize.sh
shellcheck -S warning tomcat_diagnose.sh tomcat_optimize.sh
python3 -m unittest discover -s tests -v
bash tests/integration/run.sh
git diff --check
```

Expected: zero failures and warnings at the configured severities.

- [ ] **Step 5: Audit read-only and secrecy requirements**

Search production files for write-form commands and report-danger patterns; compare fixture hashes before/after; verify every generated report is `0600`; inject password, token, JDBC userinfo, and Authorization fixtures and assert none appear in text or JSON output.

- [ ] **Step 6: Final checkpoint**

Inspect `git diff --stat`, confirm only intended repository files changed, and report any uncommitted state caused by missing Git identity. Do not push unless the user separately requests publication.
