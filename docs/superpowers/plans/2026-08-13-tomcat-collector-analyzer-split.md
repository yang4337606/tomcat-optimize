# Raw Tomcat Collector and Offline Analyzer Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a Bash-only raw Tomcat fact collector and make the Python analyzer consume either its private directory or archive without accessing the source host.

**Architecture:** `tomcat_collect.sh` performs target selection, bounded read-only probes, raw snapshot scheduling, and no-clobber packaging. `tomcat_diag.bundle` establishes the hostile-input boundary, while `tomcat_diag.raw_input` parses the v1 raw layout into the existing `Snapshot` model so existing rules and renderers remain the single source of diagnostic behavior. The legacy `tomcat_diagnose.sh` stays byte-identical and continues through its existing compatibility CLI.

**Tech Stack:** Bash 4+, GNU coreutils/tar, optional `timeout`/`curl`/`ss`/`jcmd`/`jstat`, Python 3.8+ standard library, `unittest`, ShellCheck, Linux `/proc`, cgroup v1/v2.

## Global Constraints

- All collection and analysis remain read-only; no OS, JVM, systemd, cgroup, or Tomcat values are changed.
- `tomcat_collect.sh` must not invoke Python or parse configuration/metric semantics.
- The collector may perform only argument validation, Tomcat identity routing, bounded command execution, raw copying, sample scheduling, and packaging.
- `tomcat_analyze.py` owns XML, JVM, status, procfs, sysctl, cgroup, delta, capacity, confidence, and recommendation interpretation.
- Bash 4 and cgroup v1 paths must remain usable on CentOS 7.
- Python runtime floor is 3.8 and production code uses only the standard library.
- New directory and archive outputs are private and never overwrite an existing path.
- Raw bundles are sensitive; reports remain redacted.
- `tomcat_optimize.sh` is deleted.
- `tomcat_diagnose.sh` remains byte-identical in Git; its canonical LF SHA-256 is `0e8a31f2369e5af5cb5bed120a4d440b7cbdbac86dfdcfbf32c70732590e4b03` (the Windows CRLF checkout hashes to `3506b4c77ded354ad0716c4cff471603ff9e83365c9a1fb6e26ed21849a7f7cf`).
- Existing `tomcat_analyze.py` compatibility modes remain callable by the frozen script.

---

## File Structure and Interfaces

- Create `tomcat_diag/bundle.py`: validate v1 manifests and safely expose directory/archive inputs.
- Create `tomcat_diag/raw_input.py`: parse raw bundle facts into `Snapshot`.
- Modify `tomcat_diag/parsers.py`: add `detect_tomcat_version_from_jar(path: Path) -> Optional[str]`.
- Modify `tomcat_analyze.py`: add `--input PATH`; retain legacy `--input-dir` and helper modes.
- Create `tomcat_collect.sh`: pure Bash target selection, raw collection, sampling, and publication.
- Create `tests/test_bundle.py`, `tests/test_raw_input.py`, and `tests/test_analyze_cli.py`.
- Create `tests/integration/collect.sh` and `tests/integration/end_to_end.sh`.
- Modify `.github/workflows/test.yml`, `README.md`, and `tomcat_optimize_report.html`.
- Delete `tomcat_optimize.sh`; do not modify `tomcat_diagnose.sh`.

Stable interfaces:

~~~python
@contextmanager
def open_bundle(path: Path) -> Iterator[Path]: ...

def validate_bundle_directory(root: Path) -> Dict[str, str]: ...

def load_raw_snapshot(root: Path) -> Snapshot: ...

def detect_tomcat_version_from_jar(path: Path) -> Optional[str]: ...
~~~

---

### Task 1: Safe v1 Bundle Boundary

**Files:**
- Create: `tomcat_diag/bundle.py`
- Create: `tests/test_bundle.py`

**Interfaces:**
- Consumes: a directory, `.tar.gz`, or `.tgz` path.
- Produces: `BundleError`, `read_manifest(root)`, `validate_bundle_directory(root)`, and `open_bundle(path)`.

- [ ] **Step 1: Write failing manifest tests**

~~~python
class BundleDirectoryTests(unittest.TestCase):
    def test_valid_directory_returns_manifest(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "manifest.tsv").write_text(
                "schema\ttomcat-facts-v1\ncollector_version\t1.0.0\n",
                encoding="utf-8",
            )
            self.assertEqual(
                validate_bundle_directory(root)["schema"], "tomcat-facts-v1"
            )

    def test_duplicate_or_unknown_schema_is_rejected(self):
        for payload in (
            "schema\ttomcat-facts-v1\nschema\ttomcat-facts-v1\n",
            "schema\ttomcat-facts-v2\ncollector_version\t1.0.0\n",
        ):
            with self.subTest(payload=payload), TemporaryDirectory() as directory:
                root = Path(directory)
                (root / "manifest.tsv").write_text(payload, encoding="utf-8")
                with self.assertRaises(BundleError):
                    validate_bundle_directory(root)
~~~

- [ ] **Step 2: Run the tests and observe the missing module**

Run: `python3 -m unittest tests.test_bundle.BundleDirectoryTests -v`

Expected: FAIL because `tomcat_diag.bundle` does not exist.

- [ ] **Step 3: Implement strict manifest parsing**

Define `SCHEMA_NAME = "tomcat-facts-v1"`, `BundleError(ValueError)`, and a bounded UTF-8 TSV reader. Require unique keys matching `[a-z][a-z0-9_]{0,63}`, reject tabs/control characters in values, and require both `schema` and `collector_version`. Directory inputs must be real directories; recursively reject symlinks and non-regular/non-directory entries before any fact is read.

- [ ] **Step 4: Run the directory tests**

Run: `python3 -m unittest tests.test_bundle.BundleDirectoryTests -v`

Expected: PASS.

- [ ] **Step 5: Write failing hostile archive tests**

Cover absolute names, `..` traversal, backslashes, duplicate normalized names, multiple top-level roots, symlinks, hardlinks, FIFO/device members, sparse metadata, more than 10,000 members, more than 64 MiB per member, more than 512 MiB total declared size, and an input archive larger than 128 MiB. Also verify a valid context is deleted after exit.

~~~python
def test_archive_rejects_symlink(self):
    archive = self.archive_with_member(
        name="tomcat-facts-v1/escape",
        member_type=tarfile.SYMTYPE,
        linkname="../../outside",
    )
    with self.assertRaises(BundleError):
        with open_bundle(archive):
            self.fail("unsafe archive was opened")

def test_archive_context_removes_temporary_root(self):
    archive = self.make_valid_archive()
    with open_bundle(archive) as root:
        extracted_parent = root.parent
        self.assertEqual(root.name, "tomcat-facts-v1")
    self.assertFalse(extracted_parent.exists())
~~~

- [ ] **Step 6: Run archive tests and observe failure**

Run: `python3 -m unittest tests.test_bundle -v`

Expected: FAIL because archive opening is not implemented.

- [ ] **Step 7: Implement member-by-member extraction**

Use `tarfile.open(path, "r:*")` but never `extract()` or `extractall()`. Normalize with `PurePosixPath`; allow only regular files/directories below one `tomcat-facts-v1/` root. Create a private temporary directory, stream each member to a resolved in-root path, apply `0700`/ `0600`, validate the manifest, yield the root, and always clean up.

- [ ] **Step 8: Run focused and full Python tests**

Run:

~~~bash
python3 -m unittest tests.test_bundle -v
python3 -m unittest discover -s tests -v
~~~

Expected: all PASS.

- [ ] **Step 9: Commit**

~~~bash
git add tomcat_diag/bundle.py tests/test_bundle.py
git commit -m "feat: validate raw diagnostic bundles"
~~~

---

### Task 2: Static Raw Fact Normalization

**Files:**
- Create: `tomcat_diag/raw_input.py`
- Create: `tests/test_raw_input.py`
- Modify: `tomcat_diag/parsers.py`
- Modify: `tests/test_parsers.py`

**Interfaces:**
- Consumes: a validated `tomcat-facts-v1` directory.
- Produces: `detect_tomcat_version_from_jar(path)` and `load_raw_snapshot(root)`.

- [ ] **Step 1: Write direct catalina.jar version tests**

Create a temporary zip with `org/apache/catalina/util/ServerInfo.properties`. Verify `server.number` wins, `server.info` is the fallback, malformed/missing jars return `None`, and existing `detect_tomcat_version(catalina_home)` delegates to the new jar-level function.

~~~python
def test_detect_tomcat_version_directly_from_jar(self):
    with TemporaryDirectory() as directory:
        jar = Path(directory) / "catalina.jar"
        with zipfile.ZipFile(jar, "w") as archive:
            archive.writestr(
                "org/apache/catalina/util/ServerInfo.properties",
                "server.info=Apache Tomcat/9.0.120\nserver.number=9.0.120.0\n",
            )
        self.assertEqual(detect_tomcat_version_from_jar(jar), "9.0.120")
~~~

- [ ] **Step 2: Run and observe failure**

Run: `python3 -m unittest tests.test_parsers -v`

Expected: FAIL because `detect_tomcat_version_from_jar` is missing.

- [ ] **Step 3: Extract the jar-level parser**

Move the current zip parsing body into the new function. Keep `detect_tomcat_version(catalina_home)` as a compatibility wrapper for `catalina_home/lib/catalina.jar`.

- [ ] **Step 4: Run parser tests**

Run: `python3 -m unittest tests.test_parsers -v`

Expected: PASS.

- [ ] **Step 5: Write a complete static raw fixture**

Write a valid manifest plus OS release, uname release/machine, online CPU count, host meminfo/stat, target cmdline/status/limits/cgroup/mountinfo, server.xml, catalina.jar, jcmd flags/heap/system properties, sysctl files, capabilities, and sample `000000`.

Use a Connector whose `maxThreads` references `${http.threads}`; provide:

~~~text
http.threads=320
db.password=bundle-supersecret
~~~

Assert RHEL metadata, Tomcat 9.0.120, maxThreads 320, maxConnections 5000, Xmx 3 GiB, Xss 1 MiB, limits, backlog values, effective host resources, and absence of `bundle-supersecret` from rendered output.

- [ ] **Step 6: Run and observe failure**

Run: `python3 -m unittest tests.test_raw_input.RawStaticInputTests -v`

Expected: FAIL because `tomcat_diag.raw_input` is missing.

- [ ] **Step 7: Implement bounded static raw parsers**

Create `load_raw_snapshot(root)` and focused helpers for bounded file reads, non-executing os-release parsing, NUL-delimited cmdline, proc status/meminfo, limits, raw sysctl integers, JVM flags/heap, safe referenced system-property filtering, bundled jar version detection, and `server.xml` parsing.

Populate metadata keys used by reports: `pid`, `os_pretty_name`, `kernel_release`, `architecture`, `tomcat_version`, source Catalina paths, `collection_mode`, timestamps, sample counts, and `incomplete`. Invalid referenced property values remain unresolved and never enter warnings.

- [ ] **Step 8: Run static, parser, and report tests**

Run:

~~~bash
python3 -m unittest tests.test_raw_input.RawStaticInputTests tests.test_parsers tests.test_report -v
~~~

Expected: PASS.

- [ ] **Step 9: Commit**

~~~bash
git add tomcat_diag/raw_input.py tomcat_diag/parsers.py tests/test_raw_input.py tests/test_parsers.py
git commit -m "feat: parse static raw Tomcat facts"
~~~

---

### Task 3: Dynamic Samples and cgroup v1/v2

**Files:**
- Modify: `tomcat_diag/raw_input.py`
- Modify: `tests/test_raw_input.py`

**Interfaces:**
- Consumes: `samples/NNNNNN` and `static/cgroup/layout.tsv`.
- Produces: complete runtime fields on `Snapshot`.

- [ ] **Step 1: Write focused raw Linux parser tests**

Cover proc stat with spaces/right parentheses in comm, proc status, proc io, host CPU ticks, PSI totals, paired TCP tables, reordered JDK 17 jstat columns, partial Manager XML, empty/target ss output, and FD-name counts.

~~~python
def test_proc_stat_uses_the_final_comm_parenthesis(self):
    parsed = parse_proc_pid_stat(
        "42 (java ) worker) S 1 1 1 0 -1 0 10 0 4 0 100 50 0 0 20 0 100 0 9000 0\n"
    )
    self.assertEqual(parsed["major_faults"], 4)
    self.assertEqual(parsed["process_ticks"], 150)
    self.assertEqual(parsed["start_time_ticks"], 9000)
~~~

- [ ] **Step 2: Run and observe failure**

Run: `python3 -m unittest tests.test_raw_input.RawLinuxParserTests -v`

Expected: FAIL because the helpers are missing.

- [ ] **Step 3: Implement focused parsers**

Add pure functions `parse_proc_pid_stat`, `parse_named_kib`, `parse_proc_io`, `parse_system_ticks`, `parse_psi`, `parse_protocol_table`, `parse_jstat_gcutil`, and `count_nonempty_lines`. Invalid/truncated values return `None`, never zero.

- [ ] **Step 4: Run focused tests**

Run: `python3 -m unittest tests.test_raw_input.RawLinuxParserTests -v`

Expected: PASS.

- [ ] **Step 5: Write cgroup v2 hierarchy tests**

Create leaf `40/100` and parent `95/100` pids pairs; change leaf `pids.events.local max` from 2 to 3 and hierarchical `pids.events max` from 10 to 14. Give leaf/parent CPU limits 4/2 cores and memory limits 8/4 GiB. Assert effective CPU=2, memory=4 GiB, constrained pids=95/100, local delta=1, hierarchical delta=4, and `OS-PIDS-001` is confirmed by local evidence.

- [ ] **Step 6: Write cgroup v1 attribution tests**

Use separate cpu/cpuacct, memory, and pids layout rows. Verify ancestor quota/period, paired pids, v1 leaf events as local evidence, v1 throttled time nanoseconds converted to microseconds, and hierarchical-only evidence never becoming HIGH-confidence CONFIRMED.

- [ ] **Step 7: Write complete dynamic delta tests**

With two or more samples assert duration; FD/thread/RSS/swap/conntrack peaks; major-fault, IO, TCP, listen overflow/drop, GC, request/error/time deltas; CPU percent from process/system ticks; PSI/throttle/OOM deltas; thread busy/max and connector names. Counter resets must produce `None`.

- [ ] **Step 8: Run and observe failure**

Run: `python3 -m unittest tests.test_raw_input.RawCgroupTests tests.test_raw_input.RawDynamicInputTests -v`

Expected: FAIL until sample normalization is connected.

- [ ] **Step 9: Implement dynamic normalization**

Accept only six-digit non-symlink sample directories in lexical order. Parse each sample to internal normalized keys, compute deltas/peaks in Python, pair cgroup pids current/max by the same level, use only leaf local events for confirmation, and prefer cgroup pressure over host pressure. Reuse `evaluate(snapshot)` without changing thresholds.

- [ ] **Step 10: Run raw-input and rule suites**

Run:

~~~bash
python3 -m unittest tests.test_raw_input tests.test_rules -v
~~~

Expected: PASS.

- [ ] **Step 11: Commit**

~~~bash
git add tomcat_diag/raw_input.py tests/test_raw_input.py
git commit -m "feat: normalize raw runtime samples"
~~~

---

### Task 4: Analyzer Directory and Archive CLI

**Files:**
- Modify: `tomcat_analyze.py`
- Create: `tests/test_analyze_cli.py`

**Interfaces:**
- Consumes: `--input` raw directory/archive or `--input-dir` legacy directory.
- Produces: identical text/JSON publication semantics.

- [ ] **Step 1: Write failing CLI tests**

Call `main([...])` and assert `--input` requires output, `--input` and `--input-dir` are mutually exclusive, helper modes still work, invalid archives return 2 with a safe generic error, directory/archive reports are byte-identical, `--output -` creates no file, and existing output is unchanged. Explicitly exercise `--filter-system-properties --server-xml`, `--fetch-status-url --status-lines`, and authenticated status arguments so the frozen shell's exact helper calls remain covered. Delete or rename every source Catalina path after the package is built and patch network openers to fail, proving raw analysis does not consult the source host or network.

~~~python
def test_input_and_legacy_input_dir_are_mutually_exclusive(self):
    code = main([
        "--input", str(self.raw_root),
        "--input-dir", str(self.legacy_root),
        "--output", "-",
    ])
    self.assertEqual(code, 2)
~~~

- [ ] **Step 2: Run and observe failure**

Run: `python3 -m unittest tests.test_analyze_cli -v`

Expected: FAIL because `--input` is unknown.

- [ ] **Step 3: Add the new input selector**

Add `parser.add_argument("--input", type=Path)`. In report mode require exactly one input selector. Use `open_bundle(args.input)` and `load_raw_snapshot` for new inputs; use existing `load_snapshot(args.input_dir, args.catalina_base)` for legacy inputs. Render before leaving the bundle context and publish afterward. Catch expected bundle/filesystem/XML/zip errors without source values or tracebacks.

Keep `configure_stdout_utf8`, `write_new_file`, property filtering, status fetching, status lines, Catalina base, and authentication behavior unchanged.

- [ ] **Step 4: Run CLI and compatibility tests**

Run:

~~~bash
python3 -m unittest tests.test_analyze_cli tests.test_input tests.test_status -v
~~~

Expected: PASS.

- [ ] **Step 5: Run all Python checks**

Run:

~~~bash
python3 -m compileall -q tomcat_analyze.py tomcat_diag tests
python3 -m unittest discover -s tests -v
~~~

Expected: PASS under Python 3.8-compatible syntax.

- [ ] **Step 6: Commit**

~~~bash
git add tomcat_analyze.py tests/test_analyze_cli.py
git commit -m "feat: analyze raw directories and archives"
~~~

---

### Task 5: Pure Bash Static Collector

**Files:**
- Create: `tomcat_collect.sh`
- Create: `tests/integration/collect.sh`

**Interfaces:**
- Consumes: target options plus Linux `/proc`, `/sys`, Tomcat paths, and optional read-only tools.
- Produces: private `tomcat-facts-v1` directory or archive with static facts and sample `000000`.

- [ ] **Step 1: Write help, validation, and no-Python tests**

Create fake proc/sys/Tomcat roots, a fake catalina.jar, and a fake PATH whose `python3` writes a marker and exits 99. Assert help, sample/PID/output/URL validation, multiple-process rejection, non-Bootstrap rejection, paths with spaces, and absence of the Python marker.

~~~bash
PATH="$FAKE_BIN:/usr/bin:/bin" \
TOMCAT_COLLECT_TESTING=1 \
TOMCAT_COLLECT_PROC_ROOT="$proc_root" \
TOMCAT_COLLECT_SYS_ROOT="$sys_root" \
"$COLLECTOR" \
  --catalina-home "$tomcat_home" \
  --catalina-base "$tomcat_base" \
  --pid "$pid" \
  --output-dir "$facts"

[[ ! -e "$python_marker" ]] || fail "collector invoked Python"
[[ -f "$facts/manifest.tsv" ]] || fail "manifest is missing"
~~~

- [ ] **Step 2: Run and observe failure**

Run: `bash tests/integration/collect.sh static`

Expected: FAIL because `tomcat_collect.sh` is missing.

- [ ] **Step 3: Implement CLI, traps, test roots, and identity selection**

Use `set -uo pipefail`, `umask 077`, `LC_ALL=C`, a Bash 4 guard, and guarded cleanup. Implement exit `0` for a successful/optionally degraded package, `2` for validation or required collection/publication failure, `3` for a published incomplete dynamic package, and `130` for a signal before safe publication. Implement exact option validation, `--help`/`--version`, and testing-only root/tool overrides. If neither output option is supplied, select a timestamped archive in the current directory. Copy the proven Bootstrap and Catalina identity checks into the new file; do not source or edit the frozen script. Resolve paths physically and reject ambiguous targets before publication.

- [ ] **Step 4: Implement raw copy and bounded-command primitives**

Add `record_probe_status`, `record_capability`, `copy_fact`, `capture_command`, and `write_manifest_value`. Copy only readable regular files. Every attempted probe writes one stable name/status row to `probe-status.tsv`; failures also add one de-duplicated fixed message to `capabilities_missing.txt`. Run probes with timeout, a private temporary output, byte limits, and atomic in-tree rename. Fixed error text must not include raw source content.

- [ ] **Step 5: Implement static fact collection**

Write manifest schema/version/identity/sample/timestamp/incomplete fields. Copy `/etc/os-release`, uname/getconf outputs, host proc meminfo/stat, target cmdline/status/limits/cgroup/mountinfo, `server.xml`, `catalina.jar`, relevant proc-sys values, and bounded `jcmd VM.version`, `VM.flags`, `GC.heap_info`, and `VM.system_properties`.

Create sample `000000` with epoch, target status/stat/io, numeric FD names, host meminfo/stat/pressure, TCP tables, conntrack count, target-scoped ss output, and optional raw jstat/Manager outputs.

- [ ] **Step 6: Implement cgroup route discovery and raw hierarchy copy**

For v2, route from `0::` and walk leaf-to-root. For v1, map cpu/cpuacct, memory, pids, and blkio to mountinfo and common CentOS 7 controller paths. Store only controller, level, and bundle-relative path in `static/cgroup/layout.tsv`; copy allowlisted files without comparing values.

- [ ] **Step 7: Implement no-clobber publication**

Stage under the output parent. Archive mode contains exactly one `tomcat-facts-v1/` root, uses `tar -C staging-parent -czf`, and performs a same-filesystem hard-link publish. Directory mode publishes the fact root itself using a sibling staging directory plus GNU `mv -T -n` and verifies source removal. A losing race fails without altering the existing target. Apply `0600` to files/archive and `0700` to directories.

- [ ] **Step 8: Run static integration and ShellCheck**

Run:

~~~bash
bash -n tomcat_collect.sh tests/integration/collect.sh
shellcheck -S warning tomcat_collect.sh tests/integration/collect.sh
bash tests/integration/collect.sh static
~~~

Expected: PASS.

- [ ] **Step 9: Commit**

~~~bash
git add tomcat_collect.sh tests/integration/collect.sh
git commit -m "feat: collect private raw Tomcat facts"
~~~

---

### Task 6: Dynamic Sampling and Manager Fetch

**Files:**
- Modify: `tomcat_collect.sh`
- Modify: `tests/integration/collect.sh`

**Interfaces:**
- Consumes: `--sample 10..300` and optional Manager credentials.
- Produces: numbered raw samples, incomplete state, and exit 0/3.

- [ ] **Step 1: Write sample scheduling tests**

With `TOMCAT_COLLECT_SAMPLE_INTERVAL=0.01` and logical five-second increments, assert `--sample 10` creates samples `000000`, `000001`, and `000002`, each with epoch and unchanged raw counter files.

- [ ] **Step 2: Write PID exit/reuse tests**

After a first-sample marker, move the fake PID directory or change proc-stat starttime. Assert exit 3, a published bundle, `incomplete=1`, and no invalid-identity sample.

- [ ] **Step 3: Write optional probe tests**

Fake jstat with reordered columns and ss with target/non-target sockets. Assert raw headers/rows and only exact target PID lines are stored. Missing timeout/jcmd/jstat/ss records fixed capabilities but base collection exits 0.

- [ ] **Step 4: Write Manager credential tests**

Fake curl records argv, reads the private config, and emits XML. Assert no password in argv/stdout/stderr/manifest/archive, config mode 0600 and cleanup, 2 MiB response limit, URL/redirect/plain-HTTP restrictions, rejection of control characters or extra lines in username/password data, and graceful missing-curl behavior.

- [ ] **Step 5: Run and observe failure**

Run: `bash tests/integration/collect.sh dynamic`

Expected: FAIL until scheduling and raw fetch are implemented.

- [ ] **Step 6: Implement raw scheduling**

Capture target starttime before sample zero. Build every sample in a private temporary directory, verify PID/starttime before and after probes, then rename to a six-digit name. Sample zero runs immediately; dynamic windows include every five-second endpoint. PID exit/reuse publishes partial facts with `incomplete=1` and exits 3.

- [ ] **Step 7: Implement target-scoped raw probes**

Store full `jstat -gcutil` output. Store only `ss -Htanp` lines containing the exact target PID marker; this is data minimization, not metric calculation. Never count sockets in Bash.

- [ ] **Step 8: Implement Manager XML collection**

Enforce HTTP(S), no URL credentials/fragments, loopback-only HTTP, paired credentials, a private regular password file, and single-line credential values without control characters. Build a temporary 0600 curl config with backslash/quote escaping, use bounded connection/total time and maximum response plus a post-download byte check, refuse redirects, and save only raw XML. Never package authentication material.

- [ ] **Step 9: Run all collector tests**

Run:

~~~bash
bash -n tomcat_collect.sh tests/integration/collect.sh
shellcheck -S warning tomcat_collect.sh tests/integration/collect.sh
bash tests/integration/collect.sh
~~~

Expected: PASS.

- [ ] **Step 10: Commit**

~~~bash
git add tomcat_collect.sh tests/integration/collect.sh
git commit -m "feat: capture raw runtime samples"
~~~

---

### Task 7: End-to-End Equivalence and Security

**Files:**
- Create: `tests/integration/end_to_end.sh`
- Modify: `tests/test_bundle.py`
- Modify: `tests/test_raw_input.py`

**Interfaces:**
- Consumes: real collector output.
- Produces: deterministic, secret-safe, frozen-legacy evidence.

- [ ] **Step 1: Write directory/archive equivalence**

Collect immutable fake roots in both modes with a testing clock override; analyze text and JSON, then compare bytes.

~~~bash
"$PYTHON" "$REPO_ROOT/tomcat_analyze.py" \
  --input "$facts_dir" --format json --output "$dir_report"
"$PYTHON" "$REPO_ROOT/tomcat_analyze.py" \
  --input "$facts_archive" --format json --output "$archive_report"
cmp "$dir_report" "$archive_report" || fail "reports differ"
~~~

- [ ] **Step 2: Write read-only and secret assertions**

Hash fake Tomcat/proc/sys trees before and after. Place distinct secrets in XML comments, JVM cmdline, unrelated/invalid referenced properties, Manager credentials, and JDBC URLs. Assert source hashes remain and no secret appears in text/JSON reports or analyzer errors.

- [ ] **Step 3: Write permission, cleanup, and no-overwrite assertions**

Assert reports/archive/files are 0600, directories 0700, extraction temp cleanup on success/failure, existing outputs remain byte-identical, and incomplete input produces UNKNOWN rather than zero.

- [ ] **Step 4: Write frozen compatibility assertions**

Verify the fixed `tomcat_diagnose.sh` hash, run its existing integration suite, and exercise analyzer legacy input/property/status modes.

- [ ] **Step 5: Run and expose integration gaps**

Run:

~~~bash
bash tests/integration/end_to_end.sh
bash tests/integration/run.sh
python3 -m unittest discover -s tests -v
~~~

Expected: any unconnected raw field or leak fails explicitly.

- [ ] **Step 6: Fix demonstrated gaps with regressions**

For each failure, first add a focused Python/Shell regression, observe it fail, then make the smallest correction. Do not alter `rules.py` thresholds or `tomcat_diagnose.sh`.

- [ ] **Step 7: Re-run all three suites and hash**

Run:

~~~bash
bash tests/integration/end_to_end.sh
bash tests/integration/run.sh
python3 -m unittest discover -s tests -v
sha256sum tomcat_diagnose.sh
~~~

Expected: PASS and fixed hash.

- [ ] **Step 8: Commit**

~~~bash
git add tomcat_diag tests/test_bundle.py tests/test_raw_input.py tests/integration/end_to_end.sh
git commit -m "test: verify offline diagnostic round trip"
~~~

---

### Task 8: Remove Obsolete Entry Point and Document Usage

**Files:**
- Delete: `tomcat_optimize.sh`
- Modify: `README.md`
- Modify: `tomcat_optimize_report.html`
- Modify: `.github/workflows/test.yml`
- Modify: `tests/integration/end_to_end.sh`

**Interfaces:**
- Consumes: completed collector/analyzer commands.
- Produces: one recommended two-stage workflow and one clearly labeled frozen legacy path.

- [ ] **Step 1: Write failing documentation assertions**

Assert README names `tomcat_collect.sh`, demonstrates archive and directory modes, demonstrates `tomcat_analyze.py --input`, warns that bundles may contain secrets, labels `tomcat_diagnose.sh` legacy, contains no runnable `tomcat_optimize.sh` command, and the obsolete script is absent.

- [ ] **Step 2: Run and observe failure**

Run: `bash tests/integration/end_to_end.sh documentation`

Expected: FAIL while old instructions and script remain.

- [ ] **Step 3: Delete the obsolete script**

Remove `tomcat_optimize.sh` completely. Do not replace it with a forwarding stub.

- [ ] **Step 4: Rewrite README usage/security**

Lead with:

~~~bash
chmod +x tomcat_collect.sh
./tomcat_collect.sh \
  --catalina-home /opt/tomcat \
  --catalina-base /srv/tomcat/app1 \
  --pid 12345 \
  --sample 60 \
  --output ./tomcat-facts-app1.tar.gz

python3 tomcat_analyze.py \
  --input ./tomcat-facts-app1.tar.gz \
  --format text \
  --output ./tomcat-diagnosis-app1.txt
~~~

Document `--output-dir`, CentOS 7 collector dependencies, optional probes, Manager credentials, incomplete/UNKNOWN behavior, secure transfer/deletion, limits, exit codes, no-overwrite semantics, and the difference among collector, analyzer, and legacy diagnose script.

- [ ] **Step 5: Update the HTML guide**

Replace old one-step/optimize references with the same two-stage commands and sensitivity warning. Keep it static, with no remote assets or parameter-changing commands.

- [ ] **Step 6: Update CI**

Replace `tomcat_optimize.sh` with `tomcat_collect.sh` and the two new integration scripts in Bash/ShellCheck commands. Run collector, end-to-end, and legacy integration suites.

- [ ] **Step 7: Run docs and full tests**

Run:

~~~bash
bash tests/integration/end_to_end.sh documentation
bash -n tomcat_collect.sh tomcat_diagnose.sh tests/integration/*.sh
shellcheck -S warning tomcat_collect.sh tomcat_diagnose.sh tests/integration/*.sh
python3 -m unittest discover -s tests -v
bash tests/integration/collect.sh
bash tests/integration/end_to_end.sh
bash tests/integration/run.sh
~~~

Expected: PASS.

- [ ] **Step 8: Commit**

~~~bash
git add -A README.md tomcat_optimize_report.html tomcat_optimize.sh .github/workflows/test.yml tests/integration
git commit -m "docs: make offline collection the primary workflow"
~~~

---

### Task 9: Matrix Verification and Release Gate

**Files:**
- Modify only regression tests and implementation required by demonstrated failures.
- Do not modify `tomcat_diagnose.sh`.

**Interfaces:**
- Consumes: complete implementation.
- Produces: verification evidence ready for `main`.

- [ ] **Step 1: Run static validation**

~~~bash
git diff --check
python3 -m compileall -q tomcat_analyze.py tomcat_diag tests
bash -n tomcat_collect.sh tomcat_diagnose.sh tests/integration/*.sh
shellcheck -S warning tomcat_collect.sh tomcat_diagnose.sh tests/integration/*.sh
~~~

Expected: no errors or warnings.

- [ ] **Step 2: Run all automated suites**

~~~bash
python3 -m unittest discover -s tests -v
bash tests/integration/collect.sh
bash tests/integration/end_to_end.sh
bash tests/integration/run.sh
~~~

Expected: PASS.

- [ ] **Step 3: Run real Tomcat versions**

~~~bash
bash tests/integration/real_tomcat_matrix.sh "$JDK_HOME" "$TOMCAT_ARCHIVE_DIR"
~~~

Expected: supported combinations for Tomcat 8.0.53, 8.5.100, 9.0.120, 10.1.57, and 11.0.24 PASS.

- [ ] **Step 4: Run representative OS smoke tests**

Use one authorized host per available RHEL/Rocky family, not all 16. Run only the new collector against a test Tomcat, securely copy the package, analyze offline, and verify OS metadata, cgroup mode, Tomcat version, Connector/Executor values, and capability/incomplete status. Do not stop PostgreSQL/MySQL without observed resource pressure and separate authorization.

Use a CentOS 7 container/VM/host if available to verify Bash 4, cgroup v1, tar, and offline analysis. If unavailable, report fixture compatibility separately and do not claim real-host CentOS 7 verification.

- [ ] **Step 5: Verify immutable/removal contracts**

~~~bash
printf '%s  %s\n' \
  0e8a31f2369e5af5cb5bed120a4d440b7cbdbac86dfdcfbf32c70732590e4b03 \
  tomcat_diagnose.sh | sha256sum -c -
test ! -e tomcat_optimize.sh
git status --short
~~~

Expected: hash OK and obsolete script absent.

- [ ] **Step 6: Review the complete diff**

~~~bash
git diff origin/main...HEAD --stat
git diff origin/main...HEAD -- tomcat_diagnose.sh
git log --oneline --decorate origin/main..HEAD
~~~

Expected: no frozen-script diff and task-scoped commits.

- [ ] **Step 7: Fix only verified defects**

For each demonstrated issue, add a failing focused test, run it, apply the smallest fix, run focused/full suites, and commit:

~~~bash
git add <exact regression and implementation files>
git commit -m "fix: handle <demonstrated raw fact case>"
~~~

If clean, create no empty commit.

- [ ] **Step 8: Push main after the final gate**

Run: `git push origin main`

Expected: remote `main` advances and GitHub Actions passes.

---

## Plan Self-Review

- **Spec coverage:** schema/archive security, static/dynamic raw facts, cgroup v1/v2, Manager security, no-Python collection, old analyzer modes, frozen legacy shell, obsolete entry deletion, docs, CI, version matrix, and representative OS verification each map to a task.
- **Boundary coverage:** collector calculations are confined to control flow, identity, route discovery, byte limits, numbering, and packaging; diagnostic meaning belongs to `raw_input.py`.
- **Type consistency:** `open_bundle` yields `Path`, directory validation returns `Dict[str, str]`, raw loading returns `Snapshot`, and both report modes converge before `evaluate`/render.
- **Compatibility coverage:** direct jar detection is additive, old CLI/helper modes remain, and the shell hash is checked in integration and release gates.
- **Placeholder scan:** implementation steps name exact behavior, tests, commands, and expected results; no deferred design choice remains.
