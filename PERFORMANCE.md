# Experiment execution performance

Run from the checkout on a supported Linux host with the static toolchain used by
`tests/test_runtime.py`. Each sample creates a new temporary notebook and a
synthetic approval policy. No model provider or live notebook is needed.

```bash
uv sync --frozen --no-install-project
.venv/bin/python tests/benchmark_execution.py --cli --repeat 3
.venv/bin/python tests/benchmark_execution.py --case summary --repeat 7
```

The first command after setup measures separate CLI processes. It installs the
launchers in a temporary environment with a test account and warms the package
with one version query. The second runs commands in the same interpreter to
isolate application costs. Both execute real static binaries under the native
launcher. Use repeated `--case` flags to select workloads.

The timer starts after compilation, artifact registration, and freeze. Admission
includes the scope preview, synthetic policy writes, approval, and enqueue.
Campaign admission also includes planning and submission. Worker time includes
startup in CLI mode, dispatch, staging, native execution, validation, sealing,
and publication. The timer ends when `researchd --once` returns. The benchmark
then checks observations, large output bytes, or completed pairs. Each column
reports a separate median, so the two phase medians need not sum to the total.

| Case | Workload |
| --- | --- |
| summary | Three numeric rows and a small CSV product |
| large-input | 131,072 rows of 64 bytes each, plus a header |
| dense-input | 524,288 two-byte rows plus a header |
| quoted | 131,072 two-column records with embedded commas |
| large-output | 262,144 output rows and a header |
| history | Summary after 50 extra direction creations |
| paired | Two conditions for each of two units |
| paired-large | 32 sequential jobs, 16 pairs, each staging the dense input |

The native programs are deliberately short. A compute-heavy tool spends a
smaller fraction of its elapsed time in the harness. Filesystem latency, CPU
contention, and cold interpreter caches affect absolute timings. Compare the
same case on the same host, alternating revisions when the host is busy.

## Measured comparison

These are wall-clock seconds from three samples per case and revision on the
same shared Linux x86-64 host with CPython 3.14.4. The comparison used CLI
mode, alternating the order of the original and optimized checkout each round.
The baseline used commit `20658cc` with the benchmark script and sample-input
test helper copied in. Each sample used a fresh installation and one warmup
version query. Host contention varied considerably, especially for the long
campaign. Treat the percentages as local estimates.

| Case | Original median | Optimized median | Reduction | Optimized range |
| --- | ---: | ---: | ---: | ---: |
| summary | 2.513 | 1.385 | 44.9% | 1.321–1.433 |
| large-input | 2.859 | 1.711 | 40.2% | 1.390–1.799 |
| dense-input | 2.921 | 1.630 | 44.2% | 1.573–2.054 |
| large-output | 3.422 | 2.026 | 40.8% | 1.763–2.218 |
| history | 4.369 | 2.549 | 41.6% | 2.217–2.582 |
| paired | 7.173 | 3.062 | 57.3% | 2.877–3.733 |
| quoted | 2.717 | 1.575 | 42.0% | 1.461–1.629 |
| paired-large | 93.841 | 13.574 | 85.5% | 12.376–24.663 |

A separate compiled TOML reader trial reduced elapsed time by roughly 2–6%
in the summary, history, and campaign trials. The implementation keeps the
standard library reader. Remaining costs include fresh interpreter launches,
rereading and hashing pinned content, graph checks, and durable writes at job
phase boundaries. Results here assume the same command sequence, sequential
dispatch, and crash recovery guarantees.

## Compatibility and cache lifetime

- Each worker invocation reuses parsed TOML by exact document text. The worker
  rereads the files under the notebook lock and copies mutable tables and arrays.
  At most 1,024 documents up to 8 Ki characters and 32 larger documents up to
  128 Ki characters are cached. Very large histories can evict entries.
- Generated records use Tomli-W. Existing records are eligible for regeneration
  only when regenerating the previous version reproduces every byte. Otherwise
  TOML Kit edits the original document to retain comments and formatting.
  The adapter request keeps its original TOML Kit representation.
- The command specifications remain authoritative. A package-local JSON cache
  is accepted only if the digest of the source, a zero byte, and the cached
  bytes matches the corresponding pin in `notebook_cli/contract.py`. Missing,
  edited, and invalid caches fall back to parsing TOML. A read-only installation
  can always run without writing a cache.

After changing a specification, regenerate the optional performance pins with
the following command and review any changes alongside the source specification.

```bash
.venv/bin/python - <<'PY'
import hashlib, json, tomllib
from pathlib import Path

for name in ("CLI", "RESEARCH"):
    raw = Path(f"notebook_cli/{name}-SPEC.toml").read_bytes()
    data = json.dumps(tomllib.loads(raw.decode()), separators=(",", ":")).encode()
    print(name, hashlib.sha256(raw + b"\0" + data).hexdigest())
PY
```
