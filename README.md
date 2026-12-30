# ETH Vanity Address (CUDA)

Search Ethereum-compatible wallet addresses (EOA) and ordinary first-deployment
contract addresses (`CREATE`, nonce=0), or CREATE2/CREATE3 salt candidates,
on NVIDIA GPUs.

## Linux / RunPod build

Use an NVIDIA CUDA **devel** image (not runtime-only), e.g. CUDA 12.8.1,
with a compatible driver, a C++17 host compiler and git. For RTX 4090:

```sh
nvidia-smi
nvcc --version
nvcc -std=c++17 -O3 -arch=sm_89 -Xcompiler=-pthread src/main.cu -o eth-vanity-address
```

RTX 5090 needs a recent CUDA toolkit with `sm_120` support; use that architecture
instead. Do not infer CUDA throughput from unrelated AI benchmarks. See
[original benchmark](https://github.com/manuelinfosec/eth-vanity-cuda#benchmarks)
for context, not a guarantee of speed.

## Recommended for a rented GPU: split-key

**The GPU host must never receive your base private key.** A rented machine
can inspect memory, disk and logs. Encrypting a key after generation on that
host does not prevent a compromised host from seeing the unencrypted key.

On a trusted local machine, inside `tools`, install the locked verifier
dependencies (Node 22), then generate a fresh base key, outside the repository:

```sh
cd tools
npm ci --ignore-scripts
umask 077
node offline.mjs new /secure/local/new-target.key
```

The command writes an owner-only plaintext base key to the selected local
file and prints **only the uncompressed public key**. Back up the base key
privately, preferably encrypted/offline; never upload it to the GPU machine,
chat, Git, logs, or cloud drives.

On the rented GPU, supply only the uncompressed public key. For example:
```sh
./eth-vanity-address --contract --device 0 --device 1 \
  --prefix 999999 --suffix 999 \
  --public-key <130-hex-character-public-key-starting-04> \
  --output /workspace/target-01.result --max-seconds 3600
```

The GPU searches public points offset from the base point, including their
negations, and stores a public tweak scalar and a negation flag, plus the
derived address. It cannot compute the final private key without the base
secret. Search ends after one verified candidate (per process). Multiple
GPU devices are supported by repeated `--device` options.

Copy the result file to the trusted local machine; then independently
reconstruct the candidate and check its address and the requested original
pattern using viem:

```sh
cd tools
node offline.mjs reconstruct /secure/local/new-target.key /secure/local/target-01.result \
  /secure/local/final-target-01.key contract 999999 999
```

The last two arguments are prefix and suffix respectively (`-` if absent).
Use `eoa` instead of `contract` for an EOA target. This writes a **plaintext**
final key and address/deployer information to a fresh owner-only file. It does
not encrypt it, connect to any chain or broadcast a transaction. Prefer
encrypted offline storage after use. Confirm the complete address in your
own wallet or deployment workflow before using it. Ordinary CREATE requires
the deployer's nonce to remain 0 until the creation transaction.

**Use a different base key for every final key.** Although related candidates
can be generated from one base, disclosure of a reconstructed key together
with its public offset reveals the base and jeopardizes all other results
from that base. On multiple Pods racing one target, choose only one winner,
stop the others, and reconstruct only that winner. Never reuse the base
key directly as a wallet or reveal a base secret to any remote operator.

### Local selection and recovery

Process every Pod result for a given base on one trusted computer using the
**same base-file directory**. The offline CLI validates a complete two-line
result (including its final newline), then atomically registers the first
valid candidate before writing the final file. Keep the hidden
`.eth-vanity-<public-key-fingerprint>.winner` file with the base and back
them up together. It holds a public candidate digest. Other candidates for
that base are refused, even if the output filename differs. If writing fails
after selection, retain the record and retry the same candidate with a fresh
output path. Never delete the record to select a different candidate.

This guard applies to the CLI in one directory. Independent copies in other
directories or on other machines have independent records. It cannot detect
prior use before the guard was installed. Use a fresh base for a new task.
The base directory must support hard links. On POSIX use owner-controlled
directories without group/other write access and an owner-only base file.
Avoid symlinks. On Windows check the private directory ACL yourself. The
Node tool cannot enforce POSIX permissions or sync directory entries there.

### Repeated edge digits (optional, split-key only)

`--runs` accepts EOA or ordinary CREATE (`--contract`) with a fresh
`--public-key`. It excludes plaintext output, CREATE2/3, zero scoring and
`--prefix` / `--suffix`. Existing invocations keep their original behavior.

The matcher checks the two ends of the same computed address. Each end
independently accepts 10 or more copies of one digit from
`0 1 2 3 6 8 A B C D E F`, ignoring case. It records only the longest run
at that end. For example, a prefix of 12 A's and a suffix of ten zeros
produce one record with `RunsV1=P:A:12,S:0:10`. Interior runs do not count.
A qualifying edge is sufficient. The CPU recomputes the address and verifies
the device's labels before recording the result.

**One base per round, one final candidate per base.** Use Node.js 22.13+
with built-in SQLite on a trusted machine. Keep one private directory for
the entire campaign. Run the offline commands below from `tools/`.

1. `node offline.mjs new-runs /secure/local/round-001.key` creates a fresh
   base exclusively and prints only public CLI arguments, including
   `--runs`, `--public-key` and a snapshot of `--full-tens`.
2. Use that public argument set in place of the pattern and public key in
   the split-key example. Specify the requested mode, device(s), a fresh
   output file and a time limit. Do not upload the base file or ledger.
   The first eligible batch stops new work. The process considers all
   verified records already in flight, preferring the longest eligible
   edge, then the other edge, then the lower address. It emits at most
   one result. After a deadline or interrupt the process keeps its current
   winner or verifies at most one in-flight record if it has none. Check
   `skipped` and `overflow` for omissions.
3. Bring the complete result back to the trusted machine. Use
   `node offline.mjs reconstruct-runs /secure/local/round-001.key /secure/local/round-001.result /secure/local/final-001.key contract`
   (or `eoa`). The verifier checks the mode, full address and canonical
   labels. Use a new base and fresh paths for every subsequent round.
4. `node offline.mjs runs-status /secure/local` shows aggregate counts.
   `reserved` includes completed entries and pending writes. `complete`
   counts completed entries. Category totals can exceed the number of
   addresses because one address can credit both ends.

The trusted local ledger `.eth-vanity-runs.sqlite` limits **exactly ten**
to 1,000 per side and digit across all rounds in that directory. Longer
runs remain eligible without a count limit. The six-digit hexadecimal
`--full-tens` mask defaults to `000000`. Bits 0–11 are prefixes and
12–23 are suffixes in the digit order above. Even `ffffff` permits 11+.
The ledger rechecks quota under a write lock and deduplicates the complete
address. The final file distinguishes all observed `classes` from the
subset `credited`. A full side cannot suppress another eligible edge.
A stale mask can yield `QUOTA_FULL` at import. Start a fresh round in that
case. Do not use individual directories for different devices.

Keep the ledger, base files and hidden winner records together. Back up
the directory offline with writers stopped. If a write fails after
reservation, inspect the original output before retrying the same candidate
to a new path. Successful duplicate imports are refused. A database commit
and a file write cannot be atomic together. Report conflicts or an unreadable
ledger for local review. Never reset the ledger or reuse bases to bypass a
conflict. Quotas apply to accepted run-mode candidates in this local ledger.
Independent directory copies and remote output share no such guarantee.

## Explicit local-only plaintext mode

Only for trusted local equipment and nonshared secrets:

```sh
./eth-vanity-address --contract --device 0 --prefix 999999 --suffix 999 \
  --allow-plaintext-private-key --output /secure/local/new-target.result \
  --max-results 10 --max-seconds 3600
```

A plaintext result is convenient, but the same batch explores nearby scalars,
so disclosure of one private key could endanger other keys from that run.
Do not distribute related plaintext keys to third parties or use this option
on a rented GPU. No secrets are emitted in stdout; the result file is created
exclusively (0600 on Linux) and each record is flushed and synced. Protect
the output directory; owner-only permissions are not protection against a
compromised host. Results are never appended to existing files.

CREATE2/CREATE3 output contains a salt rather than a private key;
use `--contract2` or `--contract3` with the required parameters.

## Arguments and running safely

- `--device <id>` repeated once for every distinct GPU; check `nvidia-smi`.
- `--contract` first CREATE from a fresh EOA (nonce=0). Default is EOA.
- `--contract2 --address <origin> --bytecode <file>`, or `--contract3`
  with `--deployer-address <deployer>` too. Bytecode is raw hex.
- `--prefix` / `--suffix` accept hex (optional `0x`), combined length 1–40.
- `--zeros` / `--leading-zeros` are alternative scoring modes, not combined with patterns.
- `--work-scale` accepts integers 8–17, default 15. Smaller batches shorten
  shutdown latency and decrease output-buffer overflow risk.
- `--output <new-path>` is mandatory for every run.
- `--max-results N` limits records; split-key mode always limits to one.
- Specify single-value arguments once, including their short aliases.
- `--max-seconds N` is checked before launches and between output records.
  A single in-flight result may finish on shutdown when the target is one.
  Other unfinished records are counted in `skipped`. The program cannot
  interrupt a blocked driver or disk operation. Set a separate budget and
  shutdown deadline outside the process.

### Exit and recovery

The last JSON log line after worker shutdown reports `verified` (records
successfully flushed and synced), `skipped`, `device_errors`, `startup_failed`,
`overflow`, `interrupted`, `timed_out`, `invalid`, `output_error` and `reason`.
Check these separately. Output or verification failures always take priority.
For a finite goal, reaching it takes priority over a device failure, overflow
or signal. The flags remain visible. The remaining cases are listed below.

| Exit | Meaning |
| --- | --- |
| 0 | Goal reached, or a clean timed run without a count goal. Check `verified` for hits. |
| 1 | Output, verification or execution failure, including an unfulfilled run with failed devices or overflow. |
| 2 | Invalid configuration. |
| 3 | Deadline with an unmet goal or an unprocessed result tail. |
| 130 | Interrupted without a completed goal or a higher-priority error. |

Every ten seconds and at shutdown, per-device and total rates use the same
wall-time window. `completion_age_ms` tracks the worker's last completed batch
(or time since start), while `last_queue_ms` measures message delay. A stale
worker may have a long batch. Inspect its actual device status. Logs are
best effort and a congested POSIX pipe may miss lines. After a disconnect
inspect each original result before retrying. A header alone is not a hit.

Use one process under tmux per Pod (each GPU has an independent worker).
Logs contain only progress and public counters, never a private key. Check
process health, heartbeats, actual per-GPU utilization and RunPod billing.
Independent Pod processes require independent result filenames; the GPU
computation does not depend on an SSH connection after startup. Confirm
result transfer and a private backup before stopping the Pod. External disk
persistence and cloud shutdown are not implemented by this program itself.

The GPU's fixed output buffer has 10,000 slots. If a batch exceeds this bound,
the worker preserves only bounded records, reports overflow explicitly and
the run fails unless its requested result target was actually satisfied.
It does not claim a complete list for an overflowing batch. Lower the work
scale, narrow the pattern, or use a finite result target to avoid overflow.
There is intentionally no secret state checkpoint or resume from an old
private-key interval.

## Tests

The [single-GPU acceptance kit](tests/phase2/README.md) has separate local
and hardware stages. Local preparation runs offline with cached dependencies
and packages a pinned source snapshot with fixed public test vectors.

```sh
bash tests/run-host.sh
SANITIZE=1 bash tests/run-host.sh
```

The script uses a temporary workspace, C++17 and Node 22. It runs host tests,
failure simulations, concurrent winner selection and a C++ writer to Node
verifier round trip with public fixtures. The optional sanitizer run enables
ASan and UBSan. CI runs the phase 2 public vectors on the CPU, compiles both
`src/main.cu` and `tests/phase2/device_check.cu` for `sm_89`, and checks the
production binary's `--help`. GPU execution requires separate hardware.
The worker now completes host handoff before preparing
the next batch. Validate runtime, score consistency and performance on actual
hardware before using multiple devices.

### Phase 2 single-GPU results

On 2026-12-29, **all six automated checks passed** on one RTX 4090 with
CUDA 12.8 (`sm_89`). The [acceptance kit](tests/phase2/README.md) at
`8087a3e` verified the production source against baseline `58444b0`.
Both binaries compiled. The production CLI initialized the GPU and refused
to overwrite an existing file.

The [device test](tests/phase2/device_check.cu) checked fixed public vectors
for EOA, CREATE, CREATE2, this project's CREATE3 convention, point negation,
and both positive and negative pattern matches. A separate SIGTERM test
returned exit code `130`.

The **15-minute** run recorded **90 heartbeats** and **451 telemetry samples**
with **zero monitoring errors**. The longest sampling gap was 2.043 seconds.

| Fixed-vector workload | Mean | Peak |
| --- | ---: | ---: |
| GPU utilization | 47.3% | 55% |
| GPU memory used | 399.1 MiB | 400 MiB |
| GPU temperature | 61.8 °C | 64 °C |
| GPU power | 165.6 W | 175.3 W |

The same process continued across a web terminal disconnect and reconnect.
SSH recovery, production search throughput, and multi-GPU scaling remain
unverified.

### Single-GPU results for 24 run categories

On 2026-12-30, **all 24 categories matched the expected results** on one
RTX 4090 with CUDA 12.8 (`sm_89`). The [acceptance kit](tests/phase2/README.md)
at `d1a47f1` passed all six automated checks against production source
`8728b4e`. The CLI refused to overwrite an existing file in both the
`--contract2` and `--runs` checks. The SIGTERM check returned `130`.

A separate replay sent **4,532 fixed public inputs** through the production
GPU result handler and readback path using 50 quota masks. The GPU retained
3,720 inputs and filtered out 812. Every decision and returned label agreed
with the CPU implementation and an independent string-based check.

| Case | Verified behavior |
| --- | --- |
| 12 prefix and 12 suffix categories | Each category was checked at lengths 1–39, including the 9/10/11 boundary. Separate cases covered 40 identical digits. |
| Both ends match | All 720 unmasked cases returned one record each with both longest-run labels. |
| All exact-ten quotas full | Of 720 two-ended cases, 144 with exactly ten on both ends were filtered out. All 576 with a longer edge were retained. |

The 15-minute fixed-vector run recorded 90 heartbeats and 451 samples with
zero monitoring errors. GPU utilization averaged 53.86%. Peak memory use
was 400 MiB, peak temperature was 58 °C and peak power was 206.95 W.

All nine [local ledger tests](tools/runs.test.mjs) passed separately,
including concurrent claims for the last slot, deduplication and retry
after a failed write. No live address search ran. The fixture counts
cannot establish a real-world hit rate or a throughput improvement.

### RTX 4090 performance validation

Use the same RTX 4090 (`sm_89`), build, driver, power limit and address
mode for each comparison. Use only disposable test inputs. Alternate the
original single-edge matcher and the 24-category matcher in matched time
windows. Keep the work scale and GPU count fixed. For each variant exclude
a 30-second warm-up, record three steady 60–120 second samples and report
the median and range. Use per-device changes in `checked` divided by the
same elapsed wall time. Also record power, temperature, GPU utilization,
errors, skipped records and overflow. Disclose early stops and exclude
truncated windows. Use fixed public fixtures to test classification separately.

**Coverage and throughput are separate measurements.** For uniformly
distributed hexadecimal digits with no quotas filled, a single specified
ten-digit edge matches with probability `1 / 16^10`. Either of the 12
allowed digits on either edge matches with probability
`1 - (1 - 12 / 16^10)^2`, including longer runs and counting a double
hit once. This describes the expected fraction of matching addresses.
It gives no measured speedup. Report verified unique admissions separately
from candidate throughput. Both single-GPU runs used fixed inputs.
Production throughput and multi-GPU scaling remain unmeasured.

## License

See LICENSE.
