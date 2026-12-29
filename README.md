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

### RTX 4090 performance validation

Use the same GPU, image, driver, power limit, mode and pattern for any before/after comparison; use only disposable, synthetic inputs. Warm up for 30 seconds; record three 60–120 second steady-state samples for each work scale (12, 14, 15, 16, 17), with a high-rarity pattern. Compare addresses tested per second, GPU utilization, power, temperature and clock; repeat for 1 and 4 GPUs. The new binary mask avoids per-candidate text formatting, and invariant CPU point work is moved outside the batch loop. Actual speedup is not yet measured. Inspect `nvcc -Xptxas=-v` resource reporting (notably the per-thread inversion arrays), then use profiling rather than changing elliptic-curve arithmetic speculatively. Do not compile the archived `archive/temp.cu.disabled` experiment; it is not the maintained executable or CI target.

## License

See LICENSE.
