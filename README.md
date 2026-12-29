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
- `--max-seconds N` sets a best-effort runtime bound at batch boundaries. It
  cannot interrupt a hung CUDA driver; impose a separate external budget and
  Pod shutdown deadline. No goal means indefinite search until signal.
- Exit 0 means the configured bound was reached successfully, not necessarily a
  hit if no result target was specified; exit 1 indicates execution/persistence/
  overflow failure; exit 2 invalid arguments; exit 3 result target unmet when
  time expires; exit 130 Ctrl+C/SIGTERM.

Use one process under tmux per Pod (each GPU has an independent worker).
Logs contain only progress and public counters, never a private key. Check
process health, heartbeats, actual per-GPU utilization and RunPod billing.
Independent Pod processes require independent result filenames; the GPU
compuation does not depend on an SSH connection after startup. Confirm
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

```sh
c++ -std=c++17 -O2 tests/host_test.cpp -o /tmp/vanity-host-test
/tmp/vanity-host-test
cd tools && npm ci --ignore-scripts && npm test
```

These host-only tests use fixed public cryptographic fixtures, not real
wallets. They cover CLI validation, point operations and independent viem
CREATE address reconstruction. CI also compiles the CUDA source; an actual
NVIDIA runtime test and measured speed are required before production
use or scaling to eight cards.

## License

See LICENSE.


### RTX 4090 performance validation

Use the same GPU, image, driver, power limit, mode and pattern for any before/after comparison; use only disposable, synthetic inputs. Warm up for 30 seconds; record three 60–120 second steady-state samples for each work scale (12, 14, 15, 16, 17), with a high-rarity pattern. Compare addresses tested per second, GPU utilization, power, temperature and clock; repeat for 1 and 4 GPUs. The new binary mask avoids per-candidate text formatting, and invariant CPU point work is moved outside the batch loop. Actual speedup is not yet measured. Inspect `nvcc -Xptxas=-v` resource reporting (notably the per-thread inversion arrays), then use profiling rather than changing elliptic-curve arithmetic speculatively. Do not compile the historical `temp.cu` experiment; it is not the maintained executable or CI target.
