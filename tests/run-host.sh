#!/usr/bin/env bash
# No GPU or wallet input. Dependencies and all fixtures stay in an isolated directory.
set -euo pipefail
cd "$(dirname "$0")/.."
umask 077
tmp="$(mktemp -d)"
trap 'rm -rf -- "$tmp"' EXIT
flags=(-std=c++17 -pthread -Wall -Wextra -Werror -O2)
if [[ "${SANITIZE:-0}" == 1 ]]; then
    flags+=(-O1 -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer)
fi
for name in host_test result_file_test run_state_test runs_test; do
    "${CXX:-c++}" "${flags[@]}" "tests/$name.cpp" -o "$tmp/$name"
    "$tmp/$name"
done
"$tmp/result_file_test" --fixture "$tmp/from-cpp.result"
"$tmp/runs_test" --fixture "$tmp/from-cpp-runs.result"
cp tools/package.json tools/package-lock.json tools/offline.mjs tools/offline.test.mjs \
   tools/runs.mjs tools/runs.test.mjs "$tmp/"
(
    cd "$tmp"
    npm ci --ignore-scripts --no-audit --no-fund
    npm test
    node --input-type=module <<'NODE'
import { writeFileSync, existsSync, readFileSync } from 'node:fs';
import { parseResult } from './offline.mjs';
import { classify } from './runs.mjs';
import { spawnSync } from 'node:child_process';
import assert from 'node:assert/strict';
// Same public fixture as offline.test.mjs. No user wallet files are used.
writeFileSync('fixture.key', '1'.padStart(64,'0')+'\n', {mode:0o600,flag:'wx'});
const result=spawnSync(process.execPath,['offline.mjs','reconstruct','fixture.key',
    'from-cpp.result','verified.key','contract','82','0f'],{encoding:'utf8'});
assert.equal(result.status,0);
assert.ok(existsSync('verified.key'));
assert.match(result.stdout,/^Verified address: 0x82c839fa4a41e158f613ec8a1a84be3c816d370f\s*$/i);
console.log('C++ writer to Node verifier passed');
const line=readFileSync('from-cpp-runs.result','utf8').split('\n')[1];
assert.deepEqual(parseResult(line,true,classify).classes,['P:A:12','S:0:10']);
const mismatched=spawnSync(process.execPath,['offline.mjs','reconstruct-runs','fixture.key',
    'from-cpp-runs.result','must-not-exist.key','contract'],{encoding:'utf8'});
assert.equal(mismatched.status,1);
assert.ok(!existsSync('must-not-exist.key'));
console.log('Run labels and independent mismatch rejection passed');
NODE
)
