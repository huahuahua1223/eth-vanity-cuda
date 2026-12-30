import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { chmodSync, mkdtempSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { promisify } from 'node:util';
import { admit, classify, fullTens, runCounts, RunError } from './runs.mjs';

// Synthetic identifiers and strings only. No wallet inputs or generated keys.
const id = n => n.toString(16).padStart(64, '0');
function entry(n, p='0', s='f', length=10) {
  const middle = n.toString(16).padStart(38 - length * 2, '0');
  return {baseId:id(n), candidateId:id(n + 100000),
          address:p.repeat(length) + '4' + middle + '4' + s.repeat(length)};
}
function directory(t) {
  const dir = mkdtempSync(join(tmpdir(), 'synthetic-runs-'));
  t.after(() => rmSync(dir, {recursive:true, force:true}));
  return dir;
}
const noop = () => {};
const add = (dir, value) => admit(dir, value, noop, noop);
const fails = (fn, code) => assert.throws(fn, error =>
  error instanceof RunError && error.code === code && !error.message.includes('sensitive'));

test('status counts distinct addresses, credited edges and reserved writes independently', t => {
  const dir=directory(t);
  fails(()=>runCounts(dir),'MISSING_LEDGER');
  add(dir,entry(1));
  fails(()=>admit(dir,entry(2,'a','0',15),noop,()=>false),'WRITE_FAILED');
  const summary=runCounts(dir);
  assert.equal(summary.reserved,2);
  assert.equal(summary.complete,1);
  assert.deepEqual(summary.categories.map(r=>[r.label,r.reserved,r.complete]),[
    ['P:A:15',1,0],['S:0:15',1,0],['P:0:10',1,1],['S:F:10',1,1]]);
  assert.ok(!JSON.stringify(summary).includes(entry(1).address));
});

async function contender(dir, value) {
  const src = `import {admit} from ${JSON.stringify(new URL('./runs.mjs', import.meta.url).href)};
    try {
      admit(process.argv[1], JSON.parse(process.argv[2]), () => {},
            () => { Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 25); });
      process.stdout.write('ok');
    } catch (error) {process.stdout.write(error.code);}`;
  const {stdout} = await promisify(execFile)(process.execPath,
    ['--input-type=module', '-e', src, dir, JSON.stringify(value)]);
  return stdout;
}

test('longest runs, both ends, normalized casing and exact alphabet', () => {
  assert.deepEqual(classify('0X'+'aA'.repeat(6)+'4'.repeat(18)+'0'.repeat(10)), ['P:A:12','S:0:10']);
  assert.deepEqual(classify('a'.repeat(9)+'8'.repeat(22)+'0'.repeat(9)), []);
  for (const c of '0123456789abcdef') {
    const upper = c.toUpperCase();
    assert.deepEqual(classify(c.repeat(40)),
      '012368ABCDEF'.includes(upper) ? [`P:${upper}:40`,`S:${upper}:40`] : []);
  }
  for (const bad of [null, 'f'.repeat(39), 'g'.repeat(40), 'f'.repeat(41)])
    fails(() => classify(bad), 'INVALID_INPUT');
});

test('deduplication and rejected inputs do not trigger callbacks', t => {
  const dir = directory(t), value = entry(1);
  const events = [];
  assert.deepEqual(admit(dir, value, () => events.push('claim'), tags => events.push(tags)),
                   ['P:0:10', 'S:F:10']);
  const check = (request, code) => fails(() => admit(dir, request,
      () => events.push('unexpected'), () => events.push('unexpected')), code);
  check(value, 'ALREADY_COMMITTED');
  check({...entry(2), baseId:value.baseId}, 'BASE_CONFLICT');
  check({...entry(2), address:'0x'+value.address.toUpperCase()}, 'DUPLICATE_ADDRESS');
  check({...entry(2), candidateId:'sensitive'}, 'INVALID_INPUT');
  check(entry(2,'4','9'), 'NO_MATCH');
  fails(() => admit(dir, entry(2), noop, async () => {}), 'INVALID_INPUT');
  fails(() => admit(dir, entry(2), () => false, noop), 'CLAIM_FAILED');
  assert.deepEqual(events, ['claim', ['P:0:10', 'S:F:10']]);
});

test('competing processes take only one final slot, partial credit survives restart', async t => {
  const dir = directory(t);
  for (let i=0; i<999; ++i) add(dir, entry(i));
  assert.equal(fullTens(dir), '000000');
  const results = await Promise.all([contender(dir, entry(999)), contender(dir, entry(1000))]);
  assert.deepEqual(results.sort(), ['QUOTA_FULL','ok']);
  assert.equal(fullTens(dir), '800001');
  fails(() => add(dir, entry(1001)), 'QUOTA_FULL');
  assert.deepEqual(add(dir, entry(1002, '0','a')), ['S:A:10']);
  assert.deepEqual(add(dir, entry(1003, 'b','f')), ['P:B:10']);
  assert.deepEqual(add(dir, entry(1004, '0','f',11)), ['P:0:11','S:F:11']);
  const mixed={...entry(1005),address:'0'.repeat(10)+'7'.repeat(18)+'f'.repeat(12)};
  assert.deepEqual(add(dir, mixed),['S:F:12']);
  assert.equal(runCounts(dir).categories.find(r=>r.label==='P:0:10').reserved,1000);
});

test('11 and longer are not capped or charged against tens', t => {
  const dir = directory(t);
  for (let i=0; i<=1000; ++i)
    assert.deepEqual(add(dir, entry(i, 'b','3',11)), ['P:B:11','S:3:11']);
  assert.equal(fullTens(dir), '000000');
});

test('concurrent initialization and retry cannot publish a completed entry twice', async t => {
  const dir = directory(t);
  const results = await Promise.all([contender(dir, entry(2)), contender(dir, entry(2))]);
  assert.deepEqual(results.sort(), ['ALREADY_COMMITTED','ok']);
});

test('claim failure rolls back, write failure reserves both final slots for the same retry', t => {
  const dir = directory(t), value = entry(999,'f','0');
  const fail = () => {throw Error('sensitive');};
  for (let i=0; i<999; ++i) add(dir, entry(i,'f','0'));
  fails(() => admit(dir, value, fail, noop), 'CLAIM_FAILED');
  assert.equal(fullTens(dir), '000000');
  fails(() => admit(dir, value, noop, fail), 'WRITE_FAILED');
  assert.equal(fullTens(dir), '001800');
  fails(() => add(dir, {...value, candidateId:id(9000)}), 'BASE_CONFLICT');
  fails(() => add(dir, entry(1000,'f','0')), 'QUOTA_FULL');
  assert.deepEqual(add(dir, value), ['P:F:10','S:0:10']);
  assert.equal(fullTens(dir), '001800');
  fails(() => add(dir, value), 'ALREADY_COMMITTED');
});

test('orphaned journals, empty or malformed ledgers fail closed', t => {
  const orphan = directory(t);
  writeFileSync(join(orphan,'.eth-vanity-runs.sqlite-journal'), 'partial', {mode:0o600});
  fails(() => fullTens(orphan), 'INVALID_LEDGER');
  for (const content of ['', 'sensitive']) {
    const dir = directory(t);
    writeFileSync(join(dir,'.eth-vanity-runs.sqlite'), content, {mode:0o600});
    assert.throws(() => fullTens(dir), err => err instanceof RunError && !err.message.includes('sensitive'));
    assert.throws(() => add(dir,entry(1)), RunError);
  }
});

test('reject loose file permissions and symlinks including journal sidecars',
     {skip:process.platform === 'win32'}, t => {
  const dir = directory(t), file = join(dir,'.eth-vanity-runs.sqlite');
  assert.equal(fullTens(dir), '000000');
  assert.equal(statSync(file).mode & 0o777, 0o600);
  chmodSync(file,0o644);
  fails(() => fullTens(dir), 'UNSAFE_LEDGER');
  chmodSync(file,0o600);
  symlinkSync(join(dir,'missing'),file+'-journal');
  fails(() => add(dir,entry(1)), 'UNSAFE_LEDGER');
  const other = directory(t);
  symlinkSync(file,join(other,'.eth-vanity-runs.sqlite'));
  fails(() => fullTens(other), 'UNSAFE_LEDGER');
  chmodSync(other,0o770);
  fails(() => fullTens(other), 'UNSAFE_DIRECTORY');
});
