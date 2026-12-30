import { test } from 'node:test';
import assert from 'node:assert/strict';
import { publicKey, reconstruct } from './offline.mjs';
const scalar = n => n.toString(16).padStart(64,'0');
const p1=scalar(1n), p2=scalar(2n);
// Public fixed test vectors only; never use these keys for funds.
test('known generator public point',()=>assert.equal(publicKey(p1),'0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8'));
test('positive tweak equals host CPU CREATE result',()=>{
  const r=reconstruct(p1,p2,false,1,'0x82c839fa4a41e158f613ec8a1a84be3c816d370f');
  assert.equal(r.privateKey,'0x'+scalar(3n));
});
test('negative tweak equals host CPU CREATE result',()=>assert.equal(reconstruct(p1,p2,true,1,'0x25361fd363c8625f24dbb3b0e31fa77834d2fc2e').address.toLowerCase(),'0x25361fd363c8625f24dbb3b0e31fa77834d2fc2e'));
test('reconstruction fails closed on mismatched target',()=>assert.throws(()=>reconstruct(p1,p2,false,1,'0x'+'0'.repeat(40))));
test('zero key rejected',()=>assert.throws(()=>publicKey(scalar(0n))));
import {
  chmodSync, existsSync, mkdtempSync, readFileSync, readdirSync, rmSync,
  statSync, symlinkSync, writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { execFile } from 'node:child_process';

const cli = fileURLToPath(new URL('./offline.mjs', import.meta.url));
const windows = process.platform === 'win32';
const contract = '0x82c839fa4a41e158f613ec8a1a84be3c816d370f';
const other = '0x25361fd363c8625f24dbb3b0e31fa77834d2fc2e';
const eoa = '0x6813eb9362372eef6200f3b1dbc3f819671cba69';
const record = (target = contract) =>
  `public_key=${publicKey(p1)}\nmode=${target===eoa?0:1} score=1 device=0 Tweak=0x${p2} negated=${target===other?1:0} Address=${target}\n`;

function fixture(t) {
  const dir = mkdtempSync(join(tmpdir(), 'vanity-fixture-'));
  t.after(() => rmSync(dir, {recursive:true, force:true}));
  const seed = join(dir, 'base.key'), result = join(dir, 'test.result'), out = join(dir, 'out.key');
  writeFileSync(seed, p1+'\n', {mode:0o600});
  writeFileSync(result, record());
  const winners = () => readdirSync(dir).filter(f => f.endsWith('.winner')).map(f => join(dir,f));
  const run = ({base=seed, input=result, output=out, mode='contract', prefix='82', suffix='0f', flags=[]}={}) =>
    new Promise(resolve => {
      execFile(process.execPath, [...flags,cli,'reconstruct',base,input,output,mode,prefix,suffix],
        (err,stdout,stderr) => resolve({status:err ? err.code : 0,stdout,stderr}));
    });
  return {dir,seed,result,out,winners,run};
}

test('CLI rejects wrong mode/pattern before claiming and never overwrites an existing key', async t => {
  const {run,winners,out} = fixture(t);
  assert.match((await run({mode:'eoa'})).stderr,/mode does not match/);
  assert.match((await run({prefix:'00'})).stderr,/independently supplied pattern/);
  assert.deepEqual(winners(), []);
  const good = await run();
  assert.equal(good.status,0);
  for (const value of [p1,p2,scalar(3n)]) assert.ok(!(good.stdout+good.stderr).includes(value));
  if (!windows) assert.equal(statSync(out).mode&0o077,0);
  assert.equal(JSON.parse(readFileSync(out,'utf8')).privateKey,'0x'+scalar(3n));
  assert.match((await run()).stderr,/fresh output/);
});

test('EOA reconstruction accepts CRLF and can retry the same winner to a fresh path', async t => {
  const {run,result,out,winners} = fixture(t);
  const opts = {mode:'eoa',prefix:'-',suffix:'ba69'};
  writeFileSync(result,record(eoa).replaceAll('\n','\r\n'));
  assert.equal((await run(opts)).status,0);
  assert.equal(JSON.parse(readFileSync(out,'utf8')).address.toLowerCase(),eoa);
  // Simulate interruption after the durable claim but before a complete output.
  writeFileSync(out,'incomplete');
  writeFileSync(result,record(eoa).replace('device=0','device=3'));
  assert.equal((await run(opts)).status,1);
  assert.equal((await run({...opts, output:out+'.retry'})).status,0);
  assert.equal(readFileSync(out,'utf8'),'incomplete');
  assert.equal(winners().length,1);
});

test('two Pods and differently named copies of one base select only one result', async t => {
  const {run,seed,result,out,winners} = fixture(t);
  writeFileSync(seed+'.copy',p1+'\n',{mode:0o600});
  writeFileSync(result+'.other',record(other));
  const second = {base:seed+'.copy', input:result+'.other', output:out+'.other', prefix:'25',suffix:'2e'};
  const attempts = await Promise.all([run(),run(second)]);
  assert.deepEqual(attempts.map(a=>a.status).sort(),[0,1]);
  assert.match(attempts.find(a=>a.status===1).stderr,/Another result/);
  assert.equal([out,out+'.other'].filter(existsSync).length,1);
  assert.equal(winners().length,1);
  const digest = readFileSync(winners()[0],'utf8');
  assert.match(digest,/^[a-f0-9]{64}\n$/);
  assert.ok(![p1,p2,scalar(3n)].includes(digest.trim()));
});

test('reject truncated, oversized, malformed, multiple and mismatched records before claiming', async t => {
  const {run,winners,result,out} = fixture(t);
  const valid = record();
  const bad = [valid.split('\n')[0]+'\n', valid.slice(0,-1), valid.slice(0,-20), valid+valid,
    'x'.repeat(513), valid.replace('score=1','score=0'), valid.replace(publicKey(p1),publicKey(p2)),
    valid.replace(contract,other), valid.replace('device=0','device=1024')];
  await Promise.all(bad.map(async (data,i) => {
    const input = result+i;
    writeFileSync(input,data);
    assert.equal((await run({input})).status,1);
  }));
  assert.deepEqual(winners(),[]);
  assert.equal(existsSync(out),false);
});

test('file errors do not echo sensitive paths, and damaged winner records fail closed', async t => {
  const {run,winners,out} = fixture(t);
  const missing = await run({input:out+'.sensitive-path'});
  assert.equal(missing.status,1);
  assert.doesNotMatch(missing.stdout+missing.stderr,/sensitive-path/);
  assert.equal((await run()).status,0);
  writeFileSync(winners()[0],'damaged');
  const output = out+'.other';
  assert.equal((await run({output})).status,1);
  assert.equal(existsSync(output),false);
});

test('unsupported hard links fail closed before final output', async t => {
  const {run,winners,out} = fixture(t);
  // Simulate a local filesystem without hard links in this subprocess only.
  const setup = `import fs from 'node:fs'; import { syncBuiltinESMExports } from 'node:module';
    fs.linkSync = () => { throw Object.assign(new Error(), {code:'ENOTSUP'}); };
    syncBuiltinESMExports();`;
  const attempt = await run({flags:['--import','data:text/javascript,'+encodeURIComponent(setup)]});
  assert.equal(attempt.status,1);
  assert.match(attempt.stderr,/hard-link support/);
  assert.deepEqual(winners(),[]);
  assert.equal(existsSync(out),false);
});

test('reject unsafe permissions, symlinks and non-regular inputs', {skip:windows}, async t => {
  const {run,dir,seed,result,winners} = fixture(t);
  chmodSync(seed,0o644);
  assert.match((await run()).stderr,/owner-only/);
  chmodSync(seed,0o600);
  symlinkSync(seed, seed+'.link');
  symlinkSync(result, result+'.link');
  assert.equal((await run({base:seed+'.link'})).status,1);
  assert.equal((await run({input:result+'.link'})).status,1);
  assert.equal((await run({input:dir})).status,1);
  chmodSync(dir,0o770);
  assert.match((await run()).stderr,/private local directory/);
  assert.deepEqual(winners(),[]);
});

test('write failure after the winner is registered keeps selection and permits a safe retry', async t => {
  const {run,winners,result,out} = fixture(t);
  const setup = `import fs from 'node:fs'; import { syncBuiltinESMExports } from 'node:module';
    const orig = fs.writeFileSync;
    fs.writeFileSync = (path,...args) => {
      if (typeof path === 'string' && path.endsWith('out.key')) {
        orig(path,'partial',{flag:'wx',mode:0o600});
        throw new Error('simulated write failure');
      }
      return orig(path,...args);
    };
    syncBuiltinESMExports();`;
  assert.equal((await run({flags:['--import','data:text/javascript,'+encodeURIComponent(setup)]})).status,1);
  assert.equal(winners().length,1);
  writeFileSync(result+'.other',record(other));
  const conflict = await run({input:result+'.other',output:out+'.other',prefix:'25',suffix:'2e'});
  assert.match(conflict.stderr,/Another result/);
  assert.equal(existsSync(out+'.other'),false);
  assert.equal((await run({output:out+'.retry'})).status,0);
  assert.equal(readFileSync(out,'utf8'),'partial');
});

test('a failed claim flush cleans up temporary records without creating a winner', async t => {
  const {run,dir,out} = fixture(t);
  const setup = `import fs from 'node:fs'; import { syncBuiltinESMExports } from 'node:module';
    fs.fsyncSync = () => { throw new Error('simulated sync failure'); };
    syncBuiltinESMExports();`;
  const failure=await run({flags:['--import','data:text/javascript,'+encodeURIComponent(setup)]});
  assert.equal(failure.status,1);
  assert.equal(existsSync(out),false);
  assert.deepEqual(readdirSync(dir).filter(name=>name.startsWith('.eth-vanity-')),[]);
});

test('reject file arguments ending with a directory separator', async t => {
  const {run,seed,out,winners} = fixture(t);
  assert.match((await run({base:seed+'/'})).stderr,/trailing separator/);
  assert.match((await run({output:out+'/'})).stderr,/trailing separator/);
  assert.equal(existsSync(out),false);
  assert.deepEqual(winners(),[]);
});

test('results and outputs in different directories still use the base directory winner', async t => {
  const a = fixture(t), b = fixture(t);
  writeFileSync(b.result,record(other));
  assert.equal((await a.run({output:b.out})).status,0);
  const conflict = await a.run({input:b.result,output:a.out,prefix:'25',suffix:'2e'});
  assert.match(conflict.stderr,/Another result/);
  assert.equal(a.winners().length,1);
  assert.deepEqual(b.winners(),[]);
});

test('run mode binds canonical labels to one address and preserves legacy winner identity', async () => {
  const {classify}=await import('./runs.mjs');
  const {parseResult}=await import('./offline.mjs');
  const target='0x'+'Aa'.repeat(6)+'7'.repeat(18)+'0'.repeat(10);
  const body=record(target).split('\n')[1];
  const valid=body+' RunsV1=P:A:12,S:0:10';
  const item=parseResult(valid,true,classify);
  assert.deepEqual(item.classes,['P:A:12','S:0:10']);
  assert.ok(item.identity===parseResult(record(target.toLowerCase()).split('\n')[1],false).identity);
  for (const line of [body,valid+' RunsV1=P:A:12',valid.replace(':12',':10'),
      valid.replace(',S:0:10',''),valid.replace('score=1','score=2'),valid.replace('P:A','P:B'),
      valid.replace('S:0:10','P:A:12'),valid.replace('S:0:10','S:0:9')]) {
    assert.throws(()=>parseResult(line,true,classify));
  }
  assert.throws(()=>parseResult(valid,false));
});

test('new-runs exposes only public arguments, exclusive base and mask (fixed test fixture)', async t => {
  const {dir,winners}=fixture(t);
  const base=join(dir,'round.key');
  const setup=`import crypto from 'node:crypto'; import { syncBuiltinESMExports } from 'node:module';
    const original=crypto.createECDH;
    crypto.createECDH=(...args)=>{const e=original(...args);
      e.generateKeys=()=>e.setPrivateKey(Buffer.from([1]));return e;};
    syncBuiltinESMExports();`;
  const start=()=>new Promise(resolve=>execFile(process.execPath,
    ['--import','data:text/javascript,'+encodeURIComponent(setup),cli,'new-runs',base],
    (err,stdout,stderr)=>resolve({status:err ? err.code:0,stdout,stderr})));
  const result=await start();
  assert.equal(result.status,0);
  assert.ok(result.stdout.trim()==='--runs --public-key '+publicKey(p1)+' --full-tens 000000');
  assert.ok(!(result.stdout+result.stderr).includes(p1));
  const counts = await new Promise((resolve,reject)=>execFile(process.execPath,[cli,'runs-status',dir],
    (error,stdout)=>error?reject(error):resolve(JSON.parse(stdout))));
  assert.deepEqual(counts,{reserved:0,complete:0,fullTens:'000000',categories:[]});
  if (!windows) assert.equal(statSync(base).mode&0o077,0);
  assert.equal((await start()).status,1);
  assert.deepEqual(winners(),[]);
});

test('reconstruct-runs rejects missing or altered labels and a fabricated address without writing', async t => {
  const {seed,result,out,winners}=fixture(t);
  const fake='0x'+'a'.repeat(15)+'4'.repeat(25);
  const valid=record(fake).trimEnd()+' RunsV1=P:A:15\n';
  for (const line of [record(),valid.replace(':15',':10'),valid.slice(0,-1),valid]) {
    writeFileSync(result,line);
    const resultCode=await new Promise(resolve=>execFile(process.execPath,
      [cli,'reconstruct-runs',seed,result,out,'contract'],
      (err,stdout,stderr)=>resolve({code:err?.code,log:stdout+stderr})));
    assert.equal(resultCode.code,1);
    assert.ok(!resultCode.log.includes(p1) && !resultCode.log.includes(p2));
    assert.equal(existsSync(out),false);
    assert.deepEqual(winners(),[]);
  }
});
