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
import { mkdtempSync, writeFileSync, statSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
test('CLI reconstructs to new owner-only file, rejects wrong target and existing file',()=>{
  const dir=mkdtempSync(join(tmpdir(),'vanity-fixture-'));
  try {
    const seed=join(dir,'base.key'), result=join(dir,'test.result'), out=join(dir,'out.key');
    writeFileSync(seed,p1+'\n',{mode:0o600});
    writeFileSync(result,'public_key='+publicKey(p1)+'\nmode=1 score=1 device=0 Tweak=0x'+p2+' negated=0 Address=0x82c839fa4a41e158f613ec8a1a84be3c816d370f\n');
    const run=(...args)=>spawnSync(process.execPath,[new URL('./offline.mjs',import.meta.url).pathname,'reconstruct',seed,result,out,...args],{encoding:'utf8'});
    assert.notEqual(run('eoa','82','0f').status,0);
    assert.notEqual(run('contract','00','0f').status,0);
    const good=run('contract','82','0f');
    assert.equal(good.status,0);
    assert.ok(!good.stdout.includes(scalar(3n)));
    assert.equal(statSync(out).mode&0o077,0);
    assert.equal(JSON.parse(readFileSync(out,'utf8')).privateKey,'0x'+scalar(3n));
    assert.notEqual(run('contract','82','0f').status,0);
  } finally {rmSync(dir,{recursive:true,force:true});}
});
