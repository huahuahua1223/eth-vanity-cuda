// Run on a trusted local device; never copy the secret file to the GPU host.
import { createECDH } from 'node:crypto';
import { readFileSync, writeFileSync, statSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { privateKeyToAccount } from 'viem/accounts';
import { getContractAddress } from 'viem';
const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const hex32 = n => n.toString(16).padStart(64,'0');
const scalar = value => {
  if(!/^(?:0x)?[0-9a-f]{64}$/i.test(value)) throw Error('Invalid 32-byte scalar');
  const v=BigInt(value.startsWith('0x')||value.startsWith('0X')?value:'0x'+value);
  if(v<=0n||v>=N) throw Error('Scalar outside curve order');
  return v;
};
export function publicKey(secret) {
  const e=createECDH('secp256k1');
  e.setPrivateKey(Buffer.from(hex32(scalar(secret)),'hex'));
  return e.getPublicKey('hex','uncompressed');
}
export function reconstruct(secret, tweak, negated, mode, expected) {
  const sum=(scalar(secret)+scalar(tweak))%N;
  if(sum===0n) throw Error('Point at infinity');
  const k=negated?N-sum:sum;
  const privateKey='0x'+hex32(k);
  const address=privateKeyToAccount(privateKey).address;
  const target=mode===0?address:mode===1?getContractAddress({from:address,nonce:0n}):null;
  if(!target||target.toLowerCase()!==expected.toLowerCase()) throw Error('Independent address check failed');
  return { privateKey, address: target, deployer:address };
}
function writeSecret(path, value) {
  writeFileSync(path,value,{flag:'wx',mode:0o600,flush:true});
}
function main(args) {
  const [cmd,a,b,c,modeName,prefixArg,suffixArg]=args;
  if(cmd==='new'&&args.length===2) {
    const e=createECDH('secp256k1'); e.generateKeys();
    writeSecret(a,e.getPrivateKey('hex').padStart(64,'0')+'\n');
    console.log(e.getPublicKey('hex','uncompressed')); // public value only
  } else if(cmd==='reconstruct'&&args.length===7) {
    if(process.platform!=='win32'&&(statSync(a).mode&0o077)!==0)
      throw Error('Base secret file must be owner-only (chmod 600)');
    const secret=readFileSync(a,'utf8').trim();
    const lines=readFileSync(b,'utf8').trim().split(/\r?\n/);
    if(lines.length!==2 || lines[0]!==`public_key=${publicKey(secret)}`)
      throw Error('Expected matching public key header and exactly one result');
    const m=/^mode=([01]) score=\d+ device=\d+ Tweak=(0x[0-9a-f]{64}) negated=([01]) Address=(0x[0-9a-f]{40})$/.exec(lines[1]);
    if(!m) throw Error('Invalid split-key result format');
    const expectedMode=modeName==='contract'?1:modeName==='eoa'?0:-1;
    if(expectedMode!==Number(m[1])) throw Error('Result mode does not match requested mode');
    const pattern=x=> {
      if(x==='-') return '';
      if(!/^(?:0x)?[0-9a-f]{1,40}$/i.test(x)) throw Error('Invalid expected pattern');
      return x.replace(/^0x/i,'').toLowerCase();
    };
    const prefix=pattern(prefixArg), suffix=pattern(suffixArg);
    if((!prefix&&!suffix)||prefix.length+suffix.length>40) throw Error('Invalid expected prefix/suffix');
    const r=reconstruct(secret,m[2],m[3]==='1',expectedMode,m[4]);
    const address=r.address.slice(2).toLowerCase();
    if(!address.startsWith(prefix)||!address.endsWith(suffix)) throw Error('Address does not match independently supplied pattern');
    writeSecret(c,JSON.stringify(r)+'\n');
    console.log('Verified address: '+r.address);
  } else {
    throw Error('Usage: node offline.mjs new <secret-file> OR reconstruct <secret-file> <result-file> <new-output-file> <contract|eoa> <prefix|-> <suffix|->');
  }
}
if (process.argv[1] && pathToFileURL(process.argv[1]).href===import.meta.url) {
  try {main(process.argv.slice(2));}
  catch(e){console.error(e.message); process.exitCode=1;}
}
