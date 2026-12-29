// Run on a trusted local device; never copy the secret file to the GPU host.
import { createECDH, createHash, randomUUID } from 'node:crypto';
import {
  closeSync, constants, fstatSync, fsyncSync, linkSync, lstatSync, openSync,
  readSync, realpathSync, statSync, unlinkSync, writeFileSync,
} from 'node:fs';
import { basename, dirname, join } from 'node:path';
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
class InputError extends Error {}
const windows = process.platform === 'win32';
const exclusive = {flag:'wx', mode:0o600, flush:true};
const digest = value => createHash('sha256').update(value).digest('hex');

// All Pod results for a base must be handled in one trusted local directory.
function localPath(path) {
  if (!path || path.endsWith('/') || (windows && path.endsWith('\\')))
    throw new InputError('Expected a file path without a trailing separator.');
  const dir = realpathSync(dirname(path));
  const info = statSync(dir);
  if (!info.isDirectory() || (!windows && (info.uid !== process.getuid() || (info.mode & 0o022))))
    throw new InputError('Use a private local directory owned by this user.');
  return join(dir, basename(path));
}

function readSmall(path, limit, ownerOnly = false) {
  if (!lstatSync(path).isFile()) throw new InputError('Expected a regular file, not a link or device.');
  const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile() || stat.size < 1 || stat.size > limit)
      throw new InputError('Invalid file type or size.');
    if (ownerOnly && !windows && (stat.uid !== process.getuid() || (stat.mode & 0o077)))
      throw new InputError('Use an owner-only file (chmod 600).');
    // Bound reads even if a remote result grows after fstat.
    const bytes = Buffer.alloc(limit + 1);
    let n = 0, count;
    while (n < bytes.length && (count = readSync(fd, bytes, n, bytes.length - n, null)) > 0)
      n += count;
    if (n !== stat.size) throw new InputError('File changed during read.');
    return bytes.toString('utf8', 0, n);
  } finally {
    closeSync(fd);
  }
}

function syncDir(dir) {
  if (windows) return; // No portable directory flush or ACL check in Node on Windows.
  const fd = openSync(dir, constants.O_RDONLY | constants.O_DIRECTORY);
  try { fsyncSync(fd); } finally { closeSync(fd); }
}

function writeSecret(path, value) {
  writeFileSync(path, value, exclusive);
  syncDir(dirname(path));
}

function claimWinner(dir, pub, candidate) {
  const name = join(dir, `.eth-vanity-${digest(Buffer.from(pub, 'hex'))}.winner`);
  const value = digest(candidate) + '\n';
  const tmp = `${name}.${randomUUID()}.tmp`;
  // Publish a complete public digest atomically before writing any final key.
  // Linking never replaces a winner. Fail closed on unsupported filesystems.
  const fd = openSync(tmp, 'wx', 0o600);
  try {
    try {
      writeFileSync(fd, value);
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    try { linkSync(tmp, name); }
    catch (err) {
      if (err.code !== 'EEXIST')
        throw new InputError('Cannot register a winner. Check local hard-link support and directory permissions.');
      if (readSmall(name, 65, true) !== value)
        throw new InputError('Another result was selected or the winner record is invalid. Keep the record.');
    }
  } finally {
    unlinkSync(tmp);
  }
  syncDir(dir);
}
function main(args) {
  const [cmd,a,b,c,modeName,prefixArg,suffixArg]=args;
  if(cmd==='new'&&args.length===2) {
    const e=createECDH('secp256k1'); e.generateKeys();
    writeSecret(localPath(a),e.getPrivateKey('hex').padStart(64,'0')+'\n');
    console.log(e.getPublicKey('hex','uncompressed')); // public value only
  } else if(cmd==='reconstruct'&&args.length===7) {
    const base = localPath(a), out = localPath(c);
    const secret = readSmall(base, 68, true).replace(/\r?\n$/, '');
    const pub = publicKey(secret);
    const lines = readSmall(b, 512).split(/\r?\n/);
    if(lines.length!==3 || lines[2]!=='' || lines[0]!==`public_key=${pub}`)
      throw new InputError('Expected a matching public key header and one complete result line.');
    const m=/^mode=([01]) score=1 device=(?:0|[1-9]\d{0,2}|10[01]\d|102[0-3]) Tweak=(0x[0-9a-f]{64}) negated=([01]) Address=(0x[0-9a-f]{40})$/.exec(lines[1]);
    if(!m) throw new InputError('Invalid split-key result format');
    const expectedMode=modeName==='contract'?1:modeName==='eoa'?0:-1;
    if(expectedMode!==Number(m[1])) throw new InputError('Result mode does not match requested mode');
    const pattern=x=> {
      if(x==='-') return '';
      if(!/^(?:0x)?[0-9a-f]{1,40}$/i.test(x)) throw new InputError('Invalid expected pattern');
      return x.replace(/^0x/i,'').toLowerCase();
    };
    const prefix=pattern(prefixArg), suffix=pattern(suffixArg);
    if((!prefix&&!suffix)||prefix.length+suffix.length>40) throw new InputError('Invalid expected prefix/suffix');
    const r=reconstruct(secret,m[2],m[3]==='1',expectedMode,m[4]);
    const address=r.address.slice(2).toLowerCase();
    if(!address.startsWith(prefix)||!address.endsWith(suffix)) throw new InputError('Address does not match independently supplied pattern');
    if(lstatSync(out, {throwIfNoEntry:false})) throw new InputError('Choose a fresh output path.');
    // Exclude the reporting device and line endings from the candidate identity.
    claimWinner(dirname(base), pub, m.slice(1).join(':'));
    writeSecret(out,JSON.stringify(r)+'\n');
    console.log('Verified address: '+r.address);
  } else {
    throw new InputError('Usage: node offline.mjs new <secret-file> OR reconstruct <secret-file> <result-file> <new-output-file> <contract|eoa> <prefix|-> <suffix|->');
  }
}
if (process.argv[1] && pathToFileURL(process.argv[1]).href===import.meta.url) {
  if (windows) console.error('Verify private Windows directory ACLs manually. Directory sync is unavailable.');
  try {main(process.argv.slice(2));}
  catch(e){
    // System and library errors can contain paths or sensitive input values.
    console.error(e instanceof InputError ? e.message : 'Offline verification or file operation failed. Check inputs, permissions and output paths.');
    process.exitCode=1;
  }
}
