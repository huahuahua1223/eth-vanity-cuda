// Trusted local bookkeeping only. No base secrets, final keys or result files in SQLite.
import { randomUUID } from 'node:crypto';
import { closeSync, fsyncSync, linkSync, lstatSync, openSync, realpathSync, unlinkSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { isAsyncFunction } from 'node:util/types';

const symbols = '012368ABCDEF';
const tens = ['P', 'S'].flatMap(side => [...symbols].map(c => `${side}:${c}:10`));
const limit = 1000;
const windows = process.platform === 'win32';
const filename = '.eth-vanity-runs.sqlite';

export class RunError extends Error {
  constructor(code) {
    super(`Run admission failed (${code}).`);
    this.name = 'RunError';
    this.code = code;
  }
}
function reject(code) { throw new RunError(code); }

function normalize(address) {
  if (typeof address !== 'string' || !/^(?:0x)?[0-9a-f]{40}$/i.test(address)) reject('INVALID_INPUT');
  return address.slice(-40).toLowerCase();
}

export function classify(address) {
  const text = normalize(address).toUpperCase();
  const labels = [];
  for (const [side, start, step] of [['P', 0, 1], ['S', 39, -1]]) {
    const c = text[start];
    if (!symbols.includes(c)) continue;
    let length = 1;
    while (text[start + step * length] === c) length++;
    if (length >= 10) labels.push(`${side}:${c}:${length}`);
  }
  return labels;
}

// Reservations count against the cap, even if the final file still needs recovery.
const schema = [
  `CREATE TABLE admissions (
    base_id TEXT PRIMARY KEY, candidate_id TEXT NOT NULL, address TEXT NOT NULL UNIQUE,
    prefix TEXT, suffix TEXT, done INTEGER NOT NULL DEFAULT 0 CHECK(done IN (0,1)),
    CHECK(length(base_id)=64 AND length(candidate_id)=64 AND length(address)=40),
    CHECK(prefix IS NULL OR prefix GLOB 'P:[${symbols}]:[1-4][0-9]'),
    CHECK(suffix IS NULL OR suffix GLOB 'S:[${symbols}]:[1-4][0-9]'),
    CHECK(prefix IS NOT NULL OR suffix IS NOT NULL)
  ) STRICT`,
  'CREATE INDEX by_prefix ON admissions(prefix)',
  'CREATE INDEX by_suffix ON admissions(suffix)',
];

function initialize(dir, file) {
  // Publish a complete database without replacing a concurrent initializer.
  const tmp = join(dir, `${filename}.${randomUUID()}.tmp`);
  closeSync(openSync(tmp, 'wx', 0o600));
  try {
    const db = new DatabaseSync(tmp);
    try { db.exec(`PRAGMA synchronous=FULL; BEGIN; ${schema.join('; ')}; PRAGMA user_version=1; COMMIT`); }
    finally { db.close(); }
    try { linkSync(tmp, file); }
    catch (err) { if (err.code !== 'EEXIST') throw err; }
  } finally { unlinkSync(tmp); }
  if (!windows) {
    const fd = openSync(dir, 'r');
    try { fsyncSync(fd); } finally { closeSync(fd); }
  }
}

function ledger(dir, action) {
  try {
    const root = resolve(dir);
    const info = lstatSync(root);
    if (!info.isDirectory() || (!windows && (info.uid !== process.getuid() || (info.mode & 0o022))))
      reject('UNSAFE_DIRECTORY');
    const path = realpathSync(root);
    const file = join(path, filename);
    const sidecars = ['-journal', '-wal', '-shm'];
    if (!lstatSync(file, {throwIfNoEntry:false})) {
      if (sidecars.some(s => lstatSync(file+s, {throwIfNoEntry:false})) &&
          !lstatSync(file, {throwIfNoEntry:false})) reject('INVALID_LEDGER');
      initialize(path, file);
    }
    for (const suffix of ['', ...sidecars]) {
      const stat = lstatSync(file + suffix, {throwIfNoEntry:false});
      if (!stat && suffix) continue;
      if (!stat?.isFile() || (!windows && (stat.uid !== process.getuid() || (stat.mode & 0o777) !== 0o600)))
        reject('UNSAFE_LEDGER');
      if (!suffix && !stat.size) reject('INVALID_LEDGER');
    }
    const db = new DatabaseSync(file);
    try {
      db.exec('PRAGMA busy_timeout=10000; PRAGMA trusted_schema=OFF; PRAGMA synchronous=FULL; BEGIN IMMEDIATE');
      const objects = db.prepare('SELECT sql FROM sqlite_schema WHERE sql IS NOT NULL ORDER BY name').all();
      if (db.prepare('PRAGMA user_version').get().user_version !== 1 ||
          objects.length !== schema.length || objects.some((row, i) => row.sql !== schema[i]) ||
          db.prepare('PRAGMA quick_check(1)').get().quick_check !== 'ok') reject('INVALID_LEDGER');
      const result = action(db);
      db.exec('COMMIT');
      return result;
    } finally { db.close(); } // Closing also rolls back an unfinished transaction.
  } catch (error) {
    if (error instanceof RunError) throw error;
    reject('LEDGER_FAILED');
  }
}

function full(db, label) {
  if (!label.endsWith(':10')) return false;
  const column = label.startsWith('P:') ? 'prefix' : 'suffix';
  const {n} = db.prepare(`SELECT count(*) AS n FROM admissions WHERE ${column}=?`).get(label);
  if (n > limit) reject('INVALID_LEDGER');
  return n === limit;
}

function maskFor(db) {
  return tens.reduce((mask, label, i) =>
    full(db, label) ? mask | (1 << i) : mask, 0).toString(16).padStart(6, '0');
}

export function fullTens(dir) {
  return ledger(dir, maskFor);
}

// Only aggregate counts leave this function. One row may credit both edges.
export function runCounts(dir) {
  if (!lstatSync(join(dir,filename), {throwIfNoEntry:false})) reject('MISSING_LEDGER');
  return ledger(dir, db => {
    const totals = db.prepare('SELECT count(*) AS reserved, count(*) FILTER (WHERE done=1) AS complete FROM admissions').get();
    const categories = db.prepare(`
      SELECT label, count(*) AS reserved, sum(done) AS complete FROM (
        SELECT prefix AS label, done FROM admissions WHERE prefix IS NOT NULL
        UNION ALL
        SELECT suffix AS label, done FROM admissions WHERE suffix IS NOT NULL
      ) GROUP BY label ORDER BY substr(label,5) DESC, label
    `).all();
    if (categories.some(r => !/^[PS]:[012368A-F]:(?:[123][0-9]|40)$/.test(r.label)))
      reject('INVALID_LEDGER');
    return {...totals, fullTens:maskFor(db), categories};
  });
}

function invoke(callback, code, ...args) {
  try {
    const result = callback(...args);
    if (result === false || result?.then) reject(code);
  } catch { reject(code); }
}

export function admit(dir, entry, claim, write) {
  const {baseId, candidateId, address} = entry ?? {};
  if (![baseId, candidateId].every(id => typeof id === 'string' && /^[a-f0-9]{64}$/.test(id)) ||
      ![claim, write].every(fn => typeof fn === 'function' && !isAsyncFunction(fn))) reject('INVALID_INPUT');
  const target = normalize(address);
  const labels = classify(target);
  if (!labels.length) reject('NO_MATCH');
  return ledger(dir, db => {
    const lookup = db.prepare('SELECT * FROM admissions WHERE base_id=?');
    const prior = lookup.get(baseId);
    if (prior && (prior.candidate_id !== candidateId || prior.address !== target)) reject('BASE_CONFLICT');
    if (prior?.done) reject('ALREADY_COMMITTED');
    if (!prior && db.prepare('SELECT 1 FROM admissions WHERE address=?').get(target)) reject('DUPLICATE_ADDRESS');
    const credited = prior ? [prior.prefix, prior.suffix].filter(Boolean) : labels.filter(tag => !full(db, tag));
    if (!credited.length) reject('QUOTA_FULL');
    if (prior && credited.some(tag => !labels.includes(tag))) reject('INVALID_LEDGER');
    invoke(claim, 'CLAIM_FAILED');
    if (!prior) {
      db.prepare('INSERT INTO admissions(base_id,candidate_id,address,prefix,suffix) VALUES(?,?,?,?,?)')
        .run(baseId, candidateId, target, credited.find(t => t.startsWith('P:')) ?? null,
             credited.find(t => t.startsWith('S:')) ?? null);
    }
    // Commit the reservation first. A second writer can win the retry race, so
    // serialize the external write and check completion again after relocking.
    db.exec('COMMIT; BEGIN IMMEDIATE');
    if (lookup.get(baseId).done) reject('ALREADY_COMMITTED');
    invoke(write, 'WRITE_FAILED', [...credited]);
    db.prepare('UPDATE admissions SET done=1 WHERE base_id=?').run(baseId);
    return credited;
  });
}
