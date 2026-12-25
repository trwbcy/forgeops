// Cek semua flow sebelum di-push:  node tools/check.mjs
// Yang dicek: struktur flow, cabang yang putus, placeholder yang belom didaftarin,
// file flow yang lupa didaftarin di index.html, dan data internal yang nyasar.
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const flowsDir = path.join(root, 'flows');
const errors = [];
const warns = [];
const err = (f, m) => errors.push(`[${f}] ${m}`);
const warn = (f, m) => warns.push(`[${f}] ${m}`);

const files = fs.readdirSync(flowsDir).filter((f) => f.endsWith('.js')).sort();
const html = fs.readFileSync(path.join(root, 'index.html'), 'utf8');
const listed = [...html.matchAll(/<script src="flows\/([^"]+)"><\/script>/g)].map((m) => m[1]);
for (const f of files) if (!listed.includes(f)) err(f, 'belom didaftarin di index.html (bagian DAFTAR FLOW)');
for (const f of listed) if (!files.includes(f)) err(f, 'didaftarin di index.html tapi filenya nggak ada');

// kata internal yang nggak boleh nyasar ke repo public. File ini lokal, jangan di-commit.
const wordsFile = path.join(root, 'tools', 'private-words.local.txt');
const privateWords = fs.existsSync(wordsFile)
  ? fs.readFileSync(wordsFile, 'utf8').split('\n').map((s) => s.trim().toLowerCase()).filter((s) => s && !s.startsWith('#'))
  : [];
if (!privateWords.length) warns.push('[tools] private-words.local.txt belom ada, jadi cek kata internal dilewatin');
const privateIp = /\b(10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b(?!\/)/g;

const ids = new Set();
for (const file of files) {
  const src = fs.readFileSync(path.join(flowsDir, file), 'utf8');
  const got = [];
  try {
    vm.runInNewContext(src, { ForgeOps: { addFlow: (f) => got.push(f) }, console });
  } catch (e) {
    err(file, 'error waktu dibaca: ' + e.message);
    continue;
  }
  if (got.length !== 1) { err(file, `harus manggil ForgeOps.addFlow tepat 1 kali (sekarang ${got.length})`); continue; }
  const flow = got[0];

  const low = src.toLowerCase();
  for (const w of privateWords) if (low.includes(w)) err(file, `ada kata internal: "${w}"`);
  for (const m of src.matchAll(privateIp)) err(file, `ada IP private spesifik: ${m[0]}`);
  if (src.includes(String.fromCharCode(8212))) err(file, 'ada em-dash');

  if (!/^[a-z0-9]+(-[a-z0-9]+)*$/.test(flow.id || '')) err(file, 'id harus huruf kecil pake strip, misal "large-upload"');
  if (ids.has(flow.id)) err(file, `id dobel: ${flow.id}`);
  ids.add(flow.id);
  if (file !== flow.id + '.js') warn(file, `nama file sebaiknya sama kayak id (${flow.id}.js)`);
  if (!flow.title) err(file, 'title kosong');
  const steps = flow.steps || {};
  const ends = flow.ends || {};
  const inputs = new Set((flow.inputs || []).map((i) => i.id));
  for (const i of flow.inputs || []) if (!i.id || !i.label) err(file, 'tiap input butuh id dan label');
  if (!steps[flow.start]) err(file, `start "${flow.start}" nggak ada di steps`);

  const checkPh = (where, text) => {
    for (const m of String(text || '').matchAll(/\{\{\s*([\w-]+)\s*\}\}/g)) {
      if (!inputs.has(m[1])) err(file, `${where}: placeholder {{${m[1]}}} belom ada di inputs`);
    }
  };

  const seenSteps = new Set();
  const seenEnds = new Set();
  const walk = (id) => {
    if (seenSteps.has(id) || !steps[id]) return;
    seenSteps.add(id);
    for (const b of steps[id].branches || []) {
      if (b.next) walk(b.next);
      if (b.end) seenEnds.add(b.end);
    }
  };
  walk(flow.start);

  for (const [id, s] of Object.entries(steps)) {
    const at = `langkah "${id}"`;
    if (!s.title) err(file, `${at}: title kosong`);
    const qs = s.queries || (s.query ? [{ text: s.query }] : []);
    if (!qs.length && !s.manual) err(file, `${at}: butuh query, queries, atau manual`);
    for (const q of qs) { if (!q.text) err(file, `${at}: ada query tanpa text`); checkPh(at, q.text); }
    for (const q of qs) {
      const t = String(q.text || '').trim();
      if (!/dataset\s*=/.test(t)) continue;
      if (!/^config case_sensitive = false( timeframe = \d+d)?\n\| dataset/.test(t)) err(file, `${at}: query XQL harus dibuka satu baris "config case_sensitive = false", boleh ditambah "timeframe = 30d"`);
      if ((t.match(/^\|?\s*config\b/gm) || []).length > 1) err(file, `${at}: baris config cuma boleh satu`);
    }
    if (s.queries && s.queries.length > 1) for (const q of s.queries) if (!q.label) err(file, `${at}: kalo query lebih dari satu, tiap query butuh label`);
    const br = s.branches || [];
    if (br.length < 2) err(file, `${at}: minimal 2 cabang`);
    if (br.length > 4) warn(file, `${at}: ${br.length} cabang, idealnya 2 sampai 3`);
    br.forEach((b, i) => {
      const bat = `${at} cabang ${String.fromCharCode(65 + i)}`;
      if (!b.label) err(file, `${bat}: label kosong`);
      if (!!b.next === !!b.end) err(file, `${bat}: isi salah satu, next ATAU end`);
      if (b.next && !steps[b.next]) err(file, `${bat}: next "${b.next}" nggak ada`);
      if (b.end && !ends[b.end]) err(file, `${bat}: end "${b.end}" nggak ada`);
      if (!b.finding) warn(file, `${bat}: finding kosong, jadi nggak masuk closure note`);
      checkPh(bat, b.finding);
    });
    if (!seenSteps.has(id)) warn(file, `${at}: nggak pernah dituju cabang mana pun`);
  }
  for (const [id, e] of Object.entries(ends)) {
    if (!e.title) err(file, `akhir "${id}": title kosong`);
    if (!seenEnds.has(id)) warn(file, `akhir "${id}": nggak pernah dituju cabang mana pun`);
  }
}

for (const w of warns) console.log('PERINGATAN ' + w);
for (const e of errors) console.log('SALAH      ' + e);
console.log(`\n${files.length} flow dicek, ${errors.length} salah, ${warns.length} peringatan.`);
process.exit(errors.length ? 1 : 0);
