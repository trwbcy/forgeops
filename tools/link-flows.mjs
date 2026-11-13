// Daftarin semua file di flows/ ke index.html secara otomatis:  node tools/link-flows.mjs
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const files = fs.readdirSync(path.join(root, 'flows')).filter((f) => f.endsWith('.js')).sort();
const file = path.join(root, 'index.html');
const html = fs.readFileSync(file, 'utf8');
const block = '<!-- FLOWS:START -->\n' + files.map((f) => `<script src="flows/${f}"></script>`).join('\n') + '\n<!-- FLOWS:END -->';
const out = html.replace(/<!-- FLOWS:START -->[\s\S]*<!-- FLOWS:END -->/, block);
fs.writeFileSync(file, out);
console.log(`${files.length} flow kedaftar di index.html`);
