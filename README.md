# ForgeOps

*Forging operational excellence.*

Playbook as code buat investigasi alert SOC. Lo pilih alert, tool ini nyodorin satu langkah dan satu query, lo jalanin query-nya, terus klik cabang yang cocok sama hasil lo. Di akhir keluar draft closure note.

- Nggak pake AI, nggak pake backend, nggak ada build step.
- Semua jalan di browser. Hostname yang lo ketik cuma disimpen di tab itu (sessionStorage) dan ilang pas tab ditutup.
- Tool ini nggak baca hasil query. Keputusan tetep di analyst.

## Isi folder

```
index.html              halaman utama + daftar file flow
assets/app.js           mesin wizard (jarang perlu disentuh)
assets/style.css        tampilan, warna ada di :root paling atas
assets/fonts/           font, di-host sendiri biar nggak ada request ke luar
flows/*.js              SATU FILE = SATU FLOW. Ini yang paling sering lo edit
tools/check.mjs         pengecek flow sebelum push
tools/link-flows.mjs    daftarin semua file flows/ ke index.html
```

## Jalanin di laptop

Double-click `index.html`. Udah, nggak perlu server.

Buat `tools/`, butuh Node.js (versi 18 ke atas). Nggak ada `npm install`.

## Nambah flow baru

1. Copy flow yang paling mirip, misal `flows/failed-connections.js`, jadi `flows/nama-alert-lo.js`.
2. Ganti `id` (harus sama kayak nama file, huruf kecil pake strip), `title`, terus isi `steps` dan `ends`.
3. Jalanin `node tools/link-flows.mjs` biar file barunya kedaftar di `index.html`.
4. Jalanin `node tools/check.mjs`. Benerin semua yang ditandain `SALAH`.
5. Buka `index.html`, klik semua cabangnya sekali.
6. Commit, push.

Ngubah flow yang udah ada: langsung edit file-nya, terus ulang langkah 4 sampe 6.

## Anatomi satu flow

```js
ForgeOps.addFlow({
  id: 'nama-alert',                 // sama kayak nama file
  title: 'Nama Alert',              // persis kayak di XDR
  sub: 'keterangan tambahan',       // opsional, muncul pas di-hover
  keys: 'kata kunci buat search',   // opsional
  hidden: true,                     // opsional, biar nggak muncul di daftar

  inputs: [                         // yang diisi analyst, dipake di query
    { id: 'hostname', label: 'Hostname', placeholder: 'WS-CONTOH-01' },
    { id: 'tool', label: 'Nama tool', value: 'anydesk' }   // value = isi awal
  ],

  start: 'siapa',                   // langkah pertama

  steps: {
    siapa: {
      title: 'Pertanyaan langkah ini?',
      lead: 'Satu kalimat petunjuk.',
      query: `...{{hostname}}...`,  // atau queries: [{ label, text }, ...] atau manual: ['...']
      why: { easy: 'Analogi.', tech: 'Penjelasan teknis.' },   // chip "Kenapa sih?"
      look: [['kolom', 'cara bacanya']],                        // chip "Yang dilihat"
      trap: 'Jebakan yang sering kejadian.',                    // chip "Jebakan"
      ask: 'Hasil lo nunjukin yang mana?',                      // opsional
      branches: [
        {
          label: 'Yang keliatan di hasil query',
          note: 'Keterangan kecil di bawahnya.',
          said: 'Versi santai buat "Jejak lo".',     // opsional, default = label
          finding: 'Kalimat formal buat closure note.',
          next: 'langkah-berikutnya'                  // ATAU end: 'nama-akhir'
        }
      ]
    }
  },

  ends: {
    'nama-akhir': {
      title: 'Kesimpulan satu kalimat.',
      lead: 'Penjelasan singkat.',
      verdict: 'True Positive, policy violation',   // opsional
      next: ['Yang dikerjain abis ini.', '...']
    }
  }
});
```

## Aturan nulis flow

- **Placeholder** pake `{{id}}`, dan `id`-nya harus ada di `inputs`. Input cuma muncul di langkah yang query-nya make dia.
- **Query** ditulis di antara backtick. Kalo ada backslash, tulis dobel (`\\.` buat `\.`). Jangan ada `${` di dalemnya.
- **Tiap query XQL** dibuka satu baris `config case_sensitive = false`. Query yang nyari riwayat atau lintas host ditambah `timeframe = 30d` di baris yang sama. Query yang harus ngikut jam alert jangan dikasih `timeframe`, soalnya itu nimpa time picker. Dua baris `config` ditolak editor.
- **Query AQL** nampilin `devicetime`, bukan `starttime`. `START` dan `STOP` tetep nyaring jam QRadar.
- **Di teks biasa**, `kata` di antara backtick jadi font kode.
- **Cabang** idealnya 2 sampai 3, maksimal 4. Label-nya pake bahasa hasil query ("path di Downloads"), bukan bahasa kesimpulan ("mencurigakan").
- **`finding`** itu yang masuk closure note, jadi tulis formal dan berdiri sendiri. Kalo kosong, cabang itu nggak nyumbang kalimat.
- **Query yang sama dipake di dua langkah?** Bungkus file-nya pake `(function () { const q = \`...\`; ForgeOps.addFlow({...}); })();`. Contohnya di `flows/wildfire-malware.js`.
- **Langkah tanpa query** pake `manual: ['paragraf 1', 'paragraf 2']`.
- Teks dibikin pendek. Layar langkah sengaja nggak bisa di-scroll, jadi yang kepanjangan bakal mepet.

## Jangan sampe data internal kebawa

Repo ini public. Yang nggak boleh masuk: hostname asli, username, IP internal, nama cabang, nama policy, nomor incident, contoh kasus nyata.

`tools/check.mjs` bantu jagain dua hal:

1. IP private yang spesifik otomatis ditandain salah.
2. Kata-kata internal. Bikin file `tools/private-words.local.txt`, isi satu kata per baris (nama perusahaan, prefix hostname, nama orang). File ini udah masuk `.gitignore`, jadi daftarnya sendiri nggak ikut ke-push.

Checker cuma jaring pengaman. Tetep baca ulang flow-nya sebelum push.

## Ganti tampilan

Warna ada di `:root` paling atas `assets/style.css`: `--navy`, `--pink`, `--pink-on-navy`, dan temen-temennya. Ganti di situ, semua layar ngikut.

Teks beranda, tombol, dan label ada di `assets/app.js`, cari aja kalimatnya.

## Catetan backlog

Tombol "Catet ke backlog" di layar akhir nge-copy ringkasan jejak ke clipboard. Kalo mau sekalian ngebuka halaman tertentu (misal Issues repo ini), isi `backlogUrl` di `index.html`.

## Deploy ke GitHub Pages

Push semua isi folder ini ke repo, terus di Settings > Pages pilih branch-nya. Nggak ada langkah build.

## Lisensi font

Plus Jakarta Sans dan JetBrains Mono, dua-duanya SIL Open Font License 1.1.
