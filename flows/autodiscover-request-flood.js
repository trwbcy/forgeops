ForgeOps.addFlow({
  id: 'autodiscover-request-flood',
  title: 'Autodiscover Request Flood',
  sub: 'Rule QRadar',
  keys: 'qradar autodiscover exchange enumerasi user enumeration user-agent java ticket flood email spray',

  inputs: [
    { id: 'mulai', label: 'Mulai (mundurin 30 menit)', placeholder: '2026-01-31 00:00:00' },
    { id: 'selesai', label: 'Selesai', placeholder: '2026-01-31 23:59:59' },
    { id: 'url_field', label: 'Properti URL', placeholder: 'nama properti di QRadar' },
    { id: 'ua_field', label: 'Properti User-Agent', placeholder: 'nama properti di QRadar' },
    { id: 'status_field', label: 'Properti status code', placeholder: 'nama properti di QRadar' }
  ],

  start: 'sumber',

  steps: {
    sumber: {
      title: 'Sumbernya banyak IP sekali pakai, atau sedikit IP yang ngulang?',
      lead: 'Liat sebaran IP sama User-Agent-nya. Satu pola, satu kejadian.',
      queries: [
        {
          label: 'Per User-Agent',
          text: `
SELECT "{{ua_field}}" AS user_agent, UNIQUECOUNT(sourceip) AS ip_count, COUNT(*) AS event_count,
       DATEFORMAT(MIN(devicetime), 'yyyy-MM-dd HH:mm:ss') AS first_seen,
       DATEFORMAT(MAX(devicetime), 'yyyy-MM-dd HH:mm:ss') AS last_seen
FROM events
WHERE "{{url_field}}" ILIKE '%/autodiscover%'
GROUP BY "{{ua_field}}"
ORDER BY ip_count DESC
START '{{mulai}}' STOP '{{selesai}}'`
        },
        {
          label: 'Per IP',
          text: `
SELECT sourceip, COUNT(*) AS event_count,
       DATEFORMAT(MIN(devicetime), 'yyyy-MM-dd HH:mm:ss') AS first_seen,
       DATEFORMAT(MAX(devicetime), 'yyyy-MM-dd HH:mm:ss') AS last_seen
FROM events
WHERE "{{url_field}}" ILIKE '%/autodiscover%'
GROUP BY sourceip
ORDER BY event_count DESC
START '{{mulai}}' STOP '{{selesai}}'`
        }
      ],
      why: {
        easy: 'Ratusan orang beda ngetok pintu sekali doang, tapi semuanya pake jaket yang sama. Itu satu rombongan, bukan ratusan tamu.',
        tech: 'Endpoint `/autodiscover` Exchange sering dipake buat nebak akun yang valid. Tool-nya muter IP lewat proxy, tapi User-Agent-nya jarang diganti.'
      },
      look: [
        ['ip_count gede, event_count per IP kecil', 'IP sekali pakai: proxy rotasi atau botnet.'],
        ['User-Agent Java sama di semua IP', 'Satu tool di belakang banyak IP.'],
        ['User-Agent Outlook atau mobile', 'Klien Exchange beneran. Bisa noise konfigurasi.']
      ],
      trap: 'Ratusan offense atau tiket dari rule ini bisa satu kejadian. Satuin jadi satu case, jangan ditutup satu-satu. Jam di hasil itu jam device, sedangkan Mulai dan Selesai nyaring jam QRadar yang bisa telat belasan menit. Jam device kosong atau ngaco? Ganti `devicetime` ke `starttime`.',
      branches: [
        {
          label: 'Banyak IP sekali pakai, User-Agent tool yang sama',
          finding: 'Request ke /autodiscover datang dari banyak IP sekali pakai dengan User-Agent tool yang sama.',
          next: 'akun'
        },
        {
          label: 'Satu atau sedikit IP, request banyak',
          finding: 'Request ke /autodiscover terkonsentrasi dari satu atau sedikit IP dengan volume tinggi.',
          next: 'akun'
        },
        {
          label: 'User-Agent klien Outlook atau mobile',
          note: 'IP kantor atau ISP user yang dikenal.',
          finding: 'Request ke /autodiscover berasal dari klien Outlook atau perangkat mobile yang dikenal.',
          end: 'fp-klien'
        }
      ]
    },

    akun: {
      title: 'Akun yang dicoba kayak gimana?',
      lead: 'Liat nama akun yang dicoba. Nebak format email beda sama nyerang akun tertentu.',
      lang: 'AQL · QRadar',
      query: `
SELECT username, COUNT(*) AS event_count, UNIQUECOUNT(sourceip) AS ip_count
FROM events
WHERE "{{url_field}}" ILIKE '%/autodiscover%'
GROUP BY username
ORDER BY event_count DESC
START '{{mulai}}' STOP '{{selesai}}'`,
      look: [
        ['Nama mirip, format beda', '`nama.belakang`, `namabelakang`, `n.belakang`: nebak format email.'],
        ['Sebagian besar akun nggak ada', 'Enumerasi, bukan credential spray.'],
        ['Sedikit akun asli dicoba berulang', 'Lebih ke nyerang akun tertentu.']
      ],
      trap: 'Kolom username bisa kosong di log web. Kalo kosong, cek payload request-nya.',
      branches: [
        {
          label: 'Banyak variasi nama, sebagian besar akun nggak ada',
          finding: 'Akun yang dicoba berupa banyak variasi format nama dan sebagian besar tidak ada, pola enumerasi user.',
          next: 'hasil'
        },
        {
          label: 'Sedikit akun asli, dicoba berulang',
          finding: 'Percobaan terfokus pada sedikit akun asli secara berulang.',
          next: 'hasil'
        }
      ]
    },

    hasil: {
      title: 'Ada yang berhasil?',
      lead: 'Liat status code-nya. Yang dikejar 200 buat akun asli dari IP luar.',
      lang: 'AQL · QRadar',
      query: `
SELECT "{{status_field}}" AS status_code, COUNT(*) AS event_count, UNIQUECOUNT(sourceip) AS ip_count
FROM events
WHERE "{{url_field}}" ILIKE '%/autodiscover%'
GROUP BY "{{status_field}}"
ORDER BY event_count DESC
START '{{mulai}}' STOP '{{selesai}}'`,
      look: [
        ['401, 403 semua', 'Gagal semua. Enumerasi atau percobaan yang ketahan.'],
        ['200 dari IP luar', 'Ada yang lolos autentikasi. Ini yang dikejar.'],
        ['Respons beda buat akun ada vs nggak ada', 'Itu yang dipake penyerang buat enumerasi.'],
        ['401 di Exchange asli', 'Bukan tanda aman. Enumerasi bisa kebaca dari beda waktu respon.']
      ],
      branches: [
        {
          label: '401 atau 403 semua, nggak ada 200 dari IP luar',
          finding: 'Seluruh request mendapat respons 401 atau 403, tanpa autentikasi berhasil dari IP luar.',
          end: 'enumerasi'
        },
        {
          label: '404, endpoint nggak ada',
          note: 'Target bukan Exchange, enumerasi nggak bisa berhasil.',
          finding: 'Request mendapat respons 404 karena endpoint /autodiscover tidak tersedia pada target.',
          end: 'enumerasi'
        },
        {
          label: 'Ada 200 buat akun asli dari IP luar',
          finding: 'Ditemukan respons 200 untuk akun asli dari IP luar.',
          end: 'eskalasi'
        }
      ]
    }
  },

  ends: {
    enumerasi: {
      title: 'Enumerasi user, nggak ada yang lolos.',
      lead: 'Banyak IP nebak akun lewat /autodiscover. Nggak ada login yang berhasil.',
      verdict: 'True Positive, Impact No',
      next: [
        'Closure note: jumlah IP, User-Agent, pola nama yang dicoba, dan status code.',
        'Usulin block User-Agent itu atau rate limit `/autodiscover` di WAF atau reverse proxy.',
        'Respons server ngebedain akun ada vs nggak ada? Laporin sebagai temuan konfigurasi terpisah.'
      ]
    },
    'fp-klien': {
      title: 'Klien Exchange yang salah konfigurasi.',
      lead: 'Request-nya dari Outlook atau mobile beneran, bukan tool.',
      verdict: 'False Positive',
      next: [
        'Catet User-Agent dan IP-nya.',
        'Kasih tau helpdesk device mana yang terus nyoba autodiscover.'
      ]
    },
    eskalasi: {
      title: 'Ada yang lolos dari IP luar. Eskalasi.',
      lead: 'Akun asli dapet 200 dari IP yang bukan punya kantor.',
      verdict: 'Belum ditutup, kandidat True Positive',
      next: [
        'Eskalasi ke L2, bawa akun, IP, waktu, dan User-Agent.',
        'Reset password dan cek sesi aktif akun itu lewat L2.'
      ]
    }
  }
});
