ForgeOps.addFlow({
  id: 'password-spray-ad',
  title: 'Password Spray (AD)',
  sub: 'Rule QRadar',
  keys: 'qradar password spray brute force 4625 4771 kerberos ad active directory vpn nat exchange lockout',

  inputs: [
    { id: 'mulai', label: 'Mulai (mundurin 30 menit)', placeholder: '2026-01-31 00:00:00' },
    { id: 'selesai', label: 'Selesai', placeholder: '2026-01-31 23:59:59' },
    { id: 'ip', label: 'IP sumber', placeholder: 'IP dari offense' },
    { id: 'users', label: 'Username yang gagal', placeholder: "'user1', 'user2'" },
    { id: 'cek_sampai', label: 'Cek login sampai', placeholder: '2026-02-01 06:00:00' }
  ],

  start: 'sebaran',

  steps: {
    sebaran: {
      title: 'Satu source nyoba banyak user, atau satu user gagal terus?',
      lead: 'Hitung jumlah user beda per source. Itu pembeda spray sama brute force.',
      lang: 'AQL · QRadar',
      query: `
SELECT sourceip, UNIQUECOUNT(username) AS user_count, COUNT(*) AS event_count,
       DATEFORMAT(MIN(devicetime), 'yyyy-MM-dd HH:mm:ss') AS first_seen,
       DATEFORMAT(MAX(devicetime), 'yyyy-MM-dd HH:mm:ss') AS last_seen
FROM events
WHERE "EventID" IN ('4625', '4771')
GROUP BY sourceip
ORDER BY user_count DESC
START '{{mulai}}' STOP '{{selesai}}'`,
      why: {
        easy: 'Brute force itu nyoba seribu kunci di satu pintu. Spray itu nyoba satu kunci di seribu pintu, biar nggak ada pintu yang kekunci.',
        tech: 'Spray nyoba sedikit password ke banyak akun biar nggak kena lockout. Jejaknya: user_count gede, gagal per user sedikit.'
      },
      look: [
        ['user_count gede, gagal per user kecil', 'Pola spray.'],
        ['user_count 1, event_count gede', 'Brute force, atau password lama nyangkut.'],
        ['4771 code 0x18', 'Kerberos: password salah.'],
        ['4625 sub status', '`0xC0000064` user nggak ada. `0xC000006A` password salah.']
      ],
      trap: 'Hasil kosong atau error? Cek nama properti EventID di QRadar (bisa "Event ID") dan tipenya: coba tanpa kutip, `IN (4625, 4771)`. Jam di hasil itu jam device, sedangkan Mulai dan Selesai nyaring jam QRadar yang bisa telat belasan menit. Jam device kosong atau ngaco? Ganti `devicetime` ke `starttime`.',
      branches: [
        {
          label: 'Satu source, banyak user beda',
          finding: 'Source {{ip}} menghasilkan kegagalan login untuk banyak user yang berbeda.',
          next: 'source'
        },
        {
          label: 'Satu atau dua user, gagal berulang',
          finding: 'Kegagalan login terkonsentrasi pada satu atau dua user secara berulang.',
          next: 'source'
        }
      ]
    },

    source: {
      title: 'IP sumbernya perangkat apa?',
      lead: 'Langkah ini nggak pake query. Cocokin IP-nya ke inventory.',
      manual: [
        'VPN gateway, NAT, proxy, atau server Exchange bikin banyak user keliatan dari satu IP. user_count gede di situ bisa wajar.',
        'Workstation biasa yang nyoba banyak user itu nggak wajar.',
        'Satu user gagal terus dari satu device biasanya password lama yang nyangkut di HP, drive map, atau service.'
      ],
      branches: [
        {
          label: 'Workstation, server biasa, atau IP luar',
          finding: 'Source {{ip}} adalah workstation, server biasa, atau IP luar.',
          next: 'hasil'
        },
        {
          label: 'VPN gateway, NAT, atau Exchange',
          note: 'Cari IP asli di belakangnya.',
          finding: 'Source {{ip}} adalah perangkat perantara (VPN gateway, NAT, atau Exchange).',
          next: 'asli'
        }
      ]
    },

    asli: {
      title: 'IP asli di belakangnya siapa?',
      lead: 'Langkah ini nggak pake query. Cari di log perangkat perantaranya.',
      manual: [
        'VPN: log VPN nyatet user ke IP publik asalnya.',
        'Exchange: log IIS nyatet IP client asli dan User-Agent-nya.',
        'NAT atau proxy: cocokin jam kejadian ke tabel session atau log proxy.'
      ],
      branches: [
        {
          label: 'Tiap user dari IP asli masing-masing, pola login normal',
          finding: 'Setiap user berasal dari IP asli yang berbeda dengan pola login normal.',
          end: 'noise'
        },
        {
          label: 'Satu IP asli nyoba banyak user',
          finding: 'Satu IP asli di belakang perangkat perantara mencoba banyak user.',
          next: 'hasil'
        }
      ]
    },

    hasil: {
      title: 'Ada yang berhasil login?',
      lead: 'Tab 1: daftar user yang gagal, tempel ke input. Tab 2: 4624 mereka dari mulai spray sampe beberapa jam sesudahnya.',
      queries: [
        {
          label: 'User yang gagal',
          text: `
SELECT username, COUNT(*) AS event_count,
       DATEFORMAT(MIN(devicetime), 'yyyy-MM-dd HH:mm:ss') AS first_seen,
       DATEFORMAT(MAX(devicetime), 'yyyy-MM-dd HH:mm:ss') AS last_seen
FROM events
WHERE "EventID" IN ('4625', '4771') AND sourceip = '{{ip}}'
GROUP BY username
ORDER BY event_count DESC
START '{{mulai}}' STOP '{{selesai}}'`
        },
        {
          label: '4624 buat user itu',
          text: `
SELECT username, COUNT(*) AS event_count,
       DATEFORMAT(MIN(devicetime), 'yyyy-MM-dd HH:mm:ss') AS first_seen,
       DATEFORMAT(MAX(devicetime), 'yyyy-MM-dd HH:mm:ss') AS last_seen
FROM events
WHERE "EventID" = '4624' AND sourceip = '{{ip}}'
  AND username IN ({{users}})
GROUP BY username
ORDER BY first_seen ASC
START '{{mulai}}' STOP '{{cek_sampai}}'`
        }
      ],
      look: [
        ['4624 buat user yang tadi gagal', 'Spray berhasil. Ini yang paling penting.'],
        ['Source VPN atau NAT', 'Wajar punya 4624 dari user lain. Yang dihitung cuma user yang tadi gagal.']
      ],
      trap: 'Lockout bukan tanda aman. Spray yang rapi justru sengaja di bawah batas lockout.',
      branches: [
        {
          label: 'Ada 4624 buat user yang sebelumnya gagal',
          finding: 'Ditemukan login berhasil (4624) dari {{ip}} untuk user yang sebelumnya gagal.',
          end: 'eskalasi'
        },
        {
          label: 'Nggak ada login berhasil',
          finding: 'Tidak ditemukan login berhasil dari {{ip}} untuk user yang sebelumnya gagal.',
          end: 'spray-gagal'
        }
      ]
    }
  },

  ends: {
    'spray-gagal': {
      title: 'Percobaan login massal, nggak ada yang berhasil.',
      lead: 'Pola spray atau brute force, tapi semua gagal.',
      verdict: 'True Positive, Impact No',
      next: [
        'Closure note: source, jumlah user beda, rentang waktu, dan hasil cek 4624.',
        'Akun yang ke-lock kabarin ke helpdesk.',
        'Source dari luar atau dari VPN? Usulin block di perimeter atau VPN.'
      ]
    },
    noise: {
      title: 'Noise dari VPN, NAT, atau Exchange.',
      lead: 'Banyak user lewat satu IP perantara, masing-masing login normal.',
      verdict: 'False Positive',
      next: [
        'Closure note: IP sumber itu perangkat apa, dan IP asli di belakangnya.',
        'Kalo berulang, usulin rule-nya ngitung dari IP asli, bukan IP perantara.'
      ]
    },
    eskalasi: {
      title: 'Ada yang berhasil login. Eskalasi.',
      lead: 'User yang tadi gagal akhirnya login dari source yang sama.',
      verdict: 'Belum ditutup, kandidat True Positive',
      next: [
        'Eskalasi ke L2, bawa user yang berhasil login, source, dan waktunya.',
        'Reset password dan cek aktivitas akun itu abis login berhasil.'
      ]
    }
  }
});
