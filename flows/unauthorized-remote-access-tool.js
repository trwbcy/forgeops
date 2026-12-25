ForgeOps.addFlow({
  id: 'unauthorized-remote-access-tool',
  title: 'Unauthorized Remote Access Tool',
  sub: 'AnyDesk, RustDesk, dan sejenisnya',
  keys: 'anydesk rustdesk teamviewer ultraviewer rat remote gcapi remote.access',

  inputs: [
    { id: 'hostname', label: 'Hostname lengkap', placeholder: 'WS-CONTOH-01' },
    { id: 'tool', label: 'Nama tool', value: 'anydesk' },
    { id: 'ip', label: 'IP host', placeholder: 'IP pas eksekusi' },
    { id: 'mulai', label: 'Mulai (mundurin 30 menit)', placeholder: '2026-01-31 00:00:00' },
    { id: 'selesai', label: 'Selesai', placeholder: '2026-01-31 23:59:59' },
    { id: 'logsource', label: 'Tipe log source firewall', placeholder: 'nama tipe di QRadar' },
    { id: 'sha256', label: 'SHA256 komponen', placeholder: 'hash dari alert' },
    { id: 'kategori_field', label: 'Properti kategori aplikasi', placeholder: 'nama properti di QRadar' }
  ],

  start: 'siapa',

  steps: {
    siapa: {
      title: 'Siapa yang jalanin, dan gimana caranya?',
      lead: 'Rentang 30 hari udah dipasang di query. Liat path, parent, sama command line-nya.',
      query: `
config case_sensitive = false timeframe = 30d
| dataset = xdr_data
| filter agent_hostname contains "{{hostname}}"
    and event_type = ENUM.PROCESS
    and (action_process_image_name ~= "(?i)(anydesk|rustdesk|teamviewer|ultraviewer)"
         or action_process_signature_vendor ~= "(?i)(anydesk|philandro|rustdesk|teamviewer)")
| fields _time, agent_ip_addresses as host_ips, action_process_image_name as child_process,
         action_process_image_path as child_process_path,
         action_process_image_command_line as child_cmdline,
         action_process_signature_vendor as child_signer,
         action_process_image_sha256 as child_sha256, actor_process_image_name as process,
         causality_actor_process_image_name as root_process, action_process_username as child_user
| sort asc _time`,
      why: {
        easy: 'Tool remote tuh aplikasi sah, jadi "malware atau bukan" nggak ngejawab apa-apa. Yang ditanya: siapa yang masang, dan lewat jalur resmi atau nggak.',
        tech: 'Filter vendor ditambahin jaga-jaga kalo exe-nya di-rename. Hostname pake `contains`, soalnya `=` di XQL harus sama persis.'
      },
      look: [
        ['child_process_path', 'Program Files berarti installed. Folder user atau drive lain berarti portable.'],
        ['process', '`explorer.exe` berarti user double-click sendiri.'],
        ['child_cmdline', 'Ada `--install` atau `--service`? Tanda dipasang sebagai service.'],
        ['_time', 'Catat semua waktu eksekusi, kepake di langkah sesi remote.']
      ],
      trap: 'Kalo alert-nya Detected (Scanned), file ketemu lewat scan, bukan pas dijalanin. Belum bukti pernah dipake. `contains` juga bisa nyangkut host lain: WS-01 ikut kena WS-010. Ketik hostname lengkap.',
      branches: [
        {
          label: 'Installed resmi, emang aplikasi standar IT',
          note: 'Path di Program Files dan ada riwayat install IT.',
          said: 'Tool-nya installed resmi dan termasuk aplikasi standar IT.',
          finding: 'Tool remote access pada host ini terpasang secara resmi dan termasuk aplikasi standar IT.',
          end: 'known'
        },
        {
          label: 'User double-click sendiri, parent explorer.exe',
          note: 'Biasanya portable dari folder user atau drive lain.',
          said: 'Dijalanin manual sama user, parent explorer.exe.',
          finding: 'Tool remote access dijalankan secara manual oleh user (parent explorer.exe) dan tidak termasuk aplikasi standar IT.',
          next: 'versi'
        },
        {
          label: 'Di-spawn process aneh, atau service SYSTEM tanpa riwayat IT',
          note: 'Script, Office, atau persistence. Eskalasi.',
          said: 'Di-spawn process nggak wajar, atau jalan sebagai service SYSTEM tanpa riwayat install IT.',
          finding: 'Tool remote access dijalankan oleh process yang tidak wajar atau berjalan sebagai service SYSTEM tanpa riwayat instalasi dari IT.',
          end: 'eskalasi'
        },
        {
          label: 'Kosong, file-nya cuma ada di disk',
          note: 'Biasanya alert Detected (Scanned).',
          said: 'Nggak ada process start, file cuma ada di disk.',
          finding: 'Tidak ditemukan eksekusi tool remote access pada host dalam 30 hari terakhir.',
          next: 'disk'
        }
      ]
    },

    disk: {
      title: 'Beneran nggak pernah jalan?',
      lead: 'Cek koneksi dari tool-nya sama jejak file-nya sebelum nyimpulin.',
      queries: [
        {
          label: 'Koneksi dari tool',
          text: `
config case_sensitive = false timeframe = 30d
| dataset = xdr_data
| filter agent_hostname contains "{{hostname}}"
| filter actor_process_image_name contains "{{tool}}"
| alter user = actor_effective_username, process = actor_process_image_name,
        process_path = actor_process_image_path, remote_domain = action_external_hostname
| comp count() as event_count, min(_time) as first_seen, max(_time) as last_seen
       by user, process, process_path, remote_domain
| sort desc last_seen`
        },
        {
          label: 'Jejak file',
          text: `
config case_sensitive = false timeframe = 30d
| dataset = xdr_data
| filter agent_hostname contains "{{hostname}}"
| filter event_type = ENUM.FILE and action_file_path contains "{{tool}}"
| alter process = actor_process_image_name, file_path = action_file_path, user = actor_effective_username
| comp count() as event_count, min(_time) as first_seen, max(_time) as last_seen by process, file_path, user
| sort asc first_seen`
        },
        {
          label: 'Data host mulai kapan',
          text: `
config case_sensitive = false timeframe = 30d
| dataset = xdr_data
| filter agent_hostname contains "{{hostname}}"
| alter hostname = agent_hostname
| comp min(_time) as first_seen, max(_time) as last_seen by hostname`
        }
      ],
      look: [
        ['remote_domain relay', 'Misal `net.anydesk.com`. Berarti pernah konek, severity naik.'],
        ['Jejak file kosong', 'Kemungkinan file-nya udah ada sebelum data host ini mulai kecatat.'],
        ['first_seen host', 'Kalo baru beberapa hari, bukti "nggak pernah jalan" ikut pendek.']
      ],
      trap: 'Nulis "tidak pernah dijalankan" tanpa batas waktu. Yang bener: tidak ditemukan eksekusi sejak tanggal data host-nya mulai.',
      branches: [
        {
          label: 'Nggak ada process maupun koneksi',
          said: 'Cuma ada di disk, nggak ada koneksi.',
          finding: 'Tidak ditemukan process maupun koneksi dari tool tersebut pada data yang tersedia. File hanya tersimpan di disk.',
          next: 'fleet'
        },
        {
          label: 'Ternyata ada process atau koneksi',
          said: 'Ternyata ada jejak process atau koneksi.',
          finding: 'Ditemukan jejak process atau koneksi dari tool tersebut.',
          next: 'versi'
        }
      ]
    },

    versi: {
      title: 'Versi berapa, dan punya CVE apa?',
      lead: 'Langkah ini nggak pake query. Yang dicek exe utamanya, bukan DLL.',
      manual: [
        'Ambil `child_sha256` exe utama dari langkah sebelumnya, terus cek di VirusTotal tab Details, bagian File Version Information.',
        'Perhatiin juga tag `revoked-cert`. Buat AnyDesk, signer philandro Software GmbH tuh nama lama perusahaannya, artinya build lama.',
        'Abis dapet versinya, cocokin ke daftar CVE vendor. Cocokin CVE ke versi, bukan ke nama file.'
      ],
      why: {
        easy: 'Satu DLL yang sama bisa dipake di banyak versi. Kalo nebak versi dari DLL, lo bisa ngejar CVE yang salah.',
        tech: 'CVE cuma berlaku di rentang versi tertentu. Hipotesis dari nama file bisa gugur begitu versinya ketauan.'
      },
      trap: 'Di laporan tulis "versi outdated dengan CVE publik", bukan "sudah ter-exploit". Punya CVE belom tentu udah dipake.',
      ask: 'Versinya gimana?',
      branches: [
        {
          label: 'Versi lama, ada CVE publik atau cert revoked',
          note: 'Catat versi sama CVE-nya buat laporan.',
          said: 'Versi lama, ada CVE publik atau certificate revoked.',
          finding: 'Versi yang digunakan sudah lama dan memiliki CVE publik atau certificate yang sudah di-revoke.',
          next: 'sesi'
        },
        {
          label: 'Versi terbaru, nggak ada CVE yang cocok',
          note: 'Tetep lanjut, otorisasinya belom kejawab.',
          said: 'Versi terbaru, nggak ada CVE yang cocok.',
          finding: 'Versi yang digunakan merupakan versi terbaru tanpa CVE publik yang relevan.',
          next: 'sesi'
        }
      ]
    },

    sesi: {
      title: 'Sempet dipake remote atau nggak?',
      lead: 'Cek berurutan dari tab kiri ke kanan. Telemetry kosong bukan berarti nggak ada sesi.',
      queries: [
        {
          label: 'Koneksi di Cortex',
          text: `
config case_sensitive = false timeframe = 30d
| dataset = xdr_data
| filter agent_hostname contains "{{hostname}}"
    and event_type = ENUM.NETWORK
    and (actor_process_image_name ~= "(?i)(anydesk|rustdesk|teamviewer)"
         or action_remote_port in (6568, 7070, 5938, 21115, 21116, 21117, 21118, 21119))
| fields _time, actor_process_image_name as process, action_remote_ip as remote_ip,
         action_remote_port as remote_port, action_external_hostname as remote_domain
| sort asc _time`
        },
        {
          label: 'Port khas di QRadar',
          text: `
SELECT DATEFORMAT(devicetime,'yyyy-MM-dd HH:mm:ss') AS event_time,
       LOGSOURCENAME(logsourceid) AS log_source,
       destinationip, destinationport,
       QIDNAME(qid) AS event_name,
       UTF8(payload) AS raw
FROM events
WHERE sourceip = '{{ip}}'
  AND destinationport IN (6568, 7070, 5938, 21115, 21116, 21117, 21118, 21119)
ORDER BY devicetime ASC
START '{{mulai}}' STOP '{{selesai}}'`
        },
        {
          label: 'Jendela waktu di QRadar',
          text: `
SELECT destinationip, destinationport,
       LOGSOURCENAME(logsourceid) AS log_source,
       COUNT(*) AS event_count,
       DATEFORMAT(MIN(devicetime), 'yyyy-MM-dd HH:mm:ss') AS first_seen,
       DATEFORMAT(MAX(devicetime), 'yyyy-MM-dd HH:mm:ss') AS last_seen
FROM events
WHERE sourceip = '{{ip}}'
  AND LOGSOURCETYPENAME(devicetype) ILIKE '%{{logsource}}%'
  AND NOT INCIDR('10.0.0.0/8', destinationip)
  AND NOT INCIDR('192.168.0.0/16', destinationip)
GROUP BY destinationip, destinationport, logsourceid
ORDER BY event_count DESC
START '{{mulai}}' STOP '{{selesai}}'`
        }
      ],
      why: {
        easy: 'Tool yang cuma nongkrong beda ceritanya sama tool yang udah dipake orang luar buat masuk. Ini yang nentuin kasusnya policy atau insiden.',
        tech: 'Cari pake port khas dan jendela waktu (sekitar 30 menit abis tiap eksekusi), bukan nama aplikasi. Nama aplikasi bisa kosong kalo application control di firewall nggak aktif.'
      },
      look: [
        ['AnyDesk', 'Port 6568 (relay), 7070 (direct). Bisa fallback ke 443.'],
        ['RustDesk', 'Port 21115 sampai 21119.'],
        ['TeamViewer', 'Port 5938. Bisa fallback ke 443 dan 80.'],
        ['Sesi remote', 'Sesi panjang (lebih dari 300 detik), byte gede, cuma muncul pas tool jalan.'],
        ['Sesi harian', 'Muncul di jam kerja beberapa hari berturut-turut berarti beneran dipake.'],
        ['Bukan sesi', 'Polling pendek berulang yang tetep ada di luar jam eksekusi, atau DNS doang.']
      ],
      trap: 'Sebelum nyimpulin "nggak ada sesi": pastiin IP host pas eksekusi sama kayak yang lo pake (DHCP bisa ganti), host nggak lagi di jaringan luar, dan IP-nya emang kecatat di log firewall. Agent juga nggak nyatet semua koneksi. Jam di hasil itu jam device, sedangkan Mulai dan Selesai nyaring jam QRadar yang bisa telat belasan menit. Jam device kosong atau ngaco? Ganti `devicetime` ke `starttime`.',
      branches: [
        {
          label: 'Ada sesi ke IP nggak dikenal atau di luar jam kerja',
          note: 'Sesi panjang, byte gede. Eskalasi.',
          said: 'Ada sesi remote ke IP nggak dikenal atau di luar jam kerja.',
          finding: 'Ditemukan indikasi sesi remote ke IP yang tidak dikenal atau di luar jam kerja.',
          end: 'eskalasi'
        },
        {
          label: 'Sesi harian di jam kerja, beberapa hari',
          note: 'Dipake beneran. Cari siapa pemakainya.',
          said: 'Ada sesi harian di jam kerja selama beberapa hari.',
          finding: 'Ditemukan sesi remote berulang pada jam kerja selama beberapa hari, menandakan tool digunakan secara aktif.',
          next: 'pemakai'
        },
        {
          label: 'Nggak ada bukti sesi',
          note: 'Kosong, DNS doang, atau polling pendek aplikasi lain.',
          said: 'Nggak ada bukti sesi remote di Cortex maupun firewall.',
          finding: 'Tidak ditemukan sesi remote pada telemetry Cortex XDR maupun log firewall.',
          next: 'fleet'
        }
      ]
    },

    pemakai: {
      title: 'IP itu dipake siapa?',
      lead: 'Cocokin IP host ke user lewat event logon domain di jam sesi.',
      lang: 'AQL · QRadar',
      query: `
SELECT DATEFORMAT(devicetime,'yyyy-MM-dd HH:mm:ss') AS event_time,
       username, "EventID" AS event_id,
       LOGSOURCENAME(logsourceid) AS log_source
FROM events
WHERE sourceip = '{{ip}}'
  AND "EventID" IN ('4624', '4768', '4769')
ORDER BY devicetime ASC
START '{{mulai}}' STOP '{{selesai}}'`,
      why: 'IP cuma nunjuk device. Yang ditanya di laporan: akun siapa yang lagi make device itu pas sesi jalan.',
      look: [
        ['4624', 'Logon berhasil.'],
        ['4768, 4769', 'Tiket Kerberos. Nunjuk akun yang aktif dari IP itu.']
      ],
      trap: 'Akun generik yang dipake bareng bikin atribusi lemah. Jangan nunjuk satu orang dari situ. Hasil kosong atau error? Cek nama properti EventID di QRadar (bisa "Event ID") dan tipenya: coba tanpa kutip, `IN (4624, 4768, 4769)`.',
      branches: [
        {
          label: 'Akun personal',
          said: 'IP-nya nyambung ke akun personal.',
          finding: 'IP host pada jam sesi terhubung ke akun domain personal.',
          next: 'fleet'
        },
        {
          label: 'Akun generik bersama, atau nggak ada logon',
          said: 'Cuma akun generik bersama, atau nggak ada event logon.',
          finding: 'IP host pada jam sesi hanya terhubung ke akun generik bersama atau tidak ditemukan event logon, sehingga atribusi pengguna lemah.',
          next: 'fleet'
        }
      ]
    },

    fleet: {
      title: 'Host lain ada yang pake juga?',
      lead: 'Ini yang ngubah satu kasus jadi temuan fleet.',
      queries: [
        {
          label: 'Process di host lain',
          text: `
config case_sensitive = false timeframe = 30d
| dataset = xdr_data
| filter event_type = ENUM.PROCESS
    and action_process_image_name ~= "(?i){{tool}}"
| alter hostname = agent_hostname, child_process_path = action_process_image_path,
        child_sha256 = action_process_image_sha256, child_user = action_process_username
| comp count() as exec_count, min(_time) as first_seen, max(_time) as last_seen
    by hostname, child_process_path, child_sha256, child_user
| sort desc exec_count`
        },
        {
          label: 'Hash komponen',
          text: `
config case_sensitive = false timeframe = 30d
| dataset = xdr_data
| filter event_type = ENUM.FILE
| filter action_file_sha256 = "{{sha256}}"
| alter hostname = agent_hostname, file_path = action_file_path
| comp min(_time) as first_seen, max(_time) as last_seen by hostname, file_path
| sort asc first_seen`
        },
        {
          label: 'Remote.Access di QRadar',
          text: `
SELECT sourceip, UNIQUECOUNT(destinationip) AS ip_count, COUNT(*) AS event_count,
       DATEFORMAT(MIN(devicetime), 'yyyy-MM-dd HH:mm:ss') AS first_seen,
       DATEFORMAT(MAX(devicetime), 'yyyy-MM-dd HH:mm:ss') AS last_seen
FROM events
WHERE "{{kategori_field}}" = 'Remote.Access'
  AND LOGSOURCETYPENAME(devicetype) ILIKE '%{{logsource}}%'
GROUP BY sourceip
ORDER BY event_count DESC
START '{{mulai}}' STOP '{{selesai}}'`
        }
      ],
      why: 'Kalo tool yang sama ada di banyak host, lebih masuk akal satu tiket temuan buat semuanya plus usulan blokir di level fleet, daripada nutup satu-satu.',
      look: [
        ['hostname', 'Ada host lain selain yang lagi lo pegang?'],
        ['child_sha256', 'Hash sama berarti file yang sama, kemungkinan disebar dari satu sumber.'],
        ['file_path', 'DLL komponen kayak `gcapi.dll` AnyDesk bisa nongol di path tanpa nama tool, misal folder backup. Cocokin hash-nya ke kasus lama.'],
        ['Remote.Access', 'Kategori aplikasi, bukan satu nama tool. Nangkep host tanpa agent juga.']
      ],
      branches: [
        {
          label: 'Ada host lain yang pake tool yang sama',
          note: 'Satu tiket temuan, helpdesk per device.',
          said: 'Ada host lain yang pake tool yang sama.',
          finding: 'Tool yang sama juga ditemukan pada host lain.',
          end: 'policy-fleet'
        },
        {
          label: 'Cuma host ini',
          said: 'Host lain nggak ada yang pake, cuma host ini.',
          finding: 'Tool yang sama tidak ditemukan pada host lain.',
          end: 'policy'
        }
      ]
    }
  },

  ends: {
    known: {
      title: 'Tool resmi, tercatat sebagai known.',
      lead: 'Nggak ada yang perlu diremove. Pastiin aja versinya tetep update.',
      verdict: 'False Positive',
      next: [
        'Catat sebagai aplikasi known.',
        'Cek versinya masih yang terbaru.',
        'Kalo alert-nya dari block list, usulin hash komponennya dikeluarin.'
      ]
    },
    eskalasi: {
      title: 'Ini bukan sekadar policy. Eskalasi.',
      lead: 'Ada tanda tool-nya dipasang atau dipake pihak lain.',
      verdict: 'Belum ditutup, kandidat True Positive',
      next: [
        'Eskalasi ke L2 sekarang, bawa hasil query lo.',
        'Pertimbangin isolate endpoint.',
        'Anggep kemungkinan persistence sampe kebukti sebaliknya.'
      ]
    },
    policy: {
      title: 'Tool nggak terotorisasi, tanpa tanda intrusi.',
      lead: 'Arahnya ke pelanggaran policy, bukan intrusi. Verdict akhir tetep lo yang pegang.',
      verdict: 'True Positive, policy violation',
      next: [
        'Block hash exe utamanya, bukan cuma DLL komponennya.',
        'Bikin tiket remove ke helpdesk. Hindarin wording yang nuduh user, fokus ke kondisi device dan risikonya.',
        'Cuma ada di disk? Severity condong Low, dan tiketnya minta hapus folder, bukan uninstall.',
        'Teks tiket jangan pake tanda kutip dua. Backslash di path ditulis dobel, misal `C:\\\\Users`. Salah format bikin responder nolak dengan HTTP 400.',
        'Konfirmasi kebutuhan kerjanya ke user dan atasannya.'
      ]
    },
    'policy-fleet': {
      title: 'Tool nggak terotorisasi, dan ada di lebih dari satu host.',
      lead: 'Masih policy violation, tapi skalanya fleet.',
      verdict: 'True Positive, policy violation',
      next: [
        'Satu tiket temuan buat semua host. Tiket helpdesk dipecah per device kalo PIC-nya beda.',
        'Cuma ada di disk? Tiketnya minta hapus folder, bukan uninstall.',
        'Block hash exe utamanya dan usulin blokir di level fleet.',
        'Teks tiket jangan pake tanda kutip dua. Backslash di path ditulis dobel, misal `C:\\\\Users`. Salah format bikin responder nolak dengan HTTP 400.',
        'Konfirmasi kebutuhan kerjanya ke tiap user dan atasannya.'
      ]
    }
  }
});
