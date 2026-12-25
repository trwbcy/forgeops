ForgeOps.addFlow({
  id: 'common-web-attack-detected',
  title: 'Common Web Attack Detected',
  sub: 'Rule QRadar, termasuk versi Extended',
  keys: 'qradar web attack scanner recon exploit env git phpinfo boaform proxyshell proxynotshell viewstate sqli xss traversal lfi rce command injection wordpress waf 404 200 soft 404 spam komentar',

  inputs: [
    { id: 'ip', label: 'IP penyerang', placeholder: '203.0.113.10' },
    { id: 'path', label: 'Potongan path', placeholder: '/.env' },
    { id: 'mulai', label: 'Mulai (mundurin 30 menit)', placeholder: '2026-01-31 00:00:00' },
    { id: 'selesai', label: 'Selesai', placeholder: '2026-01-31 23:59:59' },
    { id: 'ukuran', label: 'Ukuran respons', placeholder: 'dari kolom resp_size' },
    { id: 'logsource', label: 'Nama log source', placeholder: 'dari kolom log_source' },
    { id: 'hostname', label: 'Hostname server', placeholder: 'SRV-CONTOH-01' }
  ],

  start: 'sumber',

  steps: {
    sumber: {
      title: 'IP di alert itu beneran penyerangnya?',
      lead: 'Isi potongan path dari alert. Bandingin kolom sourceip sama IP yang ada di raw.',
      lang: 'AQL · QRadar',
      query: `
SELECT DATEFORMAT(devicetime, 'yyyy-MM-dd HH:mm:ss') AS event_time,
       LOGSOURCENAME(logsourceid) AS log_source,
       sourceip, destinationip,
       UTF8(payload) AS raw
FROM events
WHERE UTF8(payload) ILIKE '%{{path}}%'
  AND LOGSOURCETYPENAME(devicetype) <> 'SIM Audit'
ORDER BY devicetime ASC
START '{{mulai}}' STOP '{{selesai}}'`,
      why: {
        easy: 'Kurir nganter paket titipan. Yang keliatan di pintu mukanya si kurir, padahal pengirimnya orang lain.',
        tech: 'Di belakang reverse proxy, CDN, atau kolektor log, `sourceip` isinya IP perantara. IP aslinya ada di raw, atau di baris lain di detik yang sama.'
      },
      look: [
        ['sourceip = destinationip', 'Hop reverse proxy. Cari baris lain dengan path dan detik yang sama.'],
        ['src_ip=, X-Forwarded-For', 'IP asli kalo log-nya dari WAF atau di belakang CDN.'],
        ['127.0.0.1, IP private', 'Health check, proxy internal, atau scanner internal.']
      ],
      trap: 'Langsung block `sourceip`. Kalo itu IP CDN atau proxy sendiri, yang kena block malah user beneran. Jam di hasil itu jam device, Mulai dan Selesai nyaring jam QRadar yang bisa telat belasan menit.',
      ask: 'IP-nya gimana?',
      branches: [
        {
          label: 'IP publik, cocok sama raw',
          finding: 'Request ke {{path}} tercatat berasal dari {{ip}}.',
          next: 'isi'
        },
        {
          label: 'IP perantara, IP aslinya ketemu',
          note: 'Ganti kolom IP pake IP asli itu dulu.',
          finding: 'Source IP pada alert merupakan perangkat perantara. IP asal request ke {{path}} adalah {{ip}}.',
          next: 'isi'
        },
        {
          label: 'Localhost atau IP internal, polanya rutin',
          note: 'Misal health check tiap beberapa menit.',
          finding: 'Request berasal dari localhost atau IP internal dengan pola rutin.',
          end: 'internal'
        },
        {
          label: 'Scanner internal yang terdaftar',
          finding: 'Request berasal dari scanner internal yang terdaftar.',
          end: 'scanner'
        }
      ]
    },

    isi: {
      title: 'IP ini ngapain aja?',
      lead: 'Liat semua request-nya, bukan cuma yang mancing alert.',
      queries: [
        {
          label: 'Access log',
          text: `
SELECT DATEFORMAT(devicetime, 'yyyy-MM-dd HH:mm:ss') AS event_time,
       method, "URL Path" AS url_path,
       QIDNAME(qid) AS response,
       "User Agent" AS user_agent,
       destinationip, LOGSOURCENAME(logsourceid) AS log_source
FROM events
WHERE sourceip = '{{ip}}'
  AND "URL Path" IS NOT NULL
ORDER BY devicetime ASC
START '{{mulai}}' STOP '{{selesai}}'`
        },
        {
          label: 'Log WAF (src_ip di payload)',
          text: `
SELECT DATEFORMAT(devicetime, 'yyyy-MM-dd HH:mm:ss') AS event_time,
       REPLACEFIRST('(?s).*\\bdomain="([^"]*)".*', UTF8(payload), '$1') AS target_domain,
       REPLACEFIRST('(?s).*\\burl="([^"]*)".*', UTF8(payload), '$1') AS url_path,
       REPLACEFIRST('(?s).*\\bhttp_status="?(\\d+).*', UTF8(payload), '$1') AS status_code,
       REPLACEFIRST('(?s).*\\bhttp_user_agent="([^"]*)".*', UTF8(payload), '$1') AS user_agent
FROM events
WHERE UTF8(payload) ILIKE '%src_ip="{{ip}}"%'
ORDER BY devicetime ASC
START '{{mulai}}' STOP '{{selesai}}'`
        }
      ],
      why: 'Rule-nya nyala dari potongan kata di URL. Kata yang sama bisa muncul di halaman biasa, jadi yang dinilai isi request-nya, bukan nama alert-nya.',
      look: [
        ['CSS, JS, gambar di menit yang sama', 'Browser atau crawler lagi buka halaman.'],
        ['passkey-endpoints, wp-json', 'Path publik yang sering mancing rule. PDF di `wp-content/uploads` juga.'],
        ['columns[0][data], draw, regex', 'Tabel di CMS (DataTables). Wajar kalo nilai search-nya bersih.'],
        ['Path produk yang nggak dipake', 'Panel router, Exchange, atau WordPress di server lain: scanner.']
      ],
      trap: 'Nilai dari reputasi doang. VirusTotal 0 bukan bukti aman, IP cloud bukan bukti jahat. Isi POST juga nggak kecatat di access log, jadi cek log WAF. Kolom kosong atau error? Cek nama properti "URL Path" dan "User Agent" di QRadar.',
      branches: [
        {
          label: 'Ada payload, atau nyari file dan panel sensitif',
          note: '`../`, `union select`, `.env`, `.git`, `/boaform/`, `__VIEWSTATE`.',
          finding: 'Request memuat payload serangan atau mencari file dan panel sensitif.',
          next: 'respons'
        },
        {
          label: 'Cuma buka halaman dan file publik',
          finding: 'Seluruh request dari {{ip}} hanya mengakses halaman dan file publik, tanpa payload serangan.',
          end: 'fp'
        },
        {
          label: 'Spam di form komentar atau kontak',
          note: 'Teks promosi, tanpa payload.',
          finding: 'Request berupa pengiriman spam otomatis ke form, tanpa payload eksploitasi.',
          end: 'spam'
        }
      ]
    },

    respons: {
      title: 'Server-nya jawab apa?',
      lead: 'Liat kode respons per path. Catet resp_size sama log_source-nya, kepake di langkah berikutnya.',
      lang: 'AQL · QRadar',
      query: `
SELECT "URL Path" AS url_path, QIDNAME(qid) AS response,
       REPLACEFIRST('(?s).*" \\d{3} (\\d+).*', UTF8(payload), '$1') AS resp_size,
       LOGSOURCENAME(logsourceid) AS log_source,
       COUNT(*) AS event_count,
       DATEFORMAT(MIN(devicetime), 'yyyy-MM-dd HH:mm:ss') AS first_seen
FROM events
WHERE sourceip = '{{ip}}'
  AND "URL Path" IS NOT NULL
GROUP BY url_path, response, resp_size, log_source
ORDER BY event_count DESC
START '{{mulai}}' STOP '{{selesai}}'`,
      look: [
        ['400, 403, 404, 405', 'Ditolak, atau path-nya emang nggak ada.'],
        ['200', 'Belom tentu tembus. Banyak web jawab 200 buat halaman nggak ketemu.'],
        ['301, 302', 'Cek ujungnya. Ke HTTPS atau halaman login itu biasa.'],
        ['alerted di log WAF', 'Cuma kecatat, bukan diblokir.'],
        ['resp_size isinya satu baris log', 'Formatnya beda, ukurannya nggak kebaca.']
      ],
      trap: 'Nganggep 404 pasti aman. Itu berlaku kalo dia nyari file atau panel. Kalo payload-nya nyoba jalanin command, tetep cek ke server.',
      branches: [
        {
          label: 'Ditolak, dan cuma nyari file atau panel',
          note: '400, 403, 404, atau 405.',
          finding: 'Server menolak request atau path yang dituju tidak tersedia.',
          next: 'kampanye'
        },
        {
          label: '200, 301, atau 302',
          finding: 'Server memberikan respons 200 atau redirect.',
          next: 'soft404'
        },
        {
          label: '5xx, 499, atau payload-nya jalanin command',
          note: 'Apa pun kode responsnya, kalo isinya `wget`, `sh`, atau deserialization.',
          finding: 'Request memuat payload eksekusi command atau memicu respons error dari server.',
          next: 'server'
        }
      ]
    },

    soft404: {
      title: '200-nya beneran, atau halaman default?',
      lead: 'Cari path lain yang dapet ukuran respons yang sama persis di server itu.',
      lang: 'AQL · QRadar',
      query: `
SELECT DATEFORMAT(devicetime, 'yyyy-MM-dd HH:mm:ss') AS event_time,
       sourceip, "URL Path" AS url_path,
       QIDNAME(qid) AS response
FROM events
WHERE LOGSOURCENAME(logsourceid) ILIKE '%{{logsource}}%'
  AND UTF8(payload) ILIKE '%" 200 {{ukuran}} %'
ORDER BY devicetime DESC
LIMIT 200
LAST 24 HOURS`,
      why: {
        easy: 'Resepsionis yang selalu bilang "iya" ke semua orang, termasuk yang nanya ruangan yang nggak ada. "Iya"-nya nggak berarti apa-apa.',
        tech: 'Ini namanya soft 404. Aplikasi balikin halaman default dengan status 200 buat path apa pun, jadi ukurannya selalu sama.'
      },
      look: [
        ['Banyak path ngawur, ukurannya sama', 'Soft 404. Nggak ada yang kebuka.'],
        ['Halaman normal, ukurannya sama', 'Parameter injeksinya nggak ngaruh.'],
        ['Cuma path ini', 'File atau folder-nya kemungkinan beneran ada.']
      ],
      trap: 'Ngulang payload penyerang ke server buat ngetes. Cukup bandingin ukuran, atau buka path ngawur yang pasti nggak ada. Redirect? Ganti `200` di query pake kode aslinya.',
      branches: [
        {
          label: 'Ukurannya sama kayak path ngawur atau halaman normal',
          finding: 'Respons tersebut merupakan halaman default server dan bukan indikasi akses yang berhasil.',
          next: 'kampanye'
        },
        {
          label: 'File atau data sensitif beneran kebuka',
          note: 'Ukurannya beda sendiri.',
          finding: 'Ukuran respons berbeda dari halaman default, mengindikasikan file atau data sensitif dapat diakses.',
          end: 'bocor'
        },
        {
          label: 'Payload-nya jalanin command, ukurannya beda',
          finding: 'Respons terhadap payload eksekusi command berbeda dari halaman normal.',
          next: 'server'
        }
      ]
    },

    server: {
      title: 'Ada yang jalan di server abis itu?',
      lead: 'Set time picker dari 15 menit sebelum request sampe sekarang.',
      queries: [
        {
          label: 'Anak process web server',
          text: `
config case_sensitive = false
| dataset = xdr_data
| filter agent_hostname contains "{{hostname}}"
| filter event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START
| filter actor_process_image_name ~= "^(apache2|httpd|nginx|php|w3wp|java|tomcat|node)"
| alter process = actor_process_image_name, child_process = action_process_image_name,
        child_cmdline = action_process_image_command_line, child_user = action_process_username
| comp count() as exec_count, min(_time) as first_seen, max(_time) as last_seen
       by process, child_process, child_cmdline, child_user
| sort asc first_seen`
        },
        {
          label: 'Script baru di web root',
          text: `
config case_sensitive = false
| dataset = xdr_data
| filter agent_hostname contains "{{hostname}}"
| filter event_type = ENUM.FILE
| filter event_sub_type in (ENUM.FILE_CREATE_NEW, ENUM.FILE_WRITE, ENUM.FILE_RENAME)
| filter action_file_path ~= "[.](php|phtml|jsp|jspx|aspx|ashx)$"
| fields _time, actor_process_image_name as process, action_file_path as file_path,
         action_file_sha256 as file_sha256, actor_effective_username as user
| sort asc _time`
        },
        {
          label: 'Server ini ada agent-nya?',
          text: `
config case_sensitive = false timeframe = 30d
| dataset = xdr_data
| filter agent_hostname contains "{{hostname}}"
| alter hostname = agent_hostname
| comp min(_time) as first_seen, max(_time) as last_seen by hostname`
        }
      ],
      look: [
        ['child_process sama kayak process', 'Worker web server muter. Normal.'],
        ['sh, cmd, whoami, id, curl, wget', 'Command jalan dari web server. Naikin.'],
        ['first_seen', 'Muncul abis jam request, atau udah rutin dari dulu?']
      ],
      trap: 'Hasil kosong dari server yang nggak ada agent-nya bukan bukti aman. Cek tab ketiga dulu.',
      branches: [
        {
          label: 'Ada shell, tool recon, atau script baru',
          finding: 'Ditemukan process atau file script baru pada server setelah request tersebut.',
          end: 'tembus'
        },
        {
          label: 'Bersih, cuma process rutin',
          note: 'Agent-nya aktif di jam itu.',
          finding: 'Tidak ditemukan process maupun file script mencurigakan pada server setelah request tersebut.',
          next: 'kampanye'
        },
        {
          label: 'Server-nya nggak ada agent',
          finding: 'Server tujuan tidak memiliki telemetry endpoint.',
          next: 'stack'
        }
      ]
    },

    stack: {
      title: 'Payload-nya cocok sama aplikasi di server itu?',
      lead: 'Langkah ini nggak pake query. Bandingin produk yang diserang sama yang beneran dipake.',
      manual: [
        'Cari tau payload-nya buat produk apa. Contoh: `/boaform/` buat router GPON, `__VIEWSTATE` buat ASP.NET, `autodiscover.json` buat Exchange.',
        'Cocokin sama aplikasi di server: PHP, ASP.NET, Java, atau yang lain. Tanya pemiliknya kalo nggak yakin.',
        'Produknya cocok? Cek versinya masuk range CVE-nya atau nggak.'
      ],
      branches: [
        {
          label: 'Nggak cocok, dan responsnya ditolak',
          finding: 'Payload ditujukan untuk produk yang tidak digunakan pada server tujuan.',
          next: 'kampanye'
        },
        {
          label: 'Cocok, atau belom tau',
          finding: 'Server tujuan menggunakan produk yang ditargetkan atau belum dapat dipastikan.',
          end: 'belum-pasti'
        }
      ]
    },

    kampanye: {
      title: 'Ada IP lain yang nembak path yang sama?',
      lead: 'Scanner sering ganti-ganti IP. Mending sekalian di-block semua.',
      lang: 'AQL · QRadar',
      query: `
SELECT sourceip, COUNT(*) AS event_count,
       UNIQUECOUNT(destinationip) AS target_count,
       DATEFORMAT(MIN(devicetime), 'yyyy-MM-dd HH:mm:ss') AS first_seen,
       DATEFORMAT(MAX(devicetime), 'yyyy-MM-dd HH:mm:ss') AS last_seen
FROM events
WHERE "URL Path" ILIKE '%{{path}}%'
GROUP BY sourceip
ORDER BY event_count DESC
LAST 24 HOURS`,
      look: [
        ['Path, User-Agent, ukuran sama', 'Satu tool di belakang banyak IP.'],
        ['target_count gede', 'Nyisir banyak server, bukan ngincer satu.']
      ],
      trap: 'Bikin case dobel. Cari dulu IP-nya di TheHive, siapa tau udah ketangkep otomatis.',
      branches: [
        {
          label: 'Cuma IP ini',
          finding: 'Tidak ditemukan IP lain dengan pola yang sama dalam 24 jam terakhir.',
          end: 'tp'
        },
        {
          label: 'Ada IP lain dengan pola yang sama',
          finding: 'Ditemukan IP lain dengan pola request yang sama dalam 24 jam terakhir.',
          end: 'tp-banyak'
        }
      ]
    }
  },

  ends: {
    tp: {
      title: 'Serangannya beneran, tapi nggak tembus.',
      lead: 'Gagal bukan berarti False Positive. False Positive cuma buat yang emang bukan serangan.',
      verdict: 'True Positive',
      next: [
        'Block IP lewat responder. Pastiin job-nya sukses sebelum nulis "sudah diblokir".',
        'Kolom dampak: Information Leakage kalo nyari file kayak `.env` atau `.git`, Unauthorized Access kalo nyoba exploit atau panel admin.',
        'Baru nyari dan belom ngirim payload? Tulis CVE-nya sebagai terkait, bukan dieksploitasi.'
      ]
    },
    'tp-banyak': {
      title: 'Satu pola, banyak IP. Nggak ada yang tembus.',
      lead: 'Gagal bukan berarti False Positive. Tangani sebagai satu pola.',
      verdict: 'True Positive',
      next: [
        'Block semua IP di daftar lewat responder. Buang dulu IP CDN, proxy, dan scanner internal.',
        'Kolom dampak: Information Leakage kalo nyari file, Unauthorized Access kalo nyoba exploit atau panel admin.',
        'Closure note: path, target, kode respons, daftar IP, dan mana yang udah diblokir.'
      ]
    },
    fp: {
      title: 'Akses biasa, bukan serangan.',
      lead: 'Rule-nya kepancing kata di URL.',
      verdict: 'False Positive',
      next: [
        'Closure note satu kalimat: IP, path, kode respons, dan nggak ada payload.',
        'Nggak perlu block.',
        'Sering muncul? Usulin pengecualian path yang spesifik ke pemilik rule, misal `/.well-known/passkey-endpoints`.'
      ]
    },
    spam: {
      title: 'Spam form, bukan exploit.',
      lead: 'Aktivitasnya beneran otomatis dan nggak diinginkan.',
      verdict: 'True Positive',
      next: [
        'Closure note satu kalimat: IP, form yang dituju, dan nggak ada payload eksploitasi.',
        'Block IP lewat responder kalo asalnya hosting.',
        'Anjuran ke tim web: captcha atau rate limit di form itu.'
      ]
    },
    internal: {
      title: 'Trafik internal yang rutin.',
      lead: 'Health check atau hop proxy, bukan penyerang.',
      verdict: 'False Positive',
      next: ['Closure note: IP, path, User-Agent, dan jeda antar request.', 'Jangan block IP internal atau proxy.']
    },
    scanner: {
      title: 'Scanner internal yang terdaftar.',
      verdict: 'Security Testing',
      next: ['Cocokin jam alert sama jadwal scan ke pemilik scanner.', 'Closure note: IP scanner, target, dan jadwalnya.']
    },
    bocor: {
      title: 'Ada yang beneran kebuka. Eskalasi.',
      lead: 'Block IP doang nggak nyelesain. File-nya masih bisa diambil orang lain.',
      verdict: 'True Positive, eskalasi',
      next: [
        'Eskalasi ke L2 sekarang: URL, ukuran respons, jam, dan IP yang dapet 200.',
        'Cari IP lain yang pernah dapet respons sama di path itu.',
        'Isinya credential? Anggep udah bocor, usulin rotasi.',
        'Minta tim web nutup akses ke file-nya.'
      ]
    },
    tembus: {
      title: 'Kemungkinan tembus. Eskalasi sekarang.',
      lead: 'Ada yang jalan di server abis request itu.',
      verdict: 'True Positive, eskalasi',
      next: [
        'Eskalasi ke L2 sekarang: request, process, command line, file, dan jamnya.',
        'Webshell jangan dihapus dulu. Amankan path dan hash-nya.',
        'Shell-nya konek keluar? Lanjut flow Reverse Shell.',
        'Isolate server publik ikut keputusan L2. Block IP penyerang bisa duluan.'
      ]
    },
    'belum-pasti': {
      title: 'Belum bisa dibuktiin gagal. Eskalasi.',
      lead: 'Produknya cocok, tapi server-nya nggak keliatan dari XDR.',
      verdict: 'Belum ditutup, eskalasi ke L2',
      next: [
        'Block IP lewat responder duluan.',
        'Minta tim server cek process dan file baru di web root sejak jam request.',
        'Bawa payload, kode respons, dan versi aplikasinya kalo udah tau.'
      ]
    }
  }
});
