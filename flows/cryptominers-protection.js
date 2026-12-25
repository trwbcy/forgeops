ForgeOps.addFlow({
  id: 'cryptominers-protection',
  title: 'Cryptominers Protection',
  keys: 'crypto miner mining xmrig stratum pool monero scanner probe inbound',

  inputs: [
    { id: 'hostname', label: 'Hostname lengkap', placeholder: 'WS-CONTOH-01' },
    { id: 'remote_ip', label: 'IP sumber', placeholder: '203.0.113.10' },
    { id: 'mulai', label: 'Mulai (mundurin 30 menit)', placeholder: '2026-01-31 00:00:00' },
    { id: 'selesai', label: 'Selesai', placeholder: '2026-01-31 23:59:59' }
  ],

  start: 'arah',

  steps: {
    arah: {
      title: 'Koneksinya masuk atau keluar?',
      lead: 'Ada yang nyari miner di host ini, atau host ini yang nambang?',
      queries: [
        {
          label: 'Koneksi dengan IP sumber',
          text: `
config case_sensitive = false
| dataset = xdr_data
| filter agent_hostname contains "{{hostname}}"
| filter event_type = ENUM.NETWORK
| filter action_remote_ip = "{{remote_ip}}"
| alter direction = if(event_sub_type = ENUM.NETWORK_STREAM_ACCEPT, "inbound", if(event_sub_type = ENUM.NETWORK_STREAM_CONNECT, "outbound", "other")),
        process = actor_process_image_name, local_port = action_local_port, remote_port = action_remote_port
| comp count() as conn_count, min(_time) as first_seen, max(_time) as last_seen
       by direction, process, local_port, remote_port
| sort desc conn_count`
        },
        {
          label: 'Outbound ke port pool',
          text: `
config case_sensitive = false
| dataset = xdr_data
| filter agent_hostname contains "{{hostname}}"
| filter event_type = ENUM.NETWORK and event_sub_type = ENUM.NETWORK_STREAM_CONNECT
| filter action_remote_port in (3333, 4444, 5555, 14444)
| alter remote_ip = action_remote_ip, remote_port = action_remote_port, process = actor_process_image_name
| comp count() as conn_count, min(_time) as first_seen, max(_time) as last_seen
       by remote_ip, remote_port, process
| sort desc conn_count`
        }
      ],
      why: {
        easy: 'Orang ngetok pintu nanya "di sini ada tambang?" beda banget sama orang di dalem rumah yang lagi nambang.',
        tech: 'Scanner internet nyebar probe protokol stratum ke banyak IP buat nyari pool atau proxy miner. Di host yang ditanya, itu keliatan sebagai koneksi inbound.'
      },
      look: [
        ['inbound', 'Pihak luar yang konek ke host ini.'],
        ['outbound', 'Host ini yang konek keluar. Ke pool berarti nambang.'],
        ['process', 'Web server (`nginx`, `httpd`, `w3wp.exe`) atau `System` yang pegang socket inbound itu wajar.']
      ],
      trap: 'Nyamain alert miner sama ada miner. Probe stratum dari luar juga bisa mancing alert ini.',
      branches: [
        {
          label: 'Inbound doang, ke port layanan publik',
          finding: 'Koneksi dari {{remote_ip}} bersifat inbound ke port layanan publik host.',
          next: 'proses'
        },
        {
          label: 'Ada outbound di salah satu tab',
          note: 'Ke IP sumber, atau ke port pool di IP mana aja.',
          finding: 'Ditemukan koneksi outbound dari host ke {{remote_ip}} atau ke port yang umum dipakai mining pool.',
          end: 'tp'
        },
        {
          label: 'Kosong',
          note: 'Web server di belakang WAF atau LB bisa nyatet IP WAF, bukan IP scanner. Agent juga nggak nyatet semua koneksi.',
          finding: 'Tidak ditemukan koneksi dengan {{remote_ip}} maupun koneksi outbound ke port mining pool pada telemetry host.',
          next: 'proses'
        }
      ]
    },

    proses: {
      title: 'Ada process miner di host ini?',
      lead: 'Cari flag miner di command line dan script baru di web root. Rentang 30 hari udah dipasang di query.',
      queries: [
        {
          label: 'Flag miner',
          text: `
config case_sensitive = false timeframe = 30d
| dataset = xdr_data
| filter agent_hostname contains "{{hostname}}"
| filter event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START
| alter cmd_lower = lowercase(action_process_image_command_line)
| filter cmd_lower contains "stratum+tcp" or cmd_lower contains "--donate-level"
      or cmd_lower contains "-o pool" or cmd_lower contains "xmrig"
| fields _time, actor_process_image_name as process, action_process_image_name as child_process,
         action_process_image_path as child_process_path, action_process_image_command_line as child_cmdline,
         action_process_image_sha256 as child_sha256, action_process_signature_vendor as child_signer
| sort asc _time`
        },
        {
          label: 'Script di web root',
          text: `
config case_sensitive = false timeframe = 30d
| dataset = xdr_data
| filter agent_hostname contains "{{hostname}}"
| filter event_type = ENUM.FILE
| filter actor_process_image_name ~= "(?i)^(httpd|nginx|w3wp|php-fpm|java)"
| filter action_file_path ~= "(?i)[.](php|jsp|jspx|aspx|ashx)$"
| filter event_sub_type in (ENUM.FILE_CREATE_NEW, ENUM.FILE_WRITE, ENUM.FILE_RENAME)
| alter file_event = if(event_sub_type = ENUM.FILE_WRITE, "write",
                     if(event_sub_type = ENUM.FILE_CREATE_NEW, "create", "rename"))
| fields _time, file_event, actor_process_image_name as process, action_file_path as file_path,
         action_file_sha256 as file_sha256
| sort asc _time`
        }
      ],
      why: 'Miner butuh alamat pool dan wallet di command line atau config. Flag kayak `--donate-level` hampir cuma ada di XMRig dan turunannya. Di web server, pintu masuknya sering webshell.',
      look: [
        ['file_path', 'File script baru di web root (`/var/www`, `inetpub`) itu kandidat webshell.'],
        ['file_event', 'Cuma create, write, rename. Open dibuang, soalnya web server buka script di tiap request.']
      ],
      trap: 'Kosong cuma ngebuktiin nggak ada miner kalo host-nya emang ngirim telemetry process. Cek ada event PROCESS lain di jam yang sama.',
      branches: [
        {
          label: 'Ada process dengan string stratum atau flag miner',
          finding: 'Ditemukan process dengan parameter mining (stratum atau flag miner) pada command line.',
          end: 'tp'
        },
        {
          label: 'Ada file script baru di web root',
          note: 'Kandidat webshell.',
          finding: 'Ditemukan file script baru di web root yang ditulis oleh process web server, kandidat webshell.',
          end: 'tp'
        },
        {
          label: 'Nggak ada process miner, outbound web server ke pool, maupun webshell',
          note: 'Outbound ke pool dicek di tab kedua langkah arah.',
          finding: 'Tidak ditemukan process mining, koneksi outbound web server ke mining pool, maupun webshell, sementara telemetry host berjalan normal.',
          next: 'sumber'
        }
      ]
    },

    sumber: {
      title: 'IP sumbernya nyisir target lain?',
      lead: 'Cek reputasi IP-nya, terus liat di QRadar dia nyentuh berapa IP dan port.',
      lang: 'AQL · QRadar',
      query: `
SELECT sourceip, UNIQUECOUNT(destinationip) AS ip_count, UNIQUECOUNT(destinationport) AS port_count,
       COUNT(*) AS event_count,
       DATEFORMAT(MIN(devicetime), 'yyyy-MM-dd HH:mm:ss') AS first_seen,
       DATEFORMAT(MAX(devicetime), 'yyyy-MM-dd HH:mm:ss') AS last_seen
FROM events
WHERE sourceip = '{{remote_ip}}'
GROUP BY sourceip
START '{{mulai}}' STOP '{{selesai}}'`,
      look: [
        ['ip_count, port_count gede', 'Scanner internet yang nyisir banyak IP publik dan port.'],
        ['Reputasi', 'Cek di AbuseIPDB, GreyNoise, atau VirusTotal. Label scanner atau mass-scan itu cocok.']
      ],
      trap: 'Jangan submit IP atau log internal ke layanan publik. Yang dicek cuma IP sumber publiknya. Di sebagian log source, sourceip itu IP relay atau router, bukan IP penyerang. Hasilnya aneh? Cek IP asli di payload. Jam di hasil itu jam device, sedangkan Mulai dan Selesai nyaring jam QRadar yang bisa telat belasan menit. Jam device kosong atau ngaco? Ganti `devicetime` ke `starttime`.',
      branches: [
        {
          label: 'Nyisir banyak IP dan port, reputasi scanner',
          finding: 'IP {{remote_ip}} melakukan pemindaian ke banyak IP publik dan port, dengan reputasi sebagai scanner internet.',
          end: 'known'
        },
        {
          label: 'Cuma nyentuh host ini, atau reputasi nggak jelas',
          finding: 'IP {{remote_ip}} hanya menargetkan host ini atau reputasinya tidak dapat dipastikan.',
          end: 'eskalasi'
        }
      ]
    }
  },

  ends: {
    known: {
      title: 'Probe dari luar, bukan miner di host ini.',
      lead: 'Probe dari luar yang berulang, tanpa bukti miner atau webshell.',
      verdict: 'Known Issue',
      next: [
        'Closure note: arah inbound, process pemilik socket, nggak ada process miner, outbound ke pool, maupun webshell, plus hasil sisir IP sumber.',
        'Catet pola probe dan IP sumbernya di register biar case berikutnya cepet.',
        'Usulin block IP sumber di perimeter kalo masih aktif. Opsional, bukan syarat nutup.'
      ]
    },
    tp: {
      title: 'Ada miner atau webshell di host ini.',
      lead: 'Process miner, koneksi keluar ke pool, atau webshell.',
      verdict: 'True Positive, eskalasi',
      next: [
        'Eskalasi ke L2, bawa process, command line, hash, dan pool atau IP tujuan.',
        'Webshell: jangan dihapus dulu. Amankan path dan hash-nya buat L2.',
        'Kalo host-nya web server publik, cari jalur masuknya: exploit aplikasi web atau credential bocor.',
        'Isolate atau matiin process-nya sesuai keputusan L2. Catet alasannya di tiket.'
      ]
    },
    eskalasi: {
      title: 'Belum bisa dipastiin. Eskalasi.',
      lead: 'Nggak ada miner, tapi sumbernya nggak keliatan kayak scanner biasa.',
      verdict: 'Belum ditutup, eskalasi ke L2',
      next: [
        'Bawa hasil arah koneksi, cek process miner, dan sisir IP sumber.',
        'Siapin satu pertanyaan spesifik buat L2.'
      ]
    }
  }
});
