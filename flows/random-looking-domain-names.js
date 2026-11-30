ForgeOps.addFlow({
  id: 'random-looking-domain-names',
  title: 'Random-Looking Domain Names',
  sub: 'Domain acak, kemungkinan DGA',
  keys: 'dga domain generation algorithm acak random dns nxdomain c2',

  inputs: [
    { id: 'hostname', label: 'Hostname lengkap', placeholder: 'WS-CONTOH-01' },
    { id: 'domain', label: 'Domain acak', placeholder: 'xk7qpz2mvb.com' },
    { id: 'domain_induk', label: 'Domain induk', placeholder: 'blob.core.windows.net' },
    { id: 'proses', label: 'Proses peminta', placeholder: 'contoh.exe' },
    { id: 'remote_ip', label: 'IP hasil resolve', placeholder: '203.0.113.10' }
  ],

  start: 'peminta',

  steps: {
    peminta: {
      title: 'Siapa yang minta domain-nya?',
      lead: 'Process lebih penting dari domainnya.',
      query: `
dataset = xdr_data
| filter agent_hostname contains "{{hostname}}"
| filter action_external_hostname contains "{{domain}}"
| alter event = if(event_type = ENUM.NETWORK, "network", "other")
| fields _time, event, actor_process_image_name as process,
         actor_process_image_path as process_path, actor_process_signature_vendor as process_signer,
         action_external_hostname as remote_domain, action_remote_ip as remote_ip, action_remote_port as remote_port,
         causality_actor_process_image_name as root_process, actor_effective_username as user
| sort asc _time`,
      why: {
        easy: 'Malware yang nggak nyimpen alamat bosnya. Tiap hari dia ngarang daftar alamat pake rumus, terus nyoba satu-satu.',
        tech: 'Teknik DGA bikin alamat C2 susah diblokir. Tapi domain acak juga normal banget di CDN, cloud storage, dan telemetry.'
      },
      look: [
        ['process_path', 'Temp atau AppData? Curiga.'],
        ['process_signer', 'Kosong berarti unsigned.'],
        ['process', '`notepad.exe` atau `rundll32.exe` yang minta domain nggak ada urusannya sama web.']
      ],
      trap: 'Nganggep browser pasti aman. Ekstensi jahat juga jalan di dalem browser.',
      branches: [
        {
          label: 'Unsigned, dari Temp atau AppData, atau nggak dikenal',
          finding: 'Domain acak {{domain}} diminta oleh process unsigned, berjalan dari folder user-writable, atau tidak dikenal.',
          end: 'eskalasi'
        },
        {
          label: 'Process sistem yang nggak ada urusan sama web',
          finding: 'Domain acak {{domain}} diminta oleh process sistem yang tidak berkaitan dengan akses web.',
          end: 'eskalasi'
        },
        {
          label: 'Browser, aplikasi kantor, atau agent yang dikenal',
          finding: 'Domain acak {{domain}} diminta oleh browser, aplikasi kantor, atau agent yang dikenal.',
          next: 'induk'
        }
      ]
    },

    induk: {
      title: 'Domain induknya tetap dan dikenal?',
      lead: 'Baca domain induknya, bukan bagian acaknya. Rentang 30 hari.',
      query: `
dataset = xdr_data
| filter action_external_hostname contains "{{domain_induk}}"
| alter hostname = agent_hostname, process = actor_process_image_name
| comp count() as conn_count by hostname, process
| sort desc conn_count`,
      look: [
        ['CDN dan cloud', 'Bagian depan acak by design: `blob.core.windows.net`, `cloudfront.net`, `akamaiedge.net`.'],
        ['Nama acak tanpa titik', 'Browser Chromium kadang ngecek DNS jaringan pas start.'],
        ['hostname', 'Dipake puluhan host: infrastruktur. Cuma host ini dan baru muncul: menarik.']
      ],
      branches: [
        {
          label: 'Dikenal, dipake banyak host secara konsisten',
          finding: 'Domain induk {{domain_induk}} dikenal dan diminta secara konsisten oleh banyak host di fleet.',
          end: 'fp'
        },
        {
          label: 'Dikenal, tapi cuma host ini',
          finding: 'Domain induk {{domain_induk}} dikenal, namun hanya diminta oleh host ini.',
          next: 'reputasi'
        },
        {
          label: 'Nggak dikenal, atau beda-beda',
          finding: 'Domain induk tidak dikenal atau berbeda-beda.',
          next: 'banyak'
        }
      ]
    },

    banyak: {
      title: 'Satu domain acak, atau banyak?',
      lead: 'Liat semua domain yang diminta process yang sama.',
      query: `
dataset = xdr_data
| filter agent_hostname contains "{{hostname}}"
| filter actor_process_image_name = "{{proses}}"
| filter action_external_hostname != null
| alter remote_domain = action_external_hostname
| comp count() as conn_count, min(_time) as first_seen by remote_domain
| sort asc first_seen`,
      look: [['first_seen', 'Puluhan domain acak beda-beda dalam beberapa menit: pola DGA.']],
      branches: [
        {
          label: 'Puluhan domain acak, banyak yang gagal resolve',
          finding: 'Process {{proses}} meminta banyak domain acak berbeda dalam waktu singkat, konsisten dengan pola DGA.',
          end: 'eskalasi'
        },
        {
          label: 'Cuma satu',
          finding: 'Process {{proses}} hanya meminta satu domain acak.',
          next: 'koneksi'
        }
      ]
    },

    koneksi: {
      title: 'Abis resolve, ada koneksi?',
      lead: 'Domain acak yang di-resolve terus diikutin koneksi itu tanda paling kuat.',
      query: `
dataset = xdr_data
| filter agent_hostname contains "{{hostname}}"
| filter event_type = ENUM.NETWORK
| filter action_remote_ip = "{{remote_ip}}"
| fields _time, actor_process_image_name as process, action_remote_ip as remote_ip,
         action_remote_port as remote_port, action_external_hostname as remote_domain
| sort asc _time`,
      trap: 'Butuh status NXDOMAIN? Nama field DNS bisa beda antar versi. Cek pake `| sort desc _time | fields * | limit 5`, jangan nebak. Nol baris belum tentu nggak terjadi: agent nggak nyatet semua koneksi DNS/UDP.',
      branches: [
        {
          label: 'Ada koneksi',
          finding: 'Domain acak berhasil di-resolve dan diikuti koneksi ke {{remote_ip}}.',
          end: 'eskalasi'
        },
        {
          label: 'Nggak ada',
          finding: 'Tidak ditemukan koneksi ke IP hasil resolve.',
          next: 'reputasi'
        }
      ]
    },

    reputasi: {
      title: 'Reputasinya bersih, pemiliknya ngonfirmasi?',
      lead: 'Langkah ini nggak pake query.',
      manual: [
        'Cek reputasi domain publiknya di layanan threat intel.',
        'Kalo bersih, tanya pemilik aplikasinya: domain itu emang dipake aplikasinya?'
      ],
      branches: [
        {
          label: 'Bersih dan dikonfirmasi',
          finding: 'Reputasi domain bersih dan penggunaannya dikonfirmasi oleh pemilik aplikasi.',
          end: 'fp'
        },
        {
          label: 'Reputasi jelek, atau nggak ada yang konfirmasi',
          finding: 'Reputasi domain buruk atau penggunaannya tidak dapat dikonfirmasi.',
          end: 'eskalasi'
        }
      ]
    }
  },

  ends: {
    eskalasi: {
      title: 'Ini perlu dieskalasi ke L2.',
      lead: 'Severity Medium bukan alasan buat santai.',
      verdict: 'Belum ditutup, kandidat True Positive',
      next: [
        'Kalo ada koneksi berhasil ke domain DGA, isolate endpoint masuk akal. Catet alasannya di tiket.',
        'Block domain dan IP yang ke-resolve. Buat DGA ini nggak cukup, besok namanya lain. Hentiin process peminta-nya.',
        'Triage hash process peminta, terus cari host lain yang jalanin hash yang sama.'
      ]
    },
    fp: {
      title: 'Domain acak dari infrastruktur yang wajar.',
      verdict: 'False Positive',
      next: [
        'Closure note: domain, process peminta, path, signer, jumlah domain acak, ada atau nggak koneksi, dan sebaran domain induk.',
        'Exception: domain induk spesifik + process peminta dengan path dan signer. Jangan buat semua subdomain cloud besar.'
      ]
    }
  }
});
