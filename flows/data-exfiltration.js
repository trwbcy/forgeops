ForgeOps.addFlow({
  id: 'data-exfiltration',
  title: 'Data Exfiltration',
  sub: 'XDR Analytics',
  keys: 'exfil exfiltration upload telegram discord api bot analytics isolate automation rule tool internal',

  inputs: [
    { id: 'hostname', label: 'Hostname lengkap', placeholder: 'WS-CONTOH-01' },
    { id: 'proses', label: 'Proses', placeholder: 'contoh.exe' },
    { id: 'domain', label: 'Domain tujuan', placeholder: 'api.contoh.com' }
  ],

  start: 'proses',

  steps: {
    proses: {
      title: 'Process apa yang ngirim, dan siapa dia?',
      lead: 'Ambil process dari alert. Cek path, hash, dan signer-nya.',
      queries: [
        {
          label: 'Upload per process',
          text: `
config case_sensitive = false
| dataset = xdr_data
| filter agent_hostname contains "{{hostname}}"
| filter event_type = ENUM.NETWORK
| alter process = actor_process_image_name, process_path = actor_process_image_path,
        remote_domain = action_external_hostname
| comp sum(action_total_upload) as total_upload, count() as conn_count
       by process, process_path, remote_domain
| sort desc total_upload`
        },
        {
          label: 'Path, hash, signer',
          text: `
config case_sensitive = false
| dataset = xdr_data
| filter agent_hostname contains "{{hostname}}"
| filter event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START
| filter action_process_image_name = "{{proses}}"
| alter child_process_path = action_process_image_path, child_sha256 = action_process_image_sha256,
        child_signer = action_process_signature_vendor, child_sign_status = action_process_signature_status,
        process = actor_process_image_name
| comp count() as exec_count, min(_time) as first_seen, max(_time) as last_seen
       by child_process_path, child_sha256, child_signer, child_sign_status, process
| sort desc exec_count`
        }
      ],
      why: {
        easy: 'Paket yang rutin keluar dari gudang belum tentu dicuri. Yang ditanya: siapa yang ngirim, ke mana, dan atas perintah siapa.',
        tech: 'Analytics XDR nandain upload yang nggak biasa dari sisi volume atau tujuan. Tool otomasi internal yang ngirim laporan ke API pihak ketiga sering kena.'
      },
      look: [
        ['child_sign_status', 'Unsigned di folder tool internal itu sering, tapi bukan alasan buat nutup.'],
        ['process', '`svchost.exe` Schedule atau `services.exe` berarti jalan terjadwal.']
      ],
      trap: 'Nutup gara-gara "itu tool kita". Binary unsigned cuma bisa dipercaya kalo hash-nya cocok sama yang terdokumentasi.',
      branches: [
        {
          label: 'Unsigned, atau signer nggak jelas',
          finding: 'Process {{proses}} unsigned atau signer-nya tidak dapat diidentifikasi.',
          next: 'tujuan'
        },
        {
          label: 'Signed vendor yang jelas',
          finding: 'Process {{proses}} signed oleh vendor yang dapat diidentifikasi.',
          next: 'tujuan'
        }
      ]
    },

    tujuan: {
      title: 'Datanya dikirim ke mana?',
      lead: 'Isi domain tujuan dari langkah sebelumnya. Liat juga host lain yang ngirim ke situ.',
      query: `
config case_sensitive = false timeframe = 30d
| dataset = xdr_data
| filter event_type = ENUM.NETWORK
| filter action_external_hostname contains "{{domain}}"
| alter hostname = agent_hostname, process = actor_process_image_name
| comp sum(action_total_upload) as total_upload, count() as conn_count,
       min(_time) as first_seen, max(_time) as last_seen by hostname, process
| sort desc total_upload`,
      look: [
        ['API messaging', '`api.telegram.org`, API Discord: sering dipake bot laporan, tapi juga dipake C2 dan exfil.'],
        ['Paste site, file sharing anonim', 'Hampir nggak ada alasan bisnisnya.'],
        ['Cloud storage', 'Domainnya sah, akunnya bisa punya siapa aja.']
      ],
      trap: 'Percaya tujuan gara-gara domainnya terkenal. Yang penting akun dan datanya punya siapa.',
      branches: [
        {
          label: 'API messaging (Telegram, Discord) atau cloud storage',
          finding: 'Tujuan upload adalah API layanan pesan atau cloud storage pihak ketiga.',
          next: 'waktu'
        },
        {
          label: 'Server perusahaan atau vendor resmi aplikasinya',
          finding: 'Tujuan upload adalah server milik perusahaan atau vendor resmi aplikasinya.',
          next: 'pemilik'
        },
        {
          label: 'Paste site, IP mentah, atau domain baru dan acak',
          finding: 'Tujuan upload adalah paste site, IP tanpa domain, atau domain baru yang acak.',
          end: 'eskalasi'
        }
      ]
    },

    waktu: {
      title: 'Kirimnya tiap kapan?',
      lead: 'Rentang 30 hari udah dipasang di query. Jam yang sama tiap hari berarti job terjadwal.',
      query: `
config case_sensitive = false timeframe = 30d
| dataset = xdr_data
| filter agent_hostname contains "{{hostname}}"
| filter event_type = ENUM.NETWORK
| filter actor_process_image_name = "{{proses}}" and action_external_hostname contains "{{domain}}"
| alter event_date = format_timestamp("%Y-%m-%d", _time)
| comp count() as conn_count, min(_time) as first_seen, max(_time) as last_seen by event_date
| sort asc event_date`,
      why: 'Job terjadwal ninggalin pola rapi. Exfil manual atau dari malware biasanya acak, atau baru mulai.',
      look: [['first_seen', 'Jamnya mirip tiap hari berarti terjadwal.']],
      branches: [
        {
          label: 'Jam tetap tiap hari, udah lama',
          finding: 'Koneksi terjadi pada jam yang konsisten setiap hari dalam periode panjang, konsisten dengan job terjadwal.',
          next: 'pemilik'
        },
        {
          label: 'Acak, atau baru mulai belakangan',
          finding: 'Pola waktu koneksi tidak teratur atau baru muncul belakangan.',
          end: 'eskalasi'
        }
      ]
    },

    pemilik: {
      title: 'Tool-nya punya siapa?',
      lead: 'Langkah ini nggak pake query.',
      manual: [
        'Cari pemiliknya dari path (folder tim), scheduled task atau service yang jalanin, dan akun yang dipake.',
        'Tanya tim pemiliknya: tool ini emang ngirim data ke tujuan itu? Data apa yang dikirim?',
        'Cek tab Actions di incident: ada response otomatis kayak isolate? Catet apa adanya.'
      ],
      look: [['Isolate otomatis', 'Catet waktu dan rule-nya kalo keliatan. Jangan nebak pemicunya.']],
      trap: 'Nebak pemicu isolate dari kejadian lain (misal tool baru di-rebuild) tanpa data. Konfigurasi automation rule di luar akses analyst? Serahin ke pemiliknya.',
      branches: [
        {
          label: 'Ada pemilik, tool-nya terdokumentasi',
          finding: 'Tool dimiliki tim yang jelas dan penggunaannya terdokumentasi.',
          end: 'known'
        },
        {
          label: 'Pemilik nggak ketemu, atau nggak ada yang ngaku',
          finding: 'Pemilik tool tidak dapat diidentifikasi.',
          end: 'tanya-pemilik'
        }
      ]
    }
  },

  ends: {
    known: {
      title: 'Tool internal yang terdokumentasi.',
      lead: 'Bukan exfil, tapi tetep ada rekomendasi.',
      verdict: 'Known Issue',
      next: [
        'Catet di register per hash: path, tujuan, jadwal, dan pemilik.',
        'Rekomendasiin binary-nya di-sign.',
        'Kaji ulang pemakaian API pihak ketiga (misal Telegram) buat data kantor. Itu keputusan pemilik dan L2/L3.',
        'Host kena isolate otomatis? Koordinasiin lepas isolate lewat pemilik automation rule-nya.'
      ]
    },
    'tanya-pemilik': {
      title: 'Pemiliknya nggak jelas. Eskalasi.',
      lead: 'Pola rapi belum cukup kalo nggak ada yang ngaku punya.',
      verdict: 'Belum ditutup, eskalasi ke L2',
      next: [
        'Eskalasi ke L2, bawa process, hash, tujuan, pola waktu, dan siapa aja yang udah ditanya.',
        'Jangan block tujuan atau hash sebelum L2 mutusin. Bisa aja itu job bisnis.'
      ]
    },
    eskalasi: {
      title: 'Kandidat exfil. Eskalasi.',
      lead: 'Tujuan atau pola waktunya nggak cocok sama job yang wajar.',
      verdict: 'Belum ditutup, kandidat True Positive',
      next: [
        'Eskalasi ke L2 sekarang, bawa process, hash, tujuan, volume, dan pola waktu.',
        'Cek host lain yang ngirim ke tujuan yang sama.',
        'Kalo isolate dilakuin, catet alasannya di tiket.'
      ]
    }
  }
});
