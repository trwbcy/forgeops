ForgeOps.addFlow({
  id: 'ioc-xdr-ioc',
  title: 'IOC (XDR IOC)',
  keys: 'indicator indikator hash ip domain url threat intel kambuh blocklist administrative hash exception pua',

  inputs: [
    { id: 'ioc', label: 'IP IOC', placeholder: '203.0.113.10' },
    { id: 'sha256', label: 'SHA256', placeholder: 'hash dari judul alert' }
  ],

  start: 'jenis',

  steps: {
    jenis: {
      title: 'Indikatornya apa?',
      lead: 'Langkah ini nggak pake query. Indikatornya nongol di judul alert.',
      manual: [
        'Hash berarti file yang persis sama ada di endpoint. Yang pertama dicek: filenya sempet jalan atau nggak.',
        'Hash dari blocklist admin bisa jadi cuma PUA. Cek nama produk sama signer-nya di VirusTotal dulu.',
        'IP, domain, atau URL berarti ada koneksi yang nyangkut alamat itu. Yang pertama dicek: arahnya masuk atau keluar.'
      ],
      why: {
        easy: 'Ini satpam yang megang daftar foto buronan. Cocokinnya persis, bukan nebak, jadi jarang salah.',
        tech: 'Sikap dasarnya kebalik dari alert lain: lo bukan nyari alasan buat nutup, tapi mastiin dampaknya udah dibendung.'
      },
      trap: 'Kualitas alert ini tergantung kualitas daftarnya. Kalo satu IOC tiba-tiba meledak jumlahnya, tanya dulu: indikatornya masih valid nggak?',
      ask: 'Jenis indikatornya?',
      branches: [
        { label: 'Hash file', finding: 'Indikator berupa hash file.', next: 'hash' },
        { label: 'IP, domain, atau URL', finding: 'Indikator berupa alamat jaringan ({{ioc}}).', next: 'arah' },
        {
          label: 'Hash PUA atau remote access tool',
          note: 'Signed publisher asli, misal AnyDesk atau torrent client.',
          finding: 'Indikator berupa hash aplikasi yang masuk blocklist sebagai PUA, bukan malware.',
          end: 'pua'
        }
      ]
    },

    hash: {
      title: 'Filenya sempet jalan?',
      lead: 'Sekalian keliatan sebarannya di host lain.',
      query: `
config case_sensitive = false timeframe = 30d
| dataset = xdr_data
| filter event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START
| filter action_process_image_sha256 = "{{sha256}}"
| alter hostname = agent_hostname, child_process_path = action_process_image_path,
        child_sign_status = action_process_signature_status
| comp count() as exec_count by hostname, child_process_path, child_sign_status
| sort desc exec_count`,
      look: [
        ['Kosong', 'File nggak pernah dieksekusi, asal host-nya emang ngirim telemetry process.'],
        ['Lebih dari satu host', 'Penyebaran. Block di seluruh tenant dulu.']
      ],
      branches: [
        {
          label: 'Sempet jalan',
          finding: 'File dengan hash tersebut terkonfirmasi sempat dieksekusi.',
          end: 'isolate'
        },
        {
          label: 'Nggak pernah jalan, udah dicegah',
          finding: 'File dengan hash tersebut tidak pernah dieksekusi.',
          next: 'kambuh-hash'
        }
      ]
    },

    arah: {
      title: 'Arahnya masuk atau keluar?',
      lead: 'Wajib dipastiin, jangan ditebak. Arah nentuin segalanya.',
      query: `
config case_sensitive = false
| dataset = xdr_data
| filter event_type = ENUM.NETWORK
| filter action_remote_ip = "{{ioc}}" or action_local_ip = "{{ioc}}"
| alter direction = if(event_sub_type = ENUM.NETWORK_STREAM_ACCEPT, "inbound", if(event_sub_type = ENUM.NETWORK_STREAM_CONNECT, "outbound", "other"))
| fields _time, direction, agent_hostname as hostname, actor_process_image_name as process,
         action_local_ip as local_ip, action_local_port as local_port,
         action_remote_ip as remote_ip, action_remote_port as remote_port
| sort asc _time`,
      why: {
        easy: 'Orang jahat ngetok pintu lo dari luar beda banget sama orang di dalem rumah lo nelepon orang jahat.',
        tech: 'Keluar berarti ada sesuatu di dalem yang ngehubungin infrastruktur jahat, indikasi kompromi. Masuk berarti pihak luar nyoba ngejangkau, belom tentu berhasil.'
      },
      trap: 'Jangan nebak arah dari nama field. Salah baca arah ngubah seluruh penanganan.',
      branches: [
        {
          label: 'Keluar, dari host internal ke IOC',
          note: 'Paling gawat. Host-nya bisa jadi udah dikuasai.',
          finding: 'Arah trafik keluar, dari host internal menuju {{ioc}}.',
          next: 'proses'
        },
        {
          label: 'Masuk, dari IOC ke host internal',
          note: 'Serius, tapi belom tentu berhasil.',
          finding: 'Arah trafik masuk, dari {{ioc}} menuju host internal.',
          next: 'tembus'
        }
      ]
    },

    proses: {
      title: 'Process apa yang bikin koneksi?',
      lead: 'Liat process, path, sama root process-nya.',
      query: `
config case_sensitive = false timeframe = 30d
| dataset = xdr_data
| filter event_type = ENUM.NETWORK
| filter action_remote_ip = "{{ioc}}"
| alter hostname = agent_hostname, process = actor_process_image_name,
        process_path = actor_process_image_path,
        root_process = causality_actor_process_image_name
| comp count() as conn_count by hostname, process, process_path, root_process
| sort desc conn_count`,
      branches: [
        {
          label: 'Process nggak dikenal atau unsigned',
          finding: 'Koneksi ke {{ioc}} dibuat oleh process yang tidak dikenal atau unsigned.',
          end: 'isolate'
        },
        {
          label: 'Aplikasi dikenal, tapi nggak punya alasan konek ke sana',
          finding: 'Koneksi ke {{ioc}} dibuat oleh aplikasi yang dikenal, namun tanpa alasan yang dapat dijelaskan.',
          end: 'isolate'
        },
        {
          label: 'Aplikasi dikenal, dan alamatnya ternyata sah',
          finding: 'Koneksi ke {{ioc}} dibuat oleh aplikasi yang dikenal dan alamat tersebut saat ini merupakan layanan yang sah.',
          end: 'usang'
        }
      ]
    },

    tembus: {
      title: 'Ada yang tembus?',
      lead: 'Liat host mana aja yang kena, terus cari tanda berhasil masuk.',
      query: `
config case_sensitive = false timeframe = 30d
| dataset = xdr_data
| filter event_type = ENUM.NETWORK
| filter action_remote_ip = "{{ioc}}"
| alter hostname = agent_hostname, process = actor_process_image_name,
        remote_port = action_remote_port, remote_domain = action_external_hostname
| comp count() as conn_count by hostname, process, remote_port, remote_domain
| sort desc conn_count`,
      look: [
        ['Tanda tembus', 'Login sukses, HTTP 200, atau process baru di host target.'],
        ['Jumlah alert', 'Puluhan sampe ratusan berarti aktivitas berkelanjutan, bukan noise.'],
        ['Blok /24 yang sama', 'Dua IP satu /24 hampir pasti infrastruktur yang sama.']
      ],
      trap: 'Dua IP yang cuma sama oktet pertamanya belom tentu berhubungan. Yang boleh jadi dasar: /24, ASN, domain, atau hash yang sama. Nol baris belum tentu nggak terjadi: agent nggak nyatet semua koneksi DNS/UDP.',
      branches: [
        {
          label: 'Ada tanda tembus',
          finding: 'Ditemukan tanda akses yang berhasil pada host target.',
          end: 'isolate'
        },
        {
          label: 'Nggak ada yang tembus',
          finding: 'Tidak ditemukan tanda akses yang berhasil pada host target.',
          next: 'kambuh-ip'
        }
      ]
    },

    'kambuh-ip': {
      title: 'Indikator ini baru, atau kambuh?',
      lead: 'Rentang 90 hari udah dipasang, tapi data tenant bisa lebih pendek. Liat baris paling awal dan jarak antar kemunculan.',
      queries: [
        {
          label: 'Riwayat 90 hari',
          text: `
config case_sensitive = false timeframe = 90d
| dataset = xdr_data
| filter event_type = ENUM.NETWORK
| filter action_remote_ip = "{{ioc}}"
| fields _time, agent_hostname as hostname, actor_process_image_name as process,
         action_remote_port as remote_port
| sort asc _time`
        },
        {
          label: 'Berhasil atau tertahan',
          text: `
config case_sensitive = false timeframe = 90d
| dataset = xdr_data
| filter event_type = ENUM.NETWORK
| filter action_remote_ip = "{{ioc}}"
| sort desc _time
| fields *
| limit 20`
        }
      ],
      why: 'Indikator yang udah pernah diblokir terus muncul lagi pasti salah satu dari tiga: blokirnya nggak diterapin di semua tempat, blokirnya jalan dan ini percobaan yang ketahan, atau ada jalur lain yang belom ketutup.',
      look: [
        ['Jeda panjang terus muncul lagi', 'Kambuh, bukan kejadian baru.'],
        ['Byte terkirim nol semua', 'Koneksinya nggak pernah kebentuk, blokirnya jalan.']
      ],
      trap: 'Nutup indikator kambuh sebagai "masih dimonitor" nggak ngejawab apa-apa.',
      branches: [
        {
          label: 'Pernah muncul dan udah pernah diblock',
          finding: 'Indikator ini pernah muncul sebelumnya dan sudah pernah diblokir.',
          end: 'kambuh'
        },
        {
          label: 'Baru pertama muncul',
          finding: 'Indikator ini baru pertama kali muncul.',
          end: 'tp'
        }
      ]
    },

    'kambuh-hash': {
      title: 'Hash ini baru, atau kambuh?',
      lead: 'Query yang sama, rentangnya 90 hari. Data tenant bisa lebih pendek.',
      query: `
config case_sensitive = false timeframe = 90d
| dataset = xdr_data
| filter event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START
| filter action_process_image_sha256 = "{{sha256}}"
| alter hostname = agent_hostname, child_process_path = action_process_image_path,
        child_sign_status = action_process_signature_status
| comp count() as exec_count by hostname, child_process_path, child_sign_status
| sort desc exec_count`,
      trap: 'Jangan nutup hash IOC tanpa nyatet asal-usul filenya. Kalo file yang sama muncul lagi di host lain, nggak ada yang bisa dipake.',
      branches: [
        {
          label: 'Pernah muncul dan udah pernah diblock',
          finding: 'Hash ini pernah muncul sebelumnya dan sudah pernah diblokir.',
          end: 'kambuh'
        },
        {
          label: 'Baru pertama muncul',
          finding: 'Hash ini baru pertama kali muncul.',
          end: 'tp'
        }
      ]
    }
  },

  ends: {
    isolate: {
      title: 'Isolate endpoint, terus eskalasi.',
      lead: 'Ada indikasi kompromi: file jalan, koneksi keluar nggak wajar, atau akses yang tembus.',
      verdict: 'True Positive, eskalasi',
      next: [
        'Isolate endpoint duluan. Kalo aplikasinya dikenal, konfirmasi dulu sebelum isolate.',
        'Block IOC-nya: hash di Cortex XDR, IP lewat responder, domain lewat tim firewall.',
        'Eskalasi ke L2. Kalo indikatornya hash, retrieve file buat bukti.'
      ]
    },
    pua: {
      title: 'PUA dari blocklist, bukan indikator serangan.',
      lead: 'Nggak perlu isolate, kecuali ada tanda lain di host-nya.',
      verdict: 'True Positive, policy violation',
      next: [
        'Remote access tool: lanjut ke flow Unauthorized Remote Access Tool, cek sempet dipake remote atau nggak.',
        'Selain itu: cek child process dan koneksinya, terus catet cuma di-download, ke-install, atau dipake.',
        'Tiket helpdesk buat uninstall atau hapus file.'
      ]
    },
    usang: {
      title: 'Indikatornya kemungkinan udah usang.',
      lead: 'Alamatnya sekarang layanan sah.',
      verdict: 'False Positive',
      next: ['Usulin review daftar IOC.', 'Sebut indikatornya di closure note.']
    },
    kambuh: {
      title: 'Indikatornya kambuh. Jangan ditutup.',
      lead: 'Kambuh itu temuan, bukan rutinitas.',
      verdict: 'True Positive, indikator kambuh (bukan Known Issue)',
      next: [
        'Tentuin penyebabnya: blokir nggak merata, percobaan yang ketahan, atau ada jalur lain.',
        'Eskalasi bawa angka: berapa alert, sejak kapan, blokirnya efektif atau nggak.'
      ]
    },
    tp: {
      title: 'Indikator valid, dampaknya kebendung.',
      lead: 'Nggak ada yang tembus dan ini kemunculan pertama.',
      verdict: 'True Positive',
      next: [
        'Arah masuk: block source di perimeter, catet, pantau.',
        'Hash: block hash, cari asal-usul file, cek host lain.',
        'Tulis closure note yang nyebut arah, jumlah kejadian, dan tindakannya.'
      ]
    }
  }
});
