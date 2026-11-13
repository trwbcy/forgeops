ForgeOps.addFlow({
  id: 'failed-connections',
  title: 'Failed Connections',
  keys: 'koneksi gagal scanning beacon firewall deny timeout',

  inputs: [
    { id: 'hostname', label: 'Hostname', placeholder: 'WS-CONTOH-01' },
    { id: 'proses', label: 'Proses', placeholder: 'contoh.exe' },
    { id: 'remote_ip', label: 'IP tujuan', placeholder: '203.0.113.10' }
  ],

  start: 'proses',

  steps: {
    proses: {
      title: 'Siapa yang nyoba konek?',
      lead: 'Time frame ikutin activity time di alert. Liat process paling atas.',
      query: `
dataset = xdr_data
| filter agent_hostname = "{{hostname}}" and event_type = ENUM.NETWORK
| alter process = actor_process_image_name, process_path = actor_process_image_path
| comp count() as conn_count, count_distinct(action_remote_ip) as ip_count,
       count_distinct(action_remote_port) as port_count by process, process_path
| sort desc conn_count`,
      why: {
        easy: 'Bayangin orang asing di rumah lo yang terus nelepon bosnya tapi nggak nyambung. Teleponnya gagal, tapi orangnya masih di dalem rumah.',
        tech: 'Koneksi yang diblok firewall tuh kabar baik, tapi yang perlu dicek tetep host-nya. Mulai dari process yang bikin koneksi.'
      },
      look: [
        ['process_path', 'Jalan dari Temp, AppData, atau ProgramData? Curiga.'],
        ['process', 'LOLBin kayak `powershell.exe`, `cmd.exe`, `rundll32.exe`, atau tool scanning kayak `nmap.exe`.'],
        ['ip_count', 'Banyak IP beda dari satu process, catet buat langkah berikutnya.']
      ],
      trap: '"Gagal berarti aman" itu salah. Beacon yang diblokir tetep berarti ada sesuatu di host.',
      branches: [
        {
          label: 'Process-nya mencurigakan',
          note: 'Unsigned, path aneh, LOLBin, atau tool scanning tanpa konfirmasi IT.',
          finding: 'Koneksi gagal berasal dari process yang mencurigakan (unsigned, path tidak wajar, LOLBin, atau tool scanning).',
          end: 'eskalasi'
        },
        {
          label: 'Aplikasi yang dikenal dan signed',
          note: 'Lanjut cek tujuannya.',
          finding: 'Koneksi gagal berasal dari {{proses}}, aplikasi yang dikenal dan signed.',
          next: 'tujuan'
        }
      ]
    },

    tujuan: {
      title: 'Dia nyoba konek ke mana?',
      lead: 'Jangan liat IP satu-satu. Ringkas dulu jadi domain, pemilik IP, sama port.',
      queries: [
        {
          label: 'Per domain',
          text: `
dataset = xdr_data
| filter agent_hostname = "{{hostname}}" and event_type = ENUM.NETWORK
| filter actor_process_image_name = "{{proses}}"
| alter process = actor_process_image_name, remote_domain = action_external_hostname
| comp count() as conn_count, count_distinct(action_remote_ip) as ip_count by process, remote_domain
| sort desc conn_count`
        },
        {
          label: 'Per pemilik IP',
          text: `
dataset = xdr_data
| filter agent_hostname = "{{hostname}}" and event_type = ENUM.NETWORK
| filter actor_process_image_name = "{{proses}}"
| iploc action_remote_ip loc_asn_org as asn_org, loc_country as country
| alter process = actor_process_image_name
| comp count() as conn_count, count_distinct(action_remote_ip) as ip_count by process, asn_org, country
| sort desc conn_count`
        },
        {
          label: 'Per port',
          text: `
dataset = xdr_data
| filter agent_hostname = "{{hostname}}" and event_type = ENUM.NETWORK
| filter actor_process_image_name = "{{proses}}"
| alter remote_port = action_remote_port
| comp count() as conn_count, count_distinct(action_remote_ip) as ip_count by remote_port
| sort desc conn_count`
        }
      ],
      why: 'Ratusan IP biasanya ternyata cuma punya 2 sampai 3 perusahaan. Begitu diringkas, polanya langsung keliatan: scanning, beacon, atau aplikasi biasa.',
      look: [
        ['asn_org kosong', 'Biasanya IP internal. Normal.'],
        ['445, 3389, 22, 135, 5985', 'Ke banyak IP internal: ciri scanning.'],
        ['7680', 'Windows Delivery Optimization, tukeran update antar PC. Aman.'],
        ['3478-3481, 8801-8810', 'Trafik meeting (Teams, Zoom). Aman.'],
        ['49152 ke atas', 'P2P atau media realtime. Pastiin dulu arah trafiknya.']
      ],
      branches: [
        {
          label: 'Banyak IP internal di port 445, 3389, 22, 135, 5985',
          note: 'Ciri scanning atau lateral movement.',
          finding: 'Tujuan koneksi berupa banyak IP internal pada port administrasi (445, 3389, 22, 135, 5985), konsisten dengan pola scanning.',
          end: 'eskalasi'
        },
        {
          label: 'Satu atau sedikit IP internal',
          finding: 'Tujuan koneksi berupa satu atau sedikit IP internal.',
          next: 'server'
        },
        {
          label: 'Satu tujuan eksternal',
          finding: 'Tujuan koneksi berupa satu tujuan eksternal.',
          next: 'beacon'
        },
        {
          label: 'Banyak IP eksternal',
          finding: 'Tujuan koneksi berupa banyak IP eksternal.',
          next: 'sebaran'
        }
      ]
    },

    server: {
      title: 'Server tujuannya masih dipake?',
      lead: 'Langkah ini nggak pake query. Tanya pemilik aplikasi atau tim infra.',
      manual: [
        'Cek server internal yang dituju: masih hidup, udah dimatiin, atau udah pindah alamat.',
        'Kalo udah mati atau pindah, aplikasinya masih nunjuk ke alamat lama. Itu salah konfigurasi, bukan serangan.'
      ],
      ask: 'Server tujuannya gimana?',
      branches: [
        {
          label: 'Udah mati atau pindah',
          finding: 'Server tujuan sudah tidak aktif atau sudah pindah alamat, sehingga aplikasi masih mengarah ke alamat lama.',
          end: 'fp-config'
        },
        {
          label: 'Masih dipake',
          finding: 'Server tujuan masih aktif digunakan.',
          end: 'jaringan'
        }
      ]
    },

    beacon: {
      title: 'Jedanya rapi dan terus-terusan?',
      lead: 'Liat selisih waktu antar percobaan ke satu IP itu.',
      query: `
dataset = xdr_data
| filter agent_hostname = "{{hostname}}" and event_type = ENUM.NETWORK
| filter actor_process_image_name = "{{proses}}" and action_remote_ip = "{{remote_ip}}"
| fields _time, actor_process_image_name as process, action_remote_ip as remote_ip,
         action_remote_port as remote_port
| sort asc _time`,
      why: {
        easy: 'Manusia ngeklik nggak teratur. Program yang lapor ke "bosnya" ngetok pintu tiap sekian detik, rapi banget.',
        tech: 'Jeda yang konsisten dan nggak berhenti tuh pola beacon ke C2. Retry aplikasi biasa bakal berhenti atau jedanya makin panjang.'
      },
      branches: [
        {
          label: 'Pola beacon, tujuan nggak cocok sama vendor aplikasinya',
          note: 'Atau reputasi tujuannya jelek. Eskalasi walaupun gagal.',
          finding: 'Percobaan koneksi berulang dengan jeda teratur ke tujuan yang tidak sesuai dengan vendor aplikasi, konsisten dengan pola beacon.',
          end: 'eskalasi'
        },
        {
          label: 'Pola beacon, tapi tujuannya emang punya vendor aplikasinya',
          finding: 'Percobaan koneksi berulang dengan jeda teratur ke tujuan milik vendor aplikasi.',
          next: 'kenapa'
        },
        {
          label: 'Retry biasa, jedanya nggak rapi',
          finding: 'Pola percobaan koneksi tidak teratur, konsisten dengan retry aplikasi biasa.',
          next: 'kenapa'
        }
      ]
    },

    sebaran: {
      title: 'IP eksternalnya punya siapa?',
      lead: 'Banyak IP belom tentu banyak pihak. Cek organisasi sama port-nya.',
      queries: [
        {
          label: 'Per pemilik IP',
          text: `
dataset = xdr_data
| filter agent_hostname = "{{hostname}}" and event_type = ENUM.NETWORK
| filter actor_process_image_name = "{{proses}}"
| iploc action_remote_ip loc_asn_org as asn_org, loc_country as country
| alter process = actor_process_image_name
| comp count() as conn_count, count_distinct(action_remote_ip) as ip_count by process, asn_org, country
| sort desc conn_count`
        },
        {
          label: 'Per port',
          text: `
dataset = xdr_data
| filter agent_hostname = "{{hostname}}" and event_type = ENUM.NETWORK
| filter actor_process_image_name = "{{proses}}"
| alter remote_port = action_remote_port
| comp count() as conn_count, count_distinct(action_remote_ip) as ip_count by remote_port
| sort desc conn_count`
        }
      ],
      branches: [
        {
          label: 'Satu organisasi, atau port yang dikenal',
          note: 'Misal Microsoft atau Zoom, port 7680, 3478, 8801.',
          finding: 'IP eksternal tersebut dimiliki satu organisasi atau menggunakan port aplikasi yang dikenal.',
          next: 'kenapa'
        },
        {
          label: 'Banyak negara dan banyak ASN',
          note: 'P2P, torrent, miner, atau scanning keluar.',
          finding: 'IP eksternal tersebar di banyak negara dan banyak ASN tanpa pola aplikasi yang dikenal.',
          end: 'eskalasi'
        }
      ]
    },

    kenapa: {
      title: 'Kenapa koneksinya gagal?',
      lead: 'XDR cuma tau "gagal". Alasannya ada di log firewall.',
      manual: [
        'Buka log firewall buat host dan tujuan ini di SIEM, terus liat field `action`.',
        '`deny` berarti diblokir firewall. `timeout` berarti nggak ada balasan. `server-rst` berarti tujuan nolak. `client-rst` berarti host sendiri yang ngebatalin.',
        'Nggak ada log sama sekali berarti trafiknya nggak sampe firewall: host lagi di luar jaringan, offline, atau tujuannya internal.'
      ],
      trap: 'Kalo semua process di host gagal di jam yang sama, hampir pasti masalahnya koneksi host-nya (WiFi jelek, VPN putus, baru bangun dari sleep), bukan serangan.',
      ask: 'Menurut firewall, kenapa gagal?',
      branches: [
        {
          label: 'Ditandai kategori ancaman',
          finding: 'Log firewall menandai tujuan koneksi dengan kategori ancaman.',
          end: 'eskalasi'
        },
        {
          label: 'deny',
          note: 'Diblokir policy firewall.',
          finding: 'Koneksi gagal karena diblokir policy firewall (deny).',
          end: 'fp-policy'
        },
        {
          label: 'timeout atau server-rst',
          note: 'Tujuan mati atau nolak.',
          finding: 'Koneksi gagal karena tujuan tidak merespons atau menolak (timeout atau server-rst).',
          end: 'fp-mati'
        },
        {
          label: 'Nggak ada log di firewall',
          finding: 'Tidak ada log pada firewall untuk koneksi tersebut.',
          end: 'offline'
        }
      ]
    }
  },

  ends: {
    eskalasi: {
      title: 'Ini perlu dieskalasi, walaupun koneksinya gagal.',
      lead: 'Yang gagal koneksinya. Yang bikin koneksi masih ada di host.',
      verdict: 'True Positive, eskalasi',
      next: [
        'Eskalasi ke L2, bawa nama process, path, tujuan, dan port.',
        'Cek host lain yang nyoba ke tujuan yang sama.',
        'Cek sejak kapan polanya mulai (rentang 30 hari).'
      ]
    },
    'fp-config': {
      title: 'Aplikasi salah konfigurasi, bukan serangan.',
      lead: 'Aplikasinya masih nunjuk ke server yang udah nggak ada.',
      verdict: 'False Positive',
      next: [
        'Kabarin pemilik aplikasinya biar konfigurasinya dibenerin.',
        'Yang dibetulin aplikasinya, bukan alert-nya.'
      ]
    },
    jaringan: {
      title: 'Kemungkinan masalah jaringan.',
      lead: 'Server-nya hidup dan dipake, tapi koneksi dari host ini gagal.',
      verdict: 'False Positive',
      next: [
        'Konfirmasi ke tim infra soal jalur dari host ke server itu.',
        'Tutup abis ada konfirmasi.'
      ]
    },
    'fp-policy': {
      title: 'Diblokir policy firewall, aplikasinya legit.',
      lead: 'Noise dari kebijakan firewall.',
      verdict: 'False Positive',
      next: ['Tulis closure note yang nyebut process, tujuan, port, dan alasan gagalnya.']
    },
    'fp-mati': {
      title: 'Tujuannya mati atau nolak.',
      lead: 'Aplikasinya legit, tujuannya yang nggak ngejawab.',
      verdict: 'False Positive',
      next: ['Tulis closure note yang nyebut process, tujuan, port, dan alasan gagalnya.']
    },
    offline: {
      title: 'Trafiknya nggak sampe firewall.',
      lead: 'Cek dulu semua process di host gagal barengan atau nggak.',
      verdict: 'False Positive kalo semua process gagal barengan',
      next: [
        'Kalo semua process gagal di jam yang sama, host-nya lagi offline atau di luar jaringan. Tutup FP.',
        'Kalo cuma process ini yang gagal, balik ke langkah tujuan dan cek ulang.'
      ]
    }
  }
});
