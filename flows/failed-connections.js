ForgeOps.addFlow({
  id: 'failed-connections',
  title: 'Failed Connections',
  keys: 'koneksi gagal scanning beacon firewall deny timeout system netbios smb',

  inputs: [
    { id: 'hostname', label: 'Hostname lengkap', placeholder: 'WS-CONTOH-01' },
    { id: 'proses', label: 'Proses', placeholder: 'contoh.exe' },
    { id: 'remote_ip', label: 'IP tujuan', placeholder: '203.0.113.10' },
    { id: 'ip_host', label: 'IP host', placeholder: 'dari kolom local_ip' }
  ],

  start: 'proses',

  steps: {
    proses: {
      title: 'Siapa yang nyoba konek?',
      lead: 'Time frame ikutin activity time di alert. Liat process paling atas.',
      query: `
config case_sensitive = false
| dataset = xdr_data
| filter agent_hostname contains "{{hostname}}" and event_type = ENUM.NETWORK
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
        ['ip_count', 'Banyak IP beda dari satu process, catet buat langkah berikutnya.'],
        ['process = System', 'Kernel Windows (PID 4), signed. Jangan dicap mencurigakan, pilih cabang System.']
      ],
      trap: '"Gagal berarti aman" itu salah. Beacon yang diblokir tetep berarti ada sesuatu di host. `contains` juga bisa nyangkut host lain: WS-01 ikut kena WS-010. Ketik hostname lengkap.',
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
        },
        {
          label: 'Process-nya System',
          note: 'Kernel Windows. Pelaku aslinya ketutup, jadi cek port dulu.',
          finding: 'Koneksi berasal dari process System (kernel Windows), sehingga process user-mode yang memicu koneksi tidak terlihat langsung.',
          next: 'system'
        }
      ]
    },

    system: {
      title: 'System lewat port apa, dan ke arah mana?',
      lead: 'Port di atas 49152 udah diringkas jadi satu baris. Catet local_ip-nya.',
      query: `
config case_sensitive = false
| dataset = xdr_data
| filter agent_hostname contains "{{hostname}}" and event_type = ENUM.NETWORK
| filter actor_process_image_name ~= "(?i)^system$"
| alter local_ip = action_local_ip,
        local_port = if(action_local_port >= 49152, "49152+", to_string(action_local_port)),
        remote_port = if(action_remote_port >= 49152, "49152+", to_string(action_remote_port))
| comp count() as conn_count, count_distinct(action_remote_ip) as ip_count,
       min(_time) as first_seen, max(_time) as last_seen by local_ip, local_port, remote_port
| sort desc conn_count`,
      why: {
        easy: 'System itu kurir. Dia yang nganterin paket, tapi yang nyuruh bisa siapa aja. Jadi liat dulu paketnya lewat pintu mana.',
        tech: 'SMB, NetBIOS, dan koneksi inbound dicatet atas nama System. Port lokal vs port remote nunjukin host ini yang nanya atau yang ditanya.'
      },
      look: [
        ['137, 138', 'NetBIOS. Rame pas host nyala atau masuk jaringan. Bukan scanning.'],
        ['local 445/139/135', 'Host lain yang konek ke sini (inbound).'],
        ['remote 445/139/135', 'Host ini yang konek keluar lewat SMB/RPC.'],
        ['local_ip', 'IP host pas kejadian. Jangan ambil dari All Endpoints, bisa beda.']
      ],
      trap: 'Remote port 49152+ bukan berarti host ini nembak port acak. Biasanya itu port client dari host seberang, cek local_port-nya.',
      branches: [
        {
          label: 'Cuma 137 dan 138',
          note: 'NetBIOS doang, nggak ada 445, 135, atau 3389.',
          finding: 'Seluruh aktivitas jaringan process System pada host ini hanya berupa traffic NetBIOS (UDP 137 dan 138), tanpa koneksi SMB (445), RPC (135), maupun RDP (3389).',
          next: 'lokal'
        },
        {
          label: 'Local 445, 139, atau 135',
          note: 'Ada host lain yang ngetuk host ini.',
          finding: 'Terdapat koneksi inbound ke host ini pada port SMB/RPC (local port 445, 139, atau 135).',
          next: 'pengirim'
        },
        {
          label: 'Remote 445 atau 139 ke 1 sampai 3 IP',
          note: 'Biasanya mapped drive atau share.',
          finding: 'Host melakukan koneksi SMB keluar ke sejumlah kecil IP internal.',
          next: 'server'
        },
        {
          label: 'Remote 445, 139, atau 135 ke banyak IP',
          note: 'Ciri scanning atau lateral movement.',
          finding: 'Host melakukan koneksi SMB/RPC keluar ke banyak IP internal, konsisten dengan pola scanning atau lateral movement.',
          end: 'eskalasi'
        }
      ]
    },

    pengirim: {
      title: 'Siapa yang ngetuk host ini?',
      lead: 'Isi IP host dari kolom local_ip. Time frame ikutin first_seen sampe last_seen.',
      query: `
config case_sensitive = false
| dataset = xdr_data
| filter event_type = ENUM.NETWORK and action_remote_ip = "{{ip_host}}"
| filter action_remote_port in (445, 139, 135)
| alter hostname = agent_hostname, process = actor_process_image_name,
        process_path = actor_process_image_path, process_signer = actor_process_signature_vendor
| comp count() as conn_count, min(_time) as first_seen, max(_time) as last_seen
       by hostname, process, process_path, process_signer
| sort desc conn_count`,
      why: {
        easy: 'Dari host ini cuma keliatan pintunya diketuk. Siapa yang ngetuk cuma keliatan dari rumah sebelah.',
        tech: 'Koneksi inbound dicatet atas nama System di host tujuan. Process aslinya ada di host pengirim, jadi query dibalik.'
      },
      look: [
        ['process', 'Agent IT (inventory, scanner, backup) itu wajar. `psexec`, `wmic`, `powershell` dari workstation biasa itu aneh.'],
        ['hostname', 'Server IT itu wajar. Workstation biasa ngetuk banyak host itu aneh.']
      ],
      trap: 'Hasil kosong itu sering. Pengirimnya bisa host tanpa XDR, perangkat jaringan, atau trafiknya broadcast. Kosong bukan berarti aman, lanjut cek sisi lokal.',
      branches: [
        {
          label: 'Tool IT yang dikenal dan signed',
          note: 'Inventory, scanner, SCCM, atau backup.',
          finding: 'Koneksi inbound berasal dari tool administrasi IT yang dikenal dan signed.',
          end: 'fp-admin'
        },
        {
          label: 'Workstation biasa atau tool remote execution',
          note: 'Misal psexec, wmic, powershell, atau unsigned.',
          finding: 'Koneksi inbound berasal dari workstation atau tool remote execution yang tidak sesuai dengan aktivitas administrasi IT.',
          end: 'eskalasi'
        },
        {
          label: 'Kosong',
          note: 'Pengirim nggak keliatan di XDR.',
          finding: 'Sumber koneksi inbound tidak terlihat di XDR.',
          next: 'lokal'
        }
      ]
    },

    lokal: {
      title: 'Ada yang aneh di host ini pas jam kejadian?',
      lead: 'Set time picker ke first_seen sampe last_seen. Jangan nambah baris `config` kedua, editor nolak dua `config` ditumpuk.',
      query: `
config case_sensitive = false
| dataset = xdr_data
| filter agent_hostname contains "{{hostname}}"
    and event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START
| alter process = actor_process_image_name, child_process = action_process_image_name,
        child_process_path = action_process_image_path,
        child_signer = action_process_signature_vendor
| comp count() as exec_count, min(_time) as first_seen, max(_time) as last_seen
       by process, child_process, child_process_path, child_signer
| sort asc first_seen`,
      why: {
        easy: 'Pengirimnya nggak keliatan, jadi pastiin aja host ini sendiri nggak lagi ngapa-ngapain yang aneh.',
        tech: 'Kalo trafik System muncul barengan `winlogon.exe`, `userinit.exe`, `explorer.exe`, itu host baru nyala atau login. NetBIOS memang rame di momen itu.'
      },
      look: [
        ['child_process', 'Scanner (`nmap`, `nbtscan`, Advanced IP Scanner), `net.exe`, `nbtstat.exe`, `psexec`.'],
        ['child_signer', 'Kosong atau vendor nggak jelas, apalagi dari folder user.'],
        ['first_seen', 'Nempel sama jam login? Itu startup biasa.']
      ],
      trap: 'Tool remote (RustDesk, TightVNC, AnyDesk) yang ikut autostart itu bukan penyebab alert ini. Tapi jangan dibuang, catet buat MTH terpisah.',
      branches: [
        {
          label: 'Ada tool scanning, admin, atau binary aneh',
          finding: 'Ditemukan tool scanning, tool administrasi, atau binary tidak wajar yang berjalan di host pada rentang waktu aktivitas.',
          end: 'eskalasi'
        },
        {
          label: 'Bersih, cuma service Windows dan aplikasi signed',
          note: 'Burst-nya pas host nyala atau login.',
          finding: 'Tidak ditemukan process mencurigakan di host pada rentang waktu aktivitas. Aktivitas bertepatan dengan host menyala atau login, konsisten dengan NetBIOS name resolution normal.',
          end: 'netbios'
        },
        {
          label: 'Bersih buat alert ini, tapi ada temuan lain',
          note: 'Misal remote access tool atau aplikasi nggak standar.',
          finding: 'Tidak ditemukan process yang menjelaskan aktivitas jaringan pada alert ini. Ditemukan temuan lain di host yang ditindaklanjuti secara terpisah.',
          end: 'netbios-temuan'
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
config case_sensitive = false
| dataset = xdr_data
| filter agent_hostname contains "{{hostname}}" and event_type = ENUM.NETWORK
| filter actor_process_image_name ~= "(?i)^{{proses}}$"
| alter process = actor_process_image_name, remote_domain = action_external_hostname
| comp count() as conn_count, count_distinct(action_remote_ip) as ip_count by process, remote_domain
| sort desc conn_count`
        },
        {
          label: 'Per pemilik IP',
          text: `
config case_sensitive = false
| dataset = xdr_data
| filter agent_hostname contains "{{hostname}}" and event_type = ENUM.NETWORK
| filter actor_process_image_name ~= "(?i)^{{proses}}$"
| iploc action_remote_ip loc_asn_org as asn_org, loc_country as country
| alter process = actor_process_image_name
| comp count() as conn_count, count_distinct(action_remote_ip) as ip_count by process, asn_org, country
| sort desc conn_count`
        },
        {
          label: 'Per port',
          text: `
config case_sensitive = false
| dataset = xdr_data
| filter agent_hostname contains "{{hostname}}" and event_type = ENUM.NETWORK
| filter actor_process_image_name ~= "(?i)^{{proses}}$"
| alter remote_port = action_remote_port
| comp count() as conn_count, count_distinct(action_remote_ip) as ip_count by remote_port
| sort desc conn_count`
        }
      ],
      why: 'Ratusan IP biasanya ternyata cuma punya 2 sampai 3 perusahaan. Begitu diringkas, polanya langsung keliatan: scanning, beacon, atau aplikasi biasa.',
      look: [
        ['asn_org kosong', 'Biasanya IP internal. Normal.'],
        ['445, 3389, 22, 135, 5985', 'Ke banyak IP internal: ciri scanning.'],
        ['137, 138', 'NetBIOS, rame pas host nyala. Aman kalo cuma itu.'],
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
config case_sensitive = false
| dataset = xdr_data
| filter agent_hostname contains "{{hostname}}" and event_type = ENUM.NETWORK
| filter actor_process_image_name ~= "(?i)^{{proses}}$" and action_remote_ip = "{{remote_ip}}"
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
config case_sensitive = false
| dataset = xdr_data
| filter agent_hostname contains "{{hostname}}" and event_type = ENUM.NETWORK
| filter actor_process_image_name ~= "(?i)^{{proses}}$"
| iploc action_remote_ip loc_asn_org as asn_org, loc_country as country
| alter process = actor_process_image_name
| comp count() as conn_count, count_distinct(action_remote_ip) as ip_count by process, asn_org, country
| sort desc conn_count`
        },
        {
          label: 'Per port',
          text: `
config case_sensitive = false
| dataset = xdr_data
| filter agent_hostname contains "{{hostname}}" and event_type = ENUM.NETWORK
| filter actor_process_image_name ~= "(?i)^{{proses}}$"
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
      verdict: 'Belum ditutup, kandidat True Positive',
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
    netbios: {
      title: 'Cuma NetBIOS, bukan scanning.',
      lead: 'System cuma ngurusin name resolution pas host masuk jaringan.',
      verdict: 'False Positive, cuma NetBIOS',
      next: [
        'Tulis closure note: process System, cuma port 137/138, nggak ada 445/135/3389, host bersih.',
        'Kalo pengirimnya nggak ketemu di XDR, tulis apa adanya. Jangan ditebak.'
      ]
    },
    'netbios-temuan': {
      title: 'Alert ini aman, tapi host-nya ada temuan lain.',
      lead: 'Pisahin urusannya biar closure note-nya nggak campur.',
      verdict: 'False Positive buat alert ini, temuan lain dicatet terpisah',
      next: [
        'Tutup alert ini pake closure note NetBIOS.',
        'Temuan lainnya bikin MTH terpisah. Kalo remote access tool, lanjut pake flow Unauthorized Remote Access Tool.'
      ]
    },
    'fp-admin': {
      title: 'Yang ngetuk tool admin IT.',
      lead: 'Trafiknya dari tool resmi, bukan lateral movement.',
      verdict: 'False Positive, tool admin IT',
      next: [
        'Konfirmasi ke pemilik tool-nya kalo jadwalnya belom jelas.',
        'Tulis closure note yang nyebut host pengirim, tool, dan port-nya.'
      ]
    },
    offline: {
      title: 'Trafiknya nggak sampe firewall.',
      lead: 'Cek dulu semua process di host gagal barengan atau nggak.',
      verdict: 'False Positive, kalo semua process gagal barengan',
      next: [
        'Kalo semua process gagal di jam yang sama, host-nya lagi offline atau di luar jaringan. Tutup FP.',
        'Kalo cuma process ini yang gagal, balik ke langkah tujuan dan cek ulang.'
      ]
    }
  }
});
