ForgeOps.addFlow({
  id: 'multiple-mitre-tactics',
  title: 'Multiple Alerts of Different MITRE Tactics Were Seen + Abnormal Increase in Network-Related Alerts on the Same Host',
  sub: 'Alert agregasi. Juga dipake buat alert di build server atau CI/CD agent',
  keys: 'multiple mitre tactics abnormal increase network related agregasi causality cgo build server pipeline ci cd azure devops',

  inputs: [
    { id: 'hostname', label: 'Hostname lengkap', placeholder: 'WS-CONTOH-01' },
    { id: 'cgo', label: 'Causality Group Owner', placeholder: 'AgentService.exe' },
    { id: 'proses', label: 'Proses penyebab', placeholder: 'contoh.exe' },
    { id: 'remote_ip', label: 'IP tujuan', placeholder: '203.0.113.10' }
  ],

  start: 'jenis',

  steps: {
    jenis: {
      title: 'Nama alert-nya yang mana?',
      lead: 'Dua-duanya bungkus. Abaikan nama alert-nya, bongkar isinya.',
      manual: [
        'Multiple MITRE dikelompokin per causality chain. Jawabannya di Causality Group Owner (CGO), akar pohon process-nya.',
        'Abnormal increase dikelompokin per host. Jawabannya di daftar alert jaringan di tab Alerts incident-nya.'
      ],
      why: {
        easy: 'Amplop yang isinya beberapa surat. Nama di amplopnya nggak ngasih tau apa-apa soal isinya.',
        tech: 'Alert agregasi bukan deteksi. Kalo CGO-nya jelas dan sah, seluruh cabang di bawahnya punya penjelasan.'
      },
      branches: [
        {
          label: 'Multiple alerts of different MITRE tactics',
          finding: 'Alert agregasi berjenis Multiple alerts of different MITRE tactics.',
          next: 'cgo'
        },
        {
          label: 'Abnormal increase in network-related alerts',
          finding: 'Alert agregasi berjenis Abnormal increase in network-related alerts.',
          next: 'isi'
        }
      ]
    },

    cgo: {
      title: 'CGO-nya dikenal dan signed vendor yang jelas?',
      lead: 'Ambil dari panel Causality Group Owner Details: nama, path, command line, signature.',
      query: `
config case_sensitive = false
| dataset = xdr_data
| filter agent_hostname contains "{{hostname}}"
| filter causality_actor_process_image_name = "{{cgo}}"
| filter event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START
| alter process = actor_process_image_name, child_process = action_process_image_name
| comp count() as exec_count by process, child_process
| sort desc exec_count`,
      look: [['process ke child_process', 'Peta pohon chain-nya dalam satu layar.']],
      trap: 'Nutup gara-gara nama host-nya ada "dev". Nama host bukan bukti fungsi. `contains` juga bisa nyangkut host lain: WS-01 ikut kena WS-010. Ketik hostname lengkap.',
      branches: [
        {
          label: 'Nggak dikenal, atau unsigned',
          finding: 'Causality Group Owner {{cgo}} tidak dikenal atau unsigned.',
          end: 'eskalasi'
        },
        {
          label: 'Dikenal dan signed',
          finding: 'Causality Group Owner {{cgo}} dikenal dan signed oleh vendor yang jelas.',
          next: 'nebeng'
        }
      ]
    },

    nebeng: {
      title: 'Ada yang nebeng di rantainya?',
      lead: 'Penyaring tercepat: cari yang nggak signed Microsoft. Time frame sesuai Activity time.',
      query: `
config case_sensitive = false
| dataset = xdr_data
| filter agent_hostname contains "{{hostname}}"
| filter event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START
| filter action_process_signature_vendor != "Microsoft Corporation"
| fields _time, action_process_image_name as child_process, action_process_image_path as child_process_path,
         action_process_image_command_line as child_cmdline, action_process_signature_vendor as child_signer,
         action_process_signature_status as child_sign_status, actor_process_image_name as process
| sort asc _time`,
      look: [
        ['child_process_path', 'Folder agent, `_work`, package, Program Files: condong aman. Temp, AppData, ProgramData, Users Public: curiga.'],
        ['child_sign_status', 'Satu unsigned di Temp lebih berat dari seratus signed di folder aplikasi.']
      ],
      trap: 'WildFire "Unknown" bukan tanda jahat, artinya belum pernah diliat. Dan di host cloud, guest agent bisa nyumbang banyak baris yang nggak ada hubungannya.',
      branches: [
        {
          label: 'Ada process unsigned di Temp, AppData, ProgramData, Users Public',
          finding: 'Ditemukan process unsigned di lokasi user-writable di dalam chain.',
          end: 'eskalasi'
        },
        {
          label: 'Nggak ada',
          finding: 'Tidak ditemukan process unsigned di lokasi user-writable di dalam chain.',
          next: 'powershell'
        }
      ]
    },

    powershell: {
      title: 'PowerShell-nya jalanin apa?',
      lead: 'Baca ujung perintahnya: script apa yang akhirnya dijalanin.',
      query: `
config case_sensitive = false
| dataset = xdr_data
| filter agent_hostname contains "{{hostname}}"
| filter event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START
| filter action_process_image_name = "powershell.exe"
| fields _time, actor_process_image_name as process, action_process_image_command_line as child_cmdline
| sort asc _time`,
      look: [
        ['_tasks\\NamaTask_GUID', 'Task resmi pipeline. Nama dan versinya kebaca dari path.'],
        ['_work\\1\\s\\', 'Script dari folder source code. Wajib dibaca isinya.'],
        ['-enc, IEX, DownloadString', 'Decode dulu. Narik kode dari luar: eskalasi.']
      ],
      why: 'Build server jalanin MSBuild, PowerShell, dan compiler sebagai kerjaan harian. Tapi siapa pun yang bisa nulis ke repo bisa jalanin kode di sana tanpa exploit. Yang dibuktiin: isi pipeline-nya emang yang seharusnya.',
      trap: '`-ExecutionPolicy Unrestricted` dan `-NonInteractive` itu bawaan agent Azure DevOps. Sendirian bukan temuan.',
      branches: [
        {
          label: 'Encoded, download eksternal, atau script dari luar folder vendor',
          finding: 'PowerShell di chain berisi encoded command, download eksternal, atau menjalankan script dari luar folder vendor task.',
          end: 'eskalasi'
        },
        {
          label: 'Semua dari folder task vendor',
          finding: 'Seluruh PowerShell di chain menjalankan script dari folder task vendor.',
          next: 'window'
        }
      ]
    },

    window: {
      title: 'Koneksi keluarnya jatuh di dalem window task?',
      lead: 'Petain jam koneksi ke jam mulai dan selesai tiap task.',
      query: `
config case_sensitive = false
| dataset = xdr_data
| filter agent_hostname contains "{{hostname}}"
| filter event_type = ENUM.NETWORK
| fields _time, actor_process_image_name as process, action_remote_ip as remote_ip, action_remote_port as remote_port,
         action_external_hostname as remote_domain
| sort asc _time`,
      why: 'Urutan wajar: checkout, restore, build, package, upload, deploy. Koneksi keluar wajar di restore, upload, dan deploy. Di build perlu ditanya.',
      look: [['_time', 'Di jam yang sama tiap hari: terjadwal. Dini hari di hari libur dan bukan terjadwal: konfirmasi.']],
      branches: [
        {
          label: 'Di luar semua window task, atau tujuan nggak dikenal',
          finding: 'Koneksi keluar terjadi di luar window task yang relevan atau menuju tujuan tidak dikenal.',
          end: 'eskalasi'
        },
        {
          label: 'Di dalem window task upload atau download',
          finding: 'Koneksi keluar terjadi di dalam window task yang memang bertugas upload atau download.',
          next: 'register'
        }
      ]
    },

    isi: {
      title: 'Isi bungkusnya apa?',
      lead: 'Buka tab Alerts di incident. Terus ringkas pola koneksinya dalam satu tabel.',
      query: `
config case_sensitive = false
| dataset = xdr_data
| filter agent_hostname contains "{{hostname}}"
| filter event_type = ENUM.NETWORK
| alter process = actor_process_image_name, process_path = actor_process_image_path,
        remote_port = action_remote_port
| comp count() as conn_count, count_distinct(action_remote_ip) as ip_count
       by process, process_path, remote_port
| sort desc conn_count`,
      look: [
        ['445, 3389, 5985, 22 ke banyak IP internal', 'Lateral movement atau scanning.'],
        ['Satu process, satu tujuan, berulang', 'Satu aplikasi yang cerewet. Cari aplikasinya.'],
        ['Campuran banyak jenis alert', 'Host lagi ngelakuin banyak hal aneh barengan.']
      ],
      trap: 'Nganggep penyebab yang sama tiap minggu berarti aman. Aplikasi yang "cuma cerewet" bisa ternyata proxyware.',
      branches: [
        {
          label: 'Campur jenis, banyak IP internal, atau process janggal',
          finding: 'Isi alert agregasi berupa campuran jenis alert jaringan, koneksi ke banyak IP internal, atau dipicu process yang tidak dikenal.',
          end: 'eskalasi'
        },
        {
          label: 'Satu jenis, dan jenis itu udah punya flow sendiri',
          finding: 'Seluruh alert yang dibungkus satu jenis dan sudah memiliki flow sendiri.',
          end: 'pindah'
        },
        {
          label: 'Satu jenis dari satu process, belom ada flow-nya',
          finding: 'Seluruh alert yang dibungkus satu jenis dari process {{proses}}.',
          next: 'beacon'
        }
      ]
    },

    beacon: {
      title: 'Aplikasi yang cerewet, atau beaconing?',
      lead: 'Liat jeda antar koneksi ke satu tujuan.',
      query: `
config case_sensitive = false
| dataset = xdr_data
| filter agent_hostname contains "{{hostname}}"
| filter event_type = ENUM.NETWORK
| filter actor_process_image_name = "{{proses}}"
| filter action_remote_ip = "{{remote_ip}}"
| fields _time, actor_process_image_name as process, action_remote_ip as remote_ip, action_remote_port as remote_port,
         action_external_hostname as remote_domain
| sort asc _time`,
      why: 'Jeda yang rapi, misal tepat tiap 60 detik sepanjang malam, lebih curiga dari koneksi yang rame pas user aktif dan sepi pas user pulang.',
      branches: [
        {
          label: 'Jeda rapi ke tujuan yang nggak dikenal',
          finding: 'Koneksi dari {{proses}} ke {{remote_ip}} memiliki jeda teratur ke tujuan yang tidak dikenal, konsisten dengan beaconing.',
          end: 'eskalasi'
        },
        {
          label: 'Ngikutin aktivitas user, tujuan wajar',
          finding: 'Pola koneksi dari {{proses}} mengikuti aktivitas user dan menuju tujuan yang wajar.',
          next: 'register'
        }
      ]
    },

    register: {
      title: 'Udah ada di register, pemiliknya ngonfirmasi?',
      lead: 'Langkah ini nggak pake query.',
      manual: [
        'Multiple MITRE: konfirmasi ke pemilik pipeline bahwa jadwal dan isi pipeline-nya emang punya mereka.',
        'Abnormal increase: konfirmasi ke user atau pemilik aplikasinya.'
      ],
      branches: [
        {
          label: 'Udah ada di register',
          finding: 'Pola sesuai dengan baris register yang sudah terverifikasi.',
          end: 'known'
        },
        {
          label: 'Belum, pemilik udah konfirmasi',
          finding: 'Pola belum terdaftar, pemilik mengonfirmasi aktivitas tersebut.',
          end: 'fp'
        },
        {
          label: 'Belum, pemilik belum bisa dihubungin',
          finding: 'Pola belum terdaftar dan pemilik belum dapat dikonfirmasi.',
          end: 'tahan'
        }
      ]
    }
  },

  ends: {
    eskalasi: {
      title: 'Ini perlu dieskalasi ke L2.',
      lead: 'Ada bagian rantai atau pola koneksi yang nggak punya penjelasan.',
      verdict: 'Belum ditutup, kandidat True Positive',
      next: [
        'Bawa CGO dan path-nya, process yang nebeng, command line PowerShell, dan peta koneksi ke window task.',
        'Buat Abnormal increase, bawa daftar alert yang dibungkus, process, tujuan, dan port.'
      ]
    },
    pindah: {
      title: 'Verdict ikut flow alert dasarnya.',
      lead: 'Bungkusnya nggak punya verdict sendiri.',
      next: ['Buka flow alert dasarnya dari beranda, misal LOLBIN Connected to Rare External Host atau Large Upload (HTTPS).', 'Catet penyebabnya di register.']
    },
    known: {
      title: 'Pola yang udah dikenal.',
      verdict: 'Known Issue',
      next: ['Sebut baris register-nya, plus CGO atau process penyebab dan tujuannya.']
    },
    fp: {
      title: 'Aktivitas yang sah.',
      verdict: 'False Positive',
      next: [
        'Daftarin ke register: host, CGO dengan path lengkap, user, fungsi host, pemilik.',
        'Exception: host + CGO + path lengkap CGO. Jangan exclude MSBuild atau PowerShell secara global, atau cuma dari host.',
        'Kalo ada yang nanya cakupan: XDR nggak bisa jawab ada kode jahat di source yang dikompilasi. Itu ranah code review.'
      ]
    },
    tahan: {
      title: 'Jangan ditutup dulu.',
      lead: 'Teknisnya bersih, tapi belum ada yang konfirmasi.',
      next: ['Tunggu konfirmasi pemilik pipeline atau pemilik aplikasi.']
    }
  }
});
