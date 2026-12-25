ForgeOps.addFlow({
  id: 'administrative-hash-exception',
  title: 'Administrative Hash Exception + Execution From a Restricted Folder',
  keys: 'blocklist hash control restriction pua game steam roblox bluestacks ldplayer emulator torrent mediaget crack bajakan keygen anydesk gcapi power automate rpa temp appdata',

  inputs: [
    { id: 'hostname', label: 'Hostname lengkap', placeholder: 'WS-CONTOH-01' },
    { id: 'file', label: 'Nama file', placeholder: 'contoh.exe' },
    { id: 'sha256', label: 'SHA256', placeholder: 'hash dari alert' },
    { id: 'app', label: 'Kata kunci aplikasi', placeholder: 'contoh.exe' }
  ],

  start: 'golongan',

  steps: {
    golongan: {
      title: 'File-nya golongan apa?',
      lead: 'Dua alert ini nyala dari aturan yang dibikin admin, bukan karena file-nya kebukti jahat.',
      query: `
config case_sensitive = false timeframe = 30d
| dataset = alerts
| filter host_name contains "{{hostname}}"
| filter alert_name contains "Hash Exception" or alert_name contains "Restricted Folder"
| alter hostname = host_name, path = arrayindex(file_path, 0),
        initiator = arrayindex(initiator_path, 0),
        xdr_action = arrayindex(regextract(description, "and was (.+?) by the Cortex"), 0)
| comp count() as alert_count, min(_time) as first_seen, max(_time) as last_seen
       by hostname, alert_name, xdr_action, path, initiator
| sort desc last_seen`,
      why: {
        easy: 'Satpam punya daftar barang yang nggak boleh masuk. Alarmnya bunyi karena barangnya ada di daftar, belum tentu karena barangnya bom.',
        tech: 'Administrative Hash Exception nyala kalo hash-nya ada di blocklist admin. Execution From a Restricted Folder nyala kalo ada yang dijalanin dari folder yang dibatesin policy.'
      },
      look: [
        ['Detected (Scanned)', 'Ketemu pas scan berkala. File masih ada di disk.'],
        ['Detected (On Write)', 'Baru ditulis, misal abis download. File masih ada di disk.'],
        ['Prevented (Blocked)', 'Ada yang nyoba jalanin, dan ketahan.'],
        ['xdr_action kosong', 'Baca kolom Action di alert-nya langsung.']
      ],
      trap: 'Nganggep Detected berarti udah dibersihin. Yang diblok cuma waktu dijalanin, file di disk dibiarin. Makanya alert yang sama muncul lagi tiap scan.',
      ask: 'Itu file apa?',
      branches: [
        {
          label: 'Game, torrent, emulator, crack, atau PUA lain',
          finding: 'File {{file}} termasuk software yang tidak diizinkan.',
          next: 'level'
        },
        {
          label: 'Script atau program dari Temp atau AppData',
          note: 'Biasanya alert Restricted Folder.',
          finding: 'File {{file}} dijalankan dari folder yang dibatasi oleh policy.',
          next: 'induk'
        },
        {
          label: 'Remote access tool',
          note: 'AnyDesk, `gcapi.dll`, RustDesk, TeamViewer.',
          said: 'Remote access tool.',
          finding: 'File {{file}} merupakan bagian dari remote access tool.',
          end: 'pindah-rat'
        },
        {
          label: 'Nggak kenal, atau keliatannya software sah',
          finding: 'File {{file}} belum dapat dikategorikan dari informasi alert.',
          next: 'kenali'
        }
      ]
    },

    induk: {
      title: 'Siapa yang manggil dia?',
      lead: 'Isi nama file atau potongan path script-nya. Set time picker di sekitar jam alert.',
      query: `
config case_sensitive = false
| dataset = xdr_data
| filter agent_hostname contains "{{hostname}}"
| filter event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START
| filter action_process_image_name contains "{{file}}"
      or action_process_image_command_line contains "{{file}}"
| fields _time, causality_actor_process_image_name as root_process,
         actor_process_image_name as process, actor_process_image_path as process_path,
         action_process_image_name as child_process,
         action_process_image_command_line as child_cmdline, action_process_username as user
| sort asc _time`,
      why: 'Banyak aplikasi sah nulis script sementara ke Temp terus jalanin dari situ. Yang ngebedain sama malware itu induknya, bukan foldernya.',
      look: [
        ['PAD.Console.Host, PAD.Robot', 'Power Automate Desktop. Script-nya emang ditulis ke `Temp/Robin`.'],
        ['Extension IDE, AI coding agent', 'Binary sah yang emang jalan dari folder user.'],
        ['Office, browser, wscript, mshta', 'Nggak wajar jadi induk script dari Temp.'],
        ['Hasil kosong', 'Process yang keblok sering nggak kecatat. Buka Causality View di alert.']
      ],
      trap: '`-ExecutionPolicy Bypass` dari Temp langsung dianggep malware. Power Automate emang selalu manggil PowerShell kayak gitu.',
      branches: [
        {
          label: 'Aplikasi kerja yang dikenal, signed, path-nya resmi',
          finding: 'File dijalankan oleh aplikasi kerja yang dikenal, memiliki signature valid, dan berada pada path resmi.',
          end: 'fp'
        },
        {
          label: 'Aplikasi atau game yang nggak diizinin',
          finding: 'File dijalankan oleh aplikasi yang tidak diizinkan.',
          next: 'level'
        },
        {
          label: 'Office, browser, script lain, atau nggak ketauan',
          finding: 'File dijalankan oleh process yang tidak wajar atau tidak dapat diidentifikasi.',
          end: 'eskalasi'
        }
      ]
    },

    kenali: {
      title: 'Jahat, PUA, atau salah masuk blocklist?',
      lead: 'Cek hash-nya di VirusTotal, terus liat signer dan sebarannya. Hash doang, jangan upload file-nya.',
      queries: [
        {
          label: 'Signer dan sebaran',
          text: `
config case_sensitive = false timeframe = 30d
| dataset = xdr_data
| filter event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START
| filter action_process_image_sha256 = "{{sha256}}"
| alter hostname = agent_hostname, child_process_path = action_process_image_path,
        child_signer = action_process_signature_vendor,
        child_sign_status = action_process_signature_status
| comp count() as exec_count, min(_time) as first_seen
       by hostname, child_process_path, child_signer, child_sign_status
| sort asc first_seen`
        },
        {
          label: 'Alert di host lain',
          text: `
config case_sensitive = false timeframe = 30d
| dataset = alerts
| alter hostname = host_name, path = arrayindex(file_path, 0)
| filter path contains "{{file}}"
| comp count() as alert_count, min(_time) as first_seen, max(_time) as last_seen
       by hostname, alert_name, path
| sort asc hostname`
        }
      ],
      look: [
        ['Puluhan host, folder installer Windows', 'Komponen aplikasi yang di-deploy. Kandidat salah masuk blocklist.'],
        ['Label adware, PUA, downloader', 'PUA, bukan malware tertarget.'],
        ['Label trojan dari banyak vendor besar', 'Perlakuin sebagai malware.']
      ],
      trap: 'Nganggep semua isi blocklist itu jahat. Hash sah bisa ikut kemasukan, misal komponen installer atau driver printer.',
      branches: [
        {
          label: 'Sah, kayaknya salah masuk blocklist',
          finding: 'File merupakan komponen software sah dengan sebaran wajar, sehingga hash kemungkinan keliru dimasukkan ke blocklist.',
          end: 'salah-blocklist'
        },
        {
          label: 'PUA atau software nggak diizinin',
          finding: 'File teridentifikasi sebagai PUA atau software yang tidak diizinkan.',
          next: 'level'
        },
        {
          label: 'Banyak vendor bilang malware, atau unsigned tanpa asal jelas',
          finding: 'File terindikasi malware berdasarkan deteksi vendor atau tidak memiliki signature dan asal yang jelas.',
          end: 'malware'
        }
      ]
    },

    level: {
      title: 'Cuma ada di disk, ke-install, atau udah dipake?',
      lead: 'Isi kata kunci yang khas, misal `steam.exe` atau `RobloxPlayer`. Jalanin semua tab.',
      queries: [
        {
          label: 'Pernah dibuka',
          text: `
config case_sensitive = false timeframe = 30d
| dataset = xdr_data
| filter agent_hostname contains "{{hostname}}"
| filter event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START
| filter action_process_image_path contains "{{app}}"
| alter user = action_process_username, child_process = action_process_image_name,
        child_process_path = action_process_image_path, child_signer = action_process_signature_vendor
| comp count() as exec_count, min(_time) as first_seen, max(_time) as last_seen
       by user, child_process, child_process_path, child_signer
| sort desc last_seen`
        },
        {
          label: 'Jejak install',
          text: `
config case_sensitive = false timeframe = 30d
| dataset = xdr_data
| filter agent_hostname contains "{{hostname}}"
| filter event_type = ENUM.FILE and action_file_path contains "{{app}}"
| alter process = actor_process_image_name, file_path = action_file_path
| comp count() as event_count, min(_time) as first_seen, max(_time) as last_seen by process, file_path
| sort asc first_seen`
        },
        {
          label: 'Load DLL',
          text: `
config case_sensitive = false timeframe = 30d
| dataset = xdr_data
| filter agent_hostname contains "{{hostname}}"
| filter event_type = ENUM.LOAD_IMAGE and action_module_path contains "{{file}}"
| fields _time, actor_process_image_name as process, actor_process_image_path as process_path,
         action_module_path as module_path, actor_effective_username as user
| sort asc _time`
        },
        {
          label: 'Umur data',
          text: `
config case_sensitive = false timeframe = 30d
| dataset = xdr_data
| filter agent_hostname contains "{{hostname}}"
| filter event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START
| alter hostname = agent_hostname
| comp count() as exec_count, min(_time) as first_seen, max(_time) as last_seen by hostname`
        }
      ],
      look: [
        ['Desktop, Start Menu, Program Files', 'Udah ke-install. Tanggal pastinya ada di Host Insights.'],
        ['Cuma dibaca explorer.exe', 'Explorer nampilin isi folder, bukan tanggal install.'],
        ['Umur data pendek', '"Nggak pernah dibuka" cuma berlaku sejak first_seen itu.']
      ],
      trap: 'Load DLL dianggep berhasil. Event itu nyatet percobaan. Ada alert Prevented di detik yang sama? Berarti keblok. Hati-hati juga sama kata kunci pendek: `steam` ikut nangkep `msteams`.',
      branches: [
        {
          label: 'Cuma ada di disk',
          note: 'Nggak ada process start dan jejak install.',
          finding: 'File hanya tersimpan di disk. Tidak ditemukan eksekusi maupun instalasi pada data yang tersedia.',
          next: 'sebaran'
        },
        {
          label: 'Dicoba dijalanin, tapi keblok',
          note: 'Ada alert Prevented di jam yang sama.',
          finding: 'Terdapat percobaan menjalankan file yang berhasil diblokir oleh Cortex XDR.',
          next: 'sebaran'
        },
        {
          label: 'Ke-install atau udah dipake',
          finding: 'Aplikasi terpasang atau pernah digunakan pada host.',
          next: 'anak'
        }
      ]
    },

    anak: {
      title: 'Ada yang aneh dari aplikasinya?',
      lead: 'Ini yang ngebedain sekadar pelanggaran sama security case.',
      queries: [
        {
          label: 'Child process',
          text: `
config case_sensitive = false timeframe = 30d
| dataset = xdr_data
| filter agent_hostname contains "{{hostname}}"
| filter event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START
| filter actor_process_image_path contains "{{app}}"
| alter process = actor_process_image_name, child_process = action_process_image_name,
        child_process_path = action_process_image_path, child_user = action_process_username,
        child_signer = action_process_signature_vendor, child_sign_status = action_process_signature_status
| comp count() as exec_count, min(_time) as first_seen
       by process, child_process, child_process_path, child_user, child_signer, child_sign_status
| sort desc exec_count`
        },
        {
          label: 'Koneksi',
          text: `
config case_sensitive = false timeframe = 30d
| dataset = xdr_data
| filter agent_hostname contains "{{hostname}}"
| filter event_type = ENUM.NETWORK
| filter actor_process_image_path contains "{{app}}"
| alter process = actor_process_image_name, remote_domain = action_external_hostname,
        remote_port = action_remote_port
| comp count() as conn_count, count_distinct(action_remote_ip) as ip_count,
       min(_time) as first_seen, max(_time) as last_seen by process, remote_domain, remote_port
| sort desc conn_count`
        }
      ],
      look: [
        ['steamwebhelper, RobloxCrashHandler', 'Komponen bawaan. `tasklist` berulang dari BlueStacks juga.'],
        ['child_user SYSTEM', 'Ada service. Cek ada PoC atau CVE publiknya nggak.'],
        ['Unsigned, powershell, dari Temp', 'Curiga cheat, executor, atau bundled software.'],
        ['ip_count puluhan', 'Wajar buat torrent. Selain itu, curiga proxyware.']
      ],
      trap: 'Kosong di tab Koneksi dibilang nggak pernah konek. Agent cuma nyatet sebagian, jadi silang ke log firewall.',
      branches: [
        {
          label: 'Wajar, sesuai aplikasinya',
          finding: 'Child process dan koneksi sesuai dengan fungsi aplikasi.',
          next: 'sebaran'
        },
        {
          label: 'Wajar, tapi ada komponen dengan celah publik',
          note: 'Misal service SYSTEM yang udah ada PoC privesc-nya.',
          finding: 'Aplikasi memiliki komponen dengan celah keamanan yang telah dipublikasikan.',
          next: 'sebaran'
        },
        {
          label: 'Cheat, child aneh, atau konek ke mana-mana',
          finding: 'Ditemukan child process atau koneksi yang tidak sesuai dengan fungsi aplikasi.',
          end: 'eskalasi'
        }
      ]
    },

    sebaran: {
      title: 'Host lain punya juga?',
      lead: 'Alert cuma nyala di host yang kena scan atau nyoba jalanin. Cari yang belom ketauan.',
      queries: [
        {
          label: 'Yang pernah jalanin',
          text: `
config case_sensitive = false timeframe = 30d
| dataset = xdr_data
| filter event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START
| filter action_process_image_path contains "{{app}}"
| alter hostname = agent_hostname, user = action_process_username,
        child_process = action_process_image_name, child_process_path = action_process_image_path
| comp count() as exec_count, min(_time) as first_seen, max(_time) as last_seen
       by hostname, user, child_process, child_process_path
| sort asc hostname`
        },
        {
          label: 'Yang kena alert',
          text: `
config case_sensitive = false timeframe = 30d
| dataset = alerts
| alter hostname = host_name, path = arrayindex(file_path, 0)
| filter path contains "{{file}}"
| comp count() as alert_count, min(_time) as first_seen, max(_time) as last_seen
       by hostname, alert_name, path
| sort asc hostname`
        }
      ],
      look: [
        ['Jumlah host', 'Ini ukurannya, bukan jumlah alert. Scan berkala bikin alert dobel.'],
        ['Recycle Bin', 'Udah dihapus user, tinggal dikosongin.'],
        ['Nama folder sama di banyak host', 'File-nya beredar dari satu sumber.']
      ],
      trap: 'Masukin host yang udah pernah dibikinin tiket. Cek dulu biar nggak dobel.',
      branches: [
        {
          label: 'Cuma host ini',
          finding: 'File atau aplikasi yang sama tidak ditemukan pada host lain.',
          end: 'policy'
        },
        {
          label: 'Ada di laptop atau PC lain juga',
          finding: 'File atau aplikasi yang sama ditemukan pada beberapa host.',
          end: 'policy-fleet'
        },
        {
          label: 'Ada di server',
          finding: 'File atau aplikasi yang sama ditemukan pada server.',
          end: 'eskalasi'
        }
      ]
    }
  },

  ends: {
    policy: {
      title: 'Pelanggaran kebijakan, bukan malware.',
      lead: 'Tindakannya ngikut keadaannya: cuma di disk, keblok, atau udah dipake.',
      verdict: 'True Positive, policy violation',
      next: [
        'Severity Low kalo cuma di disk, keblok, atau PUA biasa. Naikin ke Medium kalo ada komponen dengan celah publik.',
        'Tiket helpdesk: cuma di disk minta hapus foldernya, udah ke-install minta uninstall.',
        'User-nya developer? Tanya kebutuhan kerjanya dulu, baru minta hapus.',
        'Block hash cuma nahan sementara. Aplikasi yang auto-update ganti hash terus.'
      ]
    },
    'policy-fleet': {
      title: 'Pelanggaran kebijakan di beberapa host.',
      lead: 'Satu aplikasi, satu tiket temuan.',
      verdict: 'True Positive, policy violation',
      next: [
        'Gabungin semua host di satu tiket temuan, kecuali yang udah pernah ditiketin.',
        'Tiket helpdesk dipecah per device kalo PIC-nya beda.',
        'Hash belom diblok? Block dulu, terus jalanin sebaran sekali lagi abis dibersihin.'
      ]
    },
    'pindah-rat': {
      title: 'Lanjut ke flow Unauthorized Remote Access Tool.',
      lead: 'Yang perlu dijawab beda: pernah dipake remote atau nggak.',
      next: [
        'Buka flow Unauthorized Remote Access Tool, isi hostname dan nama tool-nya.',
        '`gcapi.dll` itu komponen bawaan AnyDesk. Cari folder dan exe utamanya, bukan cuma DLL-nya.'
      ]
    },
    fp: {
      title: 'Aplikasi kerja yang kena aturan folder.',
      lead: 'Induknya jelas, signed, dan path-nya resmi.',
      verdict: 'False Positive',
      next: [
        'Closure note singkat: aplikasi induk, signer, dan kenapa dia jalan dari folder itu.',
        'Blokirnya ngeganggu kerjaan user? Usulin exception ke pemilik policy, sesempit mungkin per path dan signer.',
        'Alert yang sama muncul lagi? Tutup sebagai Known Issue.'
      ]
    },
    'salah-blocklist': {
      title: 'Kayaknya hash-nya salah masuk blocklist.',
      lead: 'Jangan dihapus sendiri dari blocklist sebelum tau alasannya.',
      verdict: 'False Positive',
      next: [
        'Cari siapa yang masukin hash itu, dan alasannya. Biasanya ada di kolom comment.',
        'Bawa bukti: nama produk, signer, hasil VirusTotal, dan jumlah host.',
        'Usulin hash-nya dikeluarin dari blocklist.'
      ]
    },
    malware: {
      title: 'Perlakuin sebagai malware.',
      lead: 'Alert-nya emang dari blocklist, tapi isinya bukan sekadar PUA.',
      next: [
        'Lanjut flow WildFire Malware buat cek sempet jalan, asal file, dan sebarannya.',
        'Sempet jalan dan konek keluar? Isolate dulu, terus eskalasi ke L2.'
      ]
    },
    eskalasi: {
      title: 'Udah bukan sekadar pelanggaran. Eskalasi.',
      lead: 'Induknya aneh, child-nya aneh, atau ada di server.',
      verdict: 'Belum ditutup, eskalasi ke L2',
      next: [
        'Bawa ke L2: rantai process, command line, hash, signer, dan daftar host.',
        'Child process masih hidup atau ada koneksi keluar aneh? Isolate endpoint dulu.',
        'Di server jangan langsung dihapus. Konfirmasi pemiliknya dulu.'
      ]
    }
  }
});
