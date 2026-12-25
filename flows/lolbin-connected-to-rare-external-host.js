ForgeOps.addFlow({
  id: 'lolbin-connected-to-rare-external-host',
  title: 'LOLBIN Connected to Rare External Host',
  sub: 'Juga buat varian known port dan scripting engine connected to rare external host',
  keys: 'lolbin rare external host known port scripting engine download cradle certutil mshta regsvr32 powershell',

  inputs: [
    { id: 'hostname', label: 'Hostname lengkap', placeholder: 'WS-CONTOH-01' },
    { id: 'lolbin', label: 'LOLBin', placeholder: 'powershell.exe' },
    { id: 'domain', label: 'Domain tujuan', placeholder: 'contoh.example' }
  ],

  start: 'golongan',

  steps: {
    golongan: {
      title: 'LOLBin-nya golongan mana?',
      lead: 'Time frame ikutin Activity time di alert, tambah 15 menit di kedua sisi.',
      query: `
config case_sensitive = false
| dataset = xdr_data
| filter agent_hostname contains "{{hostname}}"
| filter event_type = ENUM.NETWORK
| filter actor_process_image_name in ("certutil.exe", "mshta.exe", "regsvr32.exe",
         "rundll32.exe", "msbuild.exe", "installutil.exe", "hh.exe", "bitsadmin.exe",
         "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe",
         "curl.exe", "msiexec.exe")
| fields _time, actor_process_image_name as process, actor_process_command_line as process_cmdline,
         action_external_hostname as remote_domain, action_remote_ip as remote_ip, action_remote_port as remote_port,
         causality_actor_process_image_name as root_process, actor_effective_username as user
| sort asc _time`,
      why: {
        easy: 'LOLBin tuh kunci serep resmi gedung. Kuncinya sah, yang dicek siapa yang make dan buka pintu ke mana.',
        tech: 'Rare artinya jarang di fleet ini, bukan jahat. Port umum kayak 443 justru dipilih biar nyaru sama trafik web.'
      },
      look: [
        ['Merah', '`certutil`, `mshta`, `regsvr32`, `rundll32`, `msbuild`, `installutil`, `hh`. Hampir nggak punya alasan sah ke internet.'],
        ['Kuning', '`powershell`, `cmd`, `wscript`, `cscript`, `bitsadmin`, `curl`, `msiexec`. Sering dipake aplikasi sah.']
      ],
      trap: 'Nutup gara-gara port-nya 443 atau programnya signed Microsoft. Itu definisi LOLBin.',
      branches: [
        {
          label: 'Golongan merah',
          note: 'rundll32 dari komponen sistem ke domain Microsoft bisa jadi pengecualian, tapi itu kesimpulan abis dicek.',
          finding: 'LOLBin {{lolbin}} golongan risiko tinggi tersambung ke host eksternal yang jarang.',
          end: 'eskalasi'
        },
        {
          label: 'Golongan kuning',
          finding: 'LOLBin {{lolbin}} termasuk golongan yang sering dipakai aplikasi sah.',
          next: 'cmdline'
        }
      ]
    },

    cmdline: {
      title: 'Command line-nya mau ngapain?',
      lead: 'Cari pola download cradle.',
      query: `
config case_sensitive = false
| dataset = xdr_data
| filter agent_hostname contains "{{hostname}}"
| filter event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START
| filter action_process_image_name = "{{lolbin}}"
| fields _time, action_process_image_name as child_process, action_process_image_command_line as child_cmdline,
         actor_process_image_name as process, causality_actor_process_image_name as root_process,
         actor_effective_username as user
| sort asc _time`,
      look: [
        ['DownloadString, iwr, iex', 'Download terus langsung jalan di memori.'],
        ['-urlcache, /i:http, scrobj.dll', 'certutil sebagai downloader, atau teknik Squiblydoo.'],
        ['-enc, FromBase64String', 'Decode dulu sebelum dinilai.'],
        ['IP mentah di URL', 'Aplikasi sah jarang download dari IP mentah.']
      ],
      branches: [
        {
          label: 'URL + eksekusi, encoded, atau flag hidden',
          finding: 'Command line {{lolbin}} berisi pola download dan eksekusi, encoded command, atau flag penyembunyian.',
          end: 'eskalasi'
        },
        {
          label: 'Cuma manggil API atau cek versi',
          finding: 'Command line {{lolbin}} hanya memanggil API atau mengecek versi, tanpa pola download dan eksekusi.',
          next: 'abis'
        }
      ]
    },

    abis: {
      title: 'Abis konek, jadi ngapain?',
      lead: 'Command line jawab "mau ngapain". Ini jawab "jadi ngapain".',
      query: `
config case_sensitive = false
| dataset = xdr_data
| filter agent_hostname contains "{{hostname}}"
| filter actor_process_image_name = "{{lolbin}}"
| filter event_type = ENUM.FILE or event_type = ENUM.PROCESS
| alter event = if(event_type = ENUM.FILE, "file", if(event_type = ENUM.PROCESS, "process", "other"))
| fields _time, event, action_file_path as file_path, action_file_sha256 as file_sha256,
         action_process_image_name as child_process, action_process_image_command_line as child_cmdline
| sort asc _time`,
      trap: 'Berhenti di koneksinya. Yang nentuin apa yang kejadian abis itu.',
      branches: [
        {
          label: 'File ke Temp, AppData, ProgramData, Public, terus dijalanin',
          note: 'Atau nurunin child aneh, misal powershell dari mshta.',
          finding: 'Setelah koneksi, {{lolbin}} menulis file ke lokasi user-writable lalu menjalankannya, atau menurunkan child process yang tidak wajar.',
          end: 'eskalasi'
        },
        {
          label: 'Nggak ada, atau cuma ke folder aplikasi atau project',
          finding: 'Tidak ditemukan pola download lalu eksekusi setelah koneksi.',
          next: 'akar'
        }
      ]
    },

    akar: {
      title: 'Siapa akar rantainya?',
      lead: 'Liat kolom root_process dari query sebelumnya.',
      manual: [
        'Office, Outlook, browser, atau process unsigned: pola phishing klasik.',
        'AI coding agent: tetep cek isi perintahnya, agent bisa kena prompt injection.',
        'Aplikasi, updater, atau agent IT yang dikenal: lanjut cek tujuannya.'
      ],
      branches: [
        {
          label: 'Nggak dikenal, unsigned, Office, atau browser',
          finding: 'Akar rantai berupa aplikasi Office, browser, atau process tidak dikenal atau unsigned.',
          end: 'eskalasi'
        },
        {
          label: 'AI coding agent',
          finding: 'Akar rantai berupa AI coding agent.',
          next: 'agent'
        },
        {
          label: 'Aplikasi, updater, atau tool IT yang dikenal',
          finding: 'Akar rantai berupa aplikasi, updater, atau tool IT yang dikenal.',
          next: 'tujuan'
        }
      ]
    },

    agent: {
      title: 'Perintahnya nyentuh hal di luar kerjaan project?',
      lead: '"Induknya AI agent" bukan alasan buat nutup.',
      manual: [
        'Tujuannya registry package, API vendor agent, atau situs dokumentasi?',
        'Ada file yang di-download terus dijalanin di luar folder project?',
        'Perintahnya nyentuh credential, autostart, atau scheduled task?'
      ],
      branches: [
        {
          label: 'Ya, nyentuh hal di luar project',
          finding: 'Perintah dari AI coding agent menyentuh hal di luar lingkup project (credential, autostart, scheduled task, atau eksekusi di luar folder project).',
          end: 'eskalasi'
        },
        {
          label: 'Nggak, masih dalam kerjaan project',
          finding: 'Perintah dari AI coding agent masih dalam lingkup pekerjaan project.',
          next: 'tujuan'
        }
      ]
    },

    tujuan: {
      title: 'Tujuannya masuk akal buat aplikasi itu?',
      lead: 'Cek reputasi domain publiknya, terus liat host lain yang ke sana.',
      query: `
config case_sensitive = false timeframe = 30d
| dataset = xdr_data
| filter event_type = ENUM.NETWORK
| filter action_external_hostname contains "{{domain}}"
| alter hostname = agent_hostname, process = actor_process_image_name,
        root_process = causality_actor_process_image_name
| comp count() as conn_count by hostname, process, root_process
| sort desc conn_count`,
      look: [['hostname', 'Banyak host lewat aplikasi yang sama: pola software. Cuma satu host lewat LOLBin: kejar.']],
      trap: 'Submit URL atau file internal ke scanner publik. Cek domain publik boleh, data internal jangan.',
      branches: [
        {
          label: 'Nggak masuk akal, atau reputasinya jelek',
          finding: 'Tujuan {{domain}} tidak sesuai dengan aplikasi atau memiliki reputasi buruk.',
          end: 'eskalasi'
        },
        {
          label: 'Masuk akal, udah ada di register',
          finding: 'Tujuan {{domain}} sesuai dengan aplikasi dan polanya sudah tercatat di register.',
          end: 'known'
        },
        {
          label: 'Masuk akal, belom ada di register',
          finding: 'Tujuan {{domain}} sesuai dengan aplikasi, pola belum tercatat di register.',
          end: 'fp'
        }
      ]
    }
  },

  ends: {
    eskalasi: {
      title: 'Ini perlu dieskalasi ke L2.',
      lead: 'Jangan ditutup sendiri.',
      verdict: 'Belum ditutup, kandidat True Positive',
      next: [
        'Bawa nama LOLBin, command line, akar rantai, tujuan, dan file yang ditulis.',
        'Cek host lain yang nyambung ke tujuan yang sama. Kalo ada, ini udah bukan kasus satu host.',
        'Kalo ada file yang di-download dan dijalanin, cari hash-nya di host lain.',
        'Kalo isolate atau block hash dilakuin sendiri, catet alasannya di tiket.'
      ]
    },
    known: {
      title: 'Pola yang udah dikenal.',
      verdict: 'Known Issue',
      next: ['Sebut baris register-nya di closure note, plus nama LOLBin dan tujuannya.']
    },
    fp: {
      title: 'Aplikasi sah yang nyambung ke tujuan wajar.',
      lead: 'Konfirmasi ke user atau pemilik aplikasi sebelum ditutup.',
      verdict: 'False Positive',
      next: [
        'Kalo user atau pemilik belum bisa dihubungin, jangan ditutup dulu.',
        'Daftarin ke register: host, LOLBin, akar rantai, domain, port, kegunaan, yang konfirmasi.',
        'Exception: host + LOLBin + akar rantai + domain. Jangan pernah buat LOLBin golongan merah.'
      ]
    }
  }
});
