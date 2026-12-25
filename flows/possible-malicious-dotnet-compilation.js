ForgeOps.addFlow({
  id: 'possible-malicious-dotnet-compilation',
  title: 'Possible Malicious .NET Compilation Started by a Commonly Abused Process',
  sub: 'T1027.004, Compile After Delivery',
  keys: 'net dotnet compile csc vbc cvtres add-type compilation kompilasi',

  inputs: [
    { id: 'hostname', label: 'Hostname lengkap', placeholder: 'WS-CONTOH-01' },
    { id: 'pemanggil', label: 'Proses pemanggil', placeholder: 'powershell.exe' }
  ],

  start: 'akar',

  steps: {
    akar: {
      title: 'Siapa akar rantainya?',
      lead: 'Liat juga folder Temp yang dipake compiler.',
      query: `
config case_sensitive = false
| dataset = xdr_data
| filter agent_hostname contains "{{hostname}}"
| filter event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START
| filter action_process_image_name in ("csc.exe", "vbc.exe", "cvtres.exe")
| fields _time, causality_actor_process_image_name as root_process, actor_process_image_name as process,
         actor_process_command_line as process_cmdline, action_process_image_command_line as child_cmdline,
         actor_effective_username as user
| sort asc _time`,
      why: {
        easy: 'Penyelundup nggak bawa senjata jadi, tapi onderdil yang dirakit di dalem gedung. Pas diperiksa di pintu, nggak ada yang aneh.',
        tech: 'Penyerang ngirim source code, terus dikompilasi di mesin korban. Tapi PowerShell `Add-Type`, build tool, dan AI coding agent juga sering manggil `csc.exe`.'
      },
      look: [
        ['root_process', 'Office, browser, PDF reader, `wscript`, `cscript`, `mshta`: nggak punya alasan ngompilasi.'],
        ['Users/.../Temp', 'Konteks user. Normal.'],
        ['ServiceProfiles/.../Temp', 'Akun service, biasanya automation atau build agent.'],
        ['Windows/Temp', 'Konteks SYSTEM. Di workstation biasa lebih berat.'],
        ['AI coding agent', '`.codex`, `codex-computer-use.exe`, MCP server lokal, ekstensi Copilot di VS Code. Tetep cek hasilnya dijalanin atau nggak.']
      ],
      branches: [
        {
          label: 'Office, browser, PDF reader, atau script host',
          finding: 'Kompilasi .NET berakar pada aplikasi Office, browser, PDF reader, atau script host.',
          end: 'eskalasi'
        },
        {
          label: 'Nggak dikenal, unsigned, atau dari Temp atau Downloads',
          finding: 'Kompilasi .NET berakar pada process yang tidak dikenal, unsigned, atau berjalan dari folder user-writable.',
          end: 'eskalasi'
        },
        {
          label: 'Windows/Temp di workstation biasa',
          finding: 'Kompilasi .NET berjalan dalam konteks SYSTEM (Windows/Temp) pada workstation biasa.',
          end: 'eskalasi'
        },
        {
          label: 'PowerShell, AI coding agent, IDE, atau build tool',
          finding: 'Kompilasi .NET berakar pada PowerShell, AI coding agent, IDE, atau build tool.',
          next: 'jalan'
        }
      ]
    },

    jalan: {
      title: 'Hasil kompilasinya dijalanin nggak?',
      lead: 'Ini pertanyaan penentunya. Kompilasinya sendiri nggak bahaya.',
      queries: [
        {
          label: 'File yang ditulis compiler',
          text: `
config case_sensitive = false
| dataset = xdr_data
| filter agent_hostname contains "{{hostname}}"
| filter event_type = ENUM.FILE
| filter actor_process_image_name in ("csc.exe", "cvtres.exe", "powershell.exe")
| fields _time, actor_process_image_name as process, action_file_path as file_path,
         actor_effective_username as user
| sort asc _time`
        },
        {
          label: 'Process dari Temp',
          text: `
config case_sensitive = false
| dataset = xdr_data
| filter agent_hostname contains "{{hostname}}"
| filter event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START
| filter action_process_image_path contains "Temp"
| fields _time, action_process_image_name as child_process, action_process_image_path as child_process_path,
         action_process_image_command_line as child_cmdline, actor_process_image_name as process,
         action_process_signature_status as child_sign_status
| sort asc _time`
        },
        {
          label: 'Pemanggil abis kompilasi',
          text: `
config case_sensitive = false
| dataset = xdr_data
| filter agent_hostname contains "{{hostname}}"
| filter actor_process_image_name = "{{pemanggil}}"
| filter event_type = ENUM.FILE or event_type = ENUM.NETWORK
| alter event = if(event_type = ENUM.FILE, "file", if(event_type = ENUM.NETWORK, "network", "other"))
| fields _time, event, action_file_path as file_path,
         action_external_hostname as remote_domain, action_remote_ip as remote_ip, action_remote_port as remote_port
| sort asc _time`
        }
      ],
      look: [
        ['.cmdline', 'Nunjuk ke file source code yang dikompilasi.'],
        ['.dll atau .exe', 'Hasil kompilasinya. Catet namanya.'],
        ['_time', 'Koneksi keluar tepat abis kompilasi perlu dijelasin.']
      ],
      trap: 'Hasil DLL nggak muncul sebagai process. Cek apa yang dilakuin pemanggilnya abis jam kompilasi. Tab kedua kosong cuma valid kalo host-nya ngirim telemetry process.',
      branches: [
        {
          label: 'Dijalanin, terus konek ke tujuan asing',
          note: 'Atau nyentuh credential, autostart, scheduled task.',
          finding: 'Hasil kompilasi dijalankan dan melakukan koneksi keluar ke tujuan tidak dikenal atau menyentuh credential, autostart, atau scheduled task.',
          end: 'eskalasi'
        },
        {
          label: 'Dijalanin, cuma operasi file di folder project',
          finding: 'Hasil kompilasi dijalankan, terbatas pada operasi file di folder project tanpa koneksi keluar yang tidak wajar.',
          next: 'pemanggil'
        },
        {
          label: 'Nggak pernah dijalanin',
          finding: 'Hasil kompilasi tidak pernah dijalankan.',
          next: 'pemanggil'
        },
        {
          label: 'Diblok pas ditulis, nggak pernah jalan',
          note: 'Agent nge-block file-nya waktu ditulis ke disk.',
          finding: 'Hasil kompilasi diblok agent saat ditulis ke disk dan tidak pernah dijalankan.',
          next: 'pemanggil'
        }
      ]
    },

    pemanggil: {
      title: 'Command line pemanggilnya bersih?',
      lead: 'Baca command line pemanggilnya, bukan csc.exe. Bentuk csc.exe selalu sama.',
      manual: [
        'Liat kolom `process_cmdline` dari query langkah pertama.',
        'Yang dicari: encoded command, `IEX`, `DownloadString`, `-w hidden`.',
        'Kalo akarnya AI coding agent, cek juga: source-nya di folder project user, dan jam kompilasinya wajar buat user itu.',
        'Contoh FP: launcher GUI aplikasi bikinan user (`csc /target:winexe` plus `System.Windows.Forms`), atau tool tracing bikinan AI coding agent di folder `.codex`.'
      ],
      trap: 'Nutup gara-gara induknya AI coding agent. Agent yang sah bisa kena prompt injection.',
      branches: [
        {
          label: 'Ada encoded atau download',
          finding: 'Command line {{pemanggil}} mengandung encoded command atau download eksternal.',
          end: 'eskalasi'
        },
        {
          label: 'Bersih, udah ada di register',
          finding: 'Command line {{pemanggil}} bersih dan pola sudah tercatat di register.',
          end: 'known'
        },
        {
          label: 'Bersih, belom ada di register',
          finding: 'Command line {{pemanggil}} bersih, pola belum tercatat di register.',
          end: 'fp'
        }
      ]
    }
  },

  ends: {
    eskalasi: {
      title: 'Ini perlu dieskalasi.',
      lead: 'Akar rantai nggak wajar, atau hasil kompilasinya ngelakuin hal yang nggak bisa dijelasin.',
      verdict: 'Belum ditutup, kandidat True Positive',
      next: [
        'Eskalasi ke L2 bawa akar rantai, folder Temp, file .cmdline dan source, hasil kompilasi, dan aktivitas abisnya.',
        'Cek pola yang sama di host lain, apalagi server.'
      ]
    },
    known: {
      title: 'Pola yang udah dikenal.',
      verdict: 'Known Issue',
      next: [
        'Sebut baris register-nya. Tulis apa yang dikompilasi dan hasilnya diapain, bukan cuma nama tool-nya.',
        'Kalo akarnya AI coding agent: boleh-nggaknya dipake di laptop kantor itu keputusan kebijakan, tanyain ke L2/L3.'
      ]
    },
    fp: {
      title: 'Kompilasi dari tool yang sah.',
      lead: 'Konfirmasi ke user-nya dulu sebelum ditutup.',
      verdict: 'False Positive',
      next: [
        'Kalo user belum bisa dihubungin, jangan ditutup dulu.',
        'Daftarin ke register: host, user, akar rantai, apa yang dikompilasi, hasilnya dijalanin atau nggak, yang konfirmasi.',
        'Exception: host + user + akar rantai dengan path persis. Jangan exclude csc.exe secara global.',
        'Kalo akarnya AI coding agent: boleh-nggaknya dipake di laptop kantor itu keputusan kebijakan, tanyain ke L2/L3.'
      ]
    }
  }
});
