ForgeOps.addFlow({
  id: 'malicious-tool',
  title: 'Malicious Tool',
  sub: 'Tool admin, scanner, pentest, crack, pembaca credential',
  keys: 'hacktool psexec sysinternals scanner nmap pentest crack keygen activator credential password recovery',

  inputs: [
    { id: 'hostname', label: 'Hostname lengkap', placeholder: 'WS-CONTOH-01' },
    { id: 'nama_file', label: 'Nama file', placeholder: 'tool.exe' },
    { id: 'sha256', label: 'SHA256', placeholder: 'hash dari alert' }
  ],

  start: 'kategori',

  steps: {
    kategori: {
      title: 'Tool apa, dan masuk kategori apa?',
      lead: 'Kenali dari signer, metadata versi, dan hash. Jangan dari nama file.',
      manual: [
        'Buka hash-nya di VirusTotal, tab Details. Cocokin nama produk, signer, sama nama file. Kalo namanya kayak aplikasi kantor tapi isinya tool admin, filenya lagi nyamar.',
        'Kategori: remote access (AnyDesk, RustDesk), tool admin (PsExec, Sysinternals), scanner jaringan (Advanced IP Scanner, Nmap), pembaca credential atau password recovery, framework pentest, crack atau activator.'
      ],
      why: {
        easy: 'Linggis itu alat sah. Di tangan tukang bangunan wajar, di tangan orang asing jam 2 pagi ceritanya beda.',
        tech: 'Tool di alert ini sering asli dari vendor, jadi VirusTotal hampir selalu bersih. Yang dinilai siapa yang pake dan buat apa.'
      },
      trap: 'Nutup FP gara-gara VirusTotal bersih. Tool sah ya emang bersih.',
      ask: 'Tool-nya masuk kategori apa?',
      branches: [
        {
          label: 'Remote access tool',
          note: 'AnyDesk, RustDesk, TeamViewer, UltraViewer.',
          finding: 'File {{nama_file}} dikenali sebagai remote access tool.',
          end: 'pindah-rat'
        },
        {
          label: 'Pembaca credential atau password recovery',
          note: 'Hampir nggak ada alasan kerja sehari-hari.',
          finding: 'File {{nama_file}} dikenali sebagai tool pembaca credential atau password recovery.',
          end: 'eskalasi'
        },
        {
          label: 'Nama file sama isinya nggak cocok',
          finding: 'Nama file {{nama_file}} tidak sesuai dengan metadata dan signer-nya, indikasi penyamaran.',
          end: 'eskalasi'
        },
        {
          label: 'Admin, scanner, pentest, crack, atau lainnya',
          finding: 'File {{nama_file}} dikenali sebagai tool admin, scanner, pentest, atau crack.',
          next: 'siapa'
        }
      ]
    },

    siapa: {
      title: 'Siapa yang jalanin?',
      lead: 'Rentang 30 hari udah dipasang di query. Alert bisa muncul dari scan file lama.',
      query: `
config case_sensitive = false timeframe = 30d
| dataset = xdr_data
| filter agent_hostname contains "{{hostname}}"
| filter event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START
| filter action_process_image_sha256 = "{{sha256}}" or action_process_image_name = "{{nama_file}}"
| fields _time, action_process_image_name as child_process, action_process_image_path as child_process_path,
         action_process_image_command_line as child_cmdline, action_process_image_sha256 as child_sha256,
         action_process_signature_vendor as child_signer, actor_process_image_name as process,
         causality_actor_process_image_name as root_process, actor_effective_username as user
| sort asc _time`,
      why: 'Filter hash dipake bareng nama file, jaga-jaga kalo filenya di-rename.',
      look: [
        ['user', 'Tim IT, network, security, atau user biasa?'],
        ['child_process_path', 'Folder kerja yang jelas, atau Temp, AppData, Downloads?']
      ],
      trap: 'Nganggep tim security pasti boleh. Tanpa izin tertulis, pengujian sah nggak bisa dibedain dari penyerang.',
      branches: [
        {
          label: 'User biasa',
          finding: 'Tool dijalankan oleh user non teknis.',
          next: 'alasan'
        },
        {
          label: 'Tim IT, network, atau security',
          finding: 'Tool dijalankan oleh anggota tim IT, network, atau security.',
          next: 'izin'
        },
        {
          label: 'Nggak ada yang ngaku',
          note: 'Misal jalan di server tanpa pemilik yang jelas.',
          finding: 'Tidak ada pihak yang mengakui menjalankan tool tersebut.',
          end: 'eskalasi'
        },
        {
          label: 'Kosong, file-nya cuma ada di disk',
          note: 'Misal arsip keygen di Downloads.',
          finding: 'Tidak ditemukan eksekusi tool dalam 30 hari terakhir.',
          next: 'disk'
        }
      ]
    },

    disk: {
      title: 'File-nya di mana, dan host lain punya juga?',
      lead: 'Isi nama file pake potongan yang khas, misal nama arsip atau foldernya.',
      queries: [
        {
          label: 'Di host ini',
          text: `
config case_sensitive = false timeframe = 30d
| dataset = xdr_data
| filter agent_hostname contains "{{hostname}}"
| filter event_type = ENUM.FILE and action_file_path contains "{{nama_file}}"
| alter process = actor_process_image_name, file_path = action_file_path,
        file_sha256 = action_file_sha256, user = actor_effective_username
| comp count() as event_count, min(_time) as first_seen, max(_time) as last_seen
       by process, file_path, file_sha256, user
| sort asc first_seen`
        },
        {
          label: 'Di host lain',
          text: `
config case_sensitive = false timeframe = 30d
| dataset = xdr_data
| filter event_type = ENUM.FILE and action_file_path contains "{{nama_file}}"
| alter hostname = agent_hostname, file_path = action_file_path
| comp min(_time) as first_seen, max(_time) as last_seen by hostname, file_path
| sort asc first_seen`
        }
      ],
      look: [
        ['process', 'Agent scan atau backup yang nyentuh file cuma bukti file-nya ada, bukan user yang buka.'],
        ['file_path di drive lain', 'Folder Users di luar drive C bisa sisa backup atau Windows lama.'],
        ['file_sha256 kosong', 'Isinya belom bisa dicek. Tulis apa adanya.']
      ],
      trap: 'Nulis siapa yang download padahal nggak kecatat. Pemilik folder belum tentu yang naro file-nya.',
      branches: [
        {
          label: 'Crack, keygen, activator, atau tool nggak diizinin',
          finding: 'File ditemukan tersimpan di disk dan termasuk software yang tidak diizinkan.',
          end: 'policy-disk'
        },
        {
          label: 'Punya tim IT atau security',
          finding: 'File diakui milik tim IT atau security.',
          next: 'izin'
        },
        {
          label: 'Nggak jelas punya siapa, ada di server atau banyak host',
          finding: 'Pemilik file tidak diketahui dan file ditemukan di server atau beberapa host.',
          end: 'eskalasi'
        }
      ]
    },

    alasan: {
      title: 'User bisa jelasin kebutuhannya?',
      lead: 'Langkah ini nggak pake query. Tanya user-nya langsung.',
      manual: [
        'Tanya buat apa tool-nya, dapet dari mana, dan udah izin siapa.',
        'Scanner jaringan dari user biasa tuh pola pengintaian kalo nggak ada penjelasan.'
      ],
      branches: [
        {
          label: 'Bisa jelasin, tapi nggak ada izin',
          finding: 'User menjelaskan kebutuhan penggunaan tool, namun tanpa izin yang tercatat.',
          end: 'policy'
        },
        {
          label: 'Nggak bisa jelasin atau nggak kenal tool-nya',
          finding: 'User tidak dapat menjelaskan keberadaan atau kebutuhan tool tersebut.',
          end: 'eskalasi'
        }
      ]
    },

    izin: {
      title: 'Ada izin atau penugasan tercatat?',
      lead: 'Cari tiket, change request, atau surat tugas pengujian yang masih berlaku.',
      manual: [
        'Tool pentest cuma wajar kalo ada penugasan tertulis: scope, host target, dan tanggal.',
        'Izin yang udah lewat tanggalnya nggak bisa dipake buat nutup alert ini.'
      ],
      branches: [
        {
          label: 'Ada, dan masih berlaku',
          finding: 'Terdapat izin atau penugasan tercatat yang masih berlaku untuk penggunaan tool.',
          next: 'asal'
        },
        {
          label: 'Nggak ada, atau udah kedaluwarsa',
          finding: 'Tidak ditemukan izin atau penugasan yang berlaku.',
          end: 'policy'
        }
      ]
    },

    asal: {
      title: 'Filenya datang dari mana, dijalanin gimana?',
      lead: 'Liat siapa yang nulis file-nya ke disk.',
      query: `
config case_sensitive = false timeframe = 30d
| dataset = xdr_data
| filter agent_hostname contains "{{hostname}}"
| filter event_type = ENUM.FILE
| filter action_file_path contains "{{nama_file}}"
| alter file_event = if(event_sub_type = ENUM.FILE_WRITE, "write",
                     if(event_sub_type = ENUM.FILE_CREATE_NEW, "create",
                     if(event_sub_type = ENUM.FILE_REMOVE, "delete",
                     if(event_sub_type = ENUM.FILE_RENAME, "rename",
                     if(event_sub_type = ENUM.FILE_OPEN, "open", "other")))))
| fields _time, file_event, actor_process_image_name as process, action_file_path as file_path,
         actor_effective_username as user
| sort asc _time`,
      look: [
        ['explorer.exe', 'User jalanin dari folder kerja. Konteks manusia.'],
        ['browser, email, arsip', 'Download-an. Pastiin sumbernya.'],
        ['script, Office, WmiPrvSe.exe', 'Kayak tool yang dipasang orang lain.']
      ],
      branches: [
        {
          label: 'Dari script, dokumen, WMI, atau service nggak dikenal',
          finding: 'Tool ditulis atau dijalankan oleh script, dokumen Office, WMI, atau service yang tidak dikenal.',
          end: 'eskalasi'
        },
        {
          label: 'User sendiri, dari sumber yang jelas',
          finding: 'Tool diperoleh dan dijalankan oleh user dari sumber yang jelas.',
          next: 'pakai'
        }
      ]
    },

    pakai: {
      title: 'Tool-nya sempet dipake buat apa?',
      lead: 'Yang cuma didownload beda bobotnya sama yang sempet kerja.',
      queries: [
        {
          label: 'Process yang dijalanin tool',
          text: `
config case_sensitive = false timeframe = 30d
| dataset = xdr_data
| filter agent_hostname contains "{{hostname}}"
| filter event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START
| filter actor_process_image_name = "{{nama_file}}"
| fields _time, actor_process_image_name as process, action_process_image_name as child_process,
         action_process_image_command_line as child_cmdline, actor_effective_username as user
| sort asc _time`
        },
        {
          label: 'Jumlah tujuan',
          text: `
config case_sensitive = false timeframe = 30d
| dataset = xdr_data
| filter agent_hostname contains "{{hostname}}"
| filter event_type = ENUM.NETWORK
| filter actor_process_image_name = "{{nama_file}}"
| alter process = actor_process_image_name
| comp count() as conn_count, count_distinct(action_remote_ip) as ip_count by process`
        }
      ],
      look: [
        ['ip_count', 'Banyak IP internal dalam waktu singkat: scanning.'],
        ['child_cmdline', 'Perintah ke host lain, atau process baru abis tool jalan.']
      ],
      branches: [
        {
          label: 'Dipake ke target di luar tugasnya, atau nggak jelas',
          finding: 'Tool digunakan terhadap target di luar lingkup tugas atau penggunaannya tidak jelas.',
          end: 'eskalasi'
        },
        {
          label: 'Sesuai tugas',
          finding: 'Penggunaan tool sesuai dengan lingkup tugas yang tercatat.',
          end: 'fp'
        }
      ]
    }
  },

  ends: {
    'pindah-rat': {
      title: 'Pindah ke flow Unauthorized Remote Access Tool.',
      lead: 'Di sana udah ada cara cek sesi remote sama wording tiket helpdesk-nya.',
      next: ['Buka flow Unauthorized Remote Access Tool dari beranda, isi hostname dan nama tool-nya.']
    },
    eskalasi: {
      title: 'Ini perlu dieskalasi.',
      lead: 'Tool berisiko tinggi, nggak ada yang ngaku, atau dipake di luar tugas.',
      verdict: 'Belum ditutup, kandidat True Positive',
      next: [
        'Buat pembaca credential atau tool tanpa pemilik, isolate endpoint masuk akal. Catet alasannya di tiket.',
        'Block hash tool-nya.',
        'Kalo tool-nya sempet nyentuh host lain, catet dan cek host-host itu juga.',
        'Kalo pembaca credential, anggap credential di host itu udah bocor. Lapor L2 buat keputusan reset password.'
      ]
    },
    policy: {
      title: 'Pelanggaran kebijakan, bukan serangan.',
      lead: 'User pasang tool tanpa izin, tapi nggak ada tanda serangan.',
      verdict: 'True Positive, policy violation',
      next: [
        'Konfirmasi ke atasan user-nya.',
        'Bikin tiket helpdesk buat remove, pake wording yang nggak nuduh.',
        'Kalo atasan nyetujuin dan ada izin tertulis, bisa jadi False Positive.'
      ]
    },
    'policy-disk': {
      title: 'File-nya ada, tapi nggak ada tanda pernah jalan.',
      lead: 'Pelanggaran kebijakan, dampaknya masih potensi.',
      verdict: 'True Positive, policy violation',
      next: [
        'Severity condong Low.',
        'Tiket helpdesk buat hapus folder-nya, lanjut full scan. Pake wording yang nggak nuduh.',
        'Tulis batasannya: rentang yang dicek, dan hash kalo emang nggak kecatat.'
      ]
    },
    fp: {
      title: 'Tool kerja yang sah, dipake sesuai tugas.',
      lead: 'Ada pemilik, ada izin, ada tujuan yang jelas.',
      verdict: 'False Positive',
      next: [
        'Daftarin ke register: tool, hash, user, izin, dan tanggal berakhirnya.',
        'Exception, kalo perlu, sesempit mungkin: hash + path + host + user, selalu pake tanggal berakhir.'
      ]
    }
  }
});
