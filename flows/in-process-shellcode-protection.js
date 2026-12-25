ForgeOps.addFlow({
  id: 'in-process-shellcode-protection',
  title: 'In-process shellcode Protection',
  sub: 'Suspicious APIs were executed from shellcode',
  keys: 'shellcode exploit protection jit memori injection wps office dokumen cve',

  inputs: [
    { id: 'hostname', label: 'Hostname lengkap', placeholder: 'WS-CONTOH-01' },
    { id: 'proses', label: 'Proses yang kena', placeholder: 'contoh.exe' },
    { id: 'nama_dokumen', label: 'Nama dokumen', placeholder: 'laporan.xlsx' }
  ],

  start: 'proses',

  steps: {
    proses: {
      title: 'Process apa yang kena, dan versi berapa?',
      lead: 'Ambil dari Process Details: nama, path, SHA256, signer, verdict WildFire. Versi biasanya kebaca dari path.',
      manual: [
        'Aplikasi office, browser, aplikasi Chromium atau Electron, runtime .NET atau Java punya JIT, jadi FP-nya wajar. Tapi mereka juga target exploit favorit.',
        'Process sistem tanpa JIT kayak `svchost.exe`, `explorer.exe`, `lsass.exe` nggak punya alasan bikin kode di memori.',
        'Cocokin versinya sama advisory vendor terbaru. Contoh: WPS Office pernah dieksploitasi lewat CVE-2024-7262 via komponen `promecefpluginhost.exe`.'
      ],
      why: {
        easy: 'Koki yang bikin bumbu sendiri di dapur, sama penyusup yang nyampurin sesuatu ke masakan. Dari luar sama-sama "ada yang dicampur di panci".',
        tech: 'Modul ini ngawasin kode yang jalan dari memori yang bukan bagian file program mana pun, terus manggil API sensitif. JIT yang sah juga bikin kode di memori.'
      },
      look: [
        ['`explorer.exe` disentuh helper office', 'Contoh `pintaskbar.exe` WPS buat pin shortcut ke taskbar. Helper yang ngatur shortcut atau default app sering keliatan kayak injeksi. Cek signer dan rantainya dulu.']
      ],
      trap: 'Nutup gara-gara nama aplikasinya. Nama aplikasi bukan jawaban, versi dan dokumennya yang nentuin.',
      branches: [
        {
          label: 'Process sistem tanpa JIT, unsigned, atau dari Temp',
          finding: 'Process {{proses}} adalah process sistem tanpa JIT, unsigned, atau berjalan dari folder user-writable.',
          end: 'eskalasi'
        },
        {
          label: '`explorer.exe` disentuh helper signed aplikasi terpasang',
          note: 'Isi kolom proses pake nama helper-nya.',
          finding: 'Aktivitas pada explorer.exe dipicu oleh helper signed dari aplikasi yang terpasang ({{proses}}).',
          next: 'abis'
        },
        {
          label: 'Versi masuk range yang pernah dieksploitasi, atau nggak yakin',
          finding: 'Versi {{proses}} masuk range yang pernah dieksploitasi atau tidak dapat dipastikan.',
          end: 'eskalasi'
        },
        {
          label: 'Aplikasi signed dengan JIT, versi aman',
          finding: 'Process {{proses}} adalah aplikasi signed dengan JIT, WildFire Benign, dan versinya di luar range yang pernah dieksploitasi.',
          next: 'dokumen'
        }
      ]
    },

    dokumen: {
      title: 'Dokumen apa yang dibuka, dari mana?',
      lead: 'Ambil nama dokumen dari command line di alert. Cari siapa yang pertama nulis.',
      query: `
config case_sensitive = false timeframe = 30d
| dataset = xdr_data
| filter agent_hostname contains "{{hostname}}"
| filter event_type = ENUM.FILE
| filter action_file_path contains "{{nama_dokumen}}"
| alter file_event = if(event_sub_type = ENUM.FILE_WRITE, "write",
                     if(event_sub_type = ENUM.FILE_CREATE_NEW, "create",
                     if(event_sub_type = ENUM.FILE_REMOVE, "delete",
                     if(event_sub_type = ENUM.FILE_RENAME, "rename",
                     if(event_sub_type = ENUM.FILE_OPEN, "open", "other")))))
| fields _time, file_event, actor_process_image_name as process, action_file_path as file_path,
         actor_effective_username as user
| sort asc _time`,
      why: 'Shellcode di aplikasi office hampir selalu datang lewat dokumen yang dibuka. Ini pembeda terbesar antara JIT wajar dan exploit.',
      look: [['process', '`outlook.exe` atau browser yang pertama nulis berarti kiriman dari luar.']],
      branches: [
        {
          label: 'Email atau download dari pihak luar',
          note: 'Atau dari USB, dan user nggak inget.',
          finding: 'Dokumen {{nama_dokumen}} berasal dari email, unduhan pihak luar, atau sumber yang tidak dikenali user.',
          end: 'eskalasi'
        },
        {
          label: 'File kerja internal punya user, atau share kantor',
          finding: 'Dokumen {{nama_dokumen}} merupakan file kerja internal milik user.',
          next: 'abis'
        }
      ]
    },

    abis: {
      title: 'Abis shellcode jalan, apa yang kejadian?',
      lead: 'Time frame sesuai running time di Process Details, tambah 15 menit.',
      queries: [
        {
          label: 'Process anak',
          text: `
config case_sensitive = false
| dataset = xdr_data
| filter agent_hostname contains "{{hostname}}"
| filter event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START
| filter actor_process_image_name = "{{proses}}"
| fields _time, action_process_image_name as child_process, action_process_image_path as child_process_path,
         action_process_image_command_line as child_cmdline, action_process_signature_vendor as child_signer
| sort asc _time`
        },
        {
          label: 'Modul yang ke-load',
          text: `
config case_sensitive = false
| dataset = xdr_data
| filter agent_hostname contains "{{hostname}}"
| filter event_type = ENUM.LOAD_IMAGE
| filter actor_process_image_name = "{{proses}}"
| alter module_path = action_module_path
| comp count() as exec_count by module_path
| sort asc module_path`
        },
        {
          label: 'File dan registry',
          text: `
config case_sensitive = false
| dataset = xdr_data
| filter agent_hostname contains "{{hostname}}"
| filter actor_process_image_name = "{{proses}}"
| filter event_type = ENUM.FILE or event_type = ENUM.REGISTRY
| alter event = if(event_type = ENUM.FILE, "file", if(event_type = ENUM.REGISTRY, "registry", "other"))
| fields _time, event, action_file_path as file_path,
         action_registry_key_name as reg_key, action_registry_value_name as reg_value
| sort asc _time`
        }
      ],
      look: [
        ['child_process', 'Bersih: cuma komponen internal aplikasinya. Curiga: `cmd`, `powershell`, `rundll32`, `mshta`, exe dari Temp.'],
        ['module_path', 'Semua harus dari folder aplikasinya atau System32.'],
        ['reg_key', 'Run, RunOnce, Services: persistence.']
      ],
      trap: 'Aplikasi yang kepasang per-user di AppData: di sana AppData justru folder aplikasinya. Yang dicek "di folder aplikasinya atau di tempat lain".',
      branches: [
        {
          label: 'Ada process anak aneh, modul dari luar, exe ditulis, atau persistence',
          finding: 'Setelah alert, ditemukan process anak tidak wajar, modul dari luar folder aplikasi, file executable baru, atau persistence.',
          end: 'eskalasi'
        },
        {
          label: 'Bersih, cuma komponen dan update internal aplikasinya',
          finding: 'Setelah alert, aktivitas hanya berupa komponen dan update internal aplikasi, tanpa persistence maupun akses credential.',
          next: 'koneksi'
        }
      ]
    },

    koneksi: {
      title: 'Koneksi keluarnya ke mana?',
      lead: 'Cocokin tujuannya sama vendor aplikasinya.',
      query: `
config case_sensitive = false
| dataset = xdr_data
| filter agent_hostname contains "{{hostname}}"
| filter actor_process_image_name = "{{proses}}"
| filter event_type = ENUM.NETWORK
| alter remote_ip = action_remote_ip, remote_port = action_remote_port, remote_domain = action_external_hostname
| comp count() as conn_count by remote_ip, remote_port, remote_domain
| sort desc conn_count`,
      look: [['remote_port 53', 'DNS langsung ke resolver publik, bukan DNS internal: catet sebagai temuan samping.']],
      branches: [
        {
          label: 'Nggak jelas, atau reputasi jelek',
          finding: 'Koneksi keluar {{proses}} menuju tujuan yang tidak jelas atau bereputasi buruk.',
          end: 'eskalasi'
        },
        {
          label: 'Cocok sama vendor, udah ada di register',
          finding: 'Koneksi keluar menuju tujuan milik vendor aplikasi, pola sudah tercatat di register.',
          end: 'known'
        },
        {
          label: 'Cocok sama vendor, belom ada di register',
          finding: 'Koneksi keluar menuju tujuan milik vendor aplikasi, pola belum tercatat di register.',
          end: 'fp'
        }
      ]
    }
  },

  ends: {
    eskalasi: {
      title: 'Ini perlu dieskalasi ke L2 segera.',
      lead: 'Kemungkinan exploit dokumen atau process injection.',
      verdict: 'Belum ditutup, kandidat True Positive',
      next: [
        'Bawa process, versi, hash, dokumen dan asalnya, process anak, modul, dan koneksi.',
        'Kalo dokumennya dari email, cari penerima lain yang dapet lampiran yang sama.',
        'Kalo isolate dilakuin sendiri, catet alasannya di tiket.'
      ]
    },
    known: {
      title: 'Pola yang udah dikenal.',
      verdict: 'Known Issue',
      next: [
        'Sebut baris register-nya. Hash harus sama, versi baru berarti dicek ulang.',
        'Tetep catet temuan samping (DNS ke resolver publik, aplikasi per-user tanpa change control).'
      ]
    },
    fp: {
      title: 'JIT dari aplikasi sah, dokumen internal.',
      verdict: 'False Positive',
      next: [
        'Closure note sebut versi, hash, dokumen, dan apa yang dicek. "nama aplikasi" doang nggak cukup.',
        'Daftarin ke register per hash, bukan per nama process.',
        'Catet temuan samping terpisah, jangan ngubah verdict.',
        'Exception: hash + path lengkap + modul ini aja. Jangan exclude berdasarkan nama process.'
      ]
    }
  }
});
