ForgeOps.addFlow({
  id: 'large-upload-https',
  title: 'Large Upload (HTTPS)',
  keys: 'exfil exfiltration upload data keluar rclone non-standard port',

  inputs: [
    { id: 'hostname', label: 'Hostname lengkap', placeholder: 'WS-CONTOH-01' },
    { id: 'proses', label: 'Proses', placeholder: 'contoh.exe' },
    { id: 'domain', label: 'Domain tujuan', placeholder: 'contoh.com' }
  ],

  start: 'proses',

  steps: {
    proses: {
      title: 'Process apa yang upload?',
      lead: 'Time frame sesuai Activity time di alert, tambah margin 30 menit di kedua sisi.',
      queries: [
        {
          label: 'Volume per process',
          text: `
config case_sensitive = false
| dataset = xdr_data
| filter agent_hostname contains "{{hostname}}"
| filter event_type = ENUM.NETWORK
| alter process = actor_process_image_name, process_path = actor_process_image_path,
        remote_domain = action_external_hostname, remote_port = action_remote_port
| comp sum(action_total_upload) as total_upload,
       sum(action_total_download) as total_download,
       count() as conn_count
       by process, process_path, remote_domain, remote_port
| alter upload_mb = divide(total_upload, 1048576)
| sort desc total_upload`
        },
        {
          label: 'Path dan signature',
          text: `
config case_sensitive = false
| dataset = xdr_data
| filter agent_hostname contains "{{hostname}}"
| filter event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START
| filter action_process_image_name = "{{proses}}"
| fields _time, action_process_image_path as child_process_path,
         action_process_image_command_line as child_cmdline,
         action_process_signature_status as child_sign_status,
         action_process_signature_vendor as child_signer,
         causality_actor_process_image_name as root_process, actor_effective_username as user
| sort desc _time
| limit 20`
        }
      ],
      why: {
        easy: 'Alert ini kayak satpam yang liat orang keluar bawa koper gede. Dia nggak tau isinya, cuma tau kopernya gede. Jadi lo yang nanya: siapa, pake apa, ke mana.',
        tech: 'Trafiknya HTTPS, jadi isi datanya nggak keliatan. Process yang upload biasanya langsung motong setengah kerjaan.'
      },
      look: [
        ['Baris paling atas', 'Hampir selalu pelakunya.'],
        ['Browser', 'Nggak ngejawab apa-apa. Yang nentuin tujuannya.'],
        ['rclone, winscp, pscp, curl -T', 'Tool transfer yang dibawa sendiri. Berat.'],
        ['child_process_path', 'Nama bisa dipalsuin. Aplikasi sync yang jalan dari Temp bukan aplikasi sync.']
      ],
      trap: 'Jangan ketipu severity Low. Upload gede ke luar tuh bentuk tahap terakhir serangan. Low di sini artinya "sering aman", bukan "dampaknya kecil".',
      branches: [
        {
          label: 'Tool transfer bawaan sendiri, LOLBin, atau unsigned',
          note: 'rclone, winscp, curl, powershell, atau jalan dari Temp. Eskalasi.',
          finding: 'Upload dilakukan oleh {{proses}}, yang tergolong tool transfer non-standar, LOLBin, atau binary unsigned.',
          end: 'eskalasi'
        },
        {
          label: 'Nama aplikasi resmi, tapi path atau signature nggak cocok',
          note: 'Penyamaran nama. Eskalasi.',
          finding: 'Upload dilakukan oleh {{proses}} dengan nama aplikasi resmi, namun path atau signature tidak sesuai.',
          end: 'eskalasi'
        },
        {
          label: 'Aplikasi resmi, signature valid, path instalasi resmi',
          note: 'Sync, kolaborasi, backup, atau AI desktop app.',
          finding: 'Upload dilakukan oleh {{proses}}, aplikasi resmi dengan signature valid dan path instalasi yang sesuai.',
          next: 'tujuan'
        },
        {
          label: 'Browser',
          finding: 'Upload dilakukan melalui browser ({{proses}}).',
          next: 'tujuan'
        }
      ]
    },

    tujuan: {
      title: 'Datanya pergi ke mana?',
      lead: 'Golongin tujuannya, terus cek host lain yang upload ke tempat yang sama.',
      query: `
config case_sensitive = false timeframe = 30d
| dataset = xdr_data
| filter event_type = ENUM.NETWORK
| filter action_external_hostname contains "{{domain}}"
| alter hostname = agent_hostname, process = actor_process_image_name
| comp sum(action_total_upload) as total_upload, count() as conn_count
       by hostname, process
| sort desc total_upload`,
      why: 'Upload 2 GB ke storage perusahaan sama ke cloud pribadi keliatan sama di alert. Yang ngebedain cuma tujuannya.',
      look: [
        ['Banyak host, volume mirip', 'Pola aplikasi.'],
        ['Satu host jauh di atas yang lain', 'Anomali.'],
        ['Arah trafik', 'Pastiin emang keluar. Host yang jadi server bisa salah kebaca.']
      ],
      trap: 'Jangan nutup gara-gara tujuannya cloud storage terkenal. Domain-nya sah, tapi akunnya bisa punya siapa aja.',
      branches: [
        {
          label: 'File sharing anonim, paste site, IP mentah, atau domain nggak dikenal',
          note: 'Hampir nggak ada alasan kerja buat ini. Eskalasi.',
          finding: 'Tujuan upload ({{domain}}) tergolong file sharing anonim, paste site, IP langsung, atau domain yang tidak dikenal.',
          end: 'eskalasi'
        },
        {
          label: 'Cloud storage pribadi',
          note: 'Tanya user. Bisa jadi soal kebijakan, bukan malware.',
          finding: 'Tujuan upload ({{domain}}) merupakan layanan cloud storage yang dapat digunakan dengan akun pribadi.',
          next: 'staging'
        },
        {
          label: 'Layanan perusahaan atau vendor resmi aplikasinya',
          finding: 'Tujuan upload ({{domain}}) merupakan layanan perusahaan atau vendor resmi dari aplikasi tersebut.',
          next: 'staging'
        }
      ]
    },

    staging: {
      title: 'Ada tanda staging, dan volumenya wajar?',
      lead: 'Arsip: rentang 2 jam sebelum sampe 30 menit sesudah upload. Baseline 30 hari udah dipasang di query.',
      queries: [
        {
          label: 'Arsip sebelum upload',
          text: `
config case_sensitive = false
| dataset = xdr_data
| filter agent_hostname contains "{{hostname}}"
| filter event_type = ENUM.FILE
| filter action_file_path ~= "[.](zip|7z|rar|tar|gz)$"
| alter file_event = if(event_sub_type = ENUM.FILE_WRITE, "write",
                     if(event_sub_type = ENUM.FILE_CREATE_NEW, "create",
                     if(event_sub_type = ENUM.FILE_REMOVE, "delete",
                     if(event_sub_type = ENUM.FILE_RENAME, "rename",
                     if(event_sub_type = ENUM.FILE_OPEN, "open", "other")))))
| fields _time, file_event, action_file_path as file_path, action_file_size as file_size,
         actor_process_image_name as process, actor_effective_username as user
| sort asc _time`
        },
        {
          label: 'Baseline 30 hari',
          text: `
config case_sensitive = false timeframe = 30d
| dataset = xdr_data
| filter agent_hostname contains "{{hostname}}"
| filter event_type = ENUM.NETWORK
| alter event_date = format_timestamp("%Y-%m-%d", _time)
| comp sum(action_total_upload) as total_upload by event_date
| alter upload_mb = divide(total_upload, 1048576)
| sort asc event_date`
        }
      ],
      why: {
        easy: 'Maling yang niat biasanya ngepak barang dulu sebelum keluar. Arsip yang dibikin sejam sebelum upload tuh "kopernya".',
        tech: 'Exfil yang direncanain hampir selalu didahuluin pengumpulan data. Baseline dipake biar tau "gede" itu gede menurut siapa.'
      },
      look: [
        ['Arsip baru', 'Gede, dibikin di folder aneh, atau dihapus abis upload.'],
        ['7z atau rar pake -p', 'Arsip berpassword di command line.'],
        ['Jam upload', 'Malem atau hari libur pas user biasanya nggak aktif.'],
        ['upload_mb', 'Loncat berkali lipat dari hari lain, atau cuma dikit di atasnya?']
      ],
      branches: [
        {
          label: 'Ada tanda staging atau volumenya nggak wajar',
          note: 'Arsip sebelum upload, di luar jam kerja, port non-standard, atau loncat jauh dari baseline.',
          finding: 'Ditemukan tanda staging atau anomali volume (arsip dibuat sebelum upload, aktivitas di luar jam kerja, port non-standar, atau volume jauh di atas baseline host).',
          end: 'eskalasi'
        },
        {
          label: 'Bersih, dan pola ini udah pernah dicatat',
          finding: 'Tidak ada arsip yang dibuat sebelum upload dan volume sesuai baseline host. Pola yang sama sudah pernah tercatat sebelumnya.',
          end: 'known'
        },
        {
          label: 'Bersih, tapi pola baru',
          finding: 'Tidak ada arsip yang dibuat sebelum upload dan volume sesuai baseline host.',
          end: 'fp'
        }
      ]
    }
  },

  ends: {
    eskalasi: {
      title: 'Kandidat exfil. Eskalasi sekarang.',
      lead: 'Jangan nunggu investigasi lengkap. Datanya mungkin masih terus keluar.',
      verdict: 'Belum ditutup, kandidat True Positive',
      next: [
        'Eskalasi ke L2 langsung.',
        'Cek upload-nya masih jalan atau nggak: ulang query volume pake rentang 1 jam terakhir.',
        'Catet nama arsip dan path-nya kalo ada. Nama file sering nunjukin data apa yang diambil.'
      ]
    },
    known: {
      title: 'Pola upload yang udah dikenal.',
      lead: 'Process, tujuan, dan volumenya cocok sama yang udah pernah dicatat.',
      verdict: 'Known Issue',
      next: ['Sebut catatan sebelumnya di closure note.', 'Tulis process, tujuan, dan volumenya.']
    },
    fp: {
      title: 'Upload wajar dari aplikasi resmi.',
      lead: 'Nggak ada tanda staging, volume sesuai kebiasaan host.',
      verdict: 'False Positive',
      next: [
        'Konfirmasi ke user, catet namanya di closure note.',
        'Tulis process, tujuan, dan volumenya, biar kasus ini bisa dipake lagi.',
        'Kalo tujuannya cloud pribadi atau layanan AI pihak ketiga, catet sebagai temuan kebijakan dan laporin ke atasan.'
      ]
    }
  }
});
