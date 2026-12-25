ForgeOps.addFlow({
  id: 'execution-of-significantly-renamed-lolbin',
  title: 'Execution of Significantly Renamed LOLBin',
  sub: 'T1036.003, Masquerading: Rename System Utilities',
  keys: 'rename originalfilename masquerading lolbin powershell nama beda penyamaran',

  inputs: [
    { id: 'hostname', label: 'Hostname lengkap', placeholder: 'WS-CONTOH-01' },
    { id: 'nama_disk', label: 'Nama di disk', placeholder: 'engine.exe' },
    { id: 'binary_asli', label: 'OriginalFileName', placeholder: 'powershell.exe' }
  ],

  start: 'profil',

  steps: {
    profil: {
      title: 'Signature-nya valid, vendornya cocok?',
      lead: 'Catet nama di disk dan OriginalFileName dari alert. Rentang 30 hari udah dipasang di query.',
      query: `
config case_sensitive = false timeframe = 30d
| dataset = xdr_data
| filter event_type = ENUM.PROCESS
| filter action_process_image_name = "{{nama_disk}}"
| alter hostname = agent_hostname, child_process_path = action_process_image_path, child_sha256 = action_process_image_sha256,
        child_sign_status = action_process_signature_status, child_signer = action_process_signature_vendor, process = actor_process_image_name
| comp count() as exec_count by hostname, child_process_path, child_sha256, child_sign_status, child_signer, process
| sort desc exec_count`,
      why: {
        easy: 'Kayak orang yang ganti name tag, tapi KTP di dompetnya masih nama asli. XDR ngecek KTP-nya.',
        tech: 'OriginalFileName ditanam waktu kompilasi dan nggak ikut berubah pas file di-rename. Rename juga nggak ngerusak signature, soalnya Authenticode nandatanganin isi file, bukan namanya.'
      },
      look: [
        ['child_sign_status', 'Salinan apa adanya tetep signed Microsoft.'],
        ['child_sha256', 'Catet. Dipake di langkah berikutnya.']
      ],
      trap: 'Berhenti di kata renamed. Rename itu mekanisme, bukan verdict.',
      branches: [
        {
          label: 'Signed, vendor sesuai binary aslinya',
          finding: 'File {{nama_disk}} (OriginalFileName {{binary_asli}}) signed dengan vendor yang sesuai binary aslinya.',
          next: 'hash'
        },
        {
          label: 'Unsigned atau signature invalid',
          note: 'Padahal OriginalFileName nunjuk binary Microsoft.',
          finding: 'File {{nama_disk}} unsigned atau signature-nya invalid walaupun OriginalFileName menunjuk binary Microsoft {{binary_asli}}, indikasi file dimodifikasi atau tiruan.',
          end: 'eskalasi-file'
        }
      ]
    },

    hash: {
      title: 'SHA256-nya identik sama binary asli?',
      lead: 'Ambil hash dominan binary aslinya, bandingin sama hash dari langkah sebelumnya.',
      query: `
config case_sensitive = false
| dataset = xdr_data
| filter event_type = ENUM.PROCESS
| filter action_process_image_name = "{{binary_asli}}"
| alter child_sha256 = action_process_image_sha256, child_process_path = action_process_image_path
| comp count() as exec_count by child_sha256, child_process_path
| sort desc exec_count`,
      why: 'Salinan apa adanya punya SHA256 yang sama persis sama binary di System32. Ini cek paling murah dan paling nentuin.',
      trap: 'Hash cocok bukan berarti selesai. Penyerang yang pake powershell.exe asli dengan nama lain juga hash-nya cocok.',
      branches: [
        {
          label: 'Cocok',
          finding: 'SHA256 {{nama_disk}} identik dengan binary asli {{binary_asli}}, file tidak dimodifikasi.',
          next: 'kelas'
        },
        {
          label: 'Beda',
          finding: 'SHA256 {{nama_disk}} berbeda dengan binary asli {{binary_asli}}, file dimodifikasi atau bukan binary yang diklaim.',
          end: 'eskalasi-file'
        }
      ]
    },

    kelas: {
      title: 'Binary aslinya kelas apa?',
      lead: 'Nggak semua LOLBin sama beratnya.',
      manual: [
        'Berat: script host (`powershell.exe`, `wscript.exe`, `mshta.exe`), proxy execution (`rundll32.exe`, `regsvr32.exe`, `msiexec.exe`), downloader (`certutil.exe`, `bitsadmin.exe`, `curl.exe`), remote exec (`wmic.exe`, `psexec`).',
        'Ringan: utility biasa kayak `tar.exe`, `robocopy.exe`, `xcopy.exe`, `findstr.exe`. Sering dibundel software sah.'
      ],
      branches: [
        {
          label: 'Script host, proxy exec, downloader, remote exec',
          finding: 'Binary asli {{binary_asli}} termasuk kelas berat (script host, proxy execution, downloader, atau remote exec).',
          next: 'cmdline'
        },
        {
          label: 'Utility biasa',
          finding: 'Binary asli {{binary_asli}} termasuk utility biasa dengan dampak terbatas.',
          next: 'konteks'
        }
      ]
    },

    cmdline: {
      title: 'Command line-nya ngapain?',
      lead: 'Baca utuh, terus liat jarak antar eksekusinya.',
      query: `
config case_sensitive = false
| dataset = xdr_data
| filter event_type = ENUM.PROCESS
| filter action_process_image_name = "{{nama_disk}}"
| sort desc _time
| fields _time, agent_hostname as hostname, action_process_image_command_line as child_cmdline, actor_process_image_name as process`,
      look: [
        ['-enc, FromBase64String', 'Isinya disembunyiin. Decode dulu.'],
        ['-w hidden, -nop, -ep bypass', 'Nggak lazim buat software sah.'],
        ['-urlcache, -decode di certutil', 'Dipake sebagai downloader.'],
        ['_time', 'Interval tetap dan presisi: penjadwal. Nggak beraturan: dipicu manusia.']
      ],
      branches: [
        {
          label: 'Download, encoded, atau exec jarak jauh',
          finding: 'Command line {{nama_disk}} berisi download, encoded command, atau eksekusi jarak jauh.',
          end: 'malicious'
        },
        {
          label: 'Pendek, deterministik, selalu sama',
          finding: 'Command line {{nama_disk}} pendek, deterministik, dan konsisten di tiap kemunculan.',
          next: 'konteks'
        }
      ]
    },

    konteks: {
      title: 'Filenya di mana, dan siapa yang jalanin?',
      lead: 'Pake hasil query profil di langkah pertama.',
      manual: [
        'Folder aplikasi, parent service atau scheduled task, kadensi tetap: software terpasang.',
        'Temp, AppData, ProgramData, Users Public, atau parent `explorer.exe`, browser, Office, shell: ada manusia atau script di belakangnya.',
        'Di System32 tapi namanya nggak dikenal: janggal banget.'
      ],
      branches: [
        {
          label: 'Folder aplikasi, dijalanin service atau scheduled task',
          finding: 'File {{nama_disk}} berada di folder aplikasi dan dijalankan oleh service atau scheduled task dengan kadensi mesin.',
          next: 'register'
        },
        {
          label: 'Lokasi user-writable, atau parent interaktif',
          finding: 'File {{nama_disk}} berada di lokasi user-writable atau dijalankan oleh parent interaktif atau script.',
          end: 'eskalasi'
        }
      ]
    },

    register: {
      title: 'Polanya udah ada di register?',
      lead: 'Cocokin host, nama di disk, hash, dan parent sama register tim.',
      manual: [
        'Baris register cuma sah kalo hash terverifikasi dan pemilik aplikasi udah konfirmasi.',
        'Kalo belum ada, hubungin pemilik aplikasinya dulu.'
      ],
      trap: 'Nutup gara-gara udah sering muncul. Frekuensi bukan bukti.',
      branches: [
        {
          label: 'Udah ada di register',
          finding: 'Pola sesuai dengan baris register yang sudah terverifikasi.',
          end: 'known'
        },
        {
          label: 'Belum, pemilik aplikasi udah konfirmasi',
          finding: 'Pola belum terdaftar, pemilik aplikasi mengonfirmasi mekanisme tersebut disengaja.',
          end: 'fp'
        },
        {
          label: 'Belum, pemilik belum bisa dihubungin',
          finding: 'Pola belum terdaftar dan pemilik aplikasi belum dapat dikonfirmasi.',
          end: 'tahan'
        }
      ]
    }
  },

  ends: {
    'eskalasi-file': {
      title: 'Filenya dimodifikasi atau tiruan. Eskalasi.',
      lead: 'Ini jauh lebih serius dari alert-nya sendiri.',
      verdict: 'Belum ditutup, kandidat True Positive',
      next: [
        'Kalo process-nya masih jalan, isolate dulu, lapor belakangan.',
        'Eskalasi ke L2 tanpa penutupan. Bawa nama di disk, OriginalFileName, kedua hash, dan path.'
      ]
    },
    malicious: {
      title: 'LOLBin yang nyamar dipake buat hal bahaya.',
      lead: 'Penamaan ulang plus command line berbahaya.',
      verdict: 'True Positive',
      next: [
        'Kalo masih jalan atau ada koneksi aktif ke IP publik asing, isolate endpoint.',
        'Eskalasi ke L2 bawa command line utuh, hash, parent, dan tujuan koneksinya.'
      ]
    },
    eskalasi: {
      title: 'Konteksnya curiga. Eskalasi.',
      lead: 'Binary-nya utuh, tapi lokasi atau pemanggilnya nggak wajar.',
      verdict: 'Belum ditutup, eskalasi ke L2',
      next: ['Bawa path, parent, command line, dan user ke L2.', 'Cek pola yang sama di host lain.']
    },
    known: {
      title: 'Pola yang udah dikenal.',
      verdict: 'Known Issue',
      next: ['Tutup pake catatan baku: binary asli, path, hash identik System32, parent, dan nomor baris register.']
    },
    fp: {
      title: 'Salinan sah yang disengaja.',
      verdict: 'False Positive',
      next: [
        'Daftarin ke register: host, user, nama di disk, binary asli, SHA256, parent, pemilik.',
        'Exception, kalo perlu: hash + path lengkap + parent + host. Jangan cuma dari host, nama file, atau user.'
      ]
    },
    tahan: {
      title: 'Jangan ditutup dulu.',
      lead: 'Salinannya sah secara teknis, tapi belum ada yang konfirmasi.',
      next: ['Tunggu konfirmasi pemilik aplikasi. Jangan nutup pake asumsi.']
    }
  }
});
