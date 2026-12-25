ForgeOps.addFlow({
  id: 'malicious-process-creation',
  title: 'Malicious Process Creation',
  keys: 'parent child process jahat office shell webshell wmi penyamaran',

  inputs: [
    { id: 'hostname', label: 'Hostname lengkap', placeholder: 'WS-CONTOH-01' },
    { id: 'proses', label: 'Proses (child)', placeholder: 'contoh.exe' }
  ],

  start: 'dasar',

  steps: {
    dasar: {
      title: 'Kenapa alert-nya nyala?',
      lead: 'Buka detail alert. Cari dasar deteksinya dulu sebelum nilai apa pun.',
      manual: [
        'Ada verdict WildFire buat hash process-nya? Dasarnya verdict file.',
        'Disebut Local Analysis atau penilaian machine learning? Dasarnya juga verdict file.',
        'Nggak ada verdict, yang disorot parent, command line, atau pasangan parent dan child? Dasarnya perilaku.'
      ],
      why: {
        easy: 'Alarm "orang mencurigakan" bisa bunyi karena CCTV ngenalin wajah maling, atau karena orangnya masuk lewat jendela. Cara ngeceknya beda.',
        tech: 'Verdict file dan deteksi perilaku butuh jalur investigasi yang beda. Nilai sebelum tau dasarnya bikin kesimpulan meleset.'
      },
      ask: 'Dasar deteksinya apa?',
      branches: [
        {
          label: 'Verdict WildFire',
          finding: 'Dasar deteksi alert adalah verdict WildFire.',
          end: 'pindah-wildfire'
        },
        {
          label: 'Verdict Local Analysis',
          finding: 'Dasar deteksi alert adalah verdict Local Analysis.',
          end: 'pindah-local'
        },
        {
          label: 'Perilaku saat proses dibuat',
          finding: 'Dasar deteksi alert adalah perilaku saat proses dibuat.',
          next: 'pasangan'
        }
      ]
    },

    pasangan: {
      title: 'Siapa ngelahirin siapa?',
      lead: 'Child yang sama bisa aman atau nggak, tergantung parent-nya.',
      query: `
config case_sensitive = false
| dataset = xdr_data
| filter agent_hostname contains "{{hostname}}"
| filter event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START
| filter action_process_image_name = "{{proses}}"
| fields _time, actor_process_image_name as process, actor_process_image_path as process_path,
         action_process_image_name as child_process, action_process_image_path as child_process_path,
         action_process_image_command_line as child_cmdline, action_process_image_sha256 as child_sha256,
         action_process_signature_vendor as child_signer, action_process_signature_status as child_sign_status,
         causality_actor_process_image_name as root_process, actor_effective_username as user
| sort asc _time`,
      look: [
        ['Office ke shell', '`cmd.exe`, `powershell.exe`, `wscript.exe`, `mshta.exe` dari Word atau Excel: pola macro.'],
        ['Browser atau PDF ke shell', 'Pola eksploitasi atau download-an yang langsung jalan.'],
        ['w3wp.exe atau java ke shell', 'Pola webshell.'],
        ['WmiPrvSe.exe ke shell', 'Eksekusi jarak jauh lewat WMI.'],
        ['Nama sistem, path bukan System32', 'Penyamaran nama.']
      ],
      trap: 'Cuma liat child tanpa liat parent. Yang nentuin tuh pasangannya.',
      branches: [
        {
          label: 'Pasangannya masuk daftar janggal',
          finding: 'Pasangan parent dan child untuk {{proses}} termasuk pola janggal (Office, browser, web server, atau WMI ke shell, atau penyamaran nama).',
          end: 'eskalasi'
        },
        {
          label: 'Pasangannya wajar',
          note: 'Installer, updater, agent manajemen, IDE, AI coding agent.',
          finding: 'Pasangan parent dan child untuk {{proses}} tergolong wajar.',
          next: 'baru'
        }
      ]
    },

    baru: {
      title: 'Pasangan ini baru atau udah biasa?',
      lead: 'Rentang 30 hari udah dipasang di query.',
      query: `
config case_sensitive = false timeframe = 30d
| dataset = xdr_data
| filter agent_hostname contains "{{hostname}}"
| filter event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START
| filter action_process_image_name = "{{proses}}"
| alter process = actor_process_image_name, child_process = action_process_image_name
| comp count() as exec_count, min(_time) as first_seen, max(_time) as last_seen by process, child_process
| sort desc exec_count`,
      look: [['first_seen', 'Sama kayak jam alert berarti baru pertama kali muncul. Paling layak dicurigain.']],
      branches: [
        {
          label: 'Baru pertama kali muncul',
          finding: 'Pasangan parent dan child tersebut baru pertama kali muncul dalam 30 hari.',
          next: 'detail'
        },
        {
          label: 'Rutin, udah muncul tiap hari',
          finding: 'Pasangan parent dan child tersebut muncul rutin dalam 30 hari terakhir.',
          next: 'detail'
        }
      ]
    },

    detail: {
      title: 'Path, signature, dan command line-nya gimana?',
      lead: 'Pake hasil query langkah pertama. Nggak perlu query baru.',
      manual: [
        'Signed vendor dikenal dan path di Program Files: condong aman.',
        'Unsigned dari Temp, AppData, Downloads, atau signer nggak cocok sama nama aplikasinya: harus ada penjelasan.',
        'Command line berisi encoded command, download terus jalanin, flag nyembunyiin jendela, atau URL dan IP mentah: eskalasi.'
      ],
      trap: 'Parent-nya AI coding agent bukan alasan otomatis buat nutup. Command line-nya tetep dicek.',
      branches: [
        {
          label: 'Ada yang mencurigakan',
          finding: 'Path, signature, atau command line {{proses}} menunjukkan indikasi mencurigakan.',
          end: 'eskalasi'
        },
        {
          label: 'Bersih',
          finding: 'Path, signature, dan command line {{proses}} tidak menunjukkan indikasi mencurigakan.',
          next: 'abis'
        }
      ]
    },

    abis: {
      title: 'Abis jalan, dia ngapain?',
      lead: 'Cari koneksi keluar, file baru, atau process lanjutan.',
      query: `
config case_sensitive = false
| dataset = xdr_data
| filter agent_hostname contains "{{hostname}}"
| filter actor_process_image_name = "{{proses}}"
| filter event_type = ENUM.PROCESS or event_type = ENUM.FILE or event_type = ENUM.NETWORK
| alter event = if(event_type = ENUM.PROCESS, "process", if(event_type = ENUM.FILE, "file", if(event_type = ENUM.NETWORK, "network", "other")))
| fields _time, event, action_process_image_name as child_process,
         action_file_path as file_path, action_external_hostname as remote_domain,
         action_remote_ip as remote_ip, action_remote_port as remote_port
| sort asc _time`,
      trap: 'Diblokir bukan berarti selesai. Child-nya nggak jalan, tapi parent-nya udah. Tetep cari kenapa dia nyoba. Nol baris belum tentu nggak terjadi: agent nggak nyatet semua koneksi DNS/UDP.',
      branches: [
        {
          label: 'Ada yang janggal',
          note: 'Domain atau IP aneh, nulis ke Temp atau Startup, process lain lagi.',
          finding: 'Setelah berjalan, {{proses}} melakukan aktivitas janggal (koneksi keluar tidak dikenal, penulisan file ke lokasi tidak wajar, atau process lanjutan).',
          end: 'eskalasi'
        },
        {
          label: 'Bersih',
          finding: 'Tidak ditemukan aktivitas janggal setelah {{proses}} berjalan.',
          next: 'konfirmasi'
        }
      ]
    },

    konfirmasi: {
      title: 'User atau pemilik aplikasi ngonfirmasi?',
      lead: 'Langkah ini nggak pake query.',
      manual: ['Tanya user atau pemilik aplikasinya: process ini emang bagian dari kerjaan mereka?'],
      branches: [
        {
          label: 'Ya, dikonfirmasi',
          finding: 'Aktivitas dikonfirmasi oleh user atau pemilik aplikasi.',
          end: 'fp'
        },
        {
          label: 'Nggak ada yang ngonfirmasi',
          finding: 'Aktivitas tidak dikonfirmasi oleh user maupun pemilik aplikasi.',
          end: 'eskalasi'
        }
      ]
    }
  },

  ends: {
    'pindah-wildfire': {
      title: 'Pindah ke flow WildFire Malware.',
      lead: 'Dasarnya verdict file, jadi cara ceknya ikut flow itu.',
      next: ['Buka flow WildFire Malware dari beranda.', 'Catet di backlog kalo alert ini sering ternyata verdict file.']
    },
    'pindah-local': {
      title: 'Pindah ke flow Local Analysis Malware.',
      lead: 'Dasarnya verdict machine learning lokal.',
      next: ['Buka flow Local Analysis Malware dari beranda.', 'Catet di backlog kalo alert ini sering ternyata verdict file.']
    },
    eskalasi: {
      title: 'Ini perlu dieskalasi.',
      lead: 'Rantai process-nya nggak bisa dijelasin sebagai aktivitas normal.',
      verdict: 'Belum ditutup, kandidat True Positive',
      next: [
        'Kalo process-nya sempet jalan dan ngelakuin sesuatu, isolate endpoint masuk akal. Catet alasannya di tiket.',
        'Block hash child-nya, kecuali itu binary resmi Windows.',
        'Telusuri parent sampe root process biar ketauan rantainya mulai dari mana.',
        'Eskalasi ke L2 bawa pasangan parent dan child, path, hash, command line, dan aktivitas lanjutannya.'
      ]
    },
    fp: {
      title: 'Pasangan process yang wajar dan dikonfirmasi.',
      lead: 'Signed, command line bersih, dan pemiliknya ngaku.',
      verdict: 'False Positive',
      next: [
        'Tulis closure note: parent, child, path, hash, signer, dan siapa yang ngonfirmasi.',
        'Exception, kalo perlu: parent + child dengan path dan hash + pola command line + host. Jangan cuma dari nama child.'
      ]
    }
  }
});
