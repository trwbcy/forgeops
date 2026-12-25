(function () {
  // Dipake di dua langkah (cabang user-writable dan cabang aplikasi internal).
  const perilaku = [
    {
      label: 'Modul yang di-load',
      text: `
config case_sensitive = false
| dataset = xdr_data
| filter event_type = ENUM.LOAD_IMAGE
| filter agent_hostname contains "{{hostname}}"
| filter actor_process_image_name = "{{binary}}"
| alter module_path = action_module_path, module_signer = action_module_signature_vendor
| comp count() as exec_count by module_path, module_signer
| sort desc exec_count`
    },
    {
      label: 'Koneksi jaringan',
      text: `
config case_sensitive = false
| dataset = xdr_data
| filter event_type = ENUM.NETWORK
| filter agent_hostname contains "{{hostname}}"
| filter actor_process_image_name = "{{binary}}"
| alter remote_ip = action_remote_ip, remote_port = action_remote_port,
        remote_domain = action_external_hostname
| comp count() as conn_count by remote_ip, remote_port, remote_domain
| sort desc conn_count`
    },
    {
      label: 'Child process',
      text: `
config case_sensitive = false
| dataset = xdr_data
| filter event_type = ENUM.PROCESS
| filter agent_hostname contains "{{hostname}}"
| filter actor_process_image_name = "{{binary}}"
| alter child_process = action_process_image_name,
        child_cmdline = action_process_image_command_line
| comp count() as exec_count by child_process, child_cmdline
| sort desc exec_count`
    }
  ];
  const lihatPerilaku = [
    ['Modul', 'Ada DLL dari Temp atau AppData? Curigain DLL sideloading.'],
    ['Jaringan', 'IP internal di port masuk akal itu wajar. IP publik asing di port aneh, nggak.'],
    ['Child process', 'Cuma `conhost.exe` itu normal. Shell, LOLBin, atau tool enumerasi, nggak.'],
    ['Persistence', 'Run key, scheduled task, service, atau file Startup yang baru.']
  ];

  ForgeOps.addFlow({
    id: 'rare-unsigned-process-execution',
    title: 'Rare Unsigned Process Execution',
    keys: 'unsigned binary jarang rare scheduled task aplikasi internal pup',

    inputs: [
      { id: 'hostname', label: 'Hostname lengkap', placeholder: 'WS-CONTOH-01' },
      { id: 'binary', label: 'Binary', placeholder: 'contoh.exe' }
    ],

    start: 'path',

    steps: {
      path: {
        title: 'Binary-nya ada di mana?',
        lead: 'Lokasi tuh pembeda paling kuat dan paling murah buat dicek.',
        query: `
config case_sensitive = false
| dataset = xdr_data
| filter event_type = ENUM.PROCESS
| filter agent_hostname contains "{{hostname}}"
| filter action_process_image_name = "{{binary}}"
| sort desc _time
| fields _time, agent_hostname as hostname, actor_process_image_name as process,
         actor_process_image_path as process_path,
         action_process_image_path as child_process_path,
         action_process_image_command_line as child_cmdline,
         action_process_image_sha256 as child_sha256,
         action_process_signature_status as child_sign_status,
         action_process_signature_vendor as child_signer`,
        why: {
          easy: '"Rare" sama "unsigned" bukan tanda jahat. Aplikasi buatan sendiri yang baru dipasang juga rare dan unsigned. Makanya liat dulu dia naro diri di mana.',
          tech: 'Folder yang bisa ditulis user tanpa admin (Temp, AppData, Downloads) tuh tempat staging klasik. Program Files butuh admin buat nulis.'
        },
        look: [
          ['Temp, ProgramData, Users\\Public', 'Berat ke jahat.'],
          ['Downloads, Desktop', 'Sering PUP atau installer liar.'],
          ['AppData\\Roaming\\<vendor>', 'Bisa aplikasi per-user yang sah. Cek vendornya.'],
          ['Program Files, folder aplikasi di root drive', 'Ringan ke aman, tapi tetep konfirmasi pemiliknya.']
        ],
        trap: 'Bahaya terbesar alert ini rasa bosen. Kebanyakan kasus aman, tapi yang jahat pake kostum yang persis sama. Lokasi nggak pernah jadi keputusan tunggal.',
        branches: [
          {
            label: 'Lokasi user-writable',
            note: 'Temp, AppData, Downloads, ProgramData, Users\\Public.',
            finding: 'Binary {{binary}} berada di lokasi yang dapat ditulis user tanpa hak admin.',
            next: 'hash'
          },
          {
            label: 'Bukan lokasi user-writable',
            note: 'Program Files atau folder aplikasi yang rapi.',
            finding: 'Binary {{binary}} berada di lokasi instalasi yang tidak dapat ditulis user biasa.',
            next: 'internal'
          }
        ]
      },

      hash: {
        title: 'Hash-nya punya reputasi jelek?',
        lead: 'Langkah ini nggak pake query. Ambil `child_sha256` dari langkah sebelumnya.',
        manual: [
          'Cek verdict WildFire di alert, terus cek hash-nya di VirusTotal.',
          'VirusTotal 0 atau file nggak dikenal itu normal buat aplikasi buatan sendiri, soalnya emang nggak pernah di-upload siapa-siapa.',
          '1 sampai 4 deteksi dari vendor kecil biasanya PUP atau heuristik. Bukan bukti tunggal, tapi jangan diabaiin.'
        ],
        trap: 'WildFire Benign bukan berarti aman. Artinya cuma "belom pernah dinilai jahat", dan verdict-nya bisa berubah tanpa file-nya berubah.',
        ask: 'Reputasi hash-nya gimana?',
        branches: [
          {
            label: 'WildFire Malicious atau Grayware, atau VT 5 ke atas dari vendor besar',
            finding: 'Hash binary memiliki reputasi buruk (WildFire Malicious atau Grayware, atau terdeteksi 5 vendor besar atau lebih di VirusTotal).',
            end: 'malicious'
          },
          {
            label: 'Bersih, atau cuma 1 sampai 4 deteksi vendor kecil',
            finding: 'Hash binary tidak memiliki deteksi signifikan di WildFire maupun VirusTotal.',
            next: 'perilaku-kiri'
          }
        ]
      },

      'perilaku-kiri': {
        title: 'Abis jalan, dia ngapain?',
        lead: 'Bagian paling nentuin, dan paling sering dilewatin pas buru-buru.',
        queries: perilaku,
        look: lihatPerilaku.concat([
          ['AI coding agent', '`.codex`, `codex-computer-use.exe`, MCP server lokal, ekstensi Copilot di VS Code. Tetep cek hasilnya dijalanin atau nggak.']
        ]),
        trap: 'Nol baris bukan berarti bersih. Agent nggak nyatet semua koneksi, terutama UDP.',
        branches: [
          {
            label: 'Perilakunya mencurigakan',
            note: 'DLL dari Temp, IP publik asing, anak shell atau LOLBin, persistence baru.',
            finding: 'Setelah berjalan, binary menunjukkan perilaku mencurigakan (modul, koneksi, child process, atau persistence).',
            end: 'malicious'
          },
          {
            label: 'Nggak mencurigakan, asal file-nya jelas',
            note: 'Download browser, email, USB, atau installer.',
            finding: 'Tidak ditemukan perilaku mencurigakan dan asal file dapat dijelaskan.',
            end: 'pup'
          },
          {
            label: 'Nggak mencurigakan, di-build di laptop ini',
            note: 'Tool tim sendiri, atau hasil AI coding agent.',
            finding: 'Tidak ditemukan perilaku mencurigakan dan binary di-build secara lokal (tool internal tim atau hasil AI coding agent).',
            next: 'sebaran'
          },
          {
            label: 'Nggak mencurigakan, tapi asal file-nya nggak jelas',
            finding: 'Tidak ditemukan perilaku mencurigakan, namun asal file tidak dapat dijelaskan.',
            end: 'eskalasi'
          }
        ]
      },

      internal: {
        title: 'Ada bukti ini aplikasi internal?',
        lead: 'Langkah ini nggak pake query. Liat `process` dan `child_cmdline` dari hasil langkah pertama.',
        manual: [
          'Parent `svchost.exe -k netsvcs -p -s Schedule` atau `services.exe` berarti scheduled task atau service. Kemungkinan aplikasi internal naik.',
          'Parent `explorer.exe` berarti user double-click sendiri. Tanya user langsung, itu jalur tercepat.',
          'Parent browser, email client, atau Office berarti file baru masuk dari luar. Parent `powershell.exe`, `cmd.exe`, `wscript.exe`, `mshta.exe`, atau `rundll32.exe` berarti rantai eksekusi bertingkat.'
        ],
        trap: 'Jalan sebagai SYSTEM belom tentu jahat. Tapi kalo ternyata jahat dampaknya maksimal, jadi toleransi lo harus lebih kecil.',
        ask: 'Buktinya gimana?',
        branches: [
          {
            label: 'Ada: nama cocok, direktori rapi, jalan lewat scheduled task atau service',
            finding: 'Binary konsisten dengan aplikasi internal: nama sesuai, direktori terstruktur, dan dijalankan melalui scheduled task atau service.',
            next: 'perilaku-kanan'
          },
          {
            label: 'Tool bikinan tim sendiri, ada yang ngaku',
            note: 'Source dan pemiliknya jelas.',
            finding: 'Binary merupakan tool internal buatan tim sendiri dengan pemilik yang jelas.',
            next: 'perilaku-kanan'
          },
          {
            label: 'Nggak ada bukti',
            note: 'Parent-nya script engine, atau nggak ada yang ngaku punya.',
            finding: 'Tidak ditemukan bukti bahwa binary merupakan aplikasi internal.',
            end: 'eskalasi'
          }
        ]
      },

      'perilaku-kanan': {
        title: 'Perilakunya sesuai fungsi bisnisnya?',
        lead: 'Aplikasi internal pun tetep dicek kelakuannya.',
        queries: perilaku,
        look: lihatPerilaku,
        trap: 'Nol baris bukan berarti bersih. Agent nggak nyatet semua koneksi, terutama UDP.',
        branches: [
          {
            label: 'Sesuai',
            note: 'Modul dan koneksi internal semua, anaknya wajar.',
            finding: 'Modul, koneksi, dan child process seluruhnya sesuai dengan fungsi aplikasi.',
            next: 'sebaran'
          },
          {
            label: 'Nggak sesuai',
            finding: 'Perilaku binary tidak sesuai dengan fungsi aplikasi yang diklaim.',
            end: 'eskalasi'
          }
        ]
      },

      sebaran: {
        title: 'Muncul di berapa host?',
        lead: 'Rentang 30 hari udah dipasang di query.',
        query: `
config case_sensitive = false timeframe = 30d
| dataset = xdr_data
| filter event_type = ENUM.PROCESS
| filter action_process_image_name = "{{binary}}"
| alter hostname = agent_hostname, child_process_path = action_process_image_path
| comp count() as exec_count by hostname, child_process_path
| sort desc exec_count`,
        why: 'Satu host dengan pola waktu konsisten biasanya deployment lokal. Banyak host serentak di hari yang sama bisa deployment massal, bisa juga lateral movement.',
        branches: [
          {
            label: 'Satu host, atau banyak host tapi bertahap berhari-hari',
            finding: 'Binary muncul secara konsisten pada host yang terbatas atau menyebar bertahap, sesuai pola deployment.',
            end: 'known'
          },
          {
            label: 'Banyak host serentak, dan hari ini kemunculan pertamanya',
            finding: 'Binary muncul serentak di banyak host dengan kemunculan pertama pada hari yang sama.',
            end: 'eskalasi'
          }
        ]
      }
    },

    ends: {
      malicious: {
        title: 'Arahnya jahat. Tanganin sekarang.',
        lead: 'Kalo process-nya masih jalan, isolate dulu, lapor belakangan.',
        verdict: 'True Positive',
        next: [
          'Isolate kalo hash terkonfirmasi jahat, ada koneksi aktif ke IP publik asing, atau ada tanda credential access atau ransomware.',
          'Naikin ke L2, bawa hostname, path, hash, cara dijalanin, dan hasil cek perilaku.',
          'Kalo host-nya server produksi, kumpulin bukti dulu. Keputusan isolasinya bukan di L1.'
        ]
      },
      pup: {
        title: 'PUP atau software yang nggak diinginkan.',
        lead: 'Bukan serangan, tapi tetep perlu dibersihin.',
        verdict: 'True Positive, policy violation',
        next: [
          'Konfirmasi ke user.',
          'Tiket helpdesk buat uninstall. Pake wording yang nggak nuduh.',
          'Ternyata dibutuhin dan diizinin? Baru boleh False Positive, terus daftarin ke register.'
        ]
      },
      eskalasi: {
        title: 'Belom bisa dijelasin. Eskalasi.',
        lead: 'Asal-usul atau perilakunya nggak cocok sama cerita aplikasi biasa.',
        verdict: 'Belum ditutup, eskalasi ke L2',
        next: [
          'Bawa hostname, path, hash, cara dijalanin, dan hasil cek perilaku.',
          'Siapin satu pertanyaan spesifik yang mau dijawab L2.'
        ]
      },
      known: {
        title: 'Aplikasi internal yang sah.',
        lead: 'Lokasi, cara jalan, perilaku, dan sebarannya konsisten.',
        verdict: 'False Positive, atau Known Issue kalo bakal muncul lagi',
        next: [
          'Konfirmasi ke pemilik aplikasi kalo deployment-nya emang direncanain.',
          'Tulis alasannya di closure note: path, cara dijalanin, modul dan koneksi.',
          'Kalo deployment-nya tetap dan bakal muncul lagi, usulin exception.',
          'Tool tim sendiri atau hasil AI coding agent: rekomendasiin binary-nya di-sign dan didaftarin ke register per hash.',
          'Kalo pemicunya AI coding agent: boleh-nggaknya dipake di laptop kantor itu keputusan kebijakan, tanyain ke L2/L3.'
        ]
      }
    }
  });
})();
