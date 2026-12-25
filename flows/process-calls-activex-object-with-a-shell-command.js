ForgeOps.addFlow({
  id: 'process-calls-activex-object-with-a-shell-command',
  title: 'Process calls ActiveX Object with a shell command',
  keys: 'activex com wscript.shell shell.application vbscript jscript hta macro lampiran phishing logon script netlogon',

  inputs: [
    { id: 'hostname', label: 'Hostname lengkap', placeholder: 'WS-CONTOH-01' },
    { id: 'nama_script', label: 'Nama script', placeholder: 'script.vbs' }
  ],

  start: 'induk',

  steps: {
    induk: {
      title: 'Siapa induk script host-nya?',
      lead: 'Satu kolom ini sering langsung bedain logon script dari lampiran phishing.',
      query: `
config case_sensitive = false
| dataset = xdr_data
| filter agent_hostname contains "{{hostname}}"
| filter event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START
| filter action_process_image_name in ("wscript.exe", "cscript.exe", "mshta.exe")
| fields _time, action_process_image_name as child_process, action_process_image_command_line as child_cmdline,
         actor_process_image_name as process, causality_actor_process_image_name as root_process,
         actor_effective_username as user
| sort asc _time`,
      why: {
        easy: 'Orang yang nggak punya kunci, terus minjem kunci satpam. Kuncinya asli, yang dicek siapa yang minjem dan mau buka pintu apa.',
        tech: 'Script Windows nggak bisa langsung jalanin program, jadi minjem `WScript.Shell` atau `Shell.Application`. Rantai klasiknya: lampiran `.js`, `.vbs`, `.hta`, atau macro, terus PowerShell buat download payload.'
      },
      look: [
        ['process', 'Induknya. Ini yang nentuin arah.'],
        ['child_cmdline', 'Path file script-nya keliatan di sini.'],
        ['mshta.exe', 'Hampir nggak pernah wajar di kantor modern.']
      ],
      branches: [
        {
          label: 'outlook.exe, browser, Office, atau ekstraktor arsip',
          note: 'Pola phishing.',
          finding: 'Script host dijalankan oleh Outlook, browser, aplikasi Office, atau ekstraktor arsip.',
          end: 'eskalasi'
        },
        {
          label: 'userinit.exe atau process logon',
          finding: 'Script host dijalankan oleh userinit.exe atau process logon.',
          next: 'netlogon'
        },
        {
          label: 'explorer.exe, user double-click',
          finding: 'Script host dijalankan oleh explorer.exe (user membuka file script).',
          next: 'lokasi'
        },
        {
          label: 'svchost, taskeng, atau agent manajemen',
          finding: 'Script host dijalankan oleh scheduled task atau agent manajemen.',
          next: 'task'
        }
      ]
    },

    netlogon: {
      title: 'Script-nya dari NETLOGON atau SYSVOL domain?',
      lead: 'Liat path UNC di command line dari langkah sebelumnya.',
      manual: [
        'Logon script biasanya di `\\\\<domain>\\NETLOGON` atau `SYSVOL`, buat map drive atau pasang printer.',
        'Event FILE di host biasanya kosong, soalnya filenya nggak ditulis ke disk lokal. Path UNC di command line udah cukup jadi bukti asal.'
      ],
      branches: [
        {
          label: 'Ya, dari NETLOGON atau SYSVOL',
          finding: 'Script berasal dari share NETLOGON atau SYSVOL domain.',
          next: 'command'
        },
        {
          label: 'Nggak',
          finding: 'Script yang dijalankan saat logon tidak berasal dari NETLOGON atau SYSVOL.',
          end: 'eskalasi'
        }
      ]
    },

    lokasi: {
      title: 'File script-nya ada di mana?',
      lead: 'Cari siapa yang pertama kali nulis file-nya.',
      query: `
config case_sensitive = false timeframe = 30d
| dataset = xdr_data
| filter agent_hostname contains "{{hostname}}"
| filter event_type = ENUM.FILE
| filter action_file_path contains "{{nama_script}}"
| fields _time, actor_process_image_name as process, action_file_path as file_path,
         actor_effective_username as user
| sort asc _time`,
      look: [
        ['file_path', 'Downloads, Temp, cache lampiran Outlook, folder hasil ekstrak arsip: curiga.'],
        ['process', 'Yang pertama nulis. Outlook, browser, atau ekstraktor arsip: curiga.'],
        ['Invoice.pdf.js', 'Nama yang niru dokumen hampir selalu phishing.']
      ],
      branches: [
        {
          label: 'Downloads, Temp, lampiran email, atau hasil ekstrak',
          finding: 'File {{nama_script}} berada di folder unduhan, Temp, cache lampiran email, atau hasil ekstrak arsip.',
          end: 'eskalasi'
        },
        {
          label: 'Folder kerja atau share kantor',
          finding: 'File {{nama_script}} berada di folder kerja atau share kantor.',
          next: 'command'
        }
      ]
    },

    task: {
      title: 'Scheduled task atau agent-nya dikenal?',
      lead: 'Cocokin nama task atau agent-nya sama yang dipake tim IT.',
      manual: [
        'Cari scheduled task yang jalanin script host ini di jam alert.',
        'Agent manajemen endpoint biasa ngedorong script ke banyak host sekaligus.'
      ],
      branches: [
        {
          label: 'Ya, dikenal',
          finding: 'Script dijalankan oleh scheduled task atau agent manajemen yang dikenal.',
          next: 'command'
        },
        {
          label: 'Nggak dikenal',
          finding: 'Scheduled task atau agent yang menjalankan script tidak dikenal.',
          end: 'eskalasi'
        }
      ]
    },

    command: {
      title: 'Shell command-nya ngapain?',
      lead: 'Liat child process yang diturunin script host.',
      query: `
config case_sensitive = false
| dataset = xdr_data
| filter agent_hostname contains "{{hostname}}"
| filter event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START
| filter actor_process_image_name in ("wscript.exe", "cscript.exe", "mshta.exe",
         "winword.exe", "excel.exe")
| fields _time, actor_process_image_name as process, action_process_image_name as child_process,
         action_process_image_command_line as child_cmdline
| sort asc _time`,
      look: [
        ['net use, printer, copy', 'Wajar buat logon script.'],
        ['DownloadString, iwr, iex', 'Download terus jalanin.'],
        ['-enc, -w hidden', 'Nggak lazim di logon script.'],
        ['schtasks /create, reg add Run', 'Bikin persistence.']
      ],
      trap: 'Nutup gara-gara semua program yang terlibat signed Microsoft. Itu emang ciri teknik ini.',
      branches: [
        {
          label: 'Ada download, encoded, hidden, atau persistence',
          finding: 'Shell command berisi download, encoded command, jendela tersembunyi, atau persistence.',
          end: 'eskalasi'
        },
        {
          label: 'Bersih',
          finding: 'Shell command tidak berisi download, encoded command, maupun persistence.',
          next: 'sebaran'
        }
      ]
    },

    sebaran: {
      title: 'Script yang sama ada di host lain?',
      lead: 'Rentang 30 hari udah dipasang di query.',
      query: `
config case_sensitive = false timeframe = 30d
| dataset = xdr_data
| filter event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START
| filter action_process_image_name in ("wscript.exe", "cscript.exe", "mshta.exe")
| filter action_process_image_command_line contains "{{nama_script}}"
| alter hostname = agent_hostname, process = actor_process_image_name,
        user = actor_effective_username
| comp count() as exec_count by hostname, process, user
| sort desc exec_count`,
      look: [
        ['Banyak host, induk userinit.exe', 'Logon script.'],
        ['Beberapa user deketan, induk outlook.exe', 'Kampanye phishing.']
      ],
      branches: [
        {
          label: 'Beberapa user dalam waktu deketan, lewat email',
          finding: 'Script yang sama muncul di beberapa user dalam waktu berdekatan melalui email.',
          end: 'eskalasi'
        },
        {
          label: 'Seragam di banyak host, udah ada di register',
          finding: 'Script yang sama berjalan seragam di banyak host dan sudah tercatat di register.',
          end: 'known'
        },
        {
          label: 'Belom ada di register',
          note: 'Kalo cuma di host ini, tanya user dan tim IT siapa yang naro.',
          finding: 'Script belum tercatat di register.',
          end: 'fp'
        }
      ]
    }
  },

  ends: {
    eskalasi: {
      title: 'Ini perlu dieskalasi ke L2.',
      lead: 'Asal script, induk, atau isi perintahnya nunjukin pola serangan.',
      verdict: 'Belum ditutup, kandidat True Positive',
      next: [
        'Bawa induk, path dan nama script, shell command, dan user.',
        'Cek apa yang kejadian abis command jalan: file di-download, process baru, koneksi keluar.',
        'Kalo asalnya email, cari user lain yang nerima lampiran yang sama.',
        'Kalo isolate dilakuin sendiri, catet alasannya di tiket.'
      ]
    },
    known: {
      title: 'Script yang udah dikenal.',
      verdict: 'Known Issue',
      next: ['Closure note sebut path script, script host, induk, shell command, dan baris register-nya.']
    },
    fp: {
      title: 'Logon script atau script IT yang sah.',
      lead: 'Konfirmasi ke pemilik script dulu, biasanya tim IT atau admin domain.',
      verdict: 'False Positive',
      next: [
        'Daftarin ke register per script, bukan per host: path, script host, induk, command, pemilik.',
        'Exception: path script spesifik + script host + induk. Jangan pernah exclude mshta.exe atau seluruh folder share.'
      ]
    }
  }
});
