ForgeOps.addFlow({
  id: 'reverse-shell',
  title: 'Reverse Shell + A TCP Stream Was Created Directly in a Shell',
  sub: 'Shell yang langsung buka koneksi jaringan',
  keys: 'reverse shell bind shell tcp stream webshell netcat nc socat dev/tcp tcpclient',

  inputs: [
    { id: 'hostname', label: 'Hostname lengkap', placeholder: 'WS-CONTOH-01' },
    { id: 'remote_ip', label: 'IP tujuan', placeholder: '203.0.113.10' }
  ],

  start: 'parent',

  steps: {
    parent: {
      title: 'Siapa yang jalanin shell-nya?',
      lead: 'Parent dan root process lebih penting dari shell-nya.',
      query: `
config case_sensitive = false
| dataset = xdr_data
| filter agent_hostname contains "{{hostname}}"
| filter event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START
| filter action_process_image_name in ("cmd.exe", "powershell.exe", "pwsh.exe", "bash", "sh")
| fields _time, causality_actor_process_image_name as root_process, actor_process_image_name as process,
         actor_process_image_path as process_path, action_process_image_name as child_process,
         action_process_image_command_line as child_cmdline, actor_effective_username as user
| sort asc _time`,
      why: {
        easy: 'Biasanya maling ngetok pintu dari luar. Di reverse shell, orang di dalem yang nelepon maling terus ngasih remote-nya.',
        tech: 'Korban yang konek keluar ke mesin penyerang, terus shell-nya disambungin ke koneksi itu. Firewall biasanya ngeblok masuk tapi ngebiarin keluar.'
      },
      look: [
        ['w3wp, httpd, nginx, java, php-fpm', 'Web server buka shell yang konek keluar: pola webshell.'],
        ['Office, browser, mshta, WmiPrvSe', 'Pola eksploitasi atau eksekusi jarak jauh.'],
        ['bash, sh', 'Cuma relevan kalo host-nya Linux dengan XDR Agent.']
      ],
      trap: 'Alert Reverse Shell jangan ditutup sendiri oleh L1. Kalopun keliatan aman, diskusiin sama L2.',
      branches: [
        {
          label: 'Web server',
          finding: 'Shell dijalankan oleh proses web server, konsisten dengan pola webshell.',
          end: 'containment'
        },
        {
          label: 'Office, browser, mshta, wscript, atau WmiPrvSe',
          finding: 'Shell dijalankan oleh aplikasi Office, browser, script host, atau WMI.',
          end: 'containment'
        },
        {
          label: 'Terminal, scheduler, tool monitoring, atau AI coding agent',
          finding: 'Shell dijalankan oleh terminal user, scheduler, tool monitoring, atau AI coding agent.',
          next: 'pola'
        }
      ]
    },

    pola: {
      title: 'Command line-nya cocok pola reverse shell?',
      lead: 'Query ini ngubah ke huruf kecil dulu biar huruf yang diacak nggak lolos.',
      query: `
config case_sensitive = false
| dataset = xdr_data
| filter agent_hostname contains "{{hostname}}"
| filter event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START
| alter cmd_lower = lowercase(action_process_image_command_line)
| filter cmd_lower contains "tcpclient" or cmd_lower contains "getstream" or cmd_lower contains "/dev/tcp"
      or cmd_lower contains "nc -e" or cmd_lower contains "ncat" or cmd_lower contains "socat"
      or cmd_lower contains "mkfifo" or cmd_lower contains "import socket"
| fields _time, actor_process_image_name as process, action_process_image_name as child_process,
         action_process_image_command_line as child_cmdline, causality_actor_process_image_name as root_process,
         actor_effective_username as user
| sort asc _time`,
      look: [
        ['TCPClient + GetStream', 'PowerShell pake socket TCP.'],
        ['/dev/tcp', 'Bash reverse shell.'],
        ['nc -e, ncat, socat, mkfifo', 'Netcat atau named pipe.'],
        ['-enc', 'Decode dulu sebelum dinilai.']
      ],
      trap: 'Nyamain TCP stream sama reverse shell. `Invoke-WebRequest` atau `Test-NetConnection` juga bisa mancing alert TCP stream.',
      branches: [
        {
          label: 'Cocok pola reverse shell',
          finding: 'Command line shell cocok dengan pola reverse shell.',
          end: 'containment'
        },
        {
          label: 'Nggak cocok',
          finding: 'Command line shell tidak cocok dengan pola reverse shell.',
          next: 'perintah'
        }
      ]
    },

    perintah: {
      title: 'Abis konek, shell jalanin perintah apa?',
      lead: 'Ini bukti paling kuat. Bandingin jamnya sama jam koneksi.',
      query: `
config case_sensitive = false
| dataset = xdr_data
| filter agent_hostname contains "{{hostname}}"
| filter event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START
| filter actor_process_image_name in ("cmd.exe", "powershell.exe", "pwsh.exe", "bash", "sh")
| fields _time, actor_process_image_name as process, action_process_image_name as child_process,
         action_process_image_command_line as child_cmdline, actor_effective_username as user
| sort asc _time`,
      look: [['child_cmdline', '`whoami`, `hostname`, `ipconfig`, `net user`, `net group`, `systeminfo`, `nltest`, `id`, `uname -a`.']],
      why: 'Reverse shell yang dipake manusia hampir selalu diikutin pengintaian dalam hitungan menit. Script health check nggak ngelakuin itu.',
      branches: [
        {
          label: 'Ada perintah pengintaian abis koneksi',
          finding: 'Setelah koneksi terbuka, shell menjalankan perintah pengintaian (whoami, net, ipconfig, systeminfo, atau sejenisnya).',
          end: 'containment'
        },
        {
          label: 'Nggak ada',
          finding: 'Tidak ditemukan perintah pengintaian setelah koneksi terbuka.',
          next: 'tujuan'
        }
      ]
    },

    tujuan: {
      title: 'Ke mana dia konek?',
      lead: 'Liat tujuannya, terus cek host lain yang konek ke IP yang sama.',
      queries: [
        {
          label: 'Koneksi dari shell',
          text: `
config case_sensitive = false
| dataset = xdr_data
| filter agent_hostname contains "{{hostname}}"
| filter event_type = ENUM.NETWORK
| filter actor_process_image_name in ("cmd.exe", "powershell.exe", "pwsh.exe", "bash", "sh", "zsh", "dash")
| alter direction = if(event_sub_type = ENUM.NETWORK_STREAM_ACCEPT, "inbound", if(event_sub_type = ENUM.NETWORK_STREAM_CONNECT, "outbound", "other"))
| fields _time, direction, actor_process_image_name as process, actor_process_command_line as process_cmdline,
         action_remote_ip as remote_ip, action_remote_port as remote_port, action_external_hostname as remote_domain,
         causality_actor_process_image_name as root_process, actor_effective_username as user
| sort asc _time`
        },
        {
          label: 'Host lain ke IP yang sama',
          text: `
config case_sensitive = false timeframe = 30d
| dataset = xdr_data
| filter event_type = ENUM.NETWORK
| filter action_remote_ip = "{{remote_ip}}"
| alter hostname = agent_hostname, process = actor_process_image_name, remote_port = action_remote_port
| comp count() as conn_count by hostname, process, remote_port
| sort desc conn_count`
        }
      ],
      look: [
        ['remote_domain kosong', 'IP mentah dari shell jauh lebih curiga.'],
        ['4444, 9001, 1337', 'Port aneh. Tapi 443 dan 80 juga sering dipake biar nyamar.'],
        ['hostname', 'Cuma host ini: tanda kuat. Script monitoring biasanya jalan di banyak host.']
      ],
      trap: 'Nganggep port 443 aman. Cek juga arahnya: shell yang buka port dan nunggu itu bind shell, sama beratnya.',
      branches: [
        {
          label: 'IP publik mentah, port aneh, cuma host ini',
          finding: 'Shell terhubung ke IP publik {{remote_ip}} tanpa domain atau melalui port tidak wajar, dan hanya host ini yang terhubung ke tujuan tersebut.',
          end: 'containment'
        },
        {
          label: 'Server internal atau layanan dikenal, banyak host',
          finding: 'Shell terhubung ke server internal atau layanan yang dikenal, tujuan yang sama dihubungi banyak host.',
          next: 'konfirmasi'
        }
      ]
    },

    konfirmasi: {
      title: 'Pemilik script atau user ngonfirmasi? Alert-nya yang mana?',
      lead: 'Langkah ini nggak pake query.',
      manual: [
        'Tanya pemilik script atau user-nya: shell ini emang bagian dari kerjaan mereka?',
        'Alert TCP stream yang dikonfirmasi boleh ditutup. Alert Reverse Shell tetep dibawa ke L2 dulu.'
      ],
      branches: [
        {
          label: 'Dikonfirmasi, alert TCP stream',
          finding: 'Aktivitas dikonfirmasi oleh pemilik script atau user.',
          end: 'fp'
        },
        {
          label: 'Dikonfirmasi, tapi alert Reverse Shell',
          finding: 'Aktivitas dikonfirmasi oleh pemilik script atau user, namun alert berjenis Reverse Shell.',
          end: 'diskusi'
        },
        {
          label: 'Nggak ada yang konfirmasi',
          finding: 'Aktivitas tidak dikenali oleh user maupun pemilik script.',
          end: 'containment'
        }
      ]
    }
  },

  ends: {
    containment: {
      title: 'Containment sekarang, terus eskalasi L2.',
      lead: 'Reverse shell aktif berarti ada manusia yang lagi kerja di host-nya.',
      verdict: 'True Positive',
      next: [
        'Isolate endpoint. Catet alasannya di tiket.',
        'Block IP tujuan lewat responder, domain lewat tim firewall. Dari Cortex XDR yang bisa di-block cuma hash.',
        'Catet semua perintah yang dijalanin lewat shell-nya. Dari situ ketauan apa yang udah diliat penyerang.',
        'Kalo parent-nya web server, catet aplikasi web-nya. L2 perlu tau jalur masuknya.'
      ]
    },
    diskusi: {
      title: 'Diskusiin dulu sama L2 sebelum ditutup.',
      lead: 'Alert Reverse Shell nggak ditutup sendiri oleh L1, walaupun keliatan aman.',
      next: ['Bawa parent, command line, tujuan, dan konfirmasi pemiliknya ke L2.']
    },
    fp: {
      title: 'TCP stream dari script yang sah.',
      verdict: 'False Positive',
      next: [
        'Closure note: shell, parent, arah, IP dan port, ringkasan command line, perintah abis koneksi, sebaran tujuan.',
        'Daftarin ke register. Exception: path script + pola command line + IP dan port tujuan + host.',
        'Jangan pernah exception buat alert Reverse Shell, atau buat powershell.exe atau cmd.exe yang buka koneksi.'
      ]
    }
  }
});
