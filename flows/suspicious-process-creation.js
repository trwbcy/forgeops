ForgeOps.addFlow({
  id: 'suspicious-process-creation',
  title: 'Suspicious Process Creation',
  sub: 'Sering dari WmiPrvSE (remote WMI)',
  keys: 'wmiprvse wmi remote gvm greenbone openvas scanner authenticated scan',

  inputs: [
    { id: 'hostname', label: 'Hostname lengkap', placeholder: 'WS-CONTOH-01' }
  ],

  start: 'akar',

  steps: {
    akar: {
      title: 'Siapa akar rantainya?',
      lead: 'Ambil CGO dari alert. Yang dicek akarnya, bukan process yang diblok.',
      query: `
config case_sensitive = false
| dataset = xdr_data
| filter agent_hostname contains "{{hostname}}"
| filter event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START
| alter root_process = causality_actor_process_image_name, process = actor_process_image_name,
        child_process = action_process_image_name, user = actor_effective_username
| comp count() as exec_count, min(_time) as first_seen, max(_time) as last_seen
       by root_process, process, child_process, user
| sort desc exec_count`,
      why: {
        easy: 'Yang ketangkep di pintu cuma kurir. Yang perlu dicari siapa yang nyuruh.',
        tech: '`WmiPrvSE.exe` jadi parent kalo ada perintah lewat WMI, termasuk dari host lain. Authenticated vulnerability scan (misal Greenbone/GVM) ngecek lewat WMI dan bisa mancing alert ini berulang.'
      },
      look: [
        ['root_process WmiPrvSE.exe', 'Disuruh lewat WMI, bisa dari host lain.'],
        ['user NETWORK SERVICE', 'Konteks WMI provider. Biasa buat remote WMI.'],
        ['child_process', 'Process Windows biasa buat ngecek konfigurasi cocok sama pola scan.']
      ],
      trap: 'Ngejar process yang diblok. Rantai dibaca dari akarnya (CGO), bukan dari ujungnya.',
      branches: [
        {
          label: 'Akar `WmiPrvSE.exe`',
          finding: 'Akar rantai adalah WmiPrvSE.exe, menandakan eksekusi melalui WMI.',
          next: 'sumber'
        },
        {
          label: 'Akar lain, pasangan parent dan child jelas',
          finding: 'Akar rantai bukan WmiPrvSE.exe dan pasangan parent-child dapat diidentifikasi.',
          end: 'pindah-mpc'
        },
        {
          label: 'Akar nggak jelas',
          finding: 'Akar rantai tidak dapat diidentifikasi.',
          end: 'pindah-triage'
        }
      ]
    },

    sumber: {
      title: 'Siapa yang manggil WMI dari luar?',
      lead: 'Set time range ke jendela alert, 15 menit sebelum dan sesudah. Cari koneksi masuk.',
      query: `
config case_sensitive = false
| dataset = xdr_data
| filter agent_hostname contains "{{hostname}}"
| filter event_type = ENUM.NETWORK and event_sub_type = ENUM.NETWORK_STREAM_ACCEPT
| alter remote_ip = action_remote_ip, local_port = action_local_port, process = actor_process_image_name
| comp count() as conn_count, min(_time) as first_seen, max(_time) as last_seen
       by remote_ip, local_port, process
| sort desc conn_count`,
      look: [
        ['local_port 135, lalu 49152-65535', 'RPC endpoint mapper dulu, abis handshake remote WMI pindah ke port RPC dinamis.'],
        ['remote_ip', 'Cocokin sama daftar IP scanner vulnerability.'],
        ['Case lain di menit yang sama', 'Remote WMI execution dari IP yang sama di host ini itu petunjuk kuat.']
      ],
      trap: 'Inbound dicatet atas nama process lokal (`svchost.exe` atau `System`), bukan nama scanner-nya. Agent nggak nyatet semua koneksi, jadi kosong bukan bukti nggak ada remote WMI. Pegangan utamanya case lain di menit yang sama dan jadwal scanner.',
      branches: [
        {
          label: 'Dari IP scanner yang dikenal',
          finding: 'Koneksi masuk pada waktu yang sama berasal dari IP scanner vulnerability yang dikenal.',
          next: 'jadwal'
        },
        {
          label: 'Dari host lain yang bukan scanner, atau nggak ketemu',
          finding: 'Koneksi masuk pada waktu yang sama berasal dari host yang bukan scanner atau sumbernya tidak ditemukan.',
          end: 'eskalasi'
        }
      ]
    },

    jadwal: {
      title: 'Cocok sama jadwal scan?',
      lead: 'Langkah ini nggak pake query.',
      manual: [
        'Cocokin jam alert sama jadwal authenticated scan ke tim yang pegang scanner.',
        'Cek akun yang dipake: harus akun scan yang terdaftar, bukan akun user.',
        'Puluhan issue dalam beberapa jam di satu host itu wajar buat satu sesi scan.'
      ],
      branches: [
        {
          label: 'Jadwal dan akun scan cocok',
          finding: 'Waktu alert sesuai jadwal authenticated scan dan menggunakan akun scan yang terdaftar.',
          end: 'security-testing'
        },
        {
          label: 'Di luar jadwal, atau akunnya bukan akun scan',
          finding: 'Waktu alert di luar jadwal scan atau akun yang digunakan bukan akun scan yang terdaftar.',
          end: 'eskalasi'
        }
      ]
    }
  },

  ends: {
    'security-testing': {
      title: 'Authenticated scan yang terjadwal.',
      lead: 'Scanner ngecek host lewat WMI, agent nge-block process-nya.',
      verdict: 'Security Testing',
      next: [
        'Closure note: akar WmiPrvSE, IP scanner, akun scan, dan jadwal yang cocok.',
        'Satuin case lain di host dan jam yang sama ke satu penutupan.',
        'Hasil scan jadi nggak lengkap gara-gara di-block? Itu urusan tim scanner sama pemilik policy, bukan alasan buat exclude rule.'
      ]
    },
    eskalasi: {
      title: 'Sumbernya bukan scanner yang dikenal. Eskalasi.',
      lead: 'Remote WMI dari luar jadwal scan bisa lateral movement.',
      verdict: 'Belum ditutup, kandidat True Positive',
      next: [
        'Eskalasi ke L2, bawa akar rantai, child, user, IP sumber, dan jamnya.',
        'Cek juga host sumbernya, bukan cuma host yang kena.'
      ]
    },
    'pindah-mpc': {
      title: 'Pindah ke flow Malicious Process Creation.',
      lead: 'Akarnya bukan WMI. Baca pasangan parent dan child-nya.',
      next: ['Buka flow Malicious Process Creation, mulai dari pasangan process.']
    },
    'pindah-triage': {
      title: 'Pindah ke Triage Umum.',
      lead: 'Akarnya belum ketemu, mulai dari process yang ke-flag.',
      next: ['Buka flow Triage Umum.']
    }
  }
});
