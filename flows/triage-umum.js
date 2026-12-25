// Flow cadangan buat alert yang belom punya flow sendiri.
// hidden: true bikin dia nggak muncul di daftar, cuma lewat link "Mulai dari Triage Umum".
ForgeOps.addFlow({
  id: 'triage-umum',
  title: 'Triage Umum',
  hidden: true,

  inputs: [
    { id: 'hostname', label: 'Hostname lengkap', placeholder: 'WS-CONTOH-01' },
    { id: 'proses', label: 'Proses', placeholder: 'contoh.exe' }
  ],

  start: 'proses',

  steps: {
    proses: {
      title: 'Process apa, dan jalan dari mana?',
      lead: 'Tiga hal yang selalu kepake: path, signer, sama siapa yang jalanin.',
      query: `
config case_sensitive = false
| dataset = xdr_data
| filter event_type = ENUM.PROCESS
| filter agent_hostname contains "{{hostname}}"
| filter action_process_image_name = "{{proses}}"
| sort desc _time
| fields _time, agent_hostname as hostname, actor_process_image_name as process,
         actor_process_image_path as process_path,
         action_process_image_path as child_process_path,
         action_process_image_command_line as child_cmdline,
         action_process_image_sha256 as child_sha256,
         action_process_signature_status as child_sign_status,
         action_process_signature_vendor as child_signer`,
      why: 'Apa pun nama alert-nya, tiga pertanyaan ini hampir selalu jadi pembuka: binary-nya di mana, siapa yang nge-sign, dan siapa yang jalanin.',
      look: [
        ['child_process_path', 'Temp, AppData, Downloads, ProgramData itu lokasi yang bisa ditulis user.'],
        ['child_signer', 'Kosong berarti unsigned.'],
        ['process', '`explorer.exe` berarti user double-click. Script engine atau Office berarti rantai bertingkat.']
      ],
      branches: [
        {
          label: 'Parent-nya script engine, Office, atau LOLBin',
          note: 'Rantai eksekusi bertingkat. Eskalasi.',
          finding: 'Process {{proses}} dijalankan oleh script engine, aplikasi Office, atau LOLBin.',
          end: 'eskalasi'
        },
        {
          label: 'Unsigned, atau jalan dari lokasi user-writable',
          finding: 'Process {{proses}} unsigned atau berjalan dari lokasi yang dapat ditulis user.',
          next: 'koneksi'
        },
        {
          label: 'Signed, path resmi, parent wajar',
          finding: 'Process {{proses}} signed, berada di path instalasi resmi, dan dijalankan oleh parent yang wajar.',
          next: 'koneksi'
        }
      ]
    },

    koneksi: {
      title: 'Dia konek ke mana?',
      lead: 'Ringkas per IP, port, sama domain.',
      query: `
config case_sensitive = false
| dataset = xdr_data
| filter event_type = ENUM.NETWORK
| filter agent_hostname contains "{{hostname}}"
| filter actor_process_image_name = "{{proses}}"
| alter remote_ip = action_remote_ip, remote_port = action_remote_port,
        remote_domain = action_external_hostname
| comp count() as conn_count by remote_ip, remote_port, remote_domain
| sort desc conn_count`,
      trap: 'Nol baris bukan berarti bersih. Agent nggak nyatet semua koneksi.',
      branches: [
        {
          label: 'Ada IP publik asing atau port yang nggak wajar',
          finding: 'Process membuat koneksi ke IP publik yang tidak dikenal atau port yang tidak wajar.',
          end: 'eskalasi'
        },
        {
          label: 'Cuma internal atau vendor yang dikenal',
          finding: 'Koneksi process hanya menuju alamat internal atau vendor yang dikenal.',
          next: 'sebaran'
        },
        {
          label: 'Nggak ada koneksi',
          finding: 'Tidak ditemukan koneksi jaringan dari process tersebut.',
          next: 'sebaran'
        }
      ]
    },

    sebaran: {
      title: 'Host lain ada juga?',
      lead: 'Rentang 30 hari udah dipasang di query.',
      query: `
config case_sensitive = false timeframe = 30d
| dataset = xdr_data
| filter event_type = ENUM.PROCESS
| filter action_process_image_name = "{{proses}}"
| alter hostname = agent_hostname, child_process_path = action_process_image_path
| comp count() as exec_count by hostname, child_process_path
| sort desc exec_count`,
      branches: [
        {
          label: 'Banyak host serentak, baru muncul hari ini',
          finding: 'Process yang sama muncul serentak di banyak host pada hari yang sama.',
          end: 'eskalasi'
        },
        {
          label: 'Cuma host ini, atau udah lama ada di banyak host',
          finding: 'Sebaran process terbatas atau sudah lama ada di fleet.',
          end: 'catet'
        }
      ]
    }
  },

  ends: {
    eskalasi: {
      title: 'Ada tanda yang perlu dieskalasi.',
      lead: 'Triage umum cuma nyaring. Sisanya butuh orang yang lebih dalem.',
      verdict: 'Belum ditutup, eskalasi ke L2',
      next: [
        'Bawa hostname, path, hash, parent, dan tujuan koneksinya.',
        'Catet alert ini ke backlog biar dibikinin flow sendiri.'
      ]
    },
    catet: {
      title: 'Belom ada tanda bahaya yang jelas.',
      lead: 'Ini hasil saringan kasar, bukan verdict. Putusin dari konteks alert-nya.',
      next: [
        'Konfirmasi ke user atau pemilik aplikasinya.',
        'Catet alert ini ke backlog biar dibikinin flow sendiri.'
      ]
    }
  }
});
