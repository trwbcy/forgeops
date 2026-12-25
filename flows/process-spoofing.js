ForgeOps.addFlow({
  id: 'process-spoofing',
  title: 'Process Spoofing',
  sub: 'Nomor rule ikut di nama alert',
  keys: 'parent spoofing ppid vs code vscode code.exe ekstensi extension copilot ai coding agent',

  inputs: [
    { id: 'hostname', label: 'Hostname lengkap', placeholder: 'WS-CONTOH-01' },
    { id: 'proses', label: 'Proses yang kena', placeholder: 'contoh.exe' }
  ],

  start: 'rantai',

  steps: {
    rantai: {
      title: 'Siapa akar rantainya?',
      lead: 'Ambil CGO dari alert. Cek path, user, dan child yang dibikin.',
      query: `
config case_sensitive = false
| dataset = xdr_data
| filter agent_hostname contains "{{hostname}}"
| filter event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START
| filter action_process_image_name = "{{proses}}"
| fields _time, causality_actor_process_image_name as root_process, actor_process_image_name as process,
         action_process_image_path as child_process_path, action_process_image_command_line as child_cmdline,
         action_process_signature_vendor as child_signer, action_process_signature_status as child_sign_status,
         actor_effective_username as user
| sort asc _time`,
      why: {
        easy: 'Surat yang ngakunya dari kantor pusat, padahal dikirim dari tempat lain. Yang dicek: siapa pengirim sebenernya.',
        tech: 'Parent PID spoofing bikin process keliatan kayak anak dari process lain. Aplikasi sah kayak VS Code juga bikin helper process dengan cara yang mirip, jadi analytics ini sering nyala.'
      },
      look: [
        ['root_process', '`Code.exe` dari `Program Files/Microsoft VS Code` atau `AppData/Local/Programs/Microsoft VS Code` (default User Installer) itu VS Code sendiri.'],
        ['user', 'User yang lagi login dan emang kerja pake VS Code.'],
        ['child_signer', 'Helper VS Code signed Microsoft. Unsigned atau vendor lain perlu dicek.']
      ],
      trap: 'Nutup gara-gara "cuma VS Code". Parent yang di-spoof justru sering nyamar jadi aplikasi sah.',
      branches: [
        {
          label: 'Akar `Code.exe` dari folder resmi, child signed',
          note: 'Program Files atau AppData/Local/Programs.',
          finding: 'Akar rantai adalah Code.exe dari folder instalasi resmi dan child process signed.',
          next: 'ekstensi'
        },
        {
          label: 'Akar Office, browser, script host, atau path aneh',
          finding: 'Akar rantai berasal dari aplikasi Office, browser, script host, atau path yang tidak wajar.',
          end: 'eskalasi'
        },
        {
          label: 'Child unsigned, atau command line encoded atau download',
          finding: 'Child process unsigned atau command line-nya mengandung encoded command maupun unduhan.',
          end: 'eskalasi'
        }
      ]
    },

    ekstensi: {
      title: 'VS Code sendiri, atau ekstensinya?',
      lead: 'Langkah ini nggak pake query. Baca `child_cmdline` dari langkah sebelumnya.',
      manual: [
        'Helper bawaan VS Code jalan dari folder instalasinya sendiri. Ini yang paling sering.',
        'Ekstensi jalan dari `.vscode/extensions/<publisher>.<nama>-<versi>`. Publisher resmi (Microsoft, GitHub) dari Marketplace itu wajar.',
        'Tanya user: lagi kerja pake VS Code di jam itu? Alert ini sering muncul berulang di host yang sama.'
      ],
      look: [
        ['AI coding agent', '`.codex`, `codex-computer-use.exe`, MCP server lokal, ekstensi Copilot di VS Code. Tetep cek hasilnya dijalanin atau nggak.']
      ],
      trap: 'Ekstensi dari publisher nggak dikenal bisa bawa kode apa aja. Cek nama publisher-nya, bukan cuma "ada di folder extensions".',
      branches: [
        {
          label: 'VS Code atau ekstensi resmi, baru sekali ini',
          finding: 'Child process berasal dari VS Code atau ekstensi resmi, dan user mengonfirmasi sedang menggunakan VS Code.',
          end: 'fp'
        },
        {
          label: 'VS Code atau ekstensi resmi, berulang di host yang sama',
          note: 'Misal beberapa case seminggu.',
          finding: 'Child process berasal dari VS Code atau ekstensi resmi dan pola yang sama muncul berulang pada host ini.',
          end: 'known'
        },
        {
          label: 'Ekstensi nggak dikenal, atau user nggak ngaku',
          finding: 'Child process berasal dari ekstensi yang tidak dikenal atau user tidak mengenali aktivitas tersebut.',
          end: 'eskalasi'
        }
      ]
    }
  },

  ends: {
    fp: {
      title: 'VS Code yang dijalanin user sendiri.',
      lead: 'Parent spoofing dari cara VS Code bikin helper process.',
      verdict: 'False Positive',
      next: [
        'Closure note: path `Code.exe`, user, child dan signer-nya, plus konfirmasi user.',
        'Kalo pemicunya AI coding agent: boleh-nggaknya dipake di laptop kantor itu keputusan kebijakan, tanyain ke L2/L3.'
      ]
    },
    known: {
      title: 'Pola VS Code yang berulang.',
      lead: 'Alert yang sama muncul terus di host dan user yang sama.',
      verdict: 'Known Issue',
      next: [
        'Daftarin ke register: host, user, path `Code.exe` persis, dan child-nya.',
        'Usulin exception sempit: host + user + path `Code.exe` persis. Jangan exclude rule-nya.',
        'Kalo pemicunya AI coding agent: boleh-nggaknya dipake di laptop kantor itu keputusan kebijakan, tanyain ke L2/L3.'
      ]
    },
    eskalasi: {
      title: 'Akar rantainya nggak wajar. Eskalasi.',
      lead: 'Parent yang keliatan nggak cocok sama yang beneran bikin process.',
      verdict: 'Belum ditutup, kandidat True Positive',
      next: [
        'Eskalasi ke L2, bawa akar rantai, child, command line, signer, dan user.',
        'Kalo isolate dilakuin, catet alasannya di tiket.'
      ]
    }
  }
});
