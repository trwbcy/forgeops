ForgeOps.addFlow({
  id: 'digital-signer-restriction',
  title: 'Digital Signer Restriction',
  keys: 'sertifikat certificate signer revoked expired kedaluwarsa invalid restriction blokir',

  inputs: [
    { id: 'hostname', label: 'Hostname lengkap', placeholder: 'WS-CONTOH-01' },
    { id: 'nama_file', label: 'Nama file', placeholder: 'setup.exe' }
  ],

  start: 'signer',

  steps: {
    signer: {
      title: 'Kenapa signer ini dibatasi?',
      lead: 'Catet nama signer dan status sertifikatnya. Ini inti alert-nya.',
      query: `
config case_sensitive = false
| dataset = xdr_data
| filter agent_hostname contains "{{hostname}}"
| filter event_type = ENUM.PROCESS
| filter action_process_image_name = "{{nama_file}}"
| alter process_event = if(event_sub_type = ENUM.PROCESS_START, "start", "other")
| fields _time, process_event, action_process_image_path as child_process_path, action_process_image_sha256 as child_sha256,
         action_process_signature_vendor as child_signer, action_process_signature_status as child_sign_status,
         actor_process_image_name as process, actor_effective_username as user
| sort desc _time`,
      why: {
        easy: 'Kayak satpam yang megang daftar perusahaan yang nggak boleh masuk. Dia nggak nilai orangnya, cuma liat seragamnya.',
        tech: 'Alert ini lahir dari aturan berbasis signer, bukan penilaian isi file. Status sertifikat lebih penting dari nama vendor.'
      },
      look: [
        ['child_signer', 'Wajib dicatet. Ini yang sering ilang di closure note.'],
        ['child_sign_status', 'Kalo kosong, cek nilai yang ada pake `comp count() by action_process_signature_status`.']
      ],
      trap: 'Nganggep signed berarti aman. Sertifikat vendor besar pun pernah dicuri.',
      branches: [
        {
          label: 'Sertifikat revoked',
          note: 'Hampir selalu gara-gara disalahgunain.',
          finding: 'Sertifikat yang menandatangani {{nama_file}} berstatus revoked.',
          end: 'eskalasi'
        },
        {
          label: 'Signature invalid, file diubah abis ditandatanganin',
          finding: 'Signature {{nama_file}} tidak valid, file dimodifikasi setelah ditandatangani.',
          end: 'eskalasi'
        },
        {
          label: 'Signer masuk daftar blok admin',
          finding: 'Signer {{nama_file}} masuk daftar blok yang diatur admin.',
          next: 'wildfire'
        },
        {
          label: 'Sertifikat kedaluwarsa, software lama',
          note: 'Kalo file baru dan cuma di satu host, itu janggal.',
          finding: 'Sertifikat {{nama_file}} kedaluwarsa, konsisten dengan software lama.',
          next: 'wildfire'
        }
      ]
    },

    wildfire: {
      title: 'WildFire bilang apa buat hash yang sama?',
      lead: 'Signer restriction nggak nilai isi file. WildFire yang nilai.',
      manual: [
        'Buka hash-nya di Cortex atau cek verdict WildFire di detail alert.',
        'Kalo ada verdict WildFire, verdict itu yang dipake.'
      ],
      branches: [
        {
          label: 'Malware',
          finding: 'WildFire memberikan verdict Malware untuk hash yang sama.',
          end: 'pindah-wildfire'
        },
        {
          label: 'Grayware',
          finding: 'WildFire memberikan verdict Grayware untuk hash yang sama.',
          end: 'grayware'
        },
        {
          label: 'Benign atau nggak ada verdict',
          finding: 'WildFire memberikan verdict Benign atau tidak ada verdict untuk hash tersebut.',
          next: 'asal'
        }
      ]
    },

    asal: {
      title: 'Filenya datang dari mana?',
      lead: 'Liat siapa yang nulis file-nya, terus siapa yang nyoba jalanin.',
      queries: [
        {
          label: 'Yang nulis file',
          text: `
config case_sensitive = false timeframe = 30d
| dataset = xdr_data
| filter agent_hostname contains "{{hostname}}"
| filter event_type = ENUM.FILE
| filter action_file_path contains "{{nama_file}}"
| alter file_event = if(event_sub_type = ENUM.FILE_WRITE, "write",
                     if(event_sub_type = ENUM.FILE_CREATE_NEW, "create",
                     if(event_sub_type = ENUM.FILE_REMOVE, "delete",
                     if(event_sub_type = ENUM.FILE_RENAME, "rename",
                     if(event_sub_type = ENUM.FILE_OPEN, "open", "other")))))
| fields _time, file_event, actor_process_image_name as process, actor_process_image_path as process_path,
         action_file_path as file_path, actor_effective_username as user
| sort asc _time`
        },
        {
          label: 'Yang jalanin',
          text: `
config case_sensitive = false timeframe = 30d
| dataset = xdr_data
| filter agent_hostname contains "{{hostname}}"
| filter event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START
| filter action_process_image_name = "{{nama_file}}"
| fields _time, actor_process_image_name as process, actor_process_command_line as process_cmdline,
         causality_actor_process_image_name as root_process, actor_effective_username as user
| sort asc _time`
        }
      ],
      look: [
        ['installer atau agent deployment', 'Punya penjelasan.'],
        ['browser, email, 7z.exe', 'Download-an. Tanya user.']
      ],
      branches: [
        {
          label: 'Email, browser, arsip, Temp, atau Downloads',
          finding: 'File {{nama_file}} berasal dari email, browser, arsip, atau folder user-writable.',
          next: 'sengaja'
        },
        {
          label: 'Deployment resmi atau folder aplikasi terpasang',
          finding: 'File {{nama_file}} berasal dari deployment resmi atau folder aplikasi terpasang.',
          next: 'butuh'
        }
      ]
    },

    sengaja: {
      title: 'User emang sengaja masang software ini?',
      lead: 'Langkah ini nggak pake query. Tanya user-nya.',
      manual: ['Tanya: software apa ini, dapet dari mana, dan buat apa.'],
      branches: [
        {
          label: 'Ya, sengaja',
          finding: 'User mengonfirmasi sengaja memasang software tersebut.',
          next: 'butuh'
        },
        {
          label: 'Nggak tau atau nggak ngaku',
          finding: 'User tidak mengenali atau tidak mengakui software tersebut.',
          end: 'eskalasi'
        }
      ]
    },

    butuh: {
      title: 'Software ini dibutuhin buat kerja?',
      lead: 'Prevented berarti aplikasinya nggak jalan. User-nya lagi kena dampak.',
      manual: [
        'Konfirmasi ke user dan atasannya.',
        'Analyst nggak buka blokir atau bikin exception sendiri, walaupun user ngedesak.'
      ],
      trap: 'Buka blokir gara-gara user komplain. Restriction tuh kebijakan. Analyst nyiapin bahan, admin yang mutusin.',
      branches: [
        {
          label: 'Nggak dibutuhin',
          finding: 'Software tidak dibutuhkan untuk pekerjaan, blokir sesuai kebijakan.',
          end: 'blok-benar'
        },
        {
          label: 'Dibutuhin, udah ada di register',
          finding: 'Software dibutuhkan untuk pekerjaan dan sudah tercatat di register.',
          end: 'known'
        },
        {
          label: 'Dibutuhin, belom ada di register',
          finding: 'Software dibutuhkan untuk pekerjaan dan belum tercatat di register.',
          end: 'fp-butuh'
        }
      ]
    }
  },

  ends: {
    eskalasi: {
      title: 'Ini perlu dieskalasi.',
      lead: 'Sertifikat bermasalah, atau user nggak kenal file-nya.',
      verdict: 'Belum ditutup, kandidat True Positive',
      next: [
        'Eskalasi ke L2 bawa signer, status sertifikat, hash, path, dan asal file.',
        'Cek sebaran hash dan signer yang sama di fleet. Sertifikat curian biasanya dipake buat lebih dari satu file.',
        'Cek file lain dengan signer yang sama yang berhasil jalan sebelum restriction-nya ada.'
      ]
    },
    'pindah-wildfire': {
      title: 'True Positive. Respons ikutin flow WildFire Malware.',
      lead: 'Verdict WildFire yang dipake, bukan signer-nya.',
      verdict: 'True Positive',
      next: ['Buka flow WildFire Malware dari beranda buat langkah respons.']
    },
    grayware: {
      title: 'Bukan malware, tapi tetep temuan kebijakan.',
      lead: 'Laporin, jangan diem-diem ditutup.',
      verdict: 'True Positive, policy violation',
      next: ['Laporin ke atasan user dan tim IT.', 'Tiket helpdesk buat remove kalo nggak dibutuhin.']
    },
    'blok-benar': {
      title: 'Blokirnya udah bener.',
      lead: 'Aman dari sisi malware, tapi software-nya nggak dibutuhin dan nggak diizinin.',
      verdict: 'True Positive, policy violation',
      next: [
        'Kasih tau user alternatif yang diizinin.',
        'Masih ke-install? Tiket helpdesk buat remove.',
        'Kalo asalnya deployment resmi, kabarin tim yang nge-deploy, bukan user-nya.',
        'Tulis closure note yang nyebut signer, status sertifikat, dan alasan blokirnya.'
      ]
    },
    known: {
      title: 'Udah dikenal. Sebut baris register-nya.',
      verdict: 'Known Issue',
      next: ['Tulis closure note yang nyebut baris register-nya.']
    },
    'fp-butuh': {
      title: 'Software sah yang dibutuhin buat kerja.',
      lead: 'Filenya aman. Keputusan buka blokir ada di admin tenant.',
      verdict: 'False Positive',
      next: [
        'Konfirmasi ke user dan atasannya, terus daftarin ke register.',
        'Terusin ke admin tenant. Usulan exception: hash + path + host, bukan signer-nya.',
        'Jangan pernah usulin exception buat sertifikat revoked.'
      ]
    }
  }
});
