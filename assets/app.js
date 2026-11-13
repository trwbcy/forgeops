/* ForgeOps: mesin wizard.
   Buat nambah atau ngubah flow, file ini NGGAK perlu disentuh. Cukup edit folder flows/.
   Semua jalan di browser: nggak ada request keluar, nggak ada data yang dikirim. */
(function () {
  'use strict';

  var FO = window.ForgeOps = window.ForgeOps || {};
  FO.config = FO.config || {};
  FO.flows = {};
  FO.order = [];
  FO.addFlow = function (flow) {
    if (!flow || !flow.id) { console.error('ForgeOps: flow tanpa id', flow); return; }
    if (FO.flows[flow.id]) console.warn('ForgeOps: id flow dobel: ' + flow.id);
    FO.flows[flow.id] = flow;
    FO.order.push(flow.id);
  };

  var STORE = 'forgeops.vals';
  var app = null;
  var ui = {};
  var vals = loadVals();

  var ICON = {
    search: '<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><circle cx="11" cy="11" r="7"></circle><path d="M20 20l-4-4"></path></svg>',
    right: '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M5 12h14M13 6l6 6-6 6"></path></svg>',
    left: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M19 12H5M11 6l-6 6 6 6"></path></svg>',
    copy: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="9" y="9" width="11" height="11" rx="2"></rect><path d="M5 15V6a2 2 0 0 1 2-2h9"></path></svg>'
  };

  var NONE_END = {
    title: 'Hasil lo nggak masuk cabang mana pun.',
    lead: 'Flow ini belom nutup kasus kayak gini. Lanjut manual dulu, terus catet biar cabangnya ditambahin.',
    next: [
      'Simpen hasil query yang bikin lo ragu.',
      'Lanjut pake Triage Umum, atau eskalasi kalo ada tanda bahaya.',
      'Klik "Catet ke backlog" di kanan, terus tempel ke catatan flow lo.'
    ]
  };

  /* ---------- helper ---------- */

  function loadVals() {
    try { return JSON.parse(sessionStorage.getItem(STORE) || '{}') || {}; } catch (e) { return {}; }
  }
  function saveVals() {
    try { sessionStorage.setItem(STORE, JSON.stringify(vals)); } catch (e) { /* nggak apa-apa */ }
  }
  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }
  /* teks biasa, `kode` jadi <code> */
  function fmt(s) {
    return esc(s).replace(/`([^`]+)`/g, '<code>$1</code>');
  }
  function inputOf(flow, id) {
    var list = flow.inputs || [];
    for (var i = 0; i < list.length; i++) if (list[i].id === id) return list[i];
    return null;
  }
  function valOf(flow, id) {
    var mine = vals[flow.id] || {};
    if (mine[id] != null) return mine[id];
    var inp = inputOf(flow, id);
    return inp && inp.value != null ? String(inp.value) : '';
  }
  /* ganti {{id}} pake isi input. Kalo kosong, tampil <Label> biar keliatan mana yang belom diisi. */
  function fill(flow, text, asHtml) {
    return String(text == null ? '' : text).split(/(\{\{\s*[\w-]+\s*\}\})/).map(function (part) {
      var m = part.match(/^\{\{\s*([\w-]+)\s*\}\}$/);
      if (!m) return asHtml ? esc(part) : part;
      var inp = inputOf(flow, m[1]);
      var v = valOf(flow, m[1]).trim();
      var shown = v || '<' + (inp ? inp.label : m[1]) + '>';
      return asHtml ? '<span class="ph">' + esc(shown) + '</span>' : shown;
    }).join('');
  }
  function queriesOf(step) {
    if (step.queries && step.queries.length) return step.queries;
    if (step.query) return [{ label: '', lang: step.lang, text: step.query }];
    return [];
  }
  function usedInputs(flow, step) {
    var text = queriesOf(step).map(function (q) { return q.text; }).join('\n');
    return (flow.inputs || []).filter(function (inp) {
      return new RegExp('\\{\\{\\s*' + inp.id + '\\s*\\}\\}').test(text);
    });
  }
  function longest(flow, id, seen) {
    var step = flow.steps[id];
    if (!step || seen.indexOf(id) !== -1) return 0;
    var best = 0;
    (step.branches || []).forEach(function (b) {
      if (b.next) best = Math.max(best, longest(flow, b.next, seen.concat(id)));
    });
    return 1 + best;
  }
  function pad(n) { return n < 10 ? '0' + n : String(n); }
  function href(flow, picks) {
    return '#/f/' + flow.id + (picks.length ? '/' + picks.join('.') : '');
  }
  function visibleFlows() {
    return FO.order.map(function (id) { return FO.flows[id]; })
      .filter(function (f) { return !f.hidden; })
      .sort(function (a, b) { return a.title.localeCompare(b.title); });
  }
  function copyText(text) {
    function legacy() {
      var ta = document.createElement('textarea');
      ta.value = text;
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      try { document.execCommand('copy'); } catch (e) { /* biarin */ }
      ta.remove();
    }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).catch(legacy);
    } else {
      legacy();
    }
  }

  /* ---------- baca alamat (#/f/<flow>/<cabang.cabang...>) ---------- */

  function parse() {
    var p = location.hash.replace(/^#\/?/, '').split('/');
    var flow = p[0] === 'f' ? FO.flows[p[1]] : null;
    if (!flow) return { view: 'home' };
    var picks = p[2] ? p[2].split('.') : [];
    var cur = flow.start;
    var trail = [];
    var end = null;
    for (var i = 0; i < picks.length; i++) {
      var step = flow.steps[cur];
      if (!step) break;
      if (picks[i] === 'x') { trail.push({ stepId: cur, step: step, none: true }); end = '__none'; break; }
      var b = (step.branches || [])[+picks[i]];
      if (!b) break;
      trail.push({ stepId: cur, step: step, branch: b, idx: +picks[i] });
      if (b.end) { end = b.end; break; }
      cur = b.next;
    }
    return {
      view: end ? 'end' : 'step',
      flow: flow,
      trail: trail,
      stepId: cur,
      end: end,
      picks: trail.map(function (t) { return t.none ? 'x' : t.idx; })
    };
  }

  /* ---------- beranda ---------- */

  function matchFlows() {
    var q = (ui.q || '').trim().toLowerCase();
    var all = visibleFlows();
    if (!q) return all;
    return all.filter(function (f) {
      return (f.title + ' ' + (f.sub || '') + ' ' + (f.keys || '')).toLowerCase().indexOf(q) !== -1;
    });
  }

  function renderList() {
    var box = document.getElementById('list');
    var btn = document.getElementById('allbtn');
    if (!box) return;
    var q = (ui.q || '').trim();
    var list = matchFlows();
    if (btn) {
      btn.textContent = ui.all ? 'Sembunyiin daftar' : 'Lihat semua flow (' + visibleFlows().length + ')';
      btn.setAttribute('aria-expanded', ui.all ? 'true' : 'false');
    }
    if (q && !list.length) {
      box.innerHTML = '<p class="nomatch">Belom ada flow buat itu. Coba kata lain, atau mulai dari Triage Umum.</p>';
      return;
    }
    if (!q && !ui.all) { box.innerHTML = ''; return; }
    var arrows = list.length > 9;
    box.innerHTML =
      '<div class="rowwrap">' +
      (arrows ? '<button type="button" class="arrow" data-act="prev" aria-label="Geser daftar ke kiri">' + ICON.left + '</button>' : '') +
      '<div class="row" id="row">' +
      list.map(function (f) {
        var full = f.title + (f.sub ? ' ' + f.sub : '');
        return '<a class="chip" href="' + href(f, []) + '" title="' + esc(full) + '"><span>' + esc(f.title) + '</span></a>';
      }).join('') +
      '</div>' +
      (arrows ? '<button type="button" class="arrow" data-act="next" aria-label="Geser daftar ke kanan">' + ICON.right + '</button>' : '') +
      '</div>';
  }

  function viewHome() {
    document.title = 'ForgeOps';
    var triage = FO.flows['triage-umum'];
    app.innerHTML =
      '<div class="bar bar--home">' +
        '<span class="eyebrow eyebrow--muted">Playbook as code</span>' +
        '<button type="button" class="pill" data-act="help" aria-expanded="false">Cara pake</button>' +
        '<div class="help" id="help" hidden>' +
          '<ol>' +
            '<li><b>1</b><span>Cari alert lo, isi hostname sama timeframe.</span></li>' +
            '<li><b>2</b><span>Copy query, jalanin di XDR atau QRadar.</span></li>' +
            '<li><b>3</b><span>Klik cabang yang paling mirip sama hasil lo.</span></li>' +
          '</ol>' +
          '<p>Tool ini nggak baca hasil query lo dan nggak pake AI. Keputusan tetep di lo.</p>' +
        '</div>' +
      '</div>' +
      '<main class="home">' +
        '<h1 class="logo">ForgeOps</h1>' +
        '<p class="tag">Forging operational excellence.</p>' +
        '<div class="searchwrap">' +
          '<form class="search" id="searchform" autocomplete="off">' +
            '<label class="sr" for="q">Alert apa yang lagi lo pegang?</label>' +
            ICON.search +
            '<input id="q" type="text" placeholder="Alert apa yang lagi lo pegang?" value="' + esc(ui.q || '') + '">' +
            '<button type="submit" class="search__go" aria-label="Mulai investigasi" style="color:#fff">' + ICON.right + '</button>' +
          '</form>' +
          '<div class="under">' +
            '<button type="button" class="link" id="allbtn" data-act="all"></button>' +
            (triage ? '<a class="link link--pink" href="' + href(triage, []) + '">Nggak nemu? Mulai dari Triage Umum</a>' : '') +
          '</div>' +
        '</div>' +
        '<div id="list" style="width:100%;display:flex;flex-direction:column;align-items:center"></div>' +
      '</main>' +
      '<footer class="foot">Jalan di browser lo. Nggak ada data yang dikirim keluar.</footer>';
    renderList();
  }

  /* ---------- layar langkah ---------- */

  function bar(flow, rightLabel) {
    return '<div class="bar">' +
      '<a class="bar__logo" href="#/">ForgeOps</a>' +
      '<span class="bar__title">' + esc(flow.title) + '</span>' +
      '<a class="bar__link" href="#/">' + rightLabel + '</a>' +
      '</div>';
  }

  function dots(done, total, finished) {
    var out = '';
    for (var i = 0; i < total; i++) {
      out += '<span class="' + (i < done ? 'done' : (i === done && !finished ? 'now' : '')) + '"></span>';
    }
    return '<span class="dots" aria-hidden="true">' + out + '</span>';
  }

  function hintHtml(r, step, id) {
    if (id === 'why') {
      if (typeof step.why === 'string') return '<div class="hint"><p>' + fmt(step.why) + '</p></div>';
      return '<div class="hint">' +
        (step.why.easy ? '<p><b>Gampangnya.</b> ' + fmt(step.why.easy) + '</p>' : '') +
        (step.why.tech ? '<p><b>Teknisnya.</b> ' + fmt(step.why.tech) + '</p>' : '') +
        '</div>';
    }
    if (id === 'look') {
      return '<div class="hint"><dl>' + step.look.map(function (row) {
        return '<dt>' + esc(row[0]) + '</dt><dd>' + fmt(row[1]) + '</dd>';
      }).join('') + '</dl></div>';
    }
    if (id === 'trap') return '<div class="hint"><p>' + fmt(step.trap) + '</p></div>';
    if (id === 'trail') {
      return '<div class="hint"><ol>' + r.trail.map(function (t, i) {
        return '<li><span class="no">' + pad(i + 1) + '</span>' + esc(t.branch.said || t.branch.label) + '</li>';
      }).join('') + '</ol>' +
        '<a class="link link--pink" href="' + href(r.flow, r.picks.slice(0, -1)) + '">Balik ke langkah sebelumnya</a></div>';
    }
    return '';
  }

  function renderQuery(r) {
    var pre = document.getElementById('qpre');
    if (!pre) return;
    var step = r.flow.steps[r.stepId];
    var qs = queriesOf(step);
    var q = qs[Math.min(ui.qtab || 0, qs.length - 1)];
    /* tiap baris dibungkus biar kalo kepanjangan, sambungannya menjorok (hasil copy tetep asli) */
    pre.innerHTML = fill(r.flow, q.text.replace(/^\n+|\s+$/g, ''), true).split('\n').map(function (line) {
      return '<span class="ln">' + (line || ' ') + '</span>';
    }).join('');
  }

  function viewStep(r) {
    var flow = r.flow;
    var step = flow.steps[r.stepId];
    if (!step) { viewBroken(flow, 'Langkah "' + r.stepId + '" nggak ada di flow ini.'); return; }
    document.title = flow.title + ' · ForgeOps';

    var done = r.trail.length;
    var total = done + longest(flow, r.stepId, []);
    var qs = queriesOf(step);
    var qi = Math.min(ui.qtab || 0, Math.max(qs.length - 1, 0));
    var used = usedInputs(flow, step);

    var hints = [];
    if (step.why) hints.push(['why', 'Kenapa sih?']);
    if (step.look && step.look.length) hints.push(['look', 'Yang dilihat']);
    if (step.trap) hints.push(['trap', 'Jebakan']);
    if (r.trail.length) hints.push(['trail', 'Jejak lo']);

    var cardHead;
    if (qs.length > 1) {
      cardHead = '<div class="qtabs">' + qs.map(function (q, i) {
        return '<button type="button" class="qtab" data-act="qtab" data-i="' + i + '" aria-pressed="' + (i === qi) + '">' + esc(q.label || ('Query ' + (i + 1))) + '</button>';
      }).join('') + '</div>';
    } else if (qs.length) {
      cardHead = '<span class="card__lang">' + esc(qs[0].lang || 'XQL · Cortex XDR') + '</span>';
    } else {
      cardHead = '<span class="card__lang">Tanpa query</span><span style="height:44px"></span>';
    }
    var manual = [].concat(step.manual || []);

    app.innerHTML =
      bar(flow, 'Ganti alert') +
      '<div class="body">' +
        '<div class="cols">' +
          '<section class="left">' +
            '<div class="stephead"><span class="eyebrow eyebrow--pink">Langkah ' + (done + 1) + ' dari ' + total + '</span>' + dots(done, total, false) + '</div>' +
            '<h1 class="h1">' + esc(step.title) + '</h1>' +
            (step.lead ? '<p class="lead">' + fmt(step.lead) + '</p>' : '') +
            (hints.length ? '<div class="hints">' + hints.map(function (h) {
              return '<button type="button" class="pill" data-act="hint" data-id="' + h[0] + '" aria-pressed="' + (ui.hint === h[0]) + '">' + h[1] + '</button>';
            }).join('') + '</div>' : '') +
            (ui.hint ? hintHtml(r, step, ui.hint) : '') +
          '</section>' +
          '<section class="card">' +
            '<div class="card__head">' + cardHead +
              (qs.length ? '<button type="button" class="btn btn--white" data-act="copy">' + ICON.copy + '<span id="copylabel">Copy query</span></button>' : '') +
            '</div>' +
            (used.length ? '<div class="inputs">' + used.map(function (inp) {
              return '<div class="field"><label for="in-' + inp.id + '">' + esc(inp.label) + '</label>' +
                '<input id="in-' + inp.id + '" type="text" data-input="' + inp.id + '" value="' + esc(valOf(flow, inp.id)) + '" placeholder="' + esc(inp.placeholder || '') + '" autocomplete="off" spellcheck="false"></div>';
            }).join('') + '</div>' : '') +
            (qs.length ? '<pre id="qpre"></pre>' :
              '<div class="manual">' + manual.map(function (p) { return '<p>' + fmt(p) + '</p>'; }).join('') + '</div>') +
          '</section>' +
        '</div>' +
        '<section class="ask">' +
          '<div class="ask__head">' +
            '<h2>' + esc(step.ask || 'Hasil lo nunjukin yang mana?') + '</h2>' +
            '<div class="ask__side">' +
              '<a class="link" href="' + href(flow, r.picks.concat('x')) + '">Nggak ada yang cocok</a>' +
              '<a class="btn btn--pink" id="go" href="#" hidden>Lanjut ' + ICON.right + '</a>' +
            '</div>' +
          '</div>' +
          '<div class="branches">' + (step.branches || []).map(function (b, i) {
            return '<button type="button" class="branch" data-act="pick" data-i="' + i + '" aria-pressed="false">' +
              '<span class="branch__letter">' + String.fromCharCode(65 + i) + '</span>' +
              '<span class="branch__text"><span class="branch__label">' + fmt(b.label) + '</span>' +
              (b.note ? '<span class="branch__note">' + fmt(b.note) + '</span>' : '') + '</span></button>';
          }).join('') + '</div>' +
        '</section>' +
      '</div>';
    renderQuery(r);
    if (ui.pick != null) markPick(r);
    var open = app.querySelector('.hint');
    if (open && open.scrollIntoView) open.scrollIntoView({ block: 'nearest' });
  }

  function markPick(r) {
    var list = app.querySelectorAll('.branch');
    for (var i = 0; i < list.length; i++) list[i].setAttribute('aria-pressed', String(i === ui.pick));
    var go = document.getElementById('go');
    if (go) { go.hidden = false; go.setAttribute('href', href(r.flow, r.picks.concat(ui.pick))); }
  }

  /* ---------- layar ringkasan ---------- */

  function noteText(r) {
    var flow = r.flow;
    var host = inputOf(flow, 'hostname') ? valOf(flow, 'hostname').trim() : '';
    var parts = ['Alert ' + flow.title + (host ? ' pada host ' + host : '') + '.'];
    r.trail.forEach(function (t) {
      if (t.branch && t.branch.finding) parts.push(fill(flow, t.branch.finding, false));
    });
    return parts.join(' ') + '\n\nKesimpulan: [VERDICT LO]\nTindak lanjut: [TINDAK LANJUT LO]';
  }

  function backlogText(r, end) {
    return 'ForgeOps backlog\n' +
      'Flow: ' + r.flow.title + '\n' +
      'Jejak:\n' + r.trail.map(function (t, i) {
        return '  ' + (i + 1) + '. ' + t.step.title + ' -> ' + (t.none ? 'nggak ada cabang yang cocok' : (t.branch.said || t.branch.label));
      }).join('\n') + '\n' +
      'Berakhir di: ' + end.title + '\n' +
      'Yang kurang: [ISI SENDIRI]';
  }

  function viewEnd(r) {
    var flow = r.flow;
    var end = r.end === '__none' ? NONE_END : (flow.ends || {})[r.end];
    if (!end) { viewBroken(flow, 'Akhir "' + r.end + '" nggak ada di flow ini.'); return; }
    document.title = flow.title + ' · ForgeOps';
    var n = r.trail.length;
    var tab = ui.endtab === 'next' && end.next && end.next.length ? 'next' : 'trail';
    var note = esc(noteText(r)).replace(/\[[A-Z ]+\]/g, function (m) { return '<span class="ph">' + m + '</span>'; });

    var pane = tab === 'trail'
      ? r.trail.map(function (t, i) {
        return '<a class="trail" href="' + href(flow, r.picks.slice(0, i)) + '"><span class="trail__no">' + pad(i + 1) + '</span>' +
          '<span class="trail__a">' + esc(t.none ? 'Nggak ada cabang yang cocok.' : (t.branch.said || t.branch.label)) + '</span></a>';
      }).join('')
      : '<ol class="todo">' + end.next.map(function (s, i) { return '<li><b>' + (i + 1) + '</b><span>' + fmt(s) + '</span></li>'; }).join('') + '</ol>';

    app.innerHTML =
      bar(flow, 'Alert baru') +
      '<div class="endcols">' +
        '<section class="endleft">' +
          '<div class="stephead"><span class="eyebrow eyebrow--pink">Selesai · ' + n + ' langkah</span>' + dots(n, n, true) + '</div>' +
          '<h1 class="h1">' + esc(end.title) + '</h1>' +
          (end.lead ? '<p class="lead" style="margin-top:10px">' + fmt(end.lead) + '</p>' : '') +
          (end.verdict ? '<p class="lead" style="margin-top:6px">Biasanya jatuhnya: <b style="color:var(--navy)">' + esc(end.verdict) + '</b></p>' : '') +
          '<div class="endtabs">' +
            '<button type="button" class="pill" data-act="endtab" data-id="trail" aria-pressed="' + (tab === 'trail') + '">Jejak lo</button>' +
            (end.next && end.next.length ? '<button type="button" class="pill" data-act="endtab" data-id="next" aria-pressed="' + (tab === 'next') + '">Abis ini ngapain?</button>' : '') +
          '</div>' +
          '<div class="endpane">' + pane + '</div>' +
        '</section>' +
        '<section class="endright">' +
          '<div class="note">' +
            '<div class="note__head"><b>Draft closure note</b><span>Bahasa formal</span></div>' +
            '<div class="note__body">' + note + '</div>' +
            '<div class="note__foot"><button type="button" class="btn btn--white" data-act="copynote">' + ICON.copy + '<span id="copylabel">Copy closure note</span></button></div>' +
          '</div>' +
          '<div class="endmeta"><span>Yang pink tuh lo isi sendiri.</span>' +
            '<button type="button" class="link link--pink" data-act="backlog" style="color:var(--pink)"><span id="backloglabel">Flow-nya kurang? Catet ke backlog</span></button></div>' +
        '</section>' +
      '</div>';
  }

  function viewBroken(flow, msg) {
    app.innerHTML = bar(flow, 'Ganti alert') +
      '<div class="body"><h1 class="h1">Flow-nya ada yang putus.</h1><p class="lead">' + esc(msg) + ' Cek file flow-nya, atau jalanin <code>node tools/check.mjs</code>.</p></div>';
  }

  /* ---------- render + event ---------- */

  function render() {
    var r = parse();
    if (r.view === 'home') viewHome();
    else if (r.view === 'step') viewStep(r);
    else viewEnd(r);
  }

  function flash(id, text, back) {
    var el = document.getElementById(id);
    if (!el) return;
    el.textContent = text;
    clearTimeout(flash['t' + id]);
    flash['t' + id] = setTimeout(function () {
      var again = document.getElementById(id);
      if (again) again.textContent = back;
    }, 1800);
  }

  function onClick(e) {
    var t = e.target.closest('[data-act]');
    if (!t) return;
    var act = t.getAttribute('data-act');
    var r = parse();
    if (act === 'help') {
      var help = document.getElementById('help');
      help.hidden = !help.hidden;
      t.setAttribute('aria-expanded', String(!help.hidden));
    } else if (act === 'all') {
      ui.all = !ui.all;
      renderList();
    } else if (act === 'prev' || act === 'next') {
      var row = document.getElementById('row');
      if (row) row.scrollBy({ left: (act === 'next' ? 1 : -1) * 520, behavior: 'smooth' });
    } else if (act === 'hint') {
      var id = t.getAttribute('data-id');
      ui.hint = ui.hint === id ? null : id;
      render();
    } else if (act === 'qtab') {
      ui.qtab = +t.getAttribute('data-i');
      render();
    } else if (act === 'pick') {
      ui.pick = +t.getAttribute('data-i');
      markPick(r);
    } else if (act === 'copy') {
      var step = r.flow.steps[r.stepId];
      var qs = queriesOf(step);
      var q = qs[Math.min(ui.qtab || 0, qs.length - 1)];
      copyText(fill(r.flow, q.text.replace(/^\n+|\s+$/g, ''), false));
      flash('copylabel', 'Udah ke-copy', 'Copy query');
    } else if (act === 'endtab') {
      ui.endtab = t.getAttribute('data-id');
      render();
    } else if (act === 'copynote') {
      copyText(noteText(r));
      flash('copylabel', 'Udah ke-copy', 'Copy closure note');
    } else if (act === 'backlog') {
      var end = r.end === '__none' ? NONE_END : r.flow.ends[r.end];
      copyText(backlogText(r, end));
      flash('backloglabel', 'Catetan backlog udah ke-copy', 'Flow-nya kurang? Catet ke backlog');
      if (FO.config.backlogUrl) window.open(FO.config.backlogUrl, '_blank', 'noopener');
    }
  }

  function onInput(e) {
    var t = e.target;
    if (t.id === 'q') {
      ui.q = t.value;
      renderList();
      return;
    }
    var id = t.getAttribute && t.getAttribute('data-input');
    if (!id) return;
    var r = parse();
    if (!r.flow) return;
    vals[r.flow.id] = vals[r.flow.id] || {};
    vals[r.flow.id][id] = t.value;
    saveVals();
    renderQuery(r);
  }

  function onSubmit(e) {
    if (e.target.id !== 'searchform') return;
    e.preventDefault();
    var list = matchFlows();
    if ((ui.q || '').trim() && list.length) location.hash = href(list[0], []);
    else if (!(ui.q || '').trim()) { ui.all = true; renderList(); }
  }

  /* roda mouse di atas daftar flow = geser kanan kiri */
  function onWheel(e) {
    var row = e.target.closest && e.target.closest('.row');
    if (!row || Math.abs(e.deltaY) <= Math.abs(e.deltaX)) return;
    row.scrollLeft += e.deltaY;
    e.preventDefault();
  }

  function start() {
    app = document.getElementById('app');
    app.addEventListener('click', onClick);
    app.addEventListener('input', onInput);
    app.addEventListener('submit', onSubmit);
    app.addEventListener('wheel', onWheel, { passive: false });
    window.addEventListener('hashchange', function () { ui = {}; render(); });
    render();
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start);
  else start();
})();
