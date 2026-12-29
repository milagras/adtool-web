'use strict';
const $ = s => document.querySelector(s);
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
let CSRF = '';
let busyN = 0;

/* ---------- базовое ---------- */
function busy(on) { busyN += on ? 1 : -1; document.body.classList.toggle('busy', busyN > 0); }

function toast(msg, err) {
  const d = document.createElement('div');
  d.textContent = msg; if (err) d.className = 'e';
  $('#toast').appendChild(d);
  setTimeout(() => d.remove(), err ? 8000 : 4000);
}

const run = fn => async (...a) => { try { await fn(...a); } catch (e) { toast(e.message, true); } };

async function api(path, body) {
  const opt = { headers: { 'X-CSRF-Token': CSRF } };
  if (body !== undefined) {
    opt.method = 'POST'; opt.headers['Content-Type'] = 'application/json'; opt.body = JSON.stringify(body);
  }
  busy(true);
  try {
    const r = await fetch(path, opt);
    let j = {}; try { j = await r.json(); } catch (e) { /* not json */ }
    if (r.status === 401) { showLogin(j.error); throw new Error(j.error || 'Требуется вход'); }
    if (r.status === 503 && j.setup) { showSetup('first'); throw new Error(j.error); }
    if (!r.ok) throw new Error(j.error || ('HTTP ' + r.status));
    return j;
  } finally { busy(false); }
}

// копирование: clipboard API, а если сайт не считается защищённым (самоподписанный сертификат) — через textarea
async function copyText(text) {
  try { if (navigator.clipboard && window.isSecureContext) { await navigator.clipboard.writeText(text); return true; } } catch (e) { /* дальше запасной способ */ }
  const t = document.createElement('textarea');
  t.value = text; t.style.position = 'fixed'; t.style.opacity = '0';
  document.body.appendChild(t); t.select();
  let ok = false; try { ok = document.execCommand('copy'); } catch (e) { ok = false; }
  t.remove();
  return ok;
}
function copy(text) { copyText(text); }

function genPwd(n = 14) {
  const sets = ['ABCDEFGHJKLMNPQRSTUVWXYZ', 'abcdefghijkmnopqrstuvwxyz', '23456789', '!@#$%*-_+?'];
  const all = sets.join('');
  const rnd = m => { const a = new Uint32Array(1); crypto.getRandomValues(a); return a[0] % m; };
  const ch = sets.map(s => s[rnd(s.length)]);
  while (ch.length < n) ch.push(all[rnd(all.length)]);
  for (let i = ch.length - 1; i > 0; i--) { const j = rnd(i + 1); [ch[i], ch[j]] = [ch[j], ch[i]]; }
  return ch.join('');
}

function download(name, text, type) {
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([text], { type }));
  a.download = name; document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 2000);
}

/* ---------- иконки ---------- */
const svg = d => '<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' + d + '</svg>';
const ICON = {
  eye: svg('<path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/>'),
  eyeOff: svg('<path d="M17.9 17.9A10.4 10.4 0 0 1 12 19c-6.5 0-10-7-10-7a18.5 18.5 0 0 1 4.1-5.1M9.9 5.2A9.6 9.6 0 0 1 12 5c6.5 0 10 7 10 7a18.6 18.6 0 0 1-2.2 3.2M14.1 14.1a3 3 0 1 1-4.2-4.2"/><path d="M2 2l20 20"/>'),
  gen: svg('<path d="M21 12a9 9 0 1 1-2.6-6.4"/><path d="M21 3v6h-6"/>'),
  copy: svg('<rect x="9" y="9" width="12" height="12" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/>'),
  clear: svg('<path d="M18 6 6 18M6 6l12 12"/>'),
};

/* ---------- таблицы ---------- */
const TABLES = {};
const cols = rows => { const c = []; for (const r of rows) for (const k of Object.keys(r)) if (!k.startsWith('_') && !c.includes(k)) c.push(k); return c; };

// колонки, скрытые по умолчанию (включаются кнопкой «Колонки»)
const DEFAULT_HIDDEN = {
  uTable: ['Телефон', 'Мобильный', 'IP-телефон', 'Описание', 'Компания', 'Офис', 'Табельный №', 'UPN', 'Руководитель', 'Создана', 'Пароль сменён', 'Учётка истекает', 'Путь'],
  cTable: ['Версия', 'DNS', 'Расположение', 'Ответственный', 'Создан', 'Пароль машины сменён'],
  gTable: ['Почта', 'Ответственный', 'Создана'],
  'r:active_users': ['Телефон', 'Мобильный', 'IP-телефон', 'Описание', 'Компания', 'Офис', 'Табельный №', 'UPN', 'Руководитель', 'Создана', 'Пароль сменён', 'Учётка истекает'],
};

const store = {
  get(k, def) { try { const v = localStorage.getItem('adtool:' + k); return v ? JSON.parse(v) : def; } catch (e) { return def; } },
  set(k, v) { try { localStorage.setItem('adtool:' + k, JSON.stringify(v)); } catch (e) { /* нет storage */ } },
  del(k) { try { localStorage.removeItem('adtool:' + k); } catch (e) { /* нет storage */ } },
};
function getCfg(key) {
  const c = store.get('cols:' + key, null) || {};
  return { hidden: c.hidden || (DEFAULT_HIDDEN[key] || []).slice(), widths: c.widths || {} };
}
const saveCfg = (key, c) => store.set('cols:' + key, c);

// opts.bulk = [[текст, async (выбранные строки) => {}, класс], ...] — включает галочки и групповые действия
function table(id, rows, onSelect, selDn, key, opts) {
  const old = TABLES[id];
  const st = TABLES[id] = { rows: rows || [], sortKey: null, dir: 1, onSelect, sel: null, key: key || id,
    bulk: (opts && opts.bulk) || null, checked: new Set(), anchor: null,
    panel: (opts && opts.panel) || null, empty: (opts && opts.empty) || '', none: (opts && opts.none) || null };
  // при перезагрузке той же таблицы сохраняем сортировку
  if (old && old.key === st.key) { st.sortKey = old.sortKey; st.dir = old.dir; }
  if (selDn) st.sel = st.rows.find(r => r._dn === selDn) || null;
  drawTable(id);
  return st;
}

const CB_W = 34;
const checkedRows = st => st.rows.filter(r => st.checked.has(r._dn));

function drawTable(id) {
  const st = TABLES[id], el = document.getElementById(id);
  if (!st.rows.length) { el.innerHTML = '<p class="muted pad">Ничего не найдено</p>'; st.view = []; return; }
  const all = cols(st.rows), cfg = getCfg(st.key);
  let cs = all.filter(c => !cfg.hidden.includes(c));
  if (!cs.length) cs = all;
  st.cols = cs;
  const rows = st.rows.slice();
  if (st.sortKey) rows.sort((a, b) => st.dir * String(a[st.sortKey] ?? '').localeCompare(String(b[st.sortKey] ?? ''), 'ru', { numeric: true }));
  st.view = rows;
  const multi = !!st.bulk;
  const nChk = st.checked.size;
  const allChk = multi && rows.length && rows.every(r => st.checked.has(r._dn));
  el.innerHTML =
    '<div class="count"><span>Записей: ' + rows.length + '</span>' +
    (multi && nChk ? '<span class="bulk"><b>Выбрано: ' + nChk + '</b>' +
      (st.panel ? '' : st.bulk.map(([t, , cls], i) => '<button type="button" data-bulk="' + i + '"' + (cls ? ' class="' + cls + '"' : '') + '>' + esc(t) + '</button>').join('')) +
      '<button type="button" class="link" data-uncheck>снять выделение</button></span>' : '') +
    '<button type="button" class="link" data-cols>Колонки ' + (cs.length < all.length ? cs.length + '/' + all.length : '') + '</button></div>' +
    '<div class="tscroll"><table><colgroup>' + (multi ? '<col class="cbcol">' : '') + cs.map(() => '<col>').join('') + '</colgroup><thead><tr>' +
    (multi ? '<th class="cb"><input type="checkbox" data-all' + (allChk ? ' checked' : '') + ' title="Выделить все видимые"></th>' : '') +
    cs.map((c, j) => '<th data-k="' + esc(c) + '"' + (j === 0 ? ' class="fz"' : '') + '>' + esc(c) + (st.sortKey === c ? (st.dir > 0 ? ' ▲' : ' ▼') : '') + '<i class="rz" title="Тянуть — ширина, двойной клик — авто"></i></th>').join('') +
    '</tr></thead><tbody>' +
    rows.map((r, i) => {
      const on = multi && st.checked.has(r._dn);
      return '<tr data-i="' + i + '" class="' + esc(r._cls || '') +  (st.sel === r ? ' sel' : '') + (on ? ' chk' : '') + '">' +
        (multi ? '<td class="cb"><input type="checkbox"' + (on ? ' checked' : '') + '></td>' : '') +
        cs.map((c, j) => '<td' + (j === 0 ? ' class="fz"' : '') + ' title="' + esc(r[c]) + '">' + esc(r[c]) + '</td>').join('') + '</tr>';
    }).join('') +
    '</tbody></table></div>';
  el.style.setProperty('--fzl', multi ? CB_W + 'px' : '0px');
  fitColumns(el, cs, cfg, multi);

  el.querySelector('[data-cols]').onclick = run(() => chooseCols(id));
  el.querySelectorAll('thead th[data-k]').forEach(th => th.onclick = e => {
    if (e.target.classList.contains('rz') || st.justResized) return;
    const k = th.dataset.k; st.dir = st.sortKey === k ? -st.dir : 1; st.sortKey = k; drawTable(id);
  });
  el.querySelectorAll('thead .rz').forEach((h, i) => {
    h.onmousedown = e => startColResize(e, el, st, cs, i);
    h.ondblclick = e => { e.stopPropagation(); const c = getCfg(st.key); delete c.widths[cs[i]]; saveCfg(st.key, c); drawTable(id); };
  });
  if (multi) {
    const keepScroll = () => {
      const sc = el.querySelector('.tscroll'), t = sc.scrollTop, l = sc.scrollLeft;
      drawTable(id);
      const sc2 = el.querySelector('.tscroll'); sc2.scrollTop = t; sc2.scrollLeft = l;
    };
    st.redraw = keepScroll;
    st.afterCheck = () => {
      if (!st.panel) return;
      const n = st.checked.size;
      if (n >= 2) bulkPanel(st);
      else if (n === 1 || st.sel) run(st.onSelect)(st.sel);
      else if (st.none) st.none();
      else $('#' + st.panel).innerHTML = '<p class="muted">' + esc(st.empty) + '</p>';
    };
    // после изменения галочек: один отмеченный становится «текущим» (карточка справа)
    st.changed = () => {
      if (st.checked.size === 1) st.sel = checkedRows(st)[0];
      keepScroll(); st.afterCheck();
    };
    el.querySelector('[data-all]').onclick = e => {
      e.stopPropagation();
      if (e.target.checked) rows.forEach(r => st.checked.add(r._dn)); else rows.forEach(r => st.checked.delete(r._dn));
      st.changed();
    };
    const un = el.querySelector('[data-uncheck]');
    if (un) un.onclick = () => { st.checked.clear(); st.changed(); };
    el.querySelectorAll('[data-bulk]').forEach(b => b.onclick = run(async () => {
      const [, fn] = st.bulk[+b.dataset.bulk];
      await fn(checkedRows(st), st);
    }));
    st.toggle = (i, shift) => {
      const r = st.view[i];
      if (shift && st.anchor !== null) {
        const [a, z] = [Math.min(st.anchor, i), Math.max(st.anchor, i)];
        for (let k = a; k <= z; k++) st.checked.add(st.view[k]._dn);
      } else if (st.checked.has(r._dn)) st.checked.delete(r._dn);
      else st.checked.add(r._dn);
      st.anchor = i;
      st.changed();
    };
  }
  el.querySelector('tbody').onclick = e => {
    const tr = e.target.closest('tr'); if (!tr) return;
    const i = +tr.dataset.i;
    if (multi && (e.target.closest('td.cb') || e.ctrlKey || e.metaKey || e.shiftKey)) {
      if (e.shiftKey) window.getSelection().removeAllRanges();
      st.toggle(i, e.shiftKey);
      return;
    }
    st.sel = st.view[i];
    st.anchor = i;
    if (multi && st.checked.size) { st.checked.clear(); st.redraw(); if (st.onSelect) run(st.onSelect)(st.sel); return; }
    el.querySelectorAll('tr.sel').forEach(x => x.classList.remove('sel'));
    tr.classList.add('sel');
    if (st.onSelect) run(st.onSelect)(st.sel);
  };
}

// фиксируем ширины: сохранённые или по содержимому (не шире 420px)
function fitColumns(el, cs, cfg, multi) {
  const tbl = el.querySelector('table');
  const ths = [...tbl.querySelectorAll('thead th[data-k]')];
  if (!tbl.offsetWidth) return; // таблица не на экране — оставляем авто
  const w = ths.map((th, i) => cfg.widths[cs[i]] || Math.min(Math.max(th.offsetWidth + 2, 60), 420));
  const extra = multi ? CB_W : 0;
  // свободное место отдаём последней колонке без сохранённой ширины
  const free = el.clientWidth - w.reduce((x, y) => x + y, 0) - extra - 2;
  if (free > 0) { for (let i = cs.length - 1; i >= 0; i--) if (!cfg.widths[cs[i]]) { w[i] += free; break; } }
  tbl.querySelectorAll('col:not(.cbcol)').forEach((c, i) => { c.style.width = w[i] + 'px'; });
  const cb = tbl.querySelector('col.cbcol'); if (cb) cb.style.width = CB_W + 'px';
  tbl.style.width = (w.reduce((a, b) => a + b, 0) + extra) + 'px';
  tbl.classList.add('fixed');
}

function startColResize(e, el, st, cs, i) {
  e.preventDefault(); e.stopPropagation();
  const tbl = el.querySelector('table'), col = tbl.querySelectorAll('col:not(.cbcol)')[i];
  const x0 = e.clientX, w0 = parseInt(col.style.width) || el.querySelectorAll('thead th[data-k]')[i].offsetWidth, t0 = parseInt(tbl.style.width) || tbl.offsetWidth;
  document.body.classList.add('resizing');
  const move = ev => { const w = Math.max(40, w0 + ev.clientX - x0); col.style.width = w + 'px'; tbl.style.width = (t0 + w - w0) + 'px'; };
  const up = () => {
    document.removeEventListener('mousemove', move); document.removeEventListener('mouseup', up);
    document.body.classList.remove('resizing');
    const c = getCfg(st.key); c.widths[cs[i]] = parseInt(col.style.width); saveCfg(st.key, c);
    st.justResized = true; setTimeout(() => { st.justResized = false; }, 0);
  };
  document.addEventListener('mousemove', move); document.addEventListener('mouseup', up);
}

async function chooseCols(id) {
  const st = TABLES[id], all = cols(st.rows), cfg = getCfg(st.key);
  const html = '<p class="muted">Отметьте колонки для показа. Настройка запоминается в этом браузере.</p><div class="pick">' +
    all.map((c, i) => '<label class="chk"><input type="checkbox" value="' + i + '"' + (cfg.hidden.includes(c) ? '' : ' checked') + '> ' + esc(c) + '</label>').join('') + '</div>';
  const r = await modal('Колонки', html, [
    { text: 'По умолчанию', value: 'reset' },
    { text: 'Отмена', value: null },
    { text: 'Применить', primary: true, value: () => [...$('#mBody').querySelectorAll('.pick input')].filter(x => !x.checked).map(x => all[+x.value]) },
  ]);
  if (r === null) return;
  if (r === 'reset') store.del('cols:' + st.key);
  else {
    if (r.length === all.length) return toast('Оставьте хотя бы одну колонку', true);
    cfg.hidden = r; saveCfg(st.key, cfg);
  }
  drawTable(id);
}

// перетаскиваемые разделители между панелями
function initSplits() {
  document.querySelectorAll('.split').forEach(sp => {
    const [a, b] = sp.children;
    const g = document.createElement('div');
    g.className = 'gutter'; g.title = 'Тянуть — ширина панелей, двойной клик — по умолчанию';
    sp.insertBefore(g, b);
    const key = 'split:' + sp.closest('.tab').id;
    const leftSide = sp.classList.contains('left'); // у отчётов фиксирована левая панель
    const apply = px => { sp.style.gridTemplateColumns = leftSide ? px + 'px 10px minmax(0,1fr)' : 'minmax(0,1fr) 10px ' + px + 'px'; };
    const saved = store.get(key, 0); if (saved) apply(saved);
    g.onmousedown = e => {
      e.preventDefault();
      const x0 = e.clientX, p0 = (leftSide ? a : b).offsetWidth;
      document.body.classList.add('resizing-x');
      const clamp = v => Math.max(160, Math.min(v, sp.clientWidth - 220));
      let px = p0;
      const move = ev => { px = clamp(leftSide ? p0 + ev.clientX - x0 : p0 - (ev.clientX - x0)); apply(px); };
      const up = () => {
        document.removeEventListener('mousemove', move); document.removeEventListener('mouseup', up);
        document.body.classList.remove('resizing-x'); store.set(key, px);
      };
      document.addEventListener('mousemove', move); document.addEventListener('mouseup', up);
    };
    g.ondblclick = () => { store.del(key); sp.style.gridTemplateColumns = ''; };
  });
}
initSplits();

// горизонтальный разделитель: верхняя панель (top) над списком в контейнере box
function initHSplit(boxSel, topSel, key) {
  const box = $(boxSel), top = $(topSel);
  const g = document.createElement('div');
  g.className = 'hgutter'; g.title = 'Тянуть — высота панели, двойной клик — авто';
  top.after(g);
  const apply = px => { top.style.height = px + 'px'; top.style.maxHeight = 'none'; };
  const saved = store.get('hsplit:' + key, 0); if (saved) apply(saved);
  g.onmousedown = e => {
    e.preventDefault();
    const y0 = e.clientY, h0 = top.offsetHeight;
    document.body.classList.add('resizing-y');
    let h = h0;
    const move = ev => { h = Math.max(60, Math.min(h0 + ev.clientY - y0, box.clientHeight - 120)); apply(h); };
    const up = () => {
      document.removeEventListener('mousemove', move); document.removeEventListener('mouseup', up);
      document.body.classList.remove('resizing-y'); store.set('hsplit:' + key, h);
    };
    document.addEventListener('mousemove', move); document.addEventListener('mouseup', up);
  };
  g.ondblclick = () => { store.del('hsplit:' + key); top.style.height = ''; top.style.maxHeight = ''; };
}
initHSplit('#gDetail', '#gAct', 'gact');

function exportCsv(id, name) {
  const st = TABLES[id];
  if (!st || !st.rows.length) return toast('Нечего выгружать', true);
  const cs = st.cols || cols(st.rows);
  const q = v => '"' + String(v ?? '').replace(/"/g, '""') + '"';
  const csv = '﻿' + [cs.map(q).join(';'), ...(st.view || st.rows).map(r => cs.map(c => q(r[c])).join(';'))].join('\r\n');
  download((name || id) + '-' + new Date().toISOString().slice(0, 10) + '.csv', csv, 'text/csv;charset=utf-8');
}
document.addEventListener('click', e => { const b = e.target.closest('[data-export]'); if (b) exportCsv(b.dataset.export, b.dataset.name); });

/* ---------- модальные окна ---------- */
function modal(title, html, buttons) {
  return new Promise(res => {
    $('#mTitle').textContent = title;
    $('#mBody').innerHTML = html;
    const act = $('#mActions'); act.innerHTML = '';
    const key = e => {
      if (e.key === 'Escape') close(null);
      if (e.key === 'Enter' && e.target.tagName === 'INPUT' && e.target.type !== 'checkbox') {
        e.preventDefault(); const p = act.querySelector('.primary'); if (p) p.click();
      }
    };
    const close = v => { $('#modal').classList.add('hidden'); document.removeEventListener('keydown', key); res(v); };
    (buttons || [{ text: 'Закрыть', value: null, primary: true }]).forEach(b => {
      const el = document.createElement('button');
      el.textContent = b.text; if (b.primary) el.className = 'primary';
      el.onclick = () => {
        let v = typeof b.value === 'function' ? b.value() : (b.value === undefined ? true : b.value);
        if (v === undefined) return; // валидация не прошла
        close(v);
      };
      act.appendChild(el);
    });
    document.addEventListener('keydown', key);
    $('#modal').classList.remove('hidden');
    const f = $('#mBody').querySelector('input:not([type=checkbox])'); if (f) { f.focus(); f.select && f.select(); }
  });
}
const confirmBox = (title, text) => modal(title, '<p>' + esc(text) + '</p>', [{ text: 'Отмена', value: false }, { text: 'Да', value: true, primary: true }]);
const ask = (title, label, def = '') => modal(title, '<label>' + esc(label) + '<input id="mIn" value="' + esc(def) + '"></label>',
  [{ text: 'Отмена', value: null }, { text: 'OK', primary: true, value: () => $('#mIn').value.trim() }]);

async function tableModal(title, rows, note) {
  const p = modal(title, (note ? '<p class="muted">' + esc(note) + '</p>' : '') + '<div class="tablewrap" id="mTable"></div>');
  table('mTable', rows);
  return p;
}

function pickList(title, items) {
  const html = '<input id="plF" placeholder="фильтр"><div class="pick">' +
    items.map((it, i) => '<label class="chk"><input type="checkbox" value="' + i + '"> ' + esc(it.label) + '</label>').join('') + '</div>';
  const p = modal(title, html, [{ text: 'Отмена', value: null },
    { text: 'Выбрать', primary: true, value: () => [...$('#mBody').querySelectorAll('.pick input:checked')].map(x => items[+x.value].value) }]);
  $('#plF').oninput = e => {
    const q = e.target.value.toLowerCase();
    $('#mBody').querySelectorAll('.pick label').forEach(l => l.style.display = l.textContent.toLowerCase().includes(q) ? '' : 'none');
  };
  return p;
}

function resultBox(title, j) {
  const html = '<p>Добавлено: ' + j.added.length + '</p>' +
    (j.added.length ? '<pre>' + esc(j.added.join('\n')) + '</pre>' : '') +
    (j.errors.length ? '<p class="err">Ошибки:</p><pre>' + esc(j.errors.join('\n')) + '</pre>' : '');
  if (j.errors.length) return modal(title, html);
  toast(title + ': добавлено ' + j.added.length);
}

/* ---------- вход ---------- */
function showLogin(msg) {
  $('#app').classList.add('hidden'); $('#setup').classList.add('hidden'); $('#login').classList.remove('hidden');
  $('#lErr').textContent = msg && msg !== 'Требуется вход' ? msg : '';
  $('#lLogin').focus();
}

// лампочка связи с доменом в шапке: проверка сразу и раз в минуту
let pingTimer = null;
async function pingDomain() {
  const l = $('#hLamp');
  try {
    const r = await fetch('/api/ping');
    const j = await r.json().catch(() => ({}));
    if (r.status === 401) { clearInterval(pingTimer); pingTimer = null; return; }
    if (!r.ok) throw new Error(j.error || ('HTTP ' + r.status));
    l.className = 'lamp on'; l.title = 'Связь с доменом есть, отвечает ' + j.dc;
  } catch (e) { l.className = 'lamp off'; l.title = 'Нет связи с доменом: ' + e.message; }
}
function startPing() { pingDomain(); if (!pingTimer) pingTimer = setInterval(pingDomain, 60000); }

async function showApp() {
  const me = await api('/api/me');
  CSRF = me.csrf;
  window.FIRED_OU = me.fired_ou;
  window.DISABLED_OU = me.disabled_ou;
  // свои атрибуты из EXTRA_USER_ATTRS: во вкладке «Пользователи» скрыты по умолчанию, в отчёте «Активные» — видны
  (me.extra_cols || []).forEach(c => { if (!DEFAULT_HIDDEN.uTable.includes(c)) DEFAULT_HIDDEN.uTable.unshift(c); });
  await loadPrefs().catch(() => { PREFS = { users: { fav: [], history: [] }, computers: { fav: [], history: [] }, groups: { fav: [], history: [] } }; });
  initSearchExtras();
  setTitle(me.title);
  $('#me').textContent = me.name + ' (' + me.user + ')';
  $('#dom').textContent = me.domain + (me.ssl ? '' : ' · без LDAPS');
  $('#hLamp').className = 'lamp'; $('#hLamp').title = 'Проверка связи…';
  setTimeout(startPing, 0);
  $('#login').classList.add('hidden'); $('#setup').classList.add('hidden'); $('#app').classList.remove('hidden');
  window.ME = me;
  $('#uQ').focus();
}

$('#loginForm').onsubmit = async e => {
  e.preventDefault();
  $('#lErr').textContent = '';
  busy(true);
  try {
    const r = await fetch('/api/login', { method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ login: $('#lLogin').value, password: $('#lPass').value }) });
    const j = await r.json().catch(() => ({}));
    if (!r.ok) { $('#lErr').textContent = j.error || ('HTTP ' + r.status); return; }
    $('#lPass').value = '';
    await showApp();
  } catch (err) { $('#lErr').textContent = err.message; } finally { busy(false); }
};

$('#logout').onclick = run(async () => { await api('/api/logout', {}); CSRF = ''; showLogin(); });

/* ---------- вкладки ---------- */
function showTab(name) {
  document.querySelectorAll('#tabs button').forEach(x => x.classList.toggle('active', x.dataset.tab === name));
  $('#gear').classList.toggle('on', name === 'settings');
  document.querySelectorAll('.tab').forEach(t => t.classList.toggle('hidden', t.id !== 'tab-' + name));
  if (name === 'log') loadLog();
  if (name === 'settings') loadSettings();
}
$('#tabs').onclick = e => { const b = e.target.closest('button[data-tab]'); if (b) showTab(b.dataset.tab); };

/* ---------- общая карточка объекта ---------- */
// временные вещи — подсвечиваются в карточке, клик открывает окно настройки
const TMP_FIELDS = { 'Пересылка почты': 'forward', 'Доступ к ящикам': 'mbxperm' };
function detailHtml(title, buttons, fields, groups) {
  return '<h2>' + esc(title) + '</h2><div class="btns">' +
    buttons.map(([a, t, cls]) => '<button data-a="' + a + '"' + (cls ? ' class="' + cls + '"' : '') + '>' + esc(t) + '</button>').join('') +
    '</div><table class="kv">' + fields.filter(([k]) => !TMP_FIELDS[k]).map(([k, v]) => '<tr><th>' + esc(k) + '</th><td>' + (esc(v) || '—') + '</td></tr>').join('') +
    '</table>' + (fields.some(([k]) => TMP_FIELDS[k]) ? '<table class="kv tmpbox">' + fields.filter(([k]) => TMP_FIELDS[k]).map(([k, v]) =>
      '<tr class="tmp" data-a="' + TMP_FIELDS[k] + '" title="Изменить"><th>' + esc(k) + '</th><td><span>' + esc(v) + '</span><i class="ed">…</i></td></tr>').join('') + '</table>' : '') + (groups ? '<h3>Группы (' + groups.length + ')</h3><ul class="groups">' +
    groups.map((g, i) => '<li><span>' + esc(g.name) + '</span><button class="x" data-g="' + i + '" title="Удалить из группы">×</button></li>').join('') +
    '</ul>' : '');
}

function bindDetail(el, obj, actions, reload) {
  el.querySelectorAll('[data-a]').forEach(b => b.onclick = run(() => actions[b.dataset.a](obj)));
  el.querySelectorAll('[data-g]').forEach(b => b.onclick = run(async () => {
    const g = obj.groups[+b.dataset.g];
    if (!await confirmBox('Удалить из группы', obj.name + ' → ' + g.name + '?')) return;
    await api('/api/group/remove', { group: g.dn, member: obj.dn });
    toast('Удалён из группы ' + g.name);
    await reload(obj.dn);
  }));
}

// список групп кэшируем на 5 минут, чтобы окно открывалось сразу
let GROUPS_CACHE = null, GROUPS_TS = 0;
async function allGroups(force) {
  if (!force && GROUPS_CACHE && Date.now() - GROUPS_TS < 300000) return GROUPS_CACHE;
  GROUPS_CACHE = (await api('/api/groups?q=')).rows;
  GROUPS_TS = Date.now();
  return GROUPS_CACHE;
}

// окно выбора групп: rows — группы (из /api/groups), opts:
//   title, okText, inSet (dn групп, где «уже состоит» — скрываются/серые), note(r) — подпись справа, hideIn — галочка «скрыть, где уже состоит»
function groupPicker(rows, opts) {
  const inSet = opts.inSet || new Set();
  const html = '<div class="gpbar"><input id="gpF" placeholder="Фильтр: имя или описание группы">' +
    (opts.hideIn !== false ? '<label class="chk"><input type="checkbox" id="gpHide" checked> скрыть, где уже состоит</label>' : '') +
    '</div><div class="muted gpcnt" id="gpCnt"></div><div class="pick gp">' +
    rows.map((r, i) => {
      const inG = inSet.has(r._dn.toLowerCase());
      const tag = opts.note ? opts.note(r) : (r['Тип'] === 'рассылка' ? 'рассылка' : r['Область']);
      return '<label class="chk' + (inG ? ' in' : '') + '" data-t="' + esc((r['Имя'] + ' ' + (r['Описание'] || '')).toLowerCase()) + '">' +
        '<input type="checkbox" value="' + i + '"' + (inG ? ' checked disabled' : '') + '>' +
        '<span class="gpname"><b>' + esc(r['Имя']) + '</b>' + (inG ? ' <span class="muted">· уже состоит</span>' : '') +
        (r['Описание'] ? '<br><span class="muted">' + esc(r['Описание']) + '</span>' : '') + '</span>' +
        (tag ? '<span class="tag">' + esc(tag) + '</span>' : '') + '</label>';
    }).join('') + '</div>';
  const picked = () => [...document.querySelectorAll('#mBody .gp input:checked:not(:disabled)')];
  const p = modal(opts.title, html, [
    { text: 'Отмена', value: null },
    { text: opts.okText || 'Выбрать', primary: true, value: () => {
      const v = picked().map(x => rows[+x.value]._dn);
      if (!v.length) { toast('Отметьте группы', true); return undefined; }
      return v;
    } },
  ]);
  const apply = () => {
    const q = $('#gpF').value.toLowerCase().trim(), hide = $('#gpHide') ? $('#gpHide').checked : false;
    let n = 0;
    document.querySelectorAll('#mBody .gp label').forEach(l => {
      const show = (!q || l.dataset.t.includes(q)) && !(hide && l.classList.contains('in'));
      l.style.display = show ? '' : 'none';
      if (show) n++;
    });
    $('#gpCnt').textContent = 'Показано: ' + n + ' из ' + rows.length + ' · выбрано: ' + picked().length;
  };
  $('#gpF').oninput = apply;
  if ($('#gpHide')) $('#gpHide').onchange = apply;
  $('#mBody .gp').onchange = apply;
  apply();
  return p;
}

async function addToGroups(obj, reload) {
  const rows = await allGroups();
  const pick = await groupPicker(rows, { title: 'Добавить в группы: ' + obj.name, okText: 'Добавить',
    inSet: new Set(obj.groups.map(g => g.dn.toLowerCase())) });
  if (!pick || !pick.length) return;
  await resultBox('Группы', await api('/api/user/addgroups', { dn: obj.dn, groups: pick }));
  await reload(obj.dn);
}

/* ---------- выбор OU ---------- */
let OUS_CACHE = null, OUS_TS = 0;
async function allOus() {
  if (OUS_CACHE && Date.now() - OUS_TS < 300000) return OUS_CACHE;
  OUS_CACHE = (await api('/api/ous')).rows; OUS_TS = Date.now(); return OUS_CACHE;
}
// dns — что перемещаем: их текущие OU помечаются «сейчас здесь»
async function ouPicker(title, dns) {
  const ous = await allOus();
  const parent = dn => dn.split(/(?<!\\),/).slice(1).join(',').toLowerCase();
  const cur = new Map();
  dns.forEach(d => cur.set(parent(d), (cur.get(parent(d)) || 0) + 1));
  const single = dns.length === 1;
  const html = '<input id="ouF" placeholder="Фильтр: часть пути OU"><div class="muted gpcnt" id="ouCnt"></div><div class="pick gp ou">' +
    ous.map((o, i) => {
      const here = cur.get(o.dn.toLowerCase());
      const depth = (o.path.match(/\//g) || []).length;
      return '<label class="chk' + (single && here ? ' in' : '') + '" data-t="' + esc(o.path.toLowerCase()) + '">' +
        '<input type="radio" name="ou" value="' + i + '"' + (single && here ? ' disabled' : '') + '>' +
        '<span class="gpname" style="padding-left:' + depth * 14 + 'px">' + esc(o.path.split('/').pop()) +
        ' <span class="muted">' + esc(o.path.includes('/') ? o.path.slice(0, o.path.lastIndexOf('/')) : '') + '</span></span>' +
        (here ? '<span class="tag">' + (single ? 'сейчас здесь' : 'здесь ' + here) + '</span>' : '') + '</label>';
    }).join('') + '</div>';
  const p = modal(title, html, [{ text: 'Отмена', value: null }, {
    text: 'Переместить', primary: true,
    value: () => { const r = document.querySelector('#mBody input[name=ou]:checked'); if (!r) { toast('Выберите OU', true); return undefined; } return ous[+r.value].dn; },
  }]);
  const apply = () => {
    const q = $('#ouF').value.toLowerCase().trim(); let n = 0;
    document.querySelectorAll('#mBody .ou label').forEach(l => { const show = !q || l.dataset.t.includes(q); l.style.display = show ? '' : 'none'; if (show) n++; });
    $('#ouCnt').textContent = 'Показано: ' + n + ' из ' + ous.length;
  };
  $('#ouF').oninput = apply; apply();
  return p;
}

/* ---------- отключить / уволить (перенос в папку) ---------- */
const PARK = {
  disable: { title: 'Отключить', word: 'Отключен', ing: 'Отключаю', res: 'Отключение', ou: () => window.DISABLED_OU || 'Отключенные' },
  fire: { title: 'Уволить', word: 'Уволен', ing: 'Увольняю', res: 'Увольнение', ou: () => window.FIRED_OU || 'Уволенные' },
};
const parkOptions = (groupsCount) =>
  '<p class="muted">Дополнительно:</p>' +
  '<label class="chk"><input type="checkbox" id="fGroups"> Убрать из всех групп' + (groupsCount !== undefined ? ' (' + groupsCount + ')' : '') + ' — список сохранится в «Заметки»</label>' +
  '<label class="chk"><input type="checkbox" id="fPwd"> Сменить пароль на случайный</label>' +
  '<label class="chk"><input type="checkbox" id="fGal"> Скрыть из адресной книги Exchange</label>';
const parkValues = () => ({ remove_groups: $('#fGroups').checked, reset_password: $('#fPwd').checked,
  hide_gal: $('#fGal').checked, mark_description: $('#fDesc').checked });
const descOption = kind => '<label class="chk"><input type="checkbox" id="fDesc"> Дописать в описание «' + PARK[kind].word + ' ' + new Date().toLocaleDateString('ru-RU') + '»</label>';

async function parkOne(u, kind) {
  const P = PARK[kind];
  const html = '<p><b>' + esc(u.name) + '</b> (' + esc(u.sam) + ')</p>' +
    '<p>Учётка будет <b>отключена</b> и перемещена в папку <b>' + esc(P.ou()) + '</b>.</p>' + parkOptions(u.groups.length) + descOption(kind);
  const r = await modal(P.title, html, [{ text: 'Отмена', value: null }, { text: P.title, primary: true, value: parkValues }]);
  if (!r) return;
  const j = await api('/api/user/fire', { dn: u.dn, kind, ...r });
  await refreshUser(j.dn);
  if (j.errors.length) await modal(P.res + ' с ошибками', '<pre>' + esc(j.done.join('\n')) + '</pre><p class="err">Ошибки:</p><pre>' + esc(j.errors.join('\n')) + '</pre>');
  else toast(u.sam + ': ' + j.done.join(', '));
}

async function parkMany(rows, st, kind) {
  const P = PARK[kind];
  const html = '<p>Будут <b>отключены</b> и перемещены в <b>' + esc(P.ou()) + '</b>: ' + rows.length + '</p>' +
    '<pre class="out">' + esc(rows.map(r => (r['Логин'] || '') + '  ' + (r['ФИО'] || '')).join('\n')) + '</pre>' +
    parkOptions() + descOption(kind) +
    '<label>Для подтверждения введите количество: ' + rows.length + '<input id="fCnt" autocomplete="off"></label>';
  const r = await modal(P.title + ' выбранных', html, [{ text: 'Отмена', value: null }, {
    text: P.title, primary: true,
    value: () => {
      if ($('#fCnt').value.trim() !== String(rows.length)) { toast('Введите число ' + rows.length + ' для подтверждения', true); return undefined; }
      return parkValues();
    },
  }]);
  if (!r) return;
  toast(P.ing + ' ' + rows.length + '…');
  await bulkResult(P.res, await api('/api/bulk/fire', { dns: rows.map(x => x._dn), kind, ...r }));
  st.checked.clear(); await st.reload();
}

/* ---------- групповые действия ---------- */
function bulkPanel(st) {
  const el = $('#' + st.panel), rows = checkedRows(st);
  const label = r => r['ФИО'] || r['Имя'] || r['Логин'] || cn_of_js(r._dn);
  el.innerHTML = '<h2>Выбрано: ' + rows.length + '</h2><div class="btns">' +
    st.bulk.map(([t, , cls], i) => '<button type="button" data-bulk="' + i + '"' + (cls ? ' class="' + cls + '"' : '') + '>' + esc(t) + '</button>').join('') +
    '</div><div class="sel-head"><h3>Список</h3><button type="button" class="link" data-unall>снять выделение</button></div>' +
    '<ul class="groups sellist">' + rows.map((r, i) => '<li><span>' + esc(label(r)) +
      (r['Логин'] && r['Логин'] !== label(r) ? ' <span class="muted">' + esc(r['Логин']) + '</span>' : '') +
      (r._cls === 'dis' ? ' <span class="muted">· отключена</span>' : r._cls === 'lock' ? ' <span class="err">· заблокирована</span>' : '') +
      '</span><button class="x" data-un="' + i + '" title="Убрать из выделения">×</button></li>').join('') + '</ul>';
  el.querySelectorAll('[data-bulk]').forEach(b => b.onclick = run(async () => { await st.bulk[+b.dataset.bulk][1](checkedRows(st), st); }));
  el.querySelectorAll('[data-un]').forEach(b => b.onclick = () => { st.checked.delete(rows[+b.dataset.un]._dn); st.changed(); });
  el.querySelector('[data-unall]').onclick = () => { st.checked.clear(); st.changed(); };
}
const cn_of_js = dn => (String(dn).match(/^CN=((?:\\.|[^,\\])+)/i) || [, dn])[1].replace(/\\(.)/g, '$1');

function bulkResult(title, j) {
  const txt = 'Готово: ' + j.ok + (j.skipped ? ', пропущено (уже так): ' + j.skipped : '') + (j.errors.length ? ', ошибок: ' + j.errors.length : '');
  if (j.errors.length) return modal(title, '<p>' + esc(txt) + '</p><p class="err">Ошибки:</p><pre class="out">' + esc(j.errors.join('\n')) + '</pre>');
  toast(title + ': ' + txt);
}
const names = rows => rows.slice(0, 8).map(r => r['ФИО'] || r['Имя'] || r['Логин']).join(', ') + (rows.length > 8 ? ' и ещё ' + (rows.length - 8) : '');

const BULK = {
  async move(rows, st) {
    const ou = await ouPicker('Переместить выбранные (' + rows.length + ')', rows.map(r => r._dn)); if (!ou) return;
    if (!await confirmBox('Переместить', 'Переместить ' + rows.length + ': ' + names(rows) + '?')) return;
    await bulkResult('Перемещение', await api('/api/bulk/move', { dns: rows.map(r => r._dn), ou }));
    st.checked.clear(); st.sel = null; await st.reload();
  },
  async addGroups(rows, st) {
    const [groups, mem] = await Promise.all([allGroups(), api('/api/bulk/memberof', { dns: rows.map(r => r._dn) })]);
    const cnt = new Map(mem.groups.map(g => [g.dn.toLowerCase(), g.count]));
    const full = new Set(mem.groups.filter(g => g.count === rows.length).map(g => g.dn.toLowerCase()));
    const pick = await groupPicker(groups, { title: 'Добавить в группы выбранных (' + rows.length + ')', okText: 'Добавить', inSet: full,
      note: r => { const c = cnt.get(r._dn.toLowerCase()); return c ? 'уже у ' + c + ' из ' + rows.length : (r['Тип'] === 'рассылка' ? 'рассылка' : r['Область']); } });
    if (!pick || !pick.length) return;
    await bulkResult('Добавление в группы', await api('/api/bulk/groups', { dns: rows.map(r => r._dn), add: pick }));
    st.checked.clear(); await st.reload();
  },
  async removeGroups(rows, st) {
    const mem = await api('/api/bulk/memberof', { dns: rows.map(r => r._dn) });
    if (!mem.groups.length) return toast('Выбранные не состоят ни в одной группе', true);
    const gr = mem.groups.map(g => ({ _dn: g.dn, 'Имя': g.name }));
    const pick = await groupPicker(gr, { title: 'Убрать выбранных (' + rows.length + ') из групп', okText: 'Убрать', hideIn: false,
      note: r => 'состоят ' + mem.groups.find(g => g.dn === r._dn).count + ' из ' + rows.length });
    if (!pick || !pick.length) return;
    if (!await confirmBox('Убрать из групп', 'Убрать ' + rows.length + ' объектов из ' + pick.length + ' групп(ы)?')) return;
    await bulkResult('Удаление из групп', await api('/api/bulk/groups', { dns: rows.map(r => r._dn), remove: pick }));
    st.checked.clear(); await st.reload();
  },
  async disable(rows, st) {
    if (!await confirmBox('Отключить', 'Отключить ' + rows.length + ': ' + names(rows) + '?')) return;
    await bulkResult('Отключение', await api('/api/bulk/enable', { dns: rows.map(r => r._dn), enable: false }));
    st.checked.clear(); await st.reload();
  },
  async enable(rows, st) {
    if (!await confirmBox('Включить', 'Включить ' + rows.length + ': ' + names(rows) + '?')) return;
    await bulkResult('Включение', await api('/api/bulk/enable', { dns: rows.map(r => r._dn), enable: true }));
    st.checked.clear(); await st.reload();
  },
  async unlock(rows, st) {
    await bulkResult('Разблокировка', await api('/api/bulk/unlock', { dns: rows.map(r => r._dn) }));
    st.checked.clear(); await st.reload();
  },
  async park(rows, st) { await parkMany(rows, st, 'disable'); },
  async fire(rows, st) { await parkMany(rows, st, 'fire'); },
};

/* ---------- избранное и история поиска ---------- */
let PREFS = null;
async function loadPrefs() { PREFS = await api('/api/prefs'); }
ICON.star = svg('<path d="M12 2l3.1 6.3 6.9 1-5 4.9 1.2 6.8L12 17.8 5.8 21l1.2-6.8-5-4.9 6.9-1z"/>');
ICON.starOn = ICON.star.replace('fill="none"', 'fill="currentColor"');
ICON.history = svg('<path d="M3 12a9 9 0 1 0 3-6.7L3 8"/><path d="M3 3v5h5"/><path d="M12 7v5l3 2"/>');

// формы поиска: scope = раздел в prefs, run = выполнить поиск по строке
function searchExtras(formSel, inputSel, scope, run_) {
  const form = $(formSel), input = $(inputSel);
  const find = form.querySelector('button.primary');
  // крестик очистки внутри поля поиска
  const wrap = document.createElement('span');
  wrap.className = 'qwrap';
  input.before(wrap); wrap.appendChild(input);
  const clr = document.createElement('button');
  clr.type = 'button'; clr.className = 'qclr hidden'; clr.title = 'Очистить (Esc)'; clr.innerHTML = ICON.clear;
  wrap.appendChild(clr);
  const showClr = () => clr.classList.toggle('hidden', !input.value);
  clr.onclick = () => { input.value = ''; showClr(); drawStar(); input.focus(); };
  input.addEventListener('input', showClr);
  input.addEventListener('keydown', e => { if (e.key === 'Escape' && input.value && pop.classList.contains('hidden')) { e.preventDefault(); clr.click(); } });
  const star = document.createElement('button');
  star.type = 'button'; star.className = 'ico'; star.title = 'В избранное';
  const hist = document.createElement('button');
  hist.type = 'button'; hist.className = 'ico'; hist.title = 'Избранное и история';
  hist.innerHTML = ICON.history;
  find.after(star, hist);
  const pop = document.createElement('div');
  pop.className = 'pop hidden';
  form.style.position = 'relative';
  form.appendChild(pop);

  const isFav = q => PREFS && PREFS[scope].fav.some(f => f.q.toLowerCase() === q.toLowerCase());
  const drawStar = () => {
    const q = input.value.trim(), on = q && isFav(q);
    star.innerHTML = on ? ICON.starOn : ICON.star;
    star.classList.toggle('on', !!on);
    star.title = on ? 'Убрать из избранного' : 'В избранное';
  };
  input.addEventListener('input', drawStar);

  star.onclick = run(async () => {
    const q = input.value.trim();
    if (!q) return toast('Сначала введите запрос', true);
    if (isFav(q)) { PREFS = await api('/api/prefs/fav', { scope, action: 'del', q }); toast('Убрано из избранного'); }
    else {
      const name = await ask('В избранное', 'Название (можно оставить как есть)', q);
      if (name === null) return;
      PREFS = await api('/api/prefs/fav', { scope, action: 'add', q, name: name || q }); toast('Добавлено в избранное');
    }
    drawStar();
  });

  const item = (q, label, kind) => '<div class="pi" data-q="' + esc(q) + '"><span class="pl">' + (kind === 'fav' ? ICON.starOn : ICON.history) +
    '<span>' + esc(label) + (label !== q ? ' <span class="muted">· ' + esc(q) + '</span>' : '') + '</span></span>' +
    '<button type="button" class="x" data-del="' + kind + '" title="Убрать">' + ICON.clear + '</button></div>';
  const drawPop = () => {
    const p = PREFS[scope];
    pop.innerHTML =
      '<div class="ph">Избранное</div>' + (p.fav.length ? p.fav.map(f => item(f.q, f.name, 'fav')).join('') : '<div class="pe">Пусто — нажмите звёздочку у поиска</div>') +
      '<div class="ph">История' + (p.history.length ? '<button type="button" class="link" data-clear>очистить</button>' : '') + '</div>' +
      (p.history.length ? p.history.map(h => item(h, h, 'hist')).join('') : '<div class="pe">Пусто</div>');
  };
  hist.onclick = run(async () => {
    if (!pop.classList.contains('hidden')) { pop.classList.add('hidden'); return; }
    await loadPrefs(); drawPop(); pop.classList.remove('hidden');
  });
  pop.onclick = run(async e => {
    e.stopPropagation();
    const del = e.target.closest('[data-del]'), clr = e.target.closest('[data-clear]'), it = e.target.closest('.pi');
    if (clr) { PREFS = await api('/api/prefs/history', { scope }); drawPop(); return; }
    if (del) {
      const q = it.dataset.q;
      PREFS = del.dataset.del === 'fav' ? await api('/api/prefs/fav', { scope, action: 'del', q }) : await api('/api/prefs/history', { scope, q });
      drawPop(); drawStar(); return;
    }
    if (it) { input.value = it.dataset.q; showClr(); pop.classList.add('hidden'); drawStar(); await run_(it.dataset.q); }
  });
  document.addEventListener('click', e => { if (!form.contains(e.target)) pop.classList.add('hidden'); });
  input.addEventListener('keydown', e => { if (e.key === 'Escape') pop.classList.add('hidden'); });
  drawStar(); showClr();
  return { refresh: () => { drawStar(); showClr(); } };
}

/* ---------- пользователи ---------- */
let uQuery = null;
$('#uPeople').checked = store.get('people_users', true);
$('#uPeople').onchange = run(async () => { store.set('people_users', $('#uPeople').checked); await searchUsers(); });
$('#uActive').checked = store.get('active_users', true);
$('#uActive').onchange = run(async () => { store.set('active_users', $('#uActive').checked); await searchUsers(); });
async function searchUsers(selDn) {
  if (uQuery === null) return;
  const people = $('#uPeople').checked, active = $('#uActive').checked;
  const j = await api('/api/users?q=' + encodeURIComponent(uQuery) + (people ? '&people=1' : '') + (active ? '&active=1' : ''));
  $('#uHidden').textContent = people && j.hidden ? '(скрыто: ' + j.hidden + ')' : '';
  $('#uLocked').textContent = j.locked ? 'заблокировано: ' + j.locked : '';
  const st = table('uTable', j.rows, r => loadUser(r._dn), selDn, null, { bulk: [
    ['В группы…', BULK.addGroups], ['Убрать из групп…', BULK.removeGroups], ['Переместить…', BULK.move], ['Разблокировать', BULK.unlock],
    ['Включить', BULK.enable], ['Отключить', BULK.park, 'danger'], ['Уволить', BULK.fire, 'danger']],
    panel: 'uDetail', empty: 'Выберите пользователя' });
  st.reload = async () => { await searchUsers(st.sel && st.sel._dn); TABLES.uTable.afterCheck(); };
}
$('#uSearch').onsubmit = run(async e => { e.preventDefault(); uQuery = $('#uQ').value.trim(); await searchUsers(); });

async function refreshUser(dn) { await searchUsers(dn); await loadUser(dn); }

async function loadUser(dn) {
  const u = await api('/api/user?dn=' + encodeURIComponent(dn));
  const el = $('#uDetail');
  el.innerHTML = detailHtml(u.name, [
    ['unlock', 'Разблокировать'], ['setpwd', 'Сменить пароль'], ['rename', 'Изменить ФИО…'], ['forward', 'Пересылка почты…'], ['mbxperm', 'Доступ к ящикам…'],
    ['expire', 'Срок действия'], ['lockinfo', 'Где блокируется'], ['addgroup', 'В группу…'], ['copygroups', 'Копировать группы…'], ['move', 'Переместить…'],
    ...(u.parked ? [['restore', 'Восстановить', 'primary']] : [
      ...(u.enabled ? [] : [['toggle', 'Включить']]),
      ['park', 'Отключить', 'danger'], ['fire', 'Уволить', 'danger']]),
  ], u.fields, u.groups);
  bindDetail(el, u, USER_ACTIONS, loadUser);
}

const USER_ACTIONS = {
  async mbxperm(u) {
    // выбранный пользователь получает доступ к чужим ящикам
    const runEx = async (body, what) => {
      toast(what + ' — выполняю на сервере Exchange, до минуты…');
      const j = await api('/api/user/mbxperm/set', { user: u.dn, ...body });
      toast('Готово (' + j.host + ')');
    };
    for (;;) {
      toast('Ищу ящики, к которым у ' + u.sam + ' есть доступ…');
      const j = await api('/api/user/mbxaccess?dn=' + encodeURIComponent(u.dn));
      let pick = null;
      const list = j.rows.length
        ? '<div class="mbxl">' + j.rows.map((r, i) => '<div class="mbxr"><span><b>' + esc(r.name) + '</b>' +
            (r.mail ? ' <span class="muted">' + esc(r.mail) + '</span>' : '') + (r.off ? ' <span class="muted">· общий/отключён</span>' : '') +
            '<br><span class="muted">' + [r.full ? 'полный доступ' : '', r.sendas ? 'отправить как' : ''].filter(Boolean).join(' · ') + '</span></span>' +
            '<button type="button" class="danger" data-rm="' + i + '">Убрать</button></div>').join('') + '</div>'
        : '<p class="muted">Доступа к чужим ящикам нет.</p>';
      const res = modal('Доступ ' + u.name + ' к чужим ящикам', list +
        '<p class="muted">Права меняются через сервер Exchange — до минуты. В Outlook ящик появится сам примерно через час или после перезапуска Outlook. Доступ через группы здесь не показан.</p>',
        [{ text: 'Закрыть', value: null }, { text: '_rm', value: () => pick }, { text: 'Дать доступ к ящику…', primary: true, value: 'add' }]);
      const rmBtn = [...$('#mActions').children].find(x => x.textContent === '_rm');
      rmBtn.style.display = 'none';
      $('#mBody').querySelectorAll('[data-rm]').forEach(x => { x.onclick = () => { pick = { rm: j.rows[+x.dataset.rm] }; rmBtn.click(); }; });
      const v = await res;
      if (!v) return;
      if (v.rm) {
        if (!await confirmBox('Забрать доступ', 'Забрать у ' + u.name + ' доступ к ящику ' + v.rm.name + '?')) continue;
        await runEx({ dn: v.rm.dn, full: v.rm.full ? false : null, sendas: v.rm.sendas ? false : null }, 'Забираю доступ');
        continue;
      }
      const t = await userPicker('К чьему ящику дать доступ ' + u.name + '?', u.dn);
      if (!t) continue;
      const o = await modal('Доступ к ящику', '<p>' + esc(u.name) + ' → ящик <b>' + esc(t['Имя']) + '</b></p>' +
        '<label class="chk"><input type="checkbox" id="mpFull" checked> Полный доступ (читать и работать с письмами)</label>' +
        '<label class="chk"><input type="checkbox" id="mpMap" checked> Показать ящик в Outlook автоматически</label>' +
        '<label class="chk"><input type="checkbox" id="mpSend"> Отправлять письма от имени ' + esc(t['Имя']) + ' («Отправить как»)</label>',
        [{ text: 'Отмена', value: null }, { text: 'Выдать', primary: true, value: () => {
          const r = { full: $('#mpFull').checked || null, automap: $('#mpMap').checked, sendas: $('#mpSend').checked || null };
          if (!r.full && !r.sendas) { toast('Отметьте хотя бы одно право', true); return undefined; }
          return r;
        } }]);
      if (!o) continue;
      await runEx({ dn: t._dn, ...o }, 'Выдаю доступ');
    }
  },
  async forward(u) {
    const f = await api('/api/user/forward?dn=' + encodeURIComponent(u.dn));
    if (!f.mailbox) return toast('У ' + u.name + ' нет почтового ящика', true);
    const cur = f.target
      ? '<p>Сейчас письма пересылаются на <b>' + esc(f.target.name) + '</b>' + (f.target.mail ? ' &lt;' + esc(f.target.mail) + '&gt;' : '') + '.</p>' +
        '<p class="muted">' + (f.keep ? 'Копия остаётся в ящике ' + esc(u.name) + '.' : 'В ящик ' + esc(u.name) + ' письма не попадают.') + '</p>'
      : '<p>Пересылка выключена. Письма на ' + esc(f.mail) + ' приходят только в ящик ' + esc(u.name) + '.</p>';
    const act = await modal('Пересылка почты: ' + u.sam, cur, [{ text: 'Закрыть', value: null },
      ...(f.target ? [{ text: 'Выключить', value: 'off' }] : []),
      { text: f.target ? 'Изменить получателя…' : 'Включить пересылку…', primary: true, value: 'set' }]);
    if (!act) return;
    if (act === 'off') {
      if (!await confirmBox('Выключить пересылку', 'Письма снова будут приходить только в ящик ' + u.name + '?')) return;
      await api('/api/user/forward', { dn: u.dn, target: '' });
      toast('Пересылка выключена'); return refreshUser(u.dn);
    }
    const t = await userPicker('Пересылать почту ' + u.name + ' на…', u.dn);
    if (!t) return;
    const keep = await modal('Пересылка почты', '<p>' + esc(u.name) + ' → <b>' + esc(t['Имя']) + '</b> (' + esc(t['Логин']) + ')</p>' +
      '<label class="chk"><input type="checkbox" id="fwKeep" checked> Оставлять копию в ящике ' + esc(u.name) + '</label>' +
      '<p class="muted">Без копии письма будут попадать только к ' + esc(t['Имя']) + '.</p>',
      [{ text: 'Отмена', value: null }, { text: 'Включить', primary: true, value: () => ({ keep: $('#fwKeep').checked }) }]);
    if (!keep) return;
    await api('/api/user/forward', { dn: u.dn, target: t._dn, keep: keep.keep });
    toast('Почта ' + u.sam + ' пересылается на ' + t['Логин']);
    await refreshUser(u.dn);
  },
  async rename(u) {
    const n = await api('/api/user/names?dn=' + encodeURIComponent(u.dn));
    const inp = (id, lab, v, ph) => '<label>' + esc(lab) + '<input id="' + id + '" value="' + esc(v) + '"' + (ph ? ' placeholder="' + esc(ph) + '"' : '') + '></label>';
    const html =
      '<div class="wzgrid">' + inp('rnSn', 'Фамилия', n.sn) + inp('rnGn', 'Имя', n.givenName) + inp('rnMn', 'Отчество', n.middleName) + '</div>' +
      inp('rnDisp', 'Отображаемое имя', n.displayName) +
      (n.extra.length ? '<div class="wzgrid">' + n.extra.map((x, i) => inp('rnX' + i, x.label, x.value)).join('') + '</div>' : '') +
      '<label class="chk"><input type="checkbox" id="rnCn" checked> Переименовать объект в AD (сейчас: ' + esc(n.cn) + ')</label>' +
      '<label class="chk"><input type="checkbox" id="rnSamOn"> Сменить логин (сейчас: ' + esc(n.sam) + ')</label>' +
      '<label id="rnSamL" class="hidden">Новый логин<input id="rnSam" value="' + esc(n.sam) + '"></label>' +
      (n.mailbox && n.mail.includes('@') ? '<label class="chk hidden" id="rnMailL"><input type="checkbox" id="rnMail" checked> Сменить почту: <span id="rnMailV"></span></label>' : '') +
      '' +
      '<p class="muted">Почта меняется только вместе с логином. Старый адрес остаётся дополнительным — письма на него дойдут.</p>';
    const p = modal('Изменить ФИО: ' + u.sam, html, [{ text: 'Отмена', value: null }, {
      text: 'Сохранить', primary: true,
      value: () => {
        if (!$('#rnDisp').value.trim()) { toast('Отображаемое имя не может быть пустым', true); return undefined; }
        const extra = {}; n.extra.forEach((x, i) => { extra[x.attr] = $('#rnX' + i).value; });
        return { sn: $('#rnSn').value, givenName: $('#rnGn').value, middleName: $('#rnMn').value,
          displayName: $('#rnDisp').value, extra, rename_cn: $('#rnCn').checked,
          sam: $('#rnSamOn').checked ? $('#rnSam').value.trim() : '',
          mail: $('#rnSamOn').checked && !!$('#rnMail') && $('#rnMail').checked };
      },
    }]);
    // меняешь фамилию — она сама подставляется в отображаемое имя и в «свои» поля, где стояла старая
    const swap = (old, nw) => {
      if (!old || old === nw) return;
      const re = new RegExp('(^|\\s)' + old.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '(?=\\s|$)');
      $('#rnDisp').value = $('#rnDisp').value.replace(re, '$1' + nw);
      n.extra.forEach((x, i) => { if ($('#rnX' + i).value.trim() === old) $('#rnX' + i).value = nw; });
    };
    let prevSn = n.sn, prevGn = n.givenName;
    $('#rnSn').oninput = () => { const v = $('#rnSn').value.trim(); swap(prevSn, v); prevSn = v; };
    $('#rnGn').oninput = () => { const v = $('#rnGn').value.trim(); swap(prevGn, v); prevGn = v; };
    const mailPrev = () => {
      if (!$('#rnMailL')) return;
      const nw = $('#rnSam').value.trim();
      $('#rnMailL').classList.toggle('hidden', !$('#rnSamOn').checked || !nw || nw === n.sam);
      $('#rnMailV').textContent = n.mail + ' → ' + nw + '@' + n.mail.split('@')[1];
    };
    $('#rnSam').oninput = mailPrev;
    $('#rnSamOn').onchange = () => { $('#rnSamL').classList.toggle('hidden', !$('#rnSamOn').checked); if ($('#rnSamOn').checked) $('#rnSam').select(); mailPrev(); };
    $('#rnSn').select();
    const r = await p; if (!r) return;
    const j = await api('/api/user/rename', { dn: u.dn, ...r });
    toast('Готово: ' + j.done.length + ' изм.');
    if (r.sam) toast('Логин изменён: пользователь входит уже под ' + r.sam);
    await refreshUser(j.dn);
  },
  async unlock(u) {
    await api('/api/user/unlock', { dn: u.dn }); toast(u.sam + ' разблокирован'); await refreshUser(u.dn);
  },
  async setpwd(u) {
    const html =
      '<label>Новый пароль<div class="row"><input id="sp1" type="password" autocomplete="new-password">' +
        '<button type="button" class="ico" id="spEye" title="Показать / скрыть">' + ICON.eye + '</button>' +
        '<button type="button" class="ico" id="spGen" title="Сгенерировать">' + ICON.gen + '</button>' +
        '<button type="button" class="ico" id="spCopy" title="Скопировать">' + ICON.copy + '</button>' +
        '<button type="button" class="ico" id="spClr" title="Очистить">' + ICON.clear + '</button></div></label>' +
      '<label>Повторите пароль<input id="sp2" type="password" autocomplete="new-password"></label>' +
      '<div class="len">Длина при генерации: <input type="range" id="spLen" min="8" max="32" step="1"> <b id="spLenV"></b> симв.</div>' +
      '<label class="chk"><input type="checkbox" id="spMust"> Сменить пароль при следующем входе</label>' +
      '<label class="chk"><input type="checkbox" id="spUnlock" checked> Разблокировать учётку</label>' +
      '<p class="muted">Минимум 8 символов, обычно нужны 3 из 4: заглавные, строчные, цифры, символы.</p>';
    let generated = '';
    const p = modal('Сменить пароль: ' + u.sam, html, [{ text: 'Отмена', value: null }, {
      text: 'Сменить', primary: true,
      value: () => {
        const pwd = $('#sp1').value;
        if (!pwd) { toast('Введите или сгенерируйте пароль', true); return undefined; }
        if (pwd !== $('#sp2').value) { toast('Пароли не совпадают', true); return undefined; }
        return { password: pwd, must_change: $('#spMust').checked, unlock: $('#spUnlock').checked };
      },
    }]);
    const show = on => {
      ['#sp1', '#sp2'].forEach(id => { $(id).type = on ? 'text' : 'password'; });
      $('#spEye').innerHTML = on ? ICON.eyeOff : ICON.eye;
    };
    $('#spEye').onclick = () => show($('#sp1').type === 'password');
    const gen = () => { generated = genPwd(+$('#spLen').value); $('#sp1').value = $('#sp2').value = generated; show(true); };
    $('#spLen').value = store.get('pwdlen', 14);
    $('#spLenV').textContent = $('#spLen').value;
    $('#spLen').oninput = () => {
      $('#spLenV').textContent = $('#spLen').value;
      store.set('pwdlen', +$('#spLen').value);
      if (generated && $('#sp1').value === generated) gen(); // уже сгенерирован — пересоздать под новую длину
    };
    $('#spGen').onclick = gen;
    $('#spClr').onclick = () => { $('#sp1').value = $('#sp2').value = ''; generated = ''; show(false); $('#sp1').focus(); };
    $('#spCopy').onclick = async () => {
      if (!$('#sp1').value) return toast('Пароль пустой', true);
      toast(await copyText($('#sp1').value) ? 'Скопировано' : 'Не удалось скопировать — выделите и Ctrl+C', false);
    };
    $('#sp1').focus();
    const r = await p; if (!r) return;
    await api('/api/user/reset', { dn: u.dn, ...r });
    await refreshUser(u.dn);
    if (generated && r.password === generated) {
      const copied = await copyText(r.password);
      const m = modal('Пароль изменён', '<p>' + esc(u.name) + ' (' + esc(u.sam) + ')</p><p><code>' + esc(r.password) + '</code></p>' +
        '<p class="muted">' + (copied ? 'Уже скопирован в буфер обмена. ' : '') + (r.must_change ? 'При входе потребуется сменить.' : '') + '</p>',
        [{ text: 'Скопировать', value: undefined }, { text: 'Готово', primary: true, value: true }]);
      const btn = [...$('#mActions').children].find(b => b.textContent.includes('Скопировать'));
      btn.classList.add('withico'); btn.innerHTML = ICON.copy + '<span>Скопировать</span>';
      btn.onclick = async () => { toast(await copyText(r.password) ? 'Скопировано' : 'Не удалось скопировать', false); };
      await m;
    } else {
      toast('Пароль ' + u.sam + ' изменён' + (r.must_change ? ', при входе потребуется сменить' : ''));
    }
  },
  async toggle(u) {
    if (!await confirmBox(u.enabled ? 'Отключить' : 'Включить', (u.enabled ? 'Отключить' : 'Включить') + ' учётку ' + u.sam + '?')) return;
    const j = await api('/api/user/toggle', { dn: u.dn });
    toast(u.sam + (j.enabled ? ' включена' : ' отключена')); await refreshUser(u.dn);
  },
  async expire(u) {
    const html = '<label>Последний рабочий день<input type="date" id="exD"></label><label class="chk"><input type="checkbox" id="exN"> Бессрочно</label>';
    const d = await modal('Срок действия: ' + u.sam, html, [{ text: 'Отмена', value: null }, {
      text: 'Сохранить', primary: true,
      value: () => $('#exN').checked ? '' : ($('#exD').value || (toast('Укажите дату или «Бессрочно»', true), undefined)),
    }]);
    if (d === null) return;
    await api('/api/user/expire', { dn: u.dn, date: d });
    toast('Срок действия: ' + (d || 'бессрочно')); await loadUser(u.dn);
  },
  async lockinfo(u) {
    const j = await api('/api/user/lockinfo?dn=' + encodeURIComponent(u.dn));
    await tableModal('Блокировка по контроллерам: ' + u.sam, j.rows, j.note);
  },
  async addgroup(u) { await addToGroups(u, loadUser); },
  async copygroups(u) { await copyGroups(u); },
  async move(u) {
    const ou = await ouPicker('Переместить ' + u.name, [u.dn]); if (!ou) return;
    const j = await api('/api/bulk/move', { dns: [u.dn], ou });
    if (j.errors.length) return bulkResult('Перемещение', j);
    const nd = j.moved[u.dn] || u.dn;
    toast(u.sam + ' перемещён'); await refreshUser(nd);
  },
  async restore(u) {
    const [info, ous] = await Promise.all([api('/api/user/restoreinfo?dn=' + encodeURIComponent(u.dn)), api('/api/ous')]);
    const parkNames = [window.FIRED_OU, window.DISABLED_OU].filter(Boolean).map(x => x.toLowerCase());
    const list = ous.rows.filter(o => !parkNames.some(n => o.path.toLowerCase().endsWith(n)));
    const known = info.ou && list.some(o => o.dn.toLowerCase() === info.ou.toLowerCase());
    const html = '<p><b>' + esc(u.name) + '</b> (' + esc(u.sam) + ')</p>' +
      '<label>Куда вернуть' + (info.ou ? '' : ' <span class="muted">— исходная папка не записана, выберите</span>') +
      '<select id="rOu" class="wide"><option value="">— выберите папку —</option>' +
      list.map(o => '<option value="' + esc(o.dn) + '"' + (known && o.dn.toLowerCase() === info.ou.toLowerCase() ? ' selected' : '') + '>' + esc(o.path) + '</option>').join('') +
      '</select></label>' +
      '<label class="chk"><input type="checkbox" id="rEn" checked> Включить учётку</label>' +
      (info.groups.length ? '<label class="chk"><input type="checkbox" id="rGr" checked> Вернуть в группы (' + info.groups.length + '): <span class="muted">' + esc(info.groups.join(', ')) + '</span></label>' : '') +
      '<label class="chk"><input type="checkbox" id="rGal"> Показать в адресной книге Exchange</label>' +
      '<p class="muted">Отметки «Уволен» / «Отключен» в описании и заметках уберутся сами. Пароль после восстановления лучше сбросить.</p>';
    const r = await modal('Восстановить', html, [{ text: 'Отмена', value: null }, {
      text: 'Восстановить', primary: true,
      value: () => {
        if (!$('#rOu').value) { toast('Выберите папку', true); return undefined; }
        return { ou: $('#rOu').value, enable: $('#rEn').checked, unhide: $('#rGal').checked,
          groups: $('#rGr') && $('#rGr').checked ? info.groups : [] };
      },
    }]);
    if (!r) return;
    const j = await api('/api/user/restore', { dn: u.dn, ...r });
    await refreshUser(j.dn);
    if (j.errors.length) await modal('Восстановлен с ошибками', '<pre>' + esc(j.done.join('\n')) + '</pre><p class="err">Ошибки:</p><pre>' + esc(j.errors.join('\n')) + '</pre>');
    else toast(u.sam + ': ' + j.done.join(', '));
    if (await confirmBox('Пароль', 'Сбросить пароль ' + u.sam + ' сейчас?')) {
      await USER_ACTIONS.setpwd({ ...u, dn: j.dn });
    }
  },
  async park(u) { await parkOne(u, 'disable'); },
  async fire(u) { await parkOne(u, 'fire'); },
};

/* ---------- копирование групп ---------- */
// выбор одного пользователя живым поиском: печатаешь — список обновляется, клик (или Enter) — выбран
async function userPicker(title, excludeDn) {
  const html = '<input id="upQ" placeholder="ФИО, логин, отдел, должность, телефон, почта — от 2 символов">' +
    '<div class="muted gpcnt" id="upCnt">Начните печатать</div><div class="pick gp up" id="upList"></div>';
  let rows = [], chosen = null, seq = 0, timer = null;
  const p = modal(title, html, [{ text: 'Отмена', value: null }, {
    text: 'Выбрать', primary: true,
    value: () => chosen || (rows.length === 1 ? rows[0] : (toast('Кликните по нужному человеку', true), undefined)),
  }]);
  const okBtn = $('#mActions .primary');
  const draw = () => {
    $('#upList').innerHTML = rows.map((r, i) =>
      '<div class="ui' + (r._cls === 'dis' ? ' off' : r._cls === 'lock' ? ' lk' : '') + '" data-i="' + i + '">' +
      '<span class="gpname"><b>' + esc(r['Имя']) + '</b> <span class="muted">' + esc(r['Логин']) + '</span>' +
      (r._cls === 'dis' ? ' <span class="muted">· отключена</span>' : r._cls === 'lock' ? ' <span class="err">· заблокирована</span>' : '') +
      (r['Инфо'] ? '<br><span class="muted">' + esc(r['Инфо']) + '</span>' : '') + '</span></div>').join('');
  };
  $('#upList').onclick = e => { const it = e.target.closest('.ui'); if (!it) return; chosen = rows[+it.dataset.i]; okBtn.click(); };
  const doSearch = async () => {
    const q = $('#upQ').value.trim(), my = ++seq;
    chosen = null;
    if (q.length < 2) { rows = []; draw(); $('#upCnt').textContent = 'Начните печатать'; return; }
    $('#upCnt').textContent = 'Ищу…';
    try {
      const j = await api('/api/principals?types=user&q=' + encodeURIComponent(q));
      if (my !== seq) return;
      rows = j.rows.filter(r => r._dn !== excludeDn); draw();
      $('#upCnt').textContent = rows.length ? 'Найдено: ' + rows.length + ' — кликните по нужному' : 'Ничего не найдено';
    } catch (e) { if (my === seq) $('#upCnt').textContent = e.message; }
  };
  $('#upQ').oninput = () => { clearTimeout(timer); timer = setTimeout(doSearch, 300); };
  $('#upQ').onkeydown = e => {
    if (e.key !== 'Enter') return;
    e.preventDefault(); e.stopPropagation();
    if (rows.length === 1) { chosen = rows[0]; okBtn.click(); } else { clearTimeout(timer); doSearch(); }
  };
  return p;
}

async function copyGroups(u) {
  // 1. найти образец: живой поиск, клик по строке — выбор
  const src = await userPicker('Группы как у… → ' + u.name, u.dn);
  if (!src) return;

  // 2. разница групп
  const d = await api('/api/user/groupdiff?dn=' + encodeURIComponent(u.dn) + '&src=' + encodeURIComponent(src._dn));
  if (!d.add.length && !d.extra.length) return toast('Группы уже совпадают (' + d.same + ')');
  const list = (arr, kind, checked) => arr.map((g, i) => '<label class="chk"><input type="checkbox" data-k="' + kind + '" value="' + i + '"' +
    (checked ? ' checked' : '') + '> ' + esc(g.name) + '</label>').join('');
  const html = '<p class="muted">Образец: <b>' + esc(d.source) + '</b> → получатель: <b>' + esc(d.target) + '</b>. Общих групп: ' + d.same + '.</p>' +
    (d.add.length ? '<h4>Добавить (' + d.add.length + ') <button type="button" class="ghost" id="cgAll">все / ничего</button></h4><div class="pick">' + list(d.add, 'add', true) + '</div>'
      : '<p>Добавлять нечего.</p>') +
    (d.extra.length ? '<h4>Есть только у получателя (' + d.extra.length + ') — отметьте, чтобы удалить</h4><div class="pick">' + list(d.extra, 'rm', false) + '</div>' : '');
  const p = modal('Копирование групп', html, [{ text: 'Отмена', value: null }, {
    text: 'Применить', primary: true,
    value: () => {
      const sel = k => [...$('#mBody').querySelectorAll('input[data-k=' + k + ']:checked')];
      const r = { add: sel('add').map(x => d.add[+x.value].dn), remove: sel('rm').map(x => d.extra[+x.value].dn) };
      if (!r.add.length && !r.remove.length) { toast('Ничего не отмечено', true); return undefined; }
      return r;
    },
  }]);
  const all = $('#cgAll');
  if (all) all.onclick = () => {
    const boxes = [...$('#mBody').querySelectorAll('input[data-k=add]')];
    const on = !boxes.every(b => b.checked); boxes.forEach(b => { b.checked = on; });
  };
  const r = await p; if (!r) return;
  if (r.remove.length && !await confirmBox('Удаление групп', 'Удалить ' + u.name + ' из ' + r.remove.length + ' групп(ы)?')) return;

  // 3. применить
  const j = await api('/api/user/applygroups', { dn: u.dn, src: src._dn, ...r });
  const txt = 'Добавлено: ' + j.added.length + ', удалено: ' + j.removed.length;
  if (j.errors.length) await modal('Копирование групп', '<p>' + esc(txt) + '</p><p class="err">Ошибки:</p><pre>' + esc(j.errors.join('\n')) + '</pre>');
  else toast(txt);
  await loadUser(u.dn);
}

/* ---------- компьютеры ---------- */
let cQuery = null;
async function searchComps(selDn) {
  if (cQuery === null) return;
  const j = await api('/api/computers?q=' + encodeURIComponent(cQuery));
  const st = table('cTable', j.rows, r => loadComp(r._dn), selDn, null, { bulk: [
    ['Переместить…', BULK.move], ['Включить', BULK.enable], ['Отключить', BULK.disable, 'danger']],
    panel: 'cDetail', empty: 'Выберите компьютер' });
  st.reload = async () => { await searchComps(st.sel && st.sel._dn); TABLES.cTable.afterCheck(); };
}
$('#cSearch').onsubmit = run(async e => { e.preventDefault(); cQuery = $('#cQ').value.trim(); await searchComps(); });

async function loadComp(dn) {
  const c = await api('/api/computer?dn=' + encodeURIComponent(dn));
  const el = $('#cDetail');
  el.innerHTML = detailHtml(c.name, [
    ['live', 'Кто в системе / MAC'], ['ping', 'Ping'], ['laps', 'Пароль LAPS'], ['rdp', 'RDP-файл'], ['move', 'Переместить…'],
    ['toggle', c.enabled ? 'Отключить' : 'Включить', c.enabled ? 'danger' : ''],
  ], c.fields, null);
  bindDetail(el, c, COMP_ACTIONS, loadComp);
}

const COMP_ACTIONS = {
  async live(c) {
    toast('Опрашиваю ' + c.name + '… (до 30 сек)');
    const j = await api('/api/computer/live?dn=' + encodeURIComponent(c.dn));
    const users = [];
    if (j.console) users.push(j.console + ' (консоль)');
    j.sessions.forEach(u => { if (!users.some(x => x.toLowerCase().startsWith(u.toLowerCase()))) users.push(u); });
    const html = '<table class="kv">' +
      [['Имя', j.host], ['IP (DNS)', j.ip.join(', ')], ...(j.arp ? [['MAC (ARP)', j.arp]] : []), ['Сейчас в системе', users.length ? users.join('\n') : (j.errors.length ? '' : 'никого')],
       ['Модель', j.model], ['Загружен', j.boot]]
        .map(([k, v]) => '<tr><th>' + esc(k) + '</th><td style="white-space:pre-line">' + (esc(v) || '—') + '</td></tr>').join('') +
      '</table>' + (j.adapters.length ? '<h4>Сетевые адаптеры</h4><div class="tablewrap" id="mTable"></div>' : '') +
      (j.errors.length ? '<p class="err">' + j.errors.map(esc).join('<br>') + '</p>' : '');
    const p = modal(c.name + ' — сейчас', html);
    if (j.adapters.length) table('mTable', j.adapters, null, null, 'live');
    await p;
  },
  async ping(c) {
    const j = await api('/api/computer/ping?host=' + encodeURIComponent(c.dns));
    await modal('Ping ' + c.dns + (j.ok ? ' — доступен' : ' — нет ответа'), '<pre>' + esc(j.output) + '</pre>');
  },
  async laps(c) {
    const j = await api('/api/computer/laps?dn=' + encodeURIComponent(c.dn));
    copy(j.password);
    await modal('LAPS: ' + c.name, '<p class="muted">' + esc(j.source) + ' · ' + esc(j.account) + '</p><p><code>' + esc(j.password) +
      '</code></p><p class="muted">Скопирован в буфер. Истекает: ' + esc(j.expires || '—') + '</p>');
  },
  async rdp(c) {
    download(c.name + '.rdp', 'full address:s:' + c.dns + '\r\nprompt for credentials:i:1\r\nadministrative session:i:0\r\n', 'application/x-rdp');
  },
  async move(c) {
    const ou = await ouPicker('Переместить ' + c.name, [c.dn]); if (!ou) return;
    const j = await api('/api/bulk/move', { dns: [c.dn], ou });
    if (j.errors.length) return bulkResult('Перемещение', j);
    const nd = j.moved[c.dn] || c.dn;
    toast(c.name + ' перемещён'); await searchComps(nd); await loadComp(nd);
  },
  async toggle(c) {
    if (!await confirmBox(c.enabled ? 'Отключить' : 'Включить', (c.enabled ? 'Отключить' : 'Включить') + ' компьютер ' + c.name + '?')) return;
    const j = await api('/api/computer/toggle', { dn: c.dn });
    toast(c.name + (j.enabled ? ' включён' : ' отключён'));
    await searchComps(c.dn); await loadComp(c.dn);
  },
};

/* ---------- группы ---------- */
// справа: сверху панель действий (группа / участник / несколько), снизу список участников
let gCur = null, gRec = false;
async function searchGroups(selDn) {
  const j = await api('/api/groups?q=' + encodeURIComponent($('#gQ').value.trim()));
  table('gTable', j.rows, r => { gCur = r; return loadMembers(); }, selDn);
}
$('#gSearch').onsubmit = run(async e => { e.preventDefault(); await searchGroups(); });

function groupPanel() {
  const el = $('#gAct');
  if (!gCur) { el.innerHTML = '<p class="muted">Выберите группу</p>'; return; }
  const n = (TABLES.gmTable && TABLES.gmTable.rows.length) || 0;
  const meta = [gCur['Область'], gCur['Тип'], 'участников: ' + n + (gRec ? ' (рекурсивно)' : '')].filter(Boolean).join(' · ');
  el.innerHTML = '<h2>' + esc(gCur['Имя']) + '</h2><p class="muted meta">' + esc(meta) + '</p>' +
    (gCur['Описание'] ? '<p class="desc">' + esc(gCur['Описание']) + '</p>' : '') +
    '<div class="btns"><button data-a="add">Добавить участников</button>' +
    '<button data-a="csv">CSV</button>' +
    '<label class="chk inl"><input type="checkbox" data-a="rec"' + (gRec ? ' checked' : '') + '> рекурсивно</label></div>' +
    '<p class="muted hint">Клик по участнику — действия с ним. Галочки, Ctrl или Shift — несколько сразу.</p>';
  el.querySelector('[data-a=add]').onclick = run(() => memberPicker());
  el.querySelector('[data-a=csv]').onclick = () => exportCsv('gmTable', 'members-' + gCur['Имя']);
  el.querySelector('[data-a=rec]').onchange = run(async e => { gRec = e.target.checked; await loadMembers(); });
}

function memberPanel(m) {
  const el = $('#gAct'), st = TABLES.gmTable;
  const acc = m['Тип'] === 'пользователь' || m['Тип'] === 'компьютер';
  const off = m['Статус'] && m['Статус'].startsWith('отключ');
  el.innerHTML = '<div class="back"><button type="button" class="link" data-a="back">← ' + esc(gCur['Имя']) + '</button></div>' +
    '<h2>' + esc(m['Имя']) + '</h2><p class="muted meta">' + esc([m['Логин'], m['Тип'], m['Статус']].filter(Boolean).join(' · ')) + '</p>' +
    '<div class="btns">' +
    (gRec ? '' : '<button data-a="mv">Перенести в группу…</button><button data-a="cp">Копировать в группу…</button><button data-a="del" class="danger">Удалить из группы</button>') +
    (acc ? '<button data-a="tog"' + (off ? '' : ' class="danger"') + '>' + (off ? 'Включить' : 'Отключить') + '</button>' : '') +
    '<button data-a="open">Открыть карточку</button></div>' +
    (gRec ? '<p class="muted hint">В режиме «рекурсивно» удалять нельзя — участник может состоять через вложенную группу.</p>' : '');
  el.querySelector('[data-a=back]').onclick = () => { st.sel = null; st.redraw(); groupPanel(); };
  const mv = el.querySelector('[data-a=mv]'), cp = el.querySelector('[data-a=cp]');
  if (mv) mv.onclick = run(() => membersToGroups([m], true));
  if (cp) cp.onclick = run(() => membersToGroups([m], false));
  const del = el.querySelector('[data-a=del]');
  if (del) del.onclick = run(async () => {
    if (!await confirmBox('Удалить из группы', m['Имя'] + ' → ' + gCur['Имя'] + '?')) return;
    await api('/api/group/remove', { group: gCur._dn, member: m._dn });
    toast('Удалён: ' + m['Имя']); st.sel = null; await loadMembers();
  });
  const tog = el.querySelector('[data-a=tog]');
  if (tog) tog.onclick = run(async () => {
    if (!await confirmBox(off ? 'Включить' : 'Отключить', (off ? 'Включить ' : 'Отключить ') + m['Имя'] + '?')) return;
    await api('/api/bulk/enable', { dns: [m._dn], enable: off });
    toast(m['Имя'] + (off ? ' включён' : ' отключён')); await loadMembers(m._dn);
  });
  el.querySelector('[data-a=open]').onclick = run(() => openObject(m));
}

// добавить участников в текущую группу: живой поиск, выбор галочками, выбранные копятся сверху
async function memberPicker() {
  const have = new Set(((TABLES.gmTable && TABLES.gmTable.rows) || []).map(r => r._dn.toLowerCase()));
  const chosen = new Map();
  const typeTag = { 'пользователь': 'польз.', 'компьютер': 'ПК', 'группа': 'группа' };
  const html = '<div class="gpbar"><span class="qwrap" style="flex:1"><input id="mpQ" placeholder="Имя, логин, отдел, телефон, почта, ПК или группа — от 2 символов" style="width:100%"></span></div>' +
    '<div class="mp-chosen" id="mpChosen"></div><div class="muted gpcnt" id="mpCnt">Начните печатать</div><div class="pick gp mp" id="mpList"></div>';
  const p = modal('Добавить в «' + gCur['Имя'] + '»', html, [{ text: 'Отмена', value: null }, {
    text: 'Добавить', primary: true,
    value: () => { if (!chosen.size) { toast('Никто не выбран', true); return undefined; } return [...chosen.keys()]; },
  }]);
  const okBtn = $('#mActions .primary');
  let rows = [], seq = 0, timer = null;
  const drawChosen = () => {
    $('#mpChosen').innerHTML = chosen.size ? '<span class="muted">Выбрано: ' + chosen.size + '</span>' +
      [...chosen.values()].map(r => '<span class="chip" data-dn="' + esc(r._dn) + '">' + esc(r['Имя']) + '<button type="button" title="Убрать">' + ICON.clear + '</button></span>').join('') : '';
    okBtn.textContent = chosen.size ? 'Добавить (' + chosen.size + ')' : 'Добавить';
    $('#mpChosen').querySelectorAll('.chip button').forEach(b => b.onclick = () => { chosen.delete(b.parentNode.dataset.dn); drawChosen(); drawList(); });
  };
  const drawList = () => {
    $('#mpList').innerHTML = rows.map((r, i) => {
      const inG = have.has(r._dn.toLowerCase()), on = chosen.has(r._dn);
      return '<label class="chk' + (inG ? ' in' : '') + (r._cls === 'dis' ? ' off' : '') + '">' +
        '<input type="checkbox" value="' + i + '"' + (inG ? ' checked disabled' : on ? ' checked' : '') + '>' +
        '<span class="gpname"><b>' + esc(r['Имя']) + '</b> <span class="muted">' + esc(r['Логин']) + '</span>' +
        (inG ? ' <span class="muted">· уже в группе</span>' : r._cls === 'dis' ? ' <span class="muted">· отключена</span>' : '') +
        (r['Инфо'] ? '<br><span class="muted">' + esc(r['Инфо']) + '</span>' : '') + '</span>' +
        '<span class="tag">' + esc(typeTag[r['Тип']] || r['Тип']) + '</span></label>';
    }).join('');
  };
  $('#mpList').onchange = e => {
    const r = rows[+e.target.value]; if (!r) return;
    if (e.target.checked) chosen.set(r._dn, r); else chosen.delete(r._dn);
    drawChosen();
  };
  const doSearch = async () => {
    const q = $('#mpQ').value.trim(), my = ++seq;
    if (q.length < 2) { rows = []; drawList(); $('#mpCnt').textContent = 'Начните печатать'; return; }
    $('#mpCnt').textContent = 'Ищу…';
    try {
      const j = await api('/api/principals?q=' + encodeURIComponent(q));
      if (my !== seq) return; // пришёл ответ на старый запрос
      rows = j.rows; drawList();
      $('#mpCnt').textContent = rows.length ? 'Найдено: ' + rows.length + (rows.length >= 40 ? ' (уточните запрос, показаны первые)' : '') : 'Ничего не найдено';
    } catch (e) { if (my === seq) $('#mpCnt').textContent = e.message; }
  };
  $('#mpQ').oninput = () => { clearTimeout(timer); timer = setTimeout(doSearch, 300); };
  $('#mpQ').onkeydown = e => { if (e.key === 'Enter') { e.preventDefault(); e.stopPropagation(); clearTimeout(timer); doSearch(); } };
  const pick = await p;
  if (!pick) return;
  await bulkResult('Добавление в «' + gCur['Имя'] + '»', await api('/api/bulk/groups', { dns: pick, add: [gCur._dn] }));
  await loadMembers();
}

// перенести / скопировать участников текущей группы в другие группы
async function membersToGroups(rows, move) {
  const groups = (await allGroups()).filter(r => r._dn.toLowerCase() !== gCur._dn.toLowerCase());
  const what = rows.length === 1 ? rows[0]['Имя'] : rows.length + ' участн.';
  const pick = await groupPicker(groups, { title: (move ? 'Перенести ' : 'Копировать ') + what + ' из «' + gCur['Имя'] + '» в…',
    okText: move ? 'Перенести' : 'Копировать', hideIn: false });
  if (!pick || !pick.length) return;
  const to = groups.filter(gr => pick.includes(gr._dn)).map(gr => gr['Имя']).join(', ');
  if (move && !await confirmBox('Перенести', 'Перенести ' + what + ' из «' + gCur['Имя'] + '» в «' + to + '»?')) return;
  const dns = rows.map(r => r._dn);
  const j = move ? await api('/api/bulk/movegroup', { dns, src: gCur._dn, to: pick })
                 : await api('/api/bulk/groups', { dns, add: pick });
  await bulkResult(move ? 'Перенос' : 'Копирование', j);
  if (TABLES.gmTable) { TABLES.gmTable.checked.clear(); TABLES.gmTable.sel = null; }
  await loadMembers();
}

// перейти к объекту на его вкладке
async function openObject(m) {
  const go = tab => showTab(tab);
  const key = m['Логин'] || m['Имя'];
  if (m['Тип'] === 'пользователь') { go('users'); $('#uQ').value = key; $('#uQ').dispatchEvent(new Event('input')); uQuery = key; await searchUsers(m._dn); await loadUser(m._dn); }
  else if (m['Тип'] === 'компьютер') { go('computers'); $('#cQ').value = m['Имя']; $('#cQ').dispatchEvent(new Event('input')); cQuery = m['Имя']; await searchComps(m._dn); await loadComp(m._dn); }
  else if (m['Тип'] === 'группа') {
    $('#gQ').value = m['Имя']; $('#gQ').dispatchEvent(new Event('input')); await searchGroups(m._dn);
    gCur = TABLES.gTable.rows.find(r => r._dn === m._dn) || null; await loadMembers();
  } else toast('Для этого типа карточки нет', true);
}

async function loadMembers(selDn) {
  if (!gCur) return groupPanel();
  const j = await api('/api/group/members?dn=' + encodeURIComponent(gCur._dn) + (gRec ? '&recursive=1' : ''));
  const bulk = (gRec ? [] : [['Перенести в группу…', rows => membersToGroups(rows, true)], ['Копировать в группу…', rows => membersToGroups(rows, false)], ['Удалить из группы', async rows => {
    if (!await confirmBox('Удалить из группы', 'Удалить ' + rows.length + ' из «' + gCur['Имя'] + '»: ' + names(rows) + '?')) return;
    await bulkResult('Удаление из группы', await api('/api/bulk/groups', { dns: rows.map(r => r._dn), remove: [gCur._dn] }));
    await loadMembers();
  }, 'danger']]).concat([['Включить', BULK.enable], ['Отключить', BULK.disable, 'danger']]);
  const st = table('gmTable', j.rows, memberPanel, selDn, null, { bulk, panel: 'gAct', none: groupPanel });
  st.reload = async () => { await loadMembers(); };
  st.afterCheck();
}

/* ---------- отчёты ---------- */
const REPORTS = [
  ['locked', 'Заблокированные'],
  ['active_users', 'Активные пользователи'],
  ['disabled_users', 'Отключённые пользователи'],
  ['inactive_users', 'Неактивные пользователи', 1],
  ['inactive_computers', 'Неактивные компьютеры', 1],
  ['pwd_expiring', 'Пароль истекает (и истёк)', 1],
  ['pwd_old', 'Пароль не менялся', 1],
  ['pwd_never', 'Пароль бессрочный'],
  ['expired_accounts', 'Учётки истекают / истекли', 1],
  ['privileged', 'Привилегированные группы'],
  ['empty_groups', 'Пустые группы'],
  ['os_summary', 'Сводка по ОС'],
  ['replication', 'Репликация AD'],
];
let rCur = null;
$('#rList').innerHTML = REPORTS.map(([id, name, d]) => '<button data-r="' + id + '">' + esc(name) + (d ? ' <span class="muted">· N дн.</span>' : '') + '</button>').join('');
$('#rList').onclick = run(async e => {
  const b = e.target.closest('button[data-r]'); if (!b) return;
  document.querySelectorAll('#rList button').forEach(x => x.classList.toggle('active', x === b));
  rCur = REPORTS.find(r => r[0] === b.dataset.r);
  await runReport();
});
$('#rPeople').checked = store.get('people', true);
$('#rPeople').onchange = run(async () => { store.set('people', $('#rPeople').checked); if (rCur) await runReport(); });
$('#rDays').onchange = run(() => rCur && rCur[2] ? runReport() : null);

async function runReport() {
  const days = Math.max(1, +$('#rDays').value || 90);
  const people = $('#rPeople').checked;
  const j = await api('/api/report/' + rCur[0] + '?days=' + days + (people ? '&people=1' : ''));
  $('#rTitle').textContent = rCur[1] + (rCur[2] ? ' · ' + days + ' дн.' : '');
  $('#rPeopleL').classList.toggle('hidden', !j.people);
  $('#rHidden').textContent = j.people && people && j.hidden ? '(скрыто: ' + j.hidden + ')' : '';
  $('#rUnlock').classList.toggle('hidden', rCur[0] !== 'locked');
  $('#rSync').classList.toggle('hidden', rCur[0] !== 'replication');
  const noBulk = ['os_summary', 'replication', 'empty_groups'].includes(rCur[0]);
  const st = table('rTable', j.rows, null, null, 'r:' + rCur[0], noBulk ? null : { bulk: j.people
    ? [['Разблокировать', BULK.unlock], ['Включить', BULK.enable], ['Отключить', BULK.park, 'danger'], ['Уволить', BULK.fire, 'danger']]
    : [['Разблокировать', BULK.unlock], ['Включить', BULK.enable], ['Отключить', BULK.disable, 'danger']] });
  st.reload = runReport;
}

$('#rSync').onclick = run(async () => {
  if (!await confirmBox('Репликация', 'Запустить принудительную репликацию на всех контроллерах домена (repadmin /syncall /AdeP)? Займёт до 2 минут.')) return;
  toast('Репликация запущена, ждём вывод repadmin… (до 2 минут)');
  const j = await api('/api/replication/sync', {});
  await modal('Результат репликации', j.results.map(r => '<h4>' + esc(r.dc) + (r.ok ? '' : ' — <span class="err">ошибка</span>') + '</h4><pre class="out">' + esc(r.output) + '</pre>').join(''));
  await runReport();
});

$('#rUnlock').onclick = run(async () => {
  const r = TABLES.rTable && TABLES.rTable.sel;
  if (!r) return toast('Выберите учётку', true);
  await api('/api/user/unlock', { dn: r._dn }); toast(r['Логин'] + ' разблокирован'); await runReport();
});

/* ---------- журнал ---------- */
const loadLog = run(async () => { const j = await api('/api/log'); table('logTable', j.rows); });
$('#logReload').onclick = loadLog;

/* ---------- настройки ---------- */
ICON.gear = svg('<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.7 1.7 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.8-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.5 1.7 1.7 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.8 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.5-1.1 1.7 1.7 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.8.3H9a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.8V9a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1z"/>');
$('#gear').innerHTML = ICON.gear;
$('#gear').onclick = () => showTab('settings');
$('#gpoCopy').innerHTML = ICON.copy;

let gpoTargets = [], gpoDomainDn = '';
const gpoMode = () => document.querySelector('input[name=gpoT]:checked').value;

function gpoCommand() {
  const ip = $('#gpoIp').value.trim() || '<IP>';
  const q = v => "'" + v.replace(/'/g, "''") + "'";
  let c = '.\\ADTool-Firewall-GPO.ps1 -SourceIP ' + ip;
  if (gpoMode() === 'ou' && gpoTargets.length) c += ' -Target ' + gpoTargets.map(t => q(t.dn)).join(',');
  if (gpoMode() === 'none') c += ' -NoLink';
  $('#gpoCmd').value = c;
}
function drawGpoOus() {
  $('#gpoOus').innerHTML = gpoTargets.map((t, i) => '<span class="chip">' + esc(t.path) + '<button type="button" data-i="' + i + '" title="Убрать">' + ICON.clear + '</button></span>').join('');
  $('#gpoOus').querySelectorAll('button').forEach(b => b.onclick = () => { gpoTargets.splice(+b.dataset.i, 1); drawGpoOus(); gpoCommand(); });
  gpoCommand();
}

async function loadGpoStatus() {
  const el = $('#gpoStatus');
  el.textContent = 'Загружаю состояние…';
  const j = await api('/api/settings/gpo/status');
  if (!j.gpos.length) { el.innerHTML = '<span class="st-no">●</span> Политика ещё не создана.'; return; }
  el.innerHTML = j.gpos.map(gp => '<div><span class="' + (gp.links.some(l => l.enabled) && !gp.disabled ? 'st-ok' : 'st-warn') + '">●</span> <b>' + esc(gp.name) + '</b>' +
    ' <span class="muted">· изменена ' + esc(gp.changed) + (gp.disabled ? ' · <span class="err">отключена</span>' : '') + '</span><br>' +
    (gp.links.length ? 'Привязана к: ' + gp.links.map(l => esc(l.path) + (l.enabled ? '' : ' <span class="muted">(ссылка выключена)</span>')).join(', ')
      : '<span class="err">Ни к чему не привязана</span> — на ПК не действует') + '</div>').join('');
}

function setLamp(ok, text) {
  const l = $('#domLamp');
  l.className = 'lamp ' + (ok ? 'on' : 'off'); l.title = text;
}

const loadSettings = run(async () => {
  let info;
  try { info = await api('/api/settings/info'); }
  catch (e) { setLamp(false, 'Нет связи с доменом: ' + e.message); throw e; }
  setLamp(true, 'Подключено, отвечает ' + info.dc);
  gpoDomainDn = info.domain_dn;
  const it = Object.fromEntries(info.items);
  $('#domInfo').innerHTML = 'Подключено к <b>' + esc(it['Домен']) + '</b> · контроллеры: ' + esc(it['Контроллеры']) + '<br>Сейчас отвечает: ' + esc(info.dc) + '<br>Настройки из: ' + esc(it['Источник настроек домена']);
  $('#domSwitch').disabled = !(window.ME && window.ME.da);
  $('#domReset').disabled = !(window.ME && window.ME.da);
  const org = (window.ME && window.ME.title || '').replace(/^ADTool-?/, '');
  $('#orgIn').value = org; $('#orgPrev').textContent = org;
  $('#orgIn').disabled = $('#orgSave').disabled = !(window.ME && window.ME.da);
  $('#domNote').classList.toggle('err', !(window.ME && window.ME.da));
  $('#setInfo').innerHTML = info.items.map(([k, v]) => '<tr><th>' + esc(k) + '</th><td>' + (esc(v) || '—') + '</td></tr>').join('');
  if (!$('#gpoIp').value) $('#gpoIp').value = info.public_host || '';
  gpoCommand();
  await loadGpoStatus();
});

$('#gpoIp').oninput = gpoCommand;
document.querySelectorAll('input[name=gpoT]').forEach(r => r.onchange = gpoCommand);
$('#gpoPick').onclick = run(async () => {
  const ous = await allOus();
  const rows = ous.filter(o => !o.path.endsWith('(контейнер)')).map(o => ({ _dn: o.dn, 'Имя': o.path }));
  const pick = await groupPicker(rows, { title: 'OU для привязки политики', okText: 'Выбрать', hideIn: false, note: () => '',
    inSet: new Set() });
  if (!pick) return;
  pick.forEach(dn => { if (!gpoTargets.some(t => t.dn === dn)) gpoTargets.push({ dn, path: rows.find(r => r._dn === dn)['Имя'] }); });
  document.querySelector('input[name=gpoT][value=ou]').checked = true;
  drawGpoOus();
});
$('#gpoRefresh').onclick = run(loadGpoStatus);
$('#gpoApply').onclick = run(async () => {
  const ip = $('#gpoIp').value.trim();
  if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(ip)) return toast('Укажите IP сервера ADTool', true);
  const mode = gpoMode();
  if (mode === 'ou' && !gpoTargets.length) return toast('Выберите OU или «ко всему домену»', true);
  const where = mode === 'domain' ? 'ко всему домену' : mode === 'ou' ? 'к ' + gpoTargets.length + ' OU' : 'без привязки';
  if (!await confirmBox('Политика брандмауэра', 'Создать/обновить политику «разрешить всё входящее с ' + ip + '» и привязать ' + where + '? Выполнится на PDC, до 2 минут.')) return;
  const out = $('#gpoOut');
  out.classList.remove('hidden'); out.classList.remove('err-out'); out.textContent = 'Выполняю на PDC…';
  try {
    const j = await api('/api/settings/gpo/apply', { ip, targets: mode === 'ou' ? gpoTargets.map(t => t.dn) : [], nolink: mode === 'none' });
    out.textContent = 'PDC: ' + j.pdc + '\n\n' + j.output;
    out.classList.toggle('err-out', !j.ok);
    toast(j.ok ? 'Политика применена' : 'Политика не применена — смотрите вывод', !j.ok);
  } catch (e) {
    out.textContent = 'Ошибка: ' + e.message + '\n\nЕсли нет доступа к PDC по WMI/SMB — используйте «Сделать вручную» ниже.';
    out.classList.add('err-out');
  }
  await loadGpoStatus();
});
$('#gpoCopy').onclick = async () => toast(await copyText($('#gpoCmd').value) ? 'Команда скопирована' : 'Не удалось скопировать', false);
$('#gpoDl').onclick = run(async () => {
  const j = await api('/api/settings/gpo/script');
  download('ADTool-Firewall-GPO.ps1', '\ufeff' + j.text.replace(/\r?\n/g, '\r\n'), 'text/plain;charset=utf-8');
});
$('#ptForm').onsubmit = run(async e => {
  e.preventDefault();
  const h = $('#ptHost').value.trim(); if (!h) return;
  $('#ptOut').innerHTML = '<p class="muted">Проверяю…</p>';
  const j = await api('/api/settings/porttest?host=' + encodeURIComponent(h));
  $('#ptOut').innerHTML = '<p><b>' + esc(j.host) + '</b> <span class="muted">' + esc(j.ip) + '</span></p><ul class="ports">' +
    j.checks.map(([n, ok, t]) => '<li><span class="' + (ok ? 'st-ok' : 'st-no') + '">●</span> <b>' + esc(n) + '</b> <span class="muted">' + esc(t) + '</span></li>').join('') + '</ul>';
});

/* ---------- мастер подключения к домену ---------- */
// mode: 'first' — первый запуск (без входа), 'switch' — смена домена из настроек
async function sfetch(path, body) {
  const opt = { headers: { 'X-CSRF-Token': CSRF } };
  if (body !== undefined) { opt.method = 'POST'; opt.headers['Content-Type'] = 'application/json'; opt.body = JSON.stringify(body); }
  busy(true);
  try {
    const r = await fetch(path, opt);
    const j = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(j.error || ('HTTP ' + r.status));
    return j;
  } finally { busy(false); }
}

async function showSetup(mode) {
  const el = $('#setupCard');
  $('#login').classList.add('hidden'); $('#app').classList.add('hidden'); $('#setup').classList.remove('hidden');
  const first = mode === 'first';
  let g;
  try { g = await sfetch('/api/setup/guess'); } catch (e) { el.innerHTML = '<p class="err">' + esc(e.message) + '</p>'; return; }
  const st = { domain: first ? g.domain : '', dcs: [], group: g.group, org: g.org };
  const head = (n, text) => '<h1>' + (first ? 'Первичная настройка' : 'Подключение к другому домену') + '</h1>' +
    '<p class="muted">Шаг ' + n + ' из 2 · ' + text + '</p>';
  const cancel = first ? '' : '<button type="button" id="wzCancel">Отмена</button>';
  const bindCancel = () => { const c = $('#wzCancel'); if (c) c.onclick = () => { $('#setup').classList.add('hidden'); $('#app').classList.remove('hidden'); }; };

  const step1 = () => {
    el.innerHTML = head(1, 'домен') +
      (first ? '<p>Сайт ещё не подключён к Active Directory. Укажите домен — контроллеры найдутся сами.</p>' : '<p>Текущий домен: <b>' + esc(g.domain) + '</b></p>') +
      '<label>DNS-имя домена<input id="wzDomain" value="' + esc(st.domain) + '" placeholder="corp.local"></label>' +
      '<p class="muted small">Подсказка: на ПК в домене команда <code>echo %USERDNSDOMAIN%</code></p>' +
      '<div class="err" id="wzErr"></div><div class="wzbtns">' + cancel + '<button class="primary" id="wzFind">Найти контроллеры</button></div>';
    bindCancel();
    const go = run(async () => {
      $('#wzErr').textContent = '';
      st.domain = $('#wzDomain').value.trim().toLowerCase();
      if (!st.domain) { $('#wzErr').textContent = 'Введите имя домена'; return; }
      $('#wzFind').textContent = 'Ищу…';
      try { const j = await sfetch('/api/setup/discover', { domain: st.domain }); st.dcs = j.dcs; step2(); }
      catch (e) { $('#wzErr').textContent = e.message; $('#wzFind').textContent = 'Найти контроллеры'; }
    });
    $('#wzFind').onclick = go;
    $('#wzDomain').onkeydown = e => { if (e.key === 'Enter') { e.preventDefault(); go(); } };
    $('#wzDomain').focus();
  };

  const step2 = () => {
    const anySsl = st.dcs.some(d => d.ldaps);
    let pre = 0;
    const rows = st.dcs.map((d, i) => {
      const on = (anySsl ? d.ldaps : d.ldap) && pre++ < 2;
      const badge = d.ldaps ? '<span class="st-ok">● LDAPS</span>' : d.ldap ? '<span class="st-warn">● только LDAP 389</span>' : '<span class="st-no">● нет связи</span>';
      return '<label class="chk dcrow"><input type="checkbox" value="' + i + '"' + (on ? ' checked' : '') + (d.ldap ? '' : ' disabled') + '>' +
        '<span class="gpname"><b>' + esc(d.host) + '</b> <span class="muted">' + esc(d.ip) + '</span><br>' + badge +
        (d.ms !== null ? ' <span class="muted">· ' + d.ms + ' мс</span>' : '') + (d.near ? ' <span class="muted">· ваша подсеть</span>' : '') + '</span></label>';
    }).join('');
    el.innerHTML = head(2, 'контроллеры и проверка администратора') +
      '<p class="muted">Найдено контроллеров: ' + st.dcs.length + '. Отмечены ближайшие рабочие — первый будет основным.</p>' +
      '<div class="pick gp dcs">' + rows + '</div>' +
      (anySsl ? '' : '<p class="err">LDAPS (636) не отвечает ни на одном контроллере — не будет работать смена пароля. Включите сертификат на DC или продолжите по LDAP.</p>') +
      '<div class="wzgrid">' +
      '<label>Логин администратора домена<input id="wzLogin" autocomplete="username" placeholder="admin"></label>' +
      '<label>Пароль<input id="wzPass" type="password" autocomplete="current-password"></label>' +
      '</div>' +
      '<label>Группа доступа к сайту <span class="muted">(пусто — любой пользователь домена)</span><input id="wzGroup" value="' + esc(st.group) + '"></label>' +
      '<label class="chk"><input type="checkbox" id="wzMkGroup" checked> создать группу, если её нет, и добавить меня</label>' +
      '<label class="chk"><input type="checkbox" id="wzMkOu" checked> создать OU «' + esc(g.fired_ou) + '» и «' + esc(g.disabled_ou) + '», если их нет</label>' +
      '<label>Название организации <span class="muted">(заголовок «ADTool-…», можно пусто)</span><input id="wzOrg" value="' + esc(st.org) + '"></label>' +
      '<div class="err" id="wzErr"></div>' +
      '<div class="wzbtns"><button type="button" id="wzBack">← Назад</button>' + cancel + '<button class="primary" id="wzGo">Подключиться</button></div>';
    bindCancel();
    $('#wzBack').onclick = step1;
    const go = run(async () => {
      $('#wzErr').textContent = '';
      const servers = [...el.querySelectorAll('.dcs input:checked')].map(x => st.dcs[+x.value].host);
      if (!servers.length) { $('#wzErr').textContent = 'Отметьте хотя бы один контроллер'; return; }
      const useSsl = servers.every(h => st.dcs.find(d => d.host === h).ldaps);
      $('#wzGo').textContent = 'Проверяю…';
      try {
        const j = await sfetch('/api/setup/apply', { domain: st.domain, servers, use_ssl: useSsl,
          login: $('#wzLogin').value.trim(), password: $('#wzPass').value, group: $('#wzGroup').value.trim(), org: $('#wzOrg').value.trim(),
          create_group: $('#wzMkGroup').checked, create_ous: $('#wzMkOu').checked });
        el.innerHTML = '<div class="wzok"><h1><i class="lamp on big"></i>Подключение успешно</h1>' +
          '<p>Сайт подключён к домену <b>' + esc(st.domain) + '</b>.</p>' +
          '<p class="muted">Контроллеры: ' + servers.map(esc).join(', ') + ' · ' + (useSsl ? 'LDAPS' : 'LDAP') + '</p>' +
          (j.notes && j.notes.length ? '<p class="muted">Сделано: ' + j.notes.map(esc).join(', ') + '</p>' : '') +
          (j.relogin ? '<p>Все пользователи вышли. Войдите заново уже в новый домен.</p>' : '') +
          '<div class="btns"><button id="wzDone" class="primary">' + (j.relogin ? 'Ко входу' : 'Начать работу') + '</button></div></div>';
        $('#wzDone').onclick = () => {
          if (j.relogin) { CSRF = ''; showLogin(); $('#lErr').textContent = ''; }
          else location.reload();
        };
        $('#wzDone').focus();
      } catch (e) { $('#wzErr').textContent = e.message; $('#wzGo').textContent = 'Подключиться'; }
    });
    $('#wzGo').onclick = go;
    $('#wzPass').onkeydown = e => { if (e.key === 'Enter') { e.preventDefault(); go(); } };
    $('#wzLogin').focus();
  };
  step1();
}

$('#domSwitch').onclick = () => showSetup('switch');
$('#orgIn').oninput = () => { $('#orgPrev').textContent = $('#orgIn').value.trim(); };
$('#orgForm').onsubmit = async e => {
  e.preventDefault();
  try {
    const j = await sfetch('/api/settings/org', { org: $('#orgIn').value });
    window.ME.title = j.title; setTitle(j.title); $('#orgPrev').textContent = j.org;
    toast('Название сохранено');
  } catch (err) { toast(err.message, true); }
};
$('#domReset').onclick = async () => {
  if (!await confirmBox('Сбросить привязку', 'Вы уверены? Сайт отключится от домена, все пользователи выйдут. Дальше откроется мастер подключения.')) return;
  try { await sfetch('/api/setup/reset', {}); } catch (e) { toast(e.message, true); return; }
  CSRF = ''; window.ME = null; showSetup('first');
};

/* ---------- старт ---------- */
let EXTRAS = [];
function initSearchExtras() {
  if (EXTRAS.length) { EXTRAS.forEach(x => x.refresh()); return; }
  EXTRAS = [
    searchExtras('#uSearch', '#uQ', 'users', async q => { uQuery = q; await searchUsers(); }),
    searchExtras('#cSearch', '#cQ', 'computers', async q => { cQuery = q; await searchComps(); }),
    searchExtras('#gSearch', '#gQ', 'groups', async () => { await searchGroups(); }),
  ];
}
function setTitle(t) { if (!t) return; document.title = t; $('#lTitle').textContent = t; $('#hTitle').textContent = t; }
fetch('/api/info').then(r => r.json()).then(j => {
  setTitle(j.title);
  if (j.configured === false) showSetup('first');
  else showApp().catch(() => showLogin());
}).catch(() => showLogin());
