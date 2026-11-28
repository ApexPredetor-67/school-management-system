/* DAV PS KKP portal: notification bell, pop-up toasts, count-up numbers, progress animation, confetti. No dependencies. */
(function () {
  'use strict';
  const $ = (s, r) => (r || document).querySelector(s);
  const $$ = (s, r) => Array.from((r || document).querySelectorAll(s));
  const esc = s => String(s == null ? '' : s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const store = { get(k) { try { return localStorage.getItem(k); } catch (e) { return null; } }, set(k, v) { try { localStorage.setItem(k, v); } catch (e) {} } };

  /* ---- notifications ---- */
  const btn = $('#bell-btn'), panel = $('#bell-panel'), list = $('#bell-list'), toasts = $('#toasts');
  const badges = $$('[data-unread-badge]');
  let lastToast = parseInt(store.get('dav_last_toast') || '0', 10) || 0;
  let polling = false;

  function setUnread(n) { badges.forEach(b => { b.textContent = n > 99 ? '99+' : n; b.hidden = !n; }); }
  function noteHtml(i) {
    return '<a class="note note-' + esc(i.level) + (i.read ? '' : ' unread') + (i.resolved ? ' resolved' : '') + '" href="' + esc(i.link) + '">' +
      '<span class="note-ic">' + esc(i.icon) + '</span><div><b>' + esc(i.title) + '</b><p>' + esc(i.body) + '</p><time>' + esc(i.ago) + '</time></div></a>';
  }
  function renderList(items) {
    if (!list) return;
    list.innerHTML = items.length ? items.map(noteHtml).join('') : '<div class="bell-empty">🎉 You are all caught up.</div>';
  }
  function toast(i) {
    if (!toasts) return;
    const el = document.createElement('div');
    el.className = 'toast toast-' + i.level; el.setAttribute('role', 'status');
    el.innerHTML = '<span class="toast-ic">' + esc(i.icon) + '</span><div><strong>' + esc(i.title) + '</strong><p>' + esc(i.body) + '</p></div><button type="button" aria-label="Dismiss">×</button>';
    const close = () => { el.classList.add('out'); setTimeout(() => el.remove(), 260); };
    el.addEventListener('click', e => { if (e.target.tagName === 'BUTTON') { close(); return; } location.href = i.link; });
    toasts.appendChild(el); setTimeout(close, 9000);
    if (btn) { btn.classList.remove('ring'); void btn.offsetWidth; btn.classList.add('ring'); }
  }
  async function poll() {
    if (polling || document.hidden) return; polling = true;
    try {
      const r = await fetch('/api/notifications?limit=10', { cache: 'no-store', credentials: 'same-origin' });
      if (!r.ok || !(r.headers.get('content-type') || '').includes('json')) return;
      const d = await r.json();
      setUnread(d.unread); renderList(d.items);
      const fresh = d.items.filter(i => !i.read && i.id > lastToast && (lastToast || Date.now() - Date.parse(i.created_at) < 30 * 60 * 1000)).sort((a, b) => a.id - b.id).slice(-3);
      fresh.forEach(toast);
      if (d.latest_id > lastToast) { lastToast = d.latest_id; store.set('dav_last_toast', String(lastToast)); }
    } catch (e) { /* offline: try again later */ } finally { polling = false; }
  }
  if (btn && panel) {
    btn.addEventListener('click', e => {
      e.stopPropagation(); const open = panel.hidden; panel.hidden = !open; btn.setAttribute('aria-expanded', open ? 'true' : 'false'); if (open) poll();
    });
    document.addEventListener('click', e => { if (!panel.hidden && !panel.contains(e.target)) { panel.hidden = true; btn.setAttribute('aria-expanded', 'false'); } });
    document.addEventListener('keydown', e => { if (e.key === 'Escape') { panel.hidden = true; btn.setAttribute('aria-expanded', 'false'); } });
    const all = $('#bell-readall');
    if (all) all.addEventListener('click', async () => {
      try { await fetch('/api/notifications/read', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ all: true }) }); } catch (e) {}
      poll();
    });
  }
  if (btn) { poll(); setInterval(poll, 30000); document.addEventListener('visibilitychange', () => { if (!document.hidden) poll(); }); }

  /* ---- little delights (respect reduced-motion) ---- */
  const calm = window.matchMedia && matchMedia('(prefers-reduced-motion: reduce)').matches;
  function countUp(el) {
    const end = parseFloat(el.dataset.count); if (isNaN(end) || calm) return;
    const money = el.dataset.money === '1', t0 = performance.now(), dur = 800;
    const fmt = v => money ? '₹' + Math.round(v).toLocaleString('en-IN') : String(Math.round(v));
    (function f(t) { const k = Math.min(1, (t - t0) / dur), e = 1 - Math.pow(1 - k, 3); el.textContent = fmt(end * e); if (k < 1) requestAnimationFrame(f); else el.textContent = fmt(end); })(t0);
  }
  function confetti() {
    if (calm) return; const colors = ['#4f6fe8', '#1b9a68', '#e8a82d', '#df5a5a', '#7a93f5'];
    for (let i = 0; i < 46; i++) {
      const c = document.createElement('i'); c.className = 'confetti';
      c.style.left = Math.random() * 100 + 'vw'; c.style.background = colors[i % colors.length];
      c.style.animationDuration = 2.2 + Math.random() * 2.2 + 's'; c.style.animationDelay = Math.random() * .6 + 's';
      c.style.transform = 'rotate(' + Math.random() * 360 + 'deg)'; document.body.appendChild(c); setTimeout(() => c.remove(), 5500);
    }
  }
  document.addEventListener('DOMContentLoaded', () => {
    $$('[data-count]').forEach(countUp);
    requestAnimationFrame(() => $$('.bar>i[data-w]').forEach(i => { i.style.width = i.dataset.w + '%'; }));
    $$('.ring[data-p]').forEach(r => r.style.setProperty('--p', r.dataset.p));
    const c = $('[data-confetti]');
    if (c) { const k = 'dav_confetti_' + c.dataset.confetti; try { if (!sessionStorage.getItem(k)) { sessionStorage.setItem(k, '1'); confetti(); } } catch (e) { confetti(); } }
    /* payment dialog (Fee Center) */
    $$('[data-pay]').forEach(b => b.addEventListener('click', () => {
      const d = $('#pay-dialog'); if (!d) return;
      const set = (n, v) => { const f = d.querySelector('[name=' + n + ']'); if (f) f.value = v; };
      set('student_id', b.dataset.sid); set('term_key', b.dataset.term); set('amount', b.dataset.balance);
      $('#pay-who', d).textContent = b.dataset.name + ' · ' + b.dataset.termLabel; $('#pay-balance', d).textContent = b.dataset.balanceFmt;
      const sel = d.querySelector('[name=parent_id]'); sel.innerHTML = '<option value="">— not recorded —</option>';
      try { JSON.parse(b.dataset.parents || '[]').forEach(p => { const o = document.createElement('option'); o.value = p.id; o.textContent = p.name; sel.appendChild(o); }); if (sel.options.length === 2) sel.selectedIndex = 1; } catch (e) {}
      d.querySelector('[name=amount]').max = b.dataset.balance; d.showModal();
    }));
    $$('[data-close-dialog]').forEach(b => b.addEventListener('click', () => b.closest('dialog').close()));
    $$('[data-confirm]').forEach(f => f.addEventListener('submit', e => { if (!confirm(f.dataset.confirm)) e.preventDefault(); }));
  });
})();
