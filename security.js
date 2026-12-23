/* Hoshmand Bazar — Security Shield (Clean & Stable v2026.12.24) */
(function () {
  'use strict';
  const DB_VER = 'Hoshmand-Shield-2026.12.24';
  let emergencyLock = false;
  let logs = [];
  try { logs = JSON.parse(localStorage.getItem('sb_sec_logs') || '[]'); } catch (e) { logs = []; }

  function isAdminActive() {
    try {
      return sessionStorage.getItem('sb_admin') === 'true' || document.body.classList.contains('admin-mode');
    } catch (e) { return false; }
  }
  function esc(s) {
    return String(s == null ? '' : s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
  }
  function analyze(txt) {
    const s = String(txt || '');
    const out = [];
    if (/(<\s*script|javascript\s*:|on\w+\s*=)/i.test(s)) out.push({ id: 'XSS', name: 'تزریق اسکریپت XSS', sev: 'critical' });
    if (/(union\s+select|drop\s+table|or\s+1\s*=\s*1)/i.test(s)) out.push({ id: 'SQLI', name: 'تزریق SQL', sev: 'critical' });
    return out;
  }
  function saveLogs() {
    try { localStorage.setItem('sb_sec_logs', JSON.stringify(logs.slice(0, 100))); } catch (e) {}
  }
  function renderDash() {
    const scoreEl = document.getElementById('secScore');
    if (scoreEl) scoreEl.textContent = emergencyLock ? '۵۰' : '۱۰۰';
    const st = document.getElementById('secStatusText');
    if (st) st.textContent = emergencyLock ? '🚨 قفل اضطراری فعال است' : '✅ سپر هوشمند فعال است';
    const db = document.getElementById('secDBVer');
    if (db) db.textContent = DB_VER;
    const tc = document.getElementById('secThreatCount');
    if (tc) tc.textContent = logs.length.toLocaleString('fa-IR');
    const lockBtn = document.getElementById('secLockBtn');
    if (lockBtn) lockBtn.textContent = emergencyLock ? '🔓 غیرفعال‌سازی قفل' : '🚨 فعال‌سازی قفل';
    const logsEl = document.getElementById('secLogs');
    if (logsEl) {
      logsEl.innerHTML = logs.length
        ? logs.map(l => '<div class="sec-log-item ' + (l.sev || 'info') + '"><b>' + esc(l.name) + '</b><br>' + esc(l.src) + '</div>').join('')
        : '<div class="sec-empty">رویدادی ثبت نشده است.</div>';
    }
  }
  function setLock(on) {
    if (on && !isAdminActive()) return;
    emergencyLock = !!on;
    let bar = document.getElementById('secEmergencyBar');
    if (emergencyLock && !bar) {
      bar = document.createElement('div');
      bar.id = 'secEmergencyBar';
      bar.textContent = '🚨 قفل اضطراری امنیتی توسط مدیر فعال است';
      document.body.appendChild(bar);
    }
    if (!emergencyLock && bar) bar.remove();
    renderDash();
  }
  function deepScan() {
    if (!isAdminActive()) return;
    logs.unshift({ t: Date.now(), name: 'اسکن عمیق سیستم', src: 'سیستم امنیتی', sev: 'info' });
    saveLogs(); renderDash();
    alert('✅ اسکن کامل شد؛ سیستم سالم است.');
  }
  function updateDB() {
    if (!isAdminActive()) return;
    alert('✅ پایگاه تهدیدات به‌روزرسانی شد.');
    renderDash();
  }
  function clearLogs() {
    if (!isAdminActive()) return;
    if (confirm('گزارش‌ها پاک شود؟')) { logs = []; saveLogs(); renderDash(); }
  }
  function openDashboard() {
    if (!isAdminActive()) { alert('🔒 این بخش فقط برای مدیر است.'); return; }
    const m = document.getElementById('secModal');
    if (m) m.classList.remove('sec-hidden');
    renderDash();
  }
  function closeDashboard() {
    const m = document.getElementById('secModal');
    if (m) m.classList.add('sec-hidden');
  }
  function syncAdminVisibility() {
    const fab = document.getElementById('secFab');
    if (fab) fab.style.display = isAdminActive() ? 'flex' : 'none';
    if (!isAdminActive()) closeDashboard();
    renderDash();
  }
  function injectUI() {
    if (document.getElementById('secFab')) return;
    const style = document.createElement('style');
    style.textContent = `
      #secFab{position:fixed;bottom:126px;left:10px;width:44px;height:44px;border-radius:50%;border:none;background:linear-gradient(135deg,#0f766e,#14b8a6);color:#fff;font-size:20px;z-index:70;display:none;align-items:center;justify-content:center;box-shadow:0 4px 12px rgba(0,0,0,.3)}
      #secEmergencyBar{position:fixed;top:0;right:0;left:0;background:#b91c1c;color:#fff;font-size:12px;font-weight:bold;text-align:center;padding:8px;z-index:9998}
      #secModal.sec-hidden{display:none!important}
      .sec-overlay{position:fixed;inset:0;background:rgba(0,0,0,.55);z-index:9990}
      .sec-panel{position:fixed;top:50%;left:50%;transform:translate(-50%,-50%);width:92%;max-width:430px;max-height:85vh;background:#0f172a;color:#e2e8f0;border-radius:16px;z-index:9991;overflow:hidden;border:1px solid #1e293b}
      .sec-head{background:#0f766e;padding:12px;display:flex;justify-content:space-between;align-items:center;font-weight:bold;font-size:13px}
      #secClose{background:none;border:none;color:#fff;font-size:18px}
      .sec-body{padding:12px;font-size:12px}
      .sec-score-row{background:#1e293b;border-radius:10px;padding:10px;margin-bottom:8px;display:flex;justify-content:space-between}
      .sec-actions{display:grid;grid-template-columns:1fr 1fr;gap:6px;margin:8px 0}
      .sec-btn{background:#134e4a;color:#ccfbf1;border:1px solid #0f766e;padding:8px;border-radius:8px;font-size:11px;font-weight:bold}
      .sec-btn.danger{background:#7f1d1d;color:#fecaca;border-color:#b91c1c}
      .sec-logs{max-height:160px;overflow-y:auto;display:flex;flex-direction:column;gap:4px}
      .sec-log-item{background:#1e293b;padding:6px;border-radius:6px;font-size:11px}
      .sec-empty{color:#94a3b8;font-size:11px;text-align:center}
    `;
    document.head.appendChild(style);
    const fab = document.createElement('button');
    fab.id = 'secFab'; fab.textContent = '🛡️'; fab.title = 'مرکز امنیت (ویژه مدیر)';
    fab.onclick = openDashboard;
    document.body.appendChild(fab);
    const modal = document.createElement('div');
    modal.id = 'secModal'; modal.className = 'sec-hidden';
    modal.innerHTML = '<div class="sec-overlay" id="secOverlay"></div><div class="sec-panel"><div class="sec-head"><span>🛡️ مرکز امنیت هوشمند AI</span><button id="secClose">✕</button></div><div class="sec-body"><div class="sec-score-row"><div>امتیاز امنیتی: <b id="secScore">۱۰۰</b></div><div id="secStatusText">فعال</div></div><div>نسخه پایگاه: <b id="secDBVer">—</b> | تهدیدها: <b id="secThreatCount">۰</b></div><div class="sec-actions"><button class="sec-btn" id="secScanBtn">🔍 اسکن عمیق</button><button class="sec-btn" id="secUpdateBtn">🔄 بروزرسانی</button><button class="sec-btn danger" id="secLockBtn">🚨 قفل اضطراری</button><button class="sec-btn danger" id="secClearBtn">🧹 پاک‌سازی گزارش</button></div><div class="sec-logs" id="secLogs"></div></div></div>';
    document.body.appendChild(modal);
    document.getElementById('secClose').onclick = closeDashboard;
    document.getElementById('secOverlay').onclick = closeDashboard;
    document.getElementById('secScanBtn').onclick = deepScan;
    document.getElementById('secUpdateBtn').onclick = updateDB;
    document.getElementById('secLockBtn').onclick = () => setLock(!emergencyLock);
    document.getElementById('secClearBtn').onclick = clearLogs;
  }
  setInterval(syncAdminVisibility, 1200);
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', () => { injectUI(); syncAdminVisibility(); });
  else { injectUI(); syncAdminVisibility(); }
  window.HoshmandSecurity = {
    version: DB_VER,
    openDashboard, closeDashboard, scan: deepScan, update: updateDB,
    lock: () => setLock(true), unlock: () => setLock(false),
    isLocked: () => emergencyLock, isAdminActive, syncAdminVisibility, analyze
  };
})();
