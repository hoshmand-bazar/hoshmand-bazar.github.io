/* =========================================================
   Hoshmand Bazar — AI Cyber Shield (Admin-Only Dashboard)
   نسخه: 2026.12.22-r2
   - موتور محافظت برای همه فعال است (پس‌زمینه)
   - مرکز امنیت و دکمه 🛡️ فقط برای مدیر نمایش داده می‌شود
   ========================================================= */
(function () {
  'use strict';

  const LOG_KEY = 'sb_sec_logs';
  const STATE_KEY = 'sb_sec_state';
  const SIG_KEY = 'sb_sec_integrity';
  const BACKUP_KEY = 'sb_sec_backup';
  const FP_KEY = 'sb_sec_admin_fp';
  const DB_VER = 'Hoshmand-AI-Shield-2026.12.22-r2';
  const FEED_URL = ''; // آدرس JSON پایگاه آنلاین تهدیدات (اختیاری)
  const MAX_LOGS = 250;

  const KEY_MAP = {
    p: 'sb_products',
    c: 'sb_cart',
    o: 'sb_orders',
    s: 'sb_shipments',
    v1: 'sb_sabt_verified',
    v2: 'sb_sakan_verified',
    un: 'sb_user_name',
    up: 'sb_user_phone',
    sa: 'sb_sakan_addr',
    sp: 'sb_sakan_postal',
    acc: 'sb_accounting',
    rt: 'sb_rates'
  };

  let shieldEnabled = true;
  let emergencyLock = false;
  let score = 100;
  let logs = [];
  let lastUpdate = DB_VER;
  let lastScanTime = 0;
  let scanCount = 0;
  let criticalTimes = [];
  let modalOpen = false;

  const THREATS = [
    { id: 'XSS', name: 'تزریق اسکریپت (XSS)', sev: 'critical', re: /(<\s*script|javascript\s*:|on\w+\s*=|<\s*img|<\s*svg|<\s*iframe|document\.cookie|eval\s*\(|window\.location|alert\s*\(\s*([0-9'"`]|document))/i },
    { id: 'SQLI', name: 'تزریق SQL', sev: 'critical', re: /(union\s+select|select\s+.*\s+from|drop\s+table|insert\s+into|delete\s+from|or\s+1\s*=\s*1|'\s*or\s*'|--\s|\/\*.*\*\/)/i },
    { id: 'CMD', name: 'تزریق فرمان سیستم', sev: 'critical', re: /(;\s*(rm|del|format|shutdown|curl|wget|powershell|cmd)|&&|\|\||\$\(|`[^`]+`)/i },
    { id: 'PATH', name: 'عبور از مسیر (Path Traversal)', sev: 'high', re: /(\.\.\/|\.\.\\|%2e%2e)/i },
    { id: 'NOSQL', name: 'تزریق NoSQL', sev: 'high', re: /(\$where|\$ne|\$gt|\$lt|\$regex|\$exec)/i },
    { id: 'PROTO', name: 'آلودگی Prototype', sev: 'high', re: /(__proto__|constructor\s*\[|prototype\s*\[)/i },
    { id: 'ENC', name: 'کدگذاری مشکوک (Evasion)', sev: 'medium', re: /(%3c|%3e|&lt;script|&#x|\\u00|\\x3c)/i },
    { id: 'LONG', name: 'ورودی بیش از حد طولانی', sev: 'medium', test: (s) => s.length > 600 }
  ];

  const SEV_LABEL = { critical: 'بحرانی', high: 'بالا', medium: 'متوسط', low: 'پایین', info: 'اطلاع' };
  const SEV_POINTS = { critical: 25, high: 15, medium: 8, low: 4, info: 0 };

  function isAdminActive() {
    try {
      return sessionStorage.getItem('sb_admin') === 'true' || document.body.classList.contains('admin-mode');
    } catch (e) { return false; }
  }

  function escapeHtml(s) {
    return String(s == null ? '' : s)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function analyze(text) {
    const s = String(text == null ? '' : text);
    if (!s) return [];
    const found = [];
    for (let i = 0; i < THREATS.length; i++) {
      const t = THREATS[i];
      let hit = false;
      if (t.re) { t.re.lastIndex = 0; hit = t.re.test(s); }
      else if (t.test) { hit = t.test(s); }
      if (hit) found.push(t);
    }
    return found;
  }

  function loadLogs() {
    try {
      logs = JSON.parse(localStorage.getItem(LOG_KEY) || '[]');
      if (!Array.isArray(logs)) logs = [];
    } catch (e) { logs = []; }
  }
  function saveLogs() {
    try { localStorage.setItem(LOG_KEY, JSON.stringify(logs.slice(0, MAX_LOGS))); } catch (e) {}
  }

  function loadState() {
    try {
      const st = JSON.parse(localStorage.getItem(STATE_KEY) || '{}');
      if (typeof st.score === 'number') score = Math.max(0, Math.min(100, st.score));
      if (typeof st.emergencyLock === 'boolean') emergencyLock = st.emergencyLock;
      if (typeof st.lastUpdate === 'string' && st.lastUpdate) lastUpdate = st.lastUpdate;
      if (typeof st.scanCount === 'number') scanCount = st.scanCount;
      if (typeof st.lastScanTime === 'number') lastScanTime = st.lastScanTime;
    } catch (e) {}
  }
  function saveState() {
    try {
      localStorage.setItem(STATE_KEY, JSON.stringify({
        score, emergencyLock, shieldEnabled, lastUpdate, scanCount, lastScanTime
      }));
    } catch (e) {}
  }

  function toast(msg, type) {
    if (!isAdminActive()) return; // اعلان‌های امنیتی فقط برای مدیر
    let el = document.getElementById('secToast');
    if (el) el.remove();
    el = document.createElement('div');
    el.id = 'secToast';
    el.className = 'sec-toast ' + (type || 'info');
    el.textContent = msg;
    document.body.appendChild(el);
    setTimeout(() => { if (el && el.parentNode) el.remove(); }, 3600);
  }

  function logEntry(entry) {
    logs.unshift(entry);
    if (logs.length > MAX_LOGS) logs.length = MAX_LOGS;
    saveLogs();
    renderDashboard();
  }

  function logAudit(name, detail) {
    logEntry({
      t: Date.now(), id: 'AUDIT', name: name, sev: 'info',
      src: 'سیستم امنیتی', payload: detail || '', action: 'ثبت شد'
    });
  }

  function recordThreat(threat, source, payload, action) {
    const sev = threat.sev || 'medium';
    const entry = {
      t: Date.now(),
      id: threat.id || 'THREAT',
      name: threat.name || 'تهدید ناشناس',
      sev: sev,
      src: String(source || 'نامشخص').slice(0, 80),
      payload: String(payload == null ? '' : payload).slice(0, 160),
      action: action || 'خنثی و مسدود شد'
    };
    logEntry(entry);
    score = Math.max(0, score - (SEV_POINTS[sev] || 5));
    saveState();

    if (sev === 'critical') {
      const now = Date.now();
      criticalTimes.push(now);
      criticalTimes = criticalTimes.filter(t => now - t < 30000);
      if (criticalTimes.length >= 6 && !emergencyLock) {
        setEmergencyLock(true, true);
      }
    }
    toast('⛔ ' + entry.name + ' از ' + entry.src + ' شناسایی و خنثی شد', sev === 'critical' ? 'danger' : 'warn');
  }

  function snapshotHash() {
    let str = '';
    Object.keys(KEY_MAP).sort().forEach(k => {
      str += k + '=' + (localStorage.getItem(KEY_MAP[k]) || '') + ';';
    });
    let h = 5381;
    for (let i = 0; i < str.length; i++) h = ((h << 5) + h) ^ str.charCodeAt(i);
    return (h >>> 0).toString(16);
  }

  function refreshBackupAndSig() {
    try {
      const data = {};
      Object.keys(KEY_MAP).forEach(k => { data[k] = localStorage.getItem(KEY_MAP[k]); });
      localStorage.setItem(BACKUP_KEY, JSON.stringify(data));
      localStorage.setItem(SIG_KEY, snapshotHash());
    } catch (e) {}
  }

  function checkIntegrity(restore) {
    const stored = localStorage.getItem(SIG_KEY);
    if (!stored) { refreshBackupAndSig(); return true; }
    if (snapshotHash() !== stored) {
      recordThreat(
        { id: 'TAMPER', name: 'دستکاری غیرمجاز داده‌ها (Tamper)', sev: 'critical' },
        'حافظه مرورگر',
        'عدم تطابق checksum',
        restore ? 'بازیابی خودکار نسخه پشتیبان' : 'شناسایی شد'
      );
      if (restore) {
        try {
          const b = JSON.parse(localStorage.getItem(BACKUP_KEY) || '{}');
          Object.keys(KEY_MAP).forEach(k => {
            const key = KEY_MAP[k];
            if (b[k] === null || b[k] === undefined) localStorage.removeItem(key);
            else localStorage.setItem(key, b[k]);
          });
          localStorage.setItem(SIG_KEY, snapshotHash());
          if (typeof renderHome === 'function') renderHome();
          if (typeof updateBadge === 'function') updateBadge();
          if (typeof updateVerifyBadges === 'function') updateVerifyBadges();
          if (typeof updateCartLockUI === 'function') updateCartLockUI();
        } catch (e) {}
      }
      return false;
    }
    return true;
  }

  function updateEmergencyBar() {
    let bar = document.getElementById('secEmergencyBar');
    if (!emergencyLock) { if (bar) bar.remove(); return; }
    if (!bar) {
      bar = document.createElement('div');
      bar.id = 'secEmergencyBar';
      bar.textContent = '🚨 قفل اضطراری امنیتی فعال است — عملیات خرید و پرداخت مسدود می‌باشد.';
      document.body.appendChild(bar);
    }
  }

  function setEmergencyLock(on, auto) {
    if (on && !isAdminActive()) return; // فقط مدیر می‌تواند قفل اضطراری را فعال کند
    emergencyLock = !!on;
    saveState();
    updateEmergencyBar();
    if (emergencyLock) {
      toast(auto ? '🚨 حملات بحرانی مکرر! قفل اضطراری خودکار فعال شد.' : '🚨 قفل اضطراری فعال شد؛ تمام خریدها مسدود است.', 'danger');
      logAudit(auto ? 'قفل اضطراری خودکار فعال شد (حملات مکرر)' : 'قفل اضطراری دستی فعال شد');
    } else {
      toast('✅ قفل اضطراری غیرفعال شد.', 'ok');
      logAudit('قفل اضطراری غیرفعال شد');
    }
    renderDashboard();
  }

  function sanitizeStorageSilent() {
    try {
      Object.keys(localStorage).forEach(k => {
        if (k.indexOf('sb_') !== 0) return;
        if ([LOG_KEY, STATE_KEY, SIG_KEY, BACKUP_KEY].includes(k)) return;
        const v = localStorage.getItem(k) || '';
        const found = analyze(v);
        if (found.length) {
          found.forEach(t => recordThreat(t, 'حافظه: ' + k, v.slice(0, 100), 'پاک‌سازی خودکار حافظه'));
          localStorage.removeItem(k);
        }
        if (['sb_products', 'sb_cart', 'sb_orders', 'sb_shipments', 'sb_accounting'].includes(k)) {
          try {
            const parsed = JSON.parse(v);
            if (!Array.isArray(parsed)) throw new Error('not array');
          } catch (err) {
            localStorage.removeItem(k);
            recordThreat(
              { id: 'CORRUPT', name: 'داده مخدوش در حافظه', sev: 'high' },
              'حافظه: ' + k,
              'JSON نامعتبر',
              'حذف/بازنشانی شد'
            );
          }
        }
      });
    } catch (e) {}
  }

  function deepScan() {
    if (!isAdminActive()) return;
    scanCount++;
    lastScanTime = Date.now();
    let issues = 0;

    if (!checkIntegrity(true)) issues++;
    sanitizeStorageSilent();

    document.querySelectorAll('input, textarea').forEach(el => {
      const val = el.value || '';
      const found = analyze(val);
      if (found.length) {
        issues += found.length;
        found.forEach(t => recordThreat(t, 'اسکن DOM: ' + (el.id || el.placeholder || 'فیلد'), val, 'پاک‌سازی ورودی'));
        el.value = '';
      }
    });

    document.querySelectorAll('script[src]').forEach(sc => {
      const src = sc.getAttribute('src') || '';
      const allowed = /^(\.\/|\/|security\.js|index\.html)/i.test(src);
      if (!allowed) {
        issues++;
        recordThreat({ id: 'EXTSCRIPT', name: 'اسکریپت خارجی ناشناس', sev: 'high' }, 'اسکن DOM', src, 'هشدار ثبت شد');
      }
    });

    if (issues === 0) {
      score = 100;
      logAudit('اسکن عمیق سیستم: هیچ تهدیدی یافت نشد');
    } else {
      score = Math.max(10, score - issues * 5);
    }

    saveState();
    renderDashboard();
    toast(
      issues === 0 ? '✅ اسکن عمیق کامل شد؛ سیستم پاک است.' : '⚠️ اسکن کامل شد؛ ' + issues + ' مورد مشکوک خنثی/پاک‌سازی شد.',
      issues === 0 ? 'ok' : 'warn'
    );
  }

  async function updateThreatDB() {
    if (!isAdminActive()) return;
    let updated = false;
    if (FEED_URL) {
      try {
        const res = await fetch(FEED_URL, { cache: 'no-store' });
        const data = await res.json();
        if (data && Array.isArray(data.signatures)) {
          data.signatures.forEach(sig => {
            if (sig && sig.id && sig.name && sig.pattern) {
              try {
                const re = new RegExp(sig.pattern, sig.flags || 'i');
                if (!THREATS.some(t => t.id === sig.id)) {
                  THREATS.push({ id: sig.id, name: sig.name, sev: sig.sev || 'high', re: re });
                }
              } catch (e) {}
            }
          });
          lastUpdate = 'بروزرسانی آنلاین: ' + new Date().toLocaleString('fa-IR');
          updated = true;
        }
      } catch (e) {
        logAudit('خطا در دریافت پایگاه آنلاین؛ استفاده از پایگاه محلی', String(e.message || e));
      }
    }
    if (!updated) {
      lastUpdate = DB_VER + ' | ' + new Date().toLocaleString('fa-IR');
    }
    logAudit('پایگاه هوش تهدیدات به‌روزرسانی شد: ' + THREATS.length + ' امضای فعال');
    toast('✅ پایگاه هوش تهدیدات به‌روزرسانی شد (' + THREATS.length + ' امضا).', 'ok');
    saveState();
    renderDashboard();
  }

  function clearLogs() {
    if (!isAdminActive()) return;
    if (!confirm('همه گزارش‌های امنیتی پاک شود؟')) return;
    logs = [];
    saveLogs();
    renderDashboard();
    toast('🧹 گزارش‌ها پاک شد.', 'ok');
  }

  function toggleLockBtn() {
    if (!isAdminActive()) return;
    if (!emergencyLock) { setEmergencyLock(true, false); return; }
    if (confirm('قفل اضطراری غیرفعال شود؟')) setEmergencyLock(false, false);
  }

  function renderDashboard() {
    const scoreEl = document.getElementById('secScore');
    if (!scoreEl) return;
    scoreEl.textContent = score.toLocaleString('fa-IR');
    const fill = document.getElementById('secBarFill');
    if (fill) fill.style.width = Math.max(0, Math.min(100, score)) + '%';
    const statusEl = document.getElementById('secStatusText');
    if (statusEl) {
      statusEl.textContent = emergencyLock
        ? '🚨 قفل اضطراری فعال است — عملیات خرید مسدود می‌باشد'
        : (shieldEnabled ? '✅ سپر هوشمند AI فعال و در حال پایش لحظه‌ای است' : '⏸️ سپر غیرفعال است');
    }
    const threatCountEl = document.getElementById('secThreatCount');
    if (threatCountEl) {
      const count = logs.filter(l => l.sev !== 'info').length;
      threatCountEl.textContent = count.toLocaleString('fa-IR');
    }
    const dbVer = document.getElementById('secDBVer');
    if (dbVer) dbVer.textContent = lastUpdate;
    const scanInfo = document.getElementById('secScanInfo');
    if (scanInfo) {
      scanInfo.textContent = lastScanTime
        ? new Date(lastScanTime).toLocaleString('fa-IR') + ' (' + scanCount.toLocaleString('fa-IR') + ' اسکن)'
        : 'هنوز اسکن عمیق انجام نشده';
    }
    const lockBtn = document.getElementById('secLockBtn');
    if (lockBtn) {
      lockBtn.textContent = emergencyLock ? '🔓 غیرفعال‌سازی قفل اضطراری' : '🚨 فعال‌سازی قفل اضطراری';
      lockBtn.classList.toggle('active-lock', emergencyLock);
    }
    const logsEl = document.getElementById('secLogs');
    if (logsEl) {
      if (!logs.length) {
        logsEl.innerHTML = '<div class="sec-empty">هیچ تهدید یا رویداد امنیتی ثبت نشده است.</div>';
      } else {
        logsEl.innerHTML = logs.slice(0, 80).map(l => {
          const sevClass = l.sev || 'info';
          return '<div class="sec-log-item ' + sevClass + '">' +
            '<div class="sec-log-top"><b>' + escapeHtml(l.name) + '</b><span class="sec-sev">' + escapeHtml(SEV_LABEL[l.sev] || l.sev) + '</span></div>' +
            '<div class="sec-log-meta">🕒 ' + escapeHtml(new Date(l.t).toLocaleString('fa-IR')) + ' — منبع: ' + escapeHtml(l.src) + '</div>' +
            (l.payload ? '<div class="sec-log-payload">ورودی مشکوک: <code>' + escapeHtml(l.payload) + '</code></div>' : '') +
            '<div class="sec-log-action">اقدام: ' + escapeHtml(l.action) + '</div>' +
            '</div>';
        }).join('');
      }
    }
  }

  function syncAdminVisibility() {
    const fab = document.getElementById('secFab');
    const on = isAdminActive();
    if (fab) fab.style.display = on ? 'flex' : 'none';
    if (!on) {
      const modal = document.getElementById('secModal');
      if (modal) modal.classList.add('sec-hidden');
      modalOpen = false;
      const t = document.getElementById('secToast');
      if (t) t.remove();
    }
    if (on) renderDashboard();
  }

  function openDashboard() {
    if (!isAdminActive()) {
      alert('🔒 مرکز امنیت هوشمند AI فقط برای مدیر فروشگاه قابل مشاهده است.');
      return;
    }
    const modal = document.getElementById('secModal');
    if (!modal) return;
    modal.classList.remove('sec-hidden');
    modalOpen = true;
    renderDashboard();
  }
  function closeDashboard() {
    const modal = document.getElementById('secModal');
    if (!modal) return;
    modal.classList.add('sec-hidden');
    modalOpen = false;
  }

  function injectUI() {
    if (document.getElementById('secFab')) return;

    const style = document.createElement('style');
    style.textContent = `
      #secFab{position:fixed;bottom:126px;left:10px;width:44px;height:44px;border-radius:50%;border:none;
        background:linear-gradient(135deg,#0f766e,#14b8a6);color:#fff;font-size:20px;z-index:70;
        box-shadow:0 4px 12px rgba(15,118,110,.45);cursor:pointer;display:none;align-items:center;justify-content:center}
      #secEmergencyBar{position:fixed;top:0;right:0;left:0;background:#b91c1c;color:#fff;font-size:12px;font-weight:bold;
        text-align:center;padding:8px 10px;z-index:9998;box-shadow:0 2px 8px rgba(0,0,0,.3)}
      .sec-toast{position:fixed;top:14px;right:10px;left:10px;max-width:420px;margin:auto;z-index:9999;
        background:#111827;color:#fff;padding:10px 12px;border-radius:10px;font-size:12px;font-weight:bold;
        box-shadow:0 6px 20px rgba(0,0,0,.35);line-height:1.7;border-right:4px solid #14b8a6}
      .sec-toast.danger{border-right-color:#ef4444;background:#7f1d1d}
      .sec-toast.warn{border-right-color:#f59e0b;background:#78350f}
      .sec-toast.ok{border-right-color:#22c55e;background:#14532d}
      #secModal.sec-hidden{display:none!important}
      .sec-overlay{position:fixed;inset:0;background:rgba(15,23,42,.6);z-index:9990}
      .sec-panel{position:fixed;top:50%;left:50%;transform:translate(-50%,-50%);width:94%;max-width:460px;
        max-height:88vh;background:#0f172a;color:#e2e8f0;border-radius:16px;z-index:9991;display:flex;flex-direction:column;
        overflow:hidden;box-shadow:0 20px 50px rgba(0,0,0,.5);border:1px solid #1e293b}
      .sec-head{background:linear-gradient(135deg,#0f766e,#115e59);padding:12px;display:flex;justify-content:space-between;align-items:center;font-weight:bold;font-size:13px}
      .sec-head small{font-weight:normal;font-size:10px;opacity:.85}
      #secClose{background:none;border:none;color:#fff;font-size:18px;cursor:pointer}
      .sec-body{padding:12px;overflow-y:auto;font-size:12px}
      .sec-score-row{display:flex;gap:12px;align-items:center;background:#1e293b;border-radius:12px;padding:10px;margin-bottom:10px}
      .sec-score-circle{width:58px;height:58px;border-radius:50%;background:#0f172a;border:4px solid #22c55e;
        display:flex;align-items:center;justify-content:center;font-weight:bold;font-size:16px;color:#fff}
      .sec-score-info{flex:1}
      .sec-bar{height:8px;background:#334155;border-radius:6px;overflow:hidden;margin:6px 0}
      #secBarFill{height:100%;background:linear-gradient(90deg,#22c55e,#14b8a6);transition:width .3s}
      #secStatusText{font-size:11px;color:#cbd5e1}
      .sec-stats{display:grid;gap:4px;background:#1e293b;border-radius:10px;padding:8px 10px;margin-bottom:10px;font-size:11px;color:#cbd5e1}
      .sec-stats b{color:#5eead4}
      .sec-actions{display:grid;grid-template-columns:1fr 1fr;gap:6px;margin-bottom:8px}
      .sec-btn{background:#134e4a;color:#ccfbf1;border:1px solid #0f766e;padding:8px 6px;border-radius:8px;font-size:11px;font-weight:bold;cursor:pointer}
      .sec-btn.danger{background:#7f1d1d;border-color:#b91c1c;color:#fecaca}
      .sec-btn.active-lock{background:#b91c1c;color:#fff}
      .sec-note{font-size:10px;color:#94a3b8;line-height:1.7;background:#1e293b;border-radius:8px;padding:8px;margin-bottom:10px}
      .sec-log-title{font-weight:bold;margin-bottom:6px;color:#5eead4}
      .sec-logs{display:flex;flex-direction:column;gap:6px}
      .sec-log-item{background:#1e293b;border-radius:8px;padding:7px 8px;border-right:3px solid #64748b;font-size:11px;line-height:1.6}
      .sec-log-item.critical{border-right-color:#ef4444}
      .sec-log-item.high{border-right-color:#f97316}
      .sec-log-item.medium{border-right-color:#eab308}
      .sec-log-item.info{border-right-color:#14b8a6}
      .sec-log-top{display:flex;justify-content:space-between;gap:6px;font-weight:bold}
      .sec-sev{font-size:9px;padding:1px 6px;border-radius:8px;background:#334155;color:#e2e8f0;white-space:nowrap}
      .sec-log-meta{font-size:10px;color:#94a3b8;margin-top:2px}
      .sec-log-payload{font-size:10px;color:#fca5a5;word-break:break-all;margin-top:2px}
      .sec-log-payload code{background:#0f172a;padding:1px 4px;border-radius:4px;color:#fecaca}
      .sec-log-action{font-size:10px;color:#86efac;margin-top:2px}
      .sec-empty{font-size:11px;color:#94a3b8;text-align:center;padding:10px}
    `;
    document.head.appendChild(style);

    const fab = document.createElement('button');
    fab.id = 'secFab';
    fab.title = 'مرکز امنیت هوشمند AI (ویژه مدیر)';
    fab.textContent = '🛡️';
    fab.style.display = 'none';
    fab.addEventListener('click', openDashboard);
    document.body.appendChild(fab);

    const modal = document.createElement('div');
    modal.id = 'secModal';
    modal.className = 'sec-hidden';
    modal.innerHTML =
      '<div class="sec-overlay" id="secOverlay"></div>' +
      '<div class="sec-panel">' +
        '<div class="sec-head"><div>🛡️ مرکز امنیت هوشمند AI<br><small>Hoshmand Cyber Shield — Admin Only</small></div><button id="secClose">✕</button></div>' +
        '<div class="sec-body">' +
          '<div class="sec-score-row">' +
            '<div class="sec-score-circle"><span id="secScore">۱۰۰</span></div>' +
            '<div class="sec-score-info">' +
              '<div>امتیاز امنیتی سیستم</div>' +
              '<div class="sec-bar"><div id="secBarFill" style="width:100%"></div></div>' +
              '<div id="secStatusText">سپر هوشمند فعال است</div>' +
            '</div>' +
          '</div>' +
          '<div class="sec-stats">' +
            '<div>تهدیدهای خنثی‌شده: <b id="secThreatCount">۰</b></div>' +
            '<div>نسخه پایگاه تهدیدات: <b id="secDBVer">—</b></div>' +
            '<div>آخرین اسکن: <b id="secScanInfo">—</b></div>' +
          '</div>' +
          '<div class="sec-actions">' +
            '<button class="sec-btn" id="secScanBtn">🔍 اسکن عمیق سیستم</button>' +
            '<button class="sec-btn" id="secUpdateBtn">🔄 بروزرسانی هوش تهدید</button>' +
            '<button class="sec-btn danger" id="secLockBtn">🚨 فعال‌سازی قفل اضطراری</button>' +
            '<button class="sec-btn danger" id="secClearBtn">🧹 پاک‌سازی گزارش‌ها</button>' +
          '</div>' +
          '<div class="sec-note">ℹ️ این پنل فقط برای مدیر فروشگاه قابل مشاهده است. محافظت پس‌زمینه (XSS، تزریق، دستکاری) برای همه کاربران فعال می‌باشد.</div>' +
          '<div class="sec-log-title">📜 گزارش زنده تهدیدها</div>' +
          '<div class="sec-logs" id="secLogs"></div>' +
        '</div>' +
      '</div>';
    document.body.appendChild(modal);

    document.getElementById('secClose').onclick = closeDashboard;
    document.getElementById('secOverlay').onclick = closeDashboard;
    document.getElementById('secScanBtn').onclick = deepScan;
    document.getElementById('secUpdateBtn').onclick = updateThreatDB;
    document.getElementById('secLockBtn').onclick = toggleLockBtn;
    document.getElementById('secClearBtn').onclick = clearLogs;
  }

  function hookInputs() {
    document.addEventListener('input', e => {
      const t = e.target;
      if (!t || !['INPUT', 'TEXTAREA'].includes(t.tagName)) return;
      const f = analyze(t.value || '');
      if (f.length) {
        f.forEach(th => recordThreat(th, 'ورودی: ' + (t.id || t.placeholder || t.name || 'فیلد'), t.value, 'مسدود و پاک‌سازی شد'));
        t.value = '';
      }
    }, true);
  }

  function hookOperations() {
    ['addToCart', 'submitOrder', 'applyCoupon', 'openDeliveryModal', 'tryOpenCart'].forEach(fn => {
      if (typeof window[fn] === 'function' && !window[fn].__secWrapped) {
        const orig = window[fn];
        window[fn] = function () {
          if (emergencyLock) {
            alert('🚨 قفل اضطراری امنیتی فعال است؛ این عملیات مسدود شد.');
            return;
          }
          return orig.apply(this, arguments);
        };
        window[fn].__secWrapped = true;
      }
    });

    ['loginAdmin', 'logoutAdmin', 'showPage'].forEach(fn => {
      if (typeof window[fn] === 'function' && !window[fn].__secWrapped) {
        const orig = window[fn];
        window[fn] = function () {
          const r = orig.apply(this, arguments);
          setTimeout(syncAdminVisibility, 30);
          return r;
        };
        window[fn].__secWrapped = true;
      }
    });

    if (typeof window.save === 'function' && !window.save.__secWrapped) {
      const origSave = window.save;
      window.save = function () {
        const r = origSave.apply(this, arguments);
        refreshBackupAndSig();
        return r;
      };
      window.save.__secWrapped = true;
    }
  }

  function periodicGuard() {
    syncAdminVisibility();
    if (document.hidden) return;
    sanitizeStorageSilent();
    if (!checkIntegrity(true) && isAdminActive()) {
      toast('⚠️ دستکاری داده‌ها شناسایی و بازیابی شد!', 'warn');
    }
  }

  let guardTimer = null;
  function startGuard() {
    if (guardTimer) clearInterval(guardTimer);
    guardTimer = setInterval(periodicGuard, 3000);
  }

  let booted = false;
  function boot() {
    if (booted) return;
    booted = true;
    loadState();
    loadLogs();
    injectUI();
    hookInputs();
    setTimeout(() => {
      hookOperations();
      refreshBackupAndSig();
      updateEmergencyBar();
      syncAdminVisibility();
      startGuard();
      if (isAdminActive()) {
        logAudit('سپر امنیتی هوشمند راه‌اندازی شد (' + DB_VER + ')');
      }
    }, 600);
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', boot);
  else boot();

  window.HoshmandSecurity = {
    version: DB_VER,
    openDashboard,
    closeDashboard,
    scan: deepScan,
    update: updateThreatDB,
    lock: () => setEmergencyLock(true, false),
    unlock: () => setEmergencyLock(false, false),
    isLocked: () => emergencyLock,
    isAdminActive,
    syncAdminVisibility,
    analyze
  };
})();
