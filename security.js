
/* =========================================================
   Hoshmand Bazar — AI Cyber Shield (v2026.12.22)
   سپر امنیتی هوشمند سمت کاربر
   ========================================================= */
(function(){
'use strict';

const LOG_KEY='sb_sec_logs', STATE_KEY='sb_sec_state', SIG_KEY='sb_sec_integrity', BACKUP_KEY='sb_sec_backup', FP_KEY='sb_sec_admin_fp';
const DB_VER='Hoshmand-AI-Shield-2026.12.22';
const FEED_URL=''; // اختیاری: آدرس JSON پایگاه تهدیدات آنلاین
const MAX_LOGS=200;

const KEY_MAP={p:'sb_products',c:'sb_cart',o:'sb_orders',s:'sb_shipments',v1:'sb_sabt_verified',v2:'sb_sakan_verified',un:'sb_user_name',up:'sb_user_phone',sa:'sb_sakan_addr',sp:'sb_sakan_postal'};

let shieldOn=true, emergencyLock=false, score=100, logs=[], lastUpdate=DB_VER, lastScan=0, scanCount=0, critTimes=[];

const THREATS=[
 {id:'XSS',name:'تزریق اسکریپت (XSS)',sev:'critical',re:/(<\s*script|javascript\s*:|on\w+\s*=|<\s*iframe|document\.cookie|eval\s*\(|window\.location|alert\s*\()/i},
 {id:'SQLI',name:'تزریق SQL',sev:'critical',re:/(union\s+select|select\s+.*from|drop\s+table|insert\s+into|delete\s+from|or\s+1\s*=\s*1|'\s*or\s*')/i},
 {id:'CMD',name:'تزریق فرمان سیستم',sev:'critical',re:/(;\s*(rm|del|format|shutdown|curl|wget|powershell|cmd)|&&|\|\||\$\(|`[^`]+`)/i},
 {id:'PATH',name:'عبور از مسیر (Path Traversal)',sev:'high',re:/(\.\.\/|\.\.\\|%2e%2e)/i},
 {id:'NOSQL',name:'تزریق NoSQL',sev:'high',re:/(\$where|\$ne|\$gt|\$lt|\$regex|\$exec)/i},
 {id:'PROTO',name:'آلودگی Prototype',sev:'high',re:/(__proto__|constructor\s*\[|prototype\s*\[)/i},
 {id:'ENC',name:'کدگذاری مشکوک (Evasion)',sev:'medium',re:/(%3c|%3e|&lt;script|&#x|\\u00|\\x3c)/i},
 {id:'LONG',name:'ورودی بیش از حد طولانی',sev:'medium',test:s=>s.length>600}
];
const SEV_FA={critical:'بحرانی',high:'بالا',medium:'متوسط',low:'پایین',info:'اطلاع'};
const SEV_PT={critical:25,high:15,medium:8,low:4,info:0};

function esc(s){return String(s==null?'':s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#39;');}
function analyze(txt){const s=String(txt==null?'':txt); if(!s)return[]; const out=[]; THREATS.forEach(t=>{let hit=false; if(t.re){t.re.lastIndex=0;hit=t.re.test(s);} else if(t.test){hit=t.test(s);} if(hit)out.push(t);}); return out;}

function loadState(){
  try{const st=JSON.parse(localStorage.getItem(STATE_KEY)||'{}'); if(typeof st.score==='number')score=Math.max(0,Math.min(100,st.score)); if(typeof st.emergencyLock==='boolean')emergencyLock=st.emergencyLock; if(st.lastUpdate)lastUpdate=st.lastUpdate; if(st.lastScan)lastScan=st.lastScan; if(st.scanCount)scanCount=st.scanCount;}catch(e){}
  try{logs=JSON.parse(localStorage.getItem(LOG_KEY)||'[]'); if(!Array.isArray(logs))logs=[];}catch(e){logs=[];}
}
function saveState(){try{localStorage.setItem(STATE_KEY,JSON.stringify({score,emergencyLock,shieldOn,lastUpdate,lastScan,scanCount}));}catch(e){}}
function saveLogs(){try{localStorage.setItem(LOG_KEY,JSON.stringify(logs.slice(0,MAX_LOGS)));}catch(e){}}

function logItem(e){logs.unshift(e); if(logs.length>MAX_LOGS)logs.length=MAX_LOGS; saveLogs(); renderDash();}
function audit(name,detail){logItem({t:Date.now(),id:'AUDIT',name:name,sev:'info',src:'سیستم امنیتی',payload:detail||'',action:'ثبت شد'});}

function toast(msg,type){
  let el=document.getElementById('secToast'); if(el)el.remove();
  el=document.createElement('div'); el.id='secToast'; el.className='sec-toast '+(type||'info'); el.textContent=msg;
  document.body.appendChild(el);
  setTimeout(()=>{if(el&&el.parentNode)el.remove();},3500);
}

function recordThreat(threat,src,payload,action){
  const sev=threat.sev||'medium';
  logItem({t:Date.now(),id:threat.id||'THREAT',name:threat.name||'تهدید ناشناس',sev:sev,src:String(src||'نامشخص').slice(0,70),payload:String(payload==null?'':payload).slice(0,140),action:action||'خنثی و مسدود شد'});
  score=Math.max(0,score-(SEV_PT[sev]||5)); saveState();
  if(sev==='critical'){
    const now=Date.now(); critTimes.push(now); critTimes=critTimes.filter(t=>now-t<30000);
    if(critTimes.length>=6&&!emergencyLock) setLock(true,true);
  }
  toast('⛔ '+ (threat.name||'تهدید') +' از '+src+' خنثی شد', sev==='critical'?'danger':'warn');
}

function hashSnap(){
  let str='';
  Object.keys(KEY_MAP).sort().forEach(k=>{str+=k+'='+(localStorage.getItem(KEY_MAP[k])||'')+';';});
  let h=5381; for(let i=0;i<str.length;i++) h=((h<<5)+h)^str.charCodeAt(i);
  return (h>>>0).toString(16);
}
function refreshBackup(){
  try{const d={}; Object.keys(KEY_MAP).forEach(k=>{d[k]=localStorage.getItem(KEY_MAP[k]);});
    localStorage.setItem(BACKUP_KEY,JSON.stringify(d)); localStorage.setItem(SIG_KEY,hashSnap());
  }catch(e){}
}
function checkIntegrity(restore){
  const st=localStorage.getItem(SIG_KEY); if(!st){refreshBackup(); return true;}
  if(hashSnap()!==st){
    recordThreat({id:'TAMPER',name:'دستکاری غیرمجاز داده‌ها (Tamper)',sev:'critical'},'حافظه مرورگر','عدم تطابق checksum',restore?'بازیابی خودکار':'شناسایی شد');
    if(restore){
      try{
        const b=JSON.parse(localStorage.getItem(BACKUP_KEY)||'{}');
        Object.keys(KEY_MAP).forEach(k=>{
          const key=KEY_MAP[k];
          if(b[k]==null) localStorage.removeItem(key); else localStorage.setItem(key,b[k]);
        });
        localStorage.setItem(SIG_KEY,hashSnap());
        if(typeof renderHome==='function')renderHome();
        if(typeof updateBadge==='function')updateBadge();
        if(typeof updateVerifyBadges==='function')updateVerifyBadges();
        if(typeof updateCartLockUI==='function')updateCartLockUI();
      }catch(e){}
    }
    return false;
  }
  return true;
}

function fp(){
  const raw=[navigator.userAgent||'',navigator.language||'',(screen.width||0)+'x'+(screen.height||0),Intl.DateTimeFormat().resolvedOptions().timeZone||''].join('|');
  return btoa(unescape(encodeURIComponent(raw))).slice(0,64);
}
function checkAdminSession(){
  if(sessionStorage.getItem('sb_admin')==='true'){
    const saved=sessionStorage.getItem(FP_KEY);
    if(!saved){sessionStorage.setItem(FP_KEY,fp()); return;}
    if(saved!==fp()){
      sessionStorage.removeItem('sb_admin'); sessionStorage.removeItem(FP_KEY);
      try{if(typeof isAdmin!=='undefined') isAdmin=false;}catch(e){}
      recordThreat({id:'HIJACK',name:'تلاش برای ربودن نشست مدیر',sev:'critical'},'نشست مرورگر','تغییر اثر انگشت دستگاه','نشست باطل شد');
      if(typeof showPage==='function') showPage('home');
    }
  }
}

function updateLockBar(){
  let bar=document.getElementById('secEmergencyBar');
  if(!emergencyLock){if(bar)bar.remove(); return;}
  if(!bar){
    bar=document.createElement('div'); bar.id='secEmergencyBar';
    bar.textContent='🚨 قفل اضطراری امنیتی فعال است — خرید و پرداخت مسدود می‌باشد.';
    document.body.appendChild(bar);
  }
}
function setLock(on,auto){
  emergencyLock=!!on; saveState(); updateLockBar();
  toast(emergencyLock?(auto?'🚨 حملات مکرر بحرانی! قفل اضطراری خودکار فعال شد.':'🚨 قفل اضطراری فعال شد.'):'✅ قفل اضطراری غیرفعال شد.', emergencyLock?'danger':'ok');
  audit(emergencyLock?(auto?'قفل اضطراری خودکار':'قفل اضطراری دستی'):'غیرفعال‌سازی قفل اضطراری');
  renderDash();
}

function sanitizeMemory(){
  try{
    Object.keys(localStorage).forEach(k=>{
      if(!k.startsWith('sb_')) return;
      if([LOG_KEY,STATE_KEY,SIG_KEY,BACKUP_KEY].includes(k)) return;
      const v=localStorage.getItem(k)||''; const found=analyze(v);
      if(found.length){found.forEach(t=>recordThreat(t,'حافظه: '+k,v.slice(0,90),'پاک‌سازی خودکار')); localStorage.removeItem(k);}
      if(['sb_products','sb_cart','sb_orders','sb_shipments'].includes(k)){
        try{const p=JSON.parse(v); if(!Array.isArray(p)) throw 0;}catch(e){
          localStorage.removeItem(k);
          recordThreat({id:'CORRUPT',name:'داده مخدوش در حافظه',sev:'high'},'حافظه: '+k,'JSON نامعتبر','حذف شد');
        }
      }
    });
  }catch(e){}
}

function deepScan(){
  scanCount++; lastScan=Date.now(); let issues=0;
  if(!checkIntegrity(true)) issues++;
  sanitizeMemory();
  document.querySelectorAll('input,textarea').forEach(el=>{
    const v=el.value||''; const f=analyze(v);
    if(f.length){issues+=f.length; f.forEach(t=>recordThreat(t,'اسکن DOM: '+(el.id||el.placeholder||'فیلد'),v,'پاک‌سازی ورودی')); el.value='';}
  });
  document.querySelectorAll('script[src]').forEach(sc=>{
    const src=sc.getAttribute('src')||'';
    if(!/^(\.\/|\/|security\.js|index\.html)/i.test(src)){
      issues++; recordThreat({id:'EXTSCRIPT',name:'اسکریپت خارجی ناشناس',sev:'high'},'اسکن DOM',src,'هشدار ثبت شد');
    }
  });
  if(issues===0){score=100; audit('اسکن عمیق: سیستم پاک است');}
  else score=Math.max(10,score-issues*5);
  saveState(); renderDash();
  toast(issues===0?'✅ اسکن کامل شد؛ سیستم پاک است.':'⚠️ اسکن کامل شد؛ '+issues+' مورد مشکوک خنثی شد.', issues===0?'ok':'warn');
}

async function updateDB(){
  let online=false;
  if(FEED_URL){
    try{
      const r=await fetch(FEED_URL,{cache:'no-store'}); const d=await r.json();
      if(d&&Array.isArray(d.signatures)){
        d.signatures.forEach(sig=>{
          if(sig&&sig.id&&sig.name&&sig.pattern){
            try{const re=new RegExp(sig.pattern,sig.flags||'i'); if(!THREATS.some(t=>t.id===sig.id)) THREATS.push({id:sig.id,name:sig.name,sev:sig.sev||'high',re});}catch(e){}
          }
        });
        lastUpdate='آنلاین: '+new Date().toLocaleString('fa-IR'); online=true;
      }
    }catch(e){audit('خطا در دریافت پایگاه آنلاین؛ استفاده از پایگاه محلی');}
  }
  if(!online) lastUpdate=DB_VER+' | '+new Date().toLocaleString('fa-IR');
  audit('به‌روزرسانی پایگاه تهدیدات: '+THREATS.length+' امضا');
  toast('✅ پایگاه هوش تهدیدات به‌روز شد ('+THREATS.length+' امضا).','ok');
  saveState(); renderDash();
}

function clearLogs(){
  if(!confirm('گزارش‌های امنیتی پاک شود؟')) return;
  logs=[]; saveLogs(); renderDash(); toast('🧹 گزارش‌ها پاک شد.','ok');
}
function toggleLockBtn(){
  if(!emergencyLock){setLock(true,false); return;}
  const p=prompt('رمز مدیر برای غیرفعال‌سازی قفل اضطراری:');
  if(p===null) return;
  const ap=(typeof ADMIN_PASS!=='undefined'?ADMIN_PASS:'Hoshmand@2025');
  if(p===ap) setLock(false,false);
  else recordThreat({id:'BADUNLOCK',name:'تلاش ناموفق باز کردن قفل',sev:'high'},'پنل امنیت','رمز اشتباه','مسدود شد');
}

function renderDash(){
  const sc=document.getElementById('secScore'); if(!sc) return;
  sc.textContent=score.toLocaleString('fa-IR');
  const fill=document.getElementById('secBarFill'); if(fill) fill.style.width=Math.max(0,Math.min(100,score))+'%';
  const st=document.getElementById('secStatusText');
  if(st) st.textContent=emergencyLock?'🚨 قفل اضطراری فعال — خرید مسدود است':(shieldOn?'✅ سپر هوشمند فعال است':'⏸️ سپر غیرفعال است');
  const tc=document.getElementById('secThreatCount');
  if(tc) tc.textContent=logs.filter(l=>l.sev!=='info').length.toLocaleString('fa-IR');
  const dv=document.getElementById('secDBVer'); if(dv) dv.textContent=lastUpdate;
  const si=document.getElementById('secScanInfo');
  if(si) si.textContent=lastScan?new Date(lastScan).toLocaleString('fa-IR')+' ('+scanCount.toLocaleString('fa-IR')+' اسکن)':'هنوز اسکن نشده';
  const lb=document.getElementById('secLockBtn');
  if(lb){lb.textContent=emergencyLock?'🔓 غیرفعال‌سازی قفل اضطراری':'🚨 فعال‌سازی قفل اضطراری'; lb.classList.toggle('active-lock',emergencyLock);}
  const logsEl=document.getElementById('secLogs');
  if(logsEl){
    logsEl.innerHTML=logs.length?logs.slice(0,60).map(l=>`
      <div class="sec-log-item ${l.sev||'info'}">
        <div class="sec-log-top"><b>${esc(l.name)}</b><span class="sec-sev">${esc(SEV_FA[l.sev]||l.sev)}</span></div>
        <div class="sec-log-meta">🕒 ${esc(new Date(l.t).toLocaleString('fa-IR'))} — ${esc(l.src)}</div>
        ${l.payload?`<div class="sec-log-payload">ورودی: <code>${esc(l.payload)}</code></div>`:''}
        <div class="sec-log-action">اقدام: ${esc(l.action)}</div>
      </div>`).join(''):'<div class="sec-empty">رویدادی ثبت نشده است.</div>';
  }
  const fab=document.getElementById('secFab');
  if(fab) fab.classList.toggle('alert', emergencyLock||score<60);
}

function openDash(){
  const m=document.getElementById('secModal'); if(!m) return;
  m.classList.remove('sec-hidden'); renderDash();
}
function closeDash(){
  const m=document.getElementById('secModal'); if(!m) return;
  m.classList.add('sec-hidden');
}

function injectUI(){
  const style=document.createElement('style');
  style.textContent=`
    #secFab{position:fixed;bottom:126px;left:10px;width:44px;height:44px;border-radius:50%;border:none;background:linear-gradient(135deg,#0f766e,#14b8a6);color:#fff;font-size:20px;z-index:70;box-shadow:0 4px 12px rgba(15,118,110,.45);cursor:pointer;display:flex;align-items:center;justify-content:center}
    #secFab.alert{background:linear-gradient(135deg,#b91c1c,#ef4444);animation:secPulse 1s infinite}
    @keyframes secPulse{50%{opacity:.65}}
    #secEmergencyBar{position:fixed;top:0;right:0;left:0;background:#b91c1c;color:#fff;font-size:12px;font-weight:bold;text-align:center;padding:8px;z-index:9998}
    .sec-toast{position:fixed;top:14px;right:10px;left:10px;max-width:420px;margin:auto;z-index:9999;background:#111827;color:#fff;padding:10px;border-radius:10px;font-size:12px;font-weight:bold;box-shadow:0 6px 20px rgba(0,0,0,.35);border-right:4px solid #14b8a6;line-height:1.7}
    .sec-toast.danger{border-right-color:#ef4444;background:#7f1d1d}
    .sec-toast.warn{border-right-color:#f59e0b;background:#78350f}
    .sec-toast.ok{border-right-color:#22c55e;background:#14532d}
    #secModal.sec-hidden{display:none}
    .sec-overlay{position:fixed;inset:0;background:rgba(15,23,42,.6);z-index:9990}
    .sec-panel{position:fixed;top:50%;left:50%;transform:translate(-50%,-50%);width:94%;max-width:460px;max-height:88vh;background:#0f172a;color:#e2e8f0;border-radius:16px;z-index:9991;display:flex;flex-direction:column;overflow:hidden;border:1px solid #1e293b;box-shadow:0 20px 50px rgba(0,0,0,.5)}
    .sec-head{background:linear-gradient(135deg,#0f766e,#115e59);padding:12px;display:flex;justify-content:space-between;align-items:center;font-weight:bold;font-size:13px}
    .sec-head small{font-weight:normal;font-size:10px;opacity:.85}
    #secClose{background:none;border:none;color:#fff;font-size:18px;cursor:pointer}
    .sec-body{padding:12px;overflow-y:auto;font-size:12px}
    .sec-score-row{display:flex;gap:12px;align-items:center;background:#1e293b;border-radius:12px;padding:10px;margin-bottom:10px}
    .sec-score-circle{width:58px;height:58px;border-radius:50%;background:#0f172a;border:4px solid #22c55e;display:flex;align-items:center;justify-content:center;font-weight:bold;font-size:16px;color:#fff}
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

  const fab=document.createElement('button');
  fab.id='secFab'; fab.title='مرکز امنیت هوشمند AI'; fab.textContent='🛡️';
  fab.onclick=openDash; document.body.appendChild(fab);

  const modal=document.createElement('div');
  modal.id='secModal'; modal.className='sec-hidden';
  modal.innerHTML=`
    <div class="sec-overlay" id="secOverlay"></div>
    <div class="sec-panel">
      <div class="sec-head"><div>🛡️ مرکز امنیت هوشمند AI<br><small>Hoshmand Cyber Shield</small></div><button id="secClose">✕</button></div>
      <div class="sec-body">
        <div class="sec-score-row">
          <div class="sec-score-circle"><span id="secScore">۱۰۰</span></div>
          <div class="sec-score-info">
            <div>امتیاز امنیتی سیستم</div>
            <div class="sec-bar"><div id="secBarFill" style="width:100%"></div></div>
            <div id="secStatusText">سپر هوشمند فعال است</div>
          </div>
        </div>
        <div class="sec-stats">
          <div>تهدیدهای خنثی‌شده: <b id="secThreatCount">۰</b></div>
          <div>نسخه پایگاه تهدیدات: <b id="secDBVer">—</b></div>
          <div>آخرین اسکن: <b id="secScanInfo">—</b></div>
        </div>
        <div class="sec-actions">
          <button class="sec-btn" id="secScanBtn">🔍 اسکن عمیق سیستم</button>
          <button class="sec-btn" id="secUpdateBtn">🔄 بروزرسانی هوش تهدید</button>
          <button class="sec-btn danger" id="secLockBtn">🚨 فعال‌سازی قفل اضطراری</button>
          <button class="sec-btn danger" id="secClearBtn">🧹 پاک‌سازی گزارش‌ها</button>
        </div>
        <div class="sec-note">
          ℹ️ این سپر جلوی XSS، تزریق SQL/فرمان، دستکاری داده‌ها و ربودن نشست را می‌گیرد. امنیت کامل بانکی/سرور نیازمند بک‌اند و WAF است.
        </div>
        <div class="sec-log-title">📜 گزارش زنده تهدیدها و رویدادها</div>
        <div class="sec-logs" id="secLogs"></div>
      </div>
    </div>`;
  document.body.appendChild(modal);

  document.getElementById('secClose').onclick=closeDash;
  document.getElementById('secOverlay').onclick=closeDash;
  document.getElementById('secScanBtn').onclick=deepScan;
  document.getElementById('secUpdateBtn').onclick=updateDB;
  document.getElementById('secLockBtn').onclick=toggleLockBtn;
  document.getElementById('secClearBtn').onclick=clearLogs;
}

function hookInputs(){
  document.addEventListener('input', e=>{
    const t=e.target;
    if(!t||!['INPUT','TEXTAREA'].includes(t.tagName)) return;
    const f=analyze(t.value||'');
    if(f.length){
      f.forEach(th=>recordThreat(th,'ورودی: '+(t.id||t.placeholder||t.name||'فیلد'),t.value,'مسدود و پاک‌سازی شد'));
      t.value='';
    }
  }, true);
}

function hookOperations(){
  // قفل خرید در صورت فعال بودن قفل اضطراری
  ['addToCart','submitOrder','applyCoupon','openDeliveryModal','tryOpenCart','showPage'].forEach(fn=>{
    if(typeof window[fn]==='function' && !window[fn].__secWrapped){
      const orig=window[fn];
      window[fn]=function(){
        if(emergencyLock){
          toast('🚨 قفل اضطراری فعال است؛ این عملیات مسدود شد.','danger');
          audit('مسدودسازی عملیات '+fn+' به دلیل قفل اضطراری');
          return;
        }
        return orig.apply(this, arguments);
      };
      window[fn].__secWrapped=true;
    }
  });
  // رهگیری ورود مدیر برای ثبت اثر انگشت و لاگ
  if(typeof window.loginAdmin==='function' && !window.loginAdmin.__secWrapped){
    const origLogin=window.loginAdmin;
    window.loginAdmin=function(){
      const before=sessionStorage.getItem('sb_admin');
      const r=origLogin.apply(this, arguments);
      if(sessionStorage.getItem('sb_admin')==='true' && before!=='true'){
        sessionStorage.setItem(FP_KEY, fp());
        audit('ورود موفق مدیر فروشگاه (اثر انگشت دستگاه ثبت شد)');
      } else if(sessionStorage.getItem('sb_admin')!=='true'){
        recordThreat({id:'LOGINFAIL',name:'تلاش ناموفق ورود مدیر',sev:'high'},'پنل ورود مدیر','رمز اشتباه','مسدود شد');
      }
      return r;
    };
    window.loginAdmin.__secWrapped=true;
  }
  // رهگیری تغییرات حافظه برای بررسی یکپارچگی
  if(typeof window.save==='function' && !window.save.__secWrapped){
    const origSave=window.save;
    window.save=function(){
      const r=origSave.apply(this, arguments);
      refreshBackup();
      return r;
    };
    window.save.__secWrapped=true;
  }
}

function periodicGuard(){
  checkAdminSession();
  if(document.hidden) return;
  sanitizeMemory();
  if(!checkIntegrity(true)) toast('⚠️ دستکاری داده‌ها شناسایی و بازیابی شد!','warn');
}

let guardTimer=null;
function startGuard(){
  if(guardTimer) clearInterval(guardTimer);
  guardTimer=setInterval(periodicGuard, 8000); // پایش خودکار هر ۸ ثانیه
}

let booted=false;
function boot(){
  if(booted) return; booted=true;
  loadState();
  injectUI();
  hookInputs();
  setTimeout(()=>{
    hookOperations();
    refreshBackup();
    updateLockBar();
    renderDash();
    startGuard();
    audit('سپر امنیتی هوشمند راه‌اندازی شد ('+DB_VER+')');
  }, 600);
}

if(document.readyState==='loading') document.addEventListener('DOMContentLoaded', boot);
else boot();

window.HoshmandSecurity={
  version:DB_VER,
  scan:deepScan,
  update:updateDB,
  lock:()=>setLock(true,false),
  unlock:()=>setLock(false,false),
  isLocked:()=>emergencyLock,
  analyze
};
})();
