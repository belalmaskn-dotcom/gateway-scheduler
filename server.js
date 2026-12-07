const express = require('express');
const multer = require('multer');
const crypto = require('crypto');
const path = require('path');
const { createClient } = require('@supabase/supabase-js');

const {
  SUPABASE_URL,
  SUPABASE_SECRET_KEY,
  TIKTOK_CLIENT_KEY,
  TIKTOK_CLIENT_SECRET,
  APP_URL,
  ADMIN_PASSWORD,
  CRON_SECRET,
  SESSION_SECRET,
} = process.env;

const required = ['SUPABASE_URL', 'SUPABASE_SECRET_KEY', 'TIKTOK_CLIENT_KEY', 'TIKTOK_CLIENT_SECRET', 'APP_URL', 'ADMIN_PASSWORD', 'CRON_SECRET', 'SESSION_SECRET'];
const missing = required.filter((k) => !process.env[k]);
if (missing.length) {
  console.error('Missing environment variables: ' + missing.join(', '));
  process.exit(1);
}

const BASE_URL = APP_URL.replace(/\/+$/, '');
const REDIRECT_URI = BASE_URL + '/auth/tiktok/callback';
const supabase = createClient(SUPABASE_URL, SUPABASE_SECRET_KEY, { auth: { persistSession: false } });

const app = express();
app.set('trust proxy', 1);
app.use(express.urlencoded({ extended: false }));

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 50 * 1024 * 1024 },
});

const IG_TOKEN = process.env.IG_ACCESS_TOKEN;
const IG_USER_ID = process.env.IG_USER_ID;
const IG_ENABLED = !!(IG_TOKEN && IG_USER_ID);
const FB_APP_ID = process.env.FB_APP_ID;
const FB_APP_SECRET = process.env.FB_APP_SECRET;
const FB_ENABLED = !!(FB_APP_ID && FB_APP_SECRET);
const IG_CONFIG_ID = process.env.IG_CONFIG_ID || '1886917159217751';
const IG_REDIRECT_URI = BASE_URL + '/auth/instagram/callback';
const GRAPH = 'https://graph.facebook.com/' + (process.env.IG_GRAPH_VERSION || 'v23.0');

const PRIVACY_LEVELS = ['PUBLIC_TO_EVERYONE', 'MUTUAL_FOLLOW_FRIENDS', 'FOLLOWER_OF_CREATOR', 'SELF_ONLY'];

const STATUS_AR = {
  pending: 'في الانتظار',
  processing: 'جاري الإرسال',
  uploaded: 'تم الرفع، تيك توك يعالجه',
  published: 'تم النشر',
  inbox: 'وصل كمسودة في تيك توك',
  sent: 'تم الإرسال',
  ig_processing: 'انستجرام يعالج الفيديو',
  fb_processing: 'فيسبوك يعالج الفيديو',
  failed: 'فشل',
};

/* ---------- date/time picker ---------- */

const dtPicker = (p) => `<div class="dt">
  <select id="${p}D" aria-label="اليوم"></select>
  <select id="${p}M" aria-label="الشهر"></select>
  <select id="${p}Y" aria-label="السنة"></select>
  <span class="dtsep">الساعة</span>
  <select id="${p}H" aria-label="الساعة"></select>
  <span class="dtsep">:</span>
  <select id="${p}N" aria-label="الدقيقة"></select>
</div>`;

const DT_JS = String.raw`
(function () {
  var MONTHS = ['يناير','فبراير','مارس','أبريل','مايو','يونيو','يوليو','أغسطس','سبتمبر','أكتوبر','نوفمبر','ديسمبر'];
  function pad(n) { return (Number(n) < 10 ? '0' : '') + Number(n); }
  function mk(id, items) {
    var s = document.getElementById(id);
    s.innerHTML = '';
    items.forEach(function (it) {
      var o = document.createElement('option');
      o.value = it[0]; o.textContent = it[1];
      s.appendChild(o);
    });
    return s;
  }
  function range(a, b) { var r = []; for (var i = a; i <= b; i++) r.push(i); return r; }
  window.initPicker = function (p, hid) {
    var now = new Date();
    var nx = new Date(now.getTime() + 3600 * 1000);
    nx.setMinutes(0, 0, 0);
    var y0 = now.getFullYear();
    var Y = mk(p + 'Y', range(y0, y0 + 2).map(function (y) { return [y, String(y)]; }));
    var M = mk(p + 'M', MONTHS.map(function (n, i) { return [i + 1, n]; }));
    var H = mk(p + 'H', range(0, 23).map(function (h) { return [h, pad(h)]; }));
    var N = mk(p + 'N', range(0, 59).map(function (m) { return [m, pad(m)]; }));
    var D = document.getElementById(p + 'D');
    var hv = document.getElementById(hid);
    function fillDays(keep) {
      var n = new Date(Number(Y.value), Number(M.value), 0).getDate();
      var cur = keep || Number(D.value) || 1;
      D.innerHTML = '';
      for (var i = 1; i <= n; i++) {
        var o = document.createElement('option');
        o.value = i; o.textContent = String(i);
        D.appendChild(o);
      }
      D.value = String(Math.min(cur, n));
    }
    function sync() {
      hv.value = Y.value + '-' + pad(M.value) + '-' + pad(D.value) + 'T' + pad(H.value) + ':' + pad(N.value);
      hv.dispatchEvent(new Event('change'));
    }
    Y.value = String(nx.getFullYear());
    M.value = String(nx.getMonth() + 1);
    fillDays(nx.getDate());
    H.value = String(nx.getHours());
    N.value = '0';
    Y.addEventListener('change', function () { fillDays(); sync(); });
    M.addEventListener('change', function () { fillDays(); sync(); });
    [D, H, N].forEach(function (el) { el.addEventListener('change', sync); });
    sync();
  };
})();
`;

/* ---------- helpers ---------- */

function esc(s) {
  return String(s == null ? '' : s)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function hmac(value) {
  return crypto.createHmac('sha256', SESSION_SECRET).update(value).digest('hex');
}

function safeEqual(a, b) {
  const ha = crypto.createHash('sha256').update(String(a)).digest();
  const hb = crypto.createHash('sha256').update(String(b)).digest();
  return crypto.timingSafeEqual(ha, hb);
}

function parseCookies(req) {
  const out = {};
  (req.headers.cookie || '').split(';').forEach((p) => {
    const i = p.indexOf('=');
    if (i > -1) out[p.slice(0, i).trim()] = decodeURIComponent(p.slice(i + 1).trim());
  });
  return out;
}

function setCookie(res, name, value, maxAgeSec) {
  const cookie = `${name}=${encodeURIComponent(value)}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAgeSec}`;
  const prev = res.getHeader('Set-Cookie');
  res.setHeader('Set-Cookie', prev ? [].concat(prev, cookie) : cookie);
}

function isLoggedIn(req) {
  const c = parseCookies(req).gs_session;
  if (!c) return false;
  const [exp, sig] = c.split('.');
  if (!exp || !sig || Number(exp) < Date.now()) return false;
  return safeEqual(sig, hmac('session:' + exp));
}

function requireAuth(req, res, next) {
  if (isLoggedIn(req)) return next();
  res.redirect('/login');
}

function requireAuthJson(req, res, next) {
  if (isLoggedIn(req)) return next();
  res.status(401).json({ error: 'غير مسجّل الدخول' });
}

const CSS = `
:root{--primary:#1a8fd1;--primary-d:#0f6fa8;--primary-l:#e8f4fb;--navy:#0d2240;--bg:#f4f7fb;--card:#fff;--line:#e3e9f1;--muted:#6b7c93;--ok:#0f9d58;--ok-l:#e6f6ee;--warn:#c27800;--warn-l:#fff4dc;--bad:#d93025;--bad-l:#fdeceb;--radius:14px}
*{box-sizing:border-box}
html{scroll-behavior:smooth}
body{margin:0;font-family:'Cairo',Tahoma,Arial,sans-serif;background:var(--bg);color:var(--navy);line-height:1.7;font-size:15px}
a{color:var(--primary);text-decoration:none}
a:hover{text-decoration:underline}
h1,h2,h3{margin:0;color:var(--navy);line-height:1.35}
.ic{width:20px;height:20px;flex:none}
.app{display:flex;min-height:100vh}
.side{width:250px;background:#fff;border-left:1px solid var(--line);padding:22px 16px;position:sticky;top:0;height:100vh;display:flex;flex-direction:column;gap:6px}
.brand{display:flex;align-items:center;gap:10px;font-weight:700;font-size:17px;padding:4px 8px 18px}
.mark{width:36px;height:36px;border-radius:10px;background:linear-gradient(135deg,#2aa7e1,#0f6fa8);display:flex;align-items:center;justify-content:center;color:#fff;font-weight:700}
.nav a{display:flex;align-items:center;gap:10px;padding:10px 12px;border-radius:10px;color:var(--navy);font-weight:600}
.nav a:hover{background:var(--primary-l);text-decoration:none;color:var(--primary-d)}
.side .spacer{flex:1}
.main{flex:1;padding:30px 34px;max-width:1040px;width:100%}
.top{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;margin-bottom:22px}
.top h1{font-size:26px}
.top p{margin:2px 0 0;color:var(--muted)}
.btn{display:inline-flex;align-items:center;justify-content:center;gap:8px;background:var(--primary);color:#fff;border:0;border-radius:10px;padding:10px 18px;font:inherit;font-weight:700;cursor:pointer;transition:.15s}
.btn:hover{background:var(--primary-d);text-decoration:none;color:#fff}
.btn:disabled{opacity:.45;cursor:not-allowed}
.btn.ghost{background:#fff;color:var(--navy);border:1px solid var(--line)}
.btn.ghost:hover{background:var(--bg);color:var(--navy)}
.btn.danger{background:#fff;color:var(--bad);border:1px solid #f3c4c0}
.btn.danger:hover{background:var(--bad-l);color:var(--bad)}
.btn.sm{padding:6px 12px;font-size:13px;border-radius:8px}
.btn.lg{padding:13px 26px;font-size:16px}
.card{background:var(--card);border:1px solid var(--line);border-radius:var(--radius);padding:22px;margin-bottom:20px;box-shadow:0 1px 2px rgba(13,34,64,.04)}
.card h2{font-size:18px;margin-bottom:4px}
.card .sub{color:var(--muted);margin:0 0 16px;font-size:14px}
.stats{display:grid;grid-template-columns:repeat(4,1fr);gap:14px;margin-bottom:20px}
.stat{background:#fff;border:1px solid var(--line);border-radius:var(--radius);padding:16px 18px}
.stat .n{font-size:30px;font-weight:700;line-height:1.2}
.stat .l{color:var(--muted);font-size:13px}
.stat.ok .n{color:var(--ok)}.stat.warn .n{color:var(--warn)}.stat.bad .n{color:var(--bad)}.stat.pr .n{color:var(--primary)}
.acc{display:flex;align-items:center;justify-content:space-between;gap:12px;padding:12px 14px;border:1px solid var(--line);border-radius:12px;margin-bottom:10px}
.acc .who{display:flex;align-items:center;gap:12px;font-weight:600}
img.av{width:42px;height:42px;border-radius:50%;object-fit:cover;background:var(--line)}
.av0{width:42px;height:42px;border-radius:50%;background:var(--primary-l);color:var(--primary-d);display:flex;align-items:center;justify-content:center;font-weight:700}
.step{display:flex;gap:16px;padding:6px 0 22px;border-bottom:1px dashed var(--line);margin-bottom:20px}
.step:last-of-type{border-bottom:0;margin-bottom:6px;padding-bottom:6px}
.sn{width:32px;height:32px;border-radius:50%;background:var(--primary);color:#fff;display:flex;align-items:center;justify-content:center;font-weight:700;flex:none}
.sb{flex:1;min-width:0}
.sb h3{font-size:16px;margin-bottom:10px}
label{display:block;font-weight:600;margin:12px 0 4px;font-size:14px}
input[type=text],input[type=password],input[type=file],input[type=datetime-local],select{width:100%;padding:10px 12px;border:1px solid #cfd8e3;border-radius:10px;font:inherit;background:#fff;color:var(--navy)}
input:focus,select:focus{outline:2px solid var(--primary-l);border-color:var(--primary)}
input[type=checkbox]{width:18px;height:18px;margin:0 0 0 8px;vertical-align:middle;accent-color:var(--primary)}
.row{display:flex;align-items:center;margin:8px 0}
.row label{margin:0;font-weight:500}
.hint{color:var(--muted);font-size:13px}
.en{direction:ltr;text-align:left;font-size:13px;color:var(--muted)}
.box{background:var(--bg);border:1px solid var(--line);border-radius:12px;padding:14px 16px;margin-top:12px}
.creator{display:flex;align-items:center;gap:10px;background:var(--primary-l);border-radius:12px;padding:10px 14px;margin-bottom:6px}
video{width:100%;max-height:300px;border-radius:12px;margin-top:10px;background:#000}
.tbl{overflow-x:auto}
table{width:100%;border-collapse:collapse}
th{color:var(--muted);font-weight:600;font-size:13px;text-align:right;padding:10px 12px;border-bottom:1px solid var(--line);white-space:nowrap}
td{padding:12px;border-bottom:1px solid var(--line);font-size:14px;vertical-align:top}
tr:last-child td{border-bottom:0}
.pill{display:inline-block;padding:3px 12px;border-radius:999px;font-size:12.5px;font-weight:700;white-space:nowrap}
.pill.pending{background:var(--primary-l);color:var(--primary-d)}
.pill.working{background:var(--warn-l);color:var(--warn)}
.pill.done{background:var(--ok-l);color:var(--ok)}
.pill.failed{background:var(--bad-l);color:var(--bad)}
.err{color:var(--bad);font-size:12px;margin-top:4px;max-width:340px;word-break:break-word}
.flash{padding:12px 16px;border-radius:12px;margin-bottom:16px;font-weight:600}
.flash.ok{background:var(--ok-l);color:var(--ok)}.flash.bad{background:var(--bad-l);color:var(--bad)}
.empty{text-align:center;color:var(--muted);padding:26px 10px}
.warn-t{color:var(--warn)}.bad-t{color:var(--bad)}
.pub{max-width:1040px;margin:0 auto;padding:0 22px}
.pubhead{background:#fff;border-bottom:1px solid var(--line)}
.pubhead .pub{display:flex;align-items:center;justify-content:space-between;padding:14px 22px}
.hero{padding:70px 0 40px;text-align:center}
.hero h1{font-size:44px;max-width:760px;margin:0 auto 14px}
.hero p{color:var(--muted);font-size:18px;max-width:640px;margin:0 auto 26px}
.grid3{display:grid;grid-template-columns:repeat(3,1fr);gap:16px;margin:30px 0}
.feat{background:#fff;border:1px solid var(--line);border-radius:var(--radius);padding:22px}
.feat .ico{width:44px;height:44px;border-radius:12px;background:var(--primary-l);color:var(--primary-d);display:flex;align-items:center;justify-content:center;margin-bottom:12px}
.feat h3{font-size:17px;margin-bottom:6px}
.feat p{margin:0;color:var(--muted);font-size:14px}
.how{display:grid;grid-template-columns:repeat(3,1fr);gap:16px;margin:10px 0 40px}
.how div{text-align:center;padding:10px}
.how b{display:inline-flex;width:36px;height:36px;border-radius:50%;background:var(--primary);color:#fff;align-items:center;justify-content:center;margin-bottom:8px}
.foot{border-top:1px solid var(--line);background:#fff;padding:22px 0;color:var(--muted);font-size:14px;text-align:center}
.foot a{margin:0 10px}
.doc{background:#fff;border:1px solid var(--line);border-radius:var(--radius);padding:30px;margin:30px 0}
.doc h1{font-size:28px;margin-bottom:6px}
.doc h2{font-size:18px;margin:22px 0 4px;color:var(--primary-d)}
.doc p{margin:4px 0;color:#2b3f58}
.doc .ar{direction:rtl;text-align:right;border-top:1px solid var(--line);margin-top:34px;padding-top:10px}
.doc .en-block{direction:ltr;text-align:left}
.logincard{max-width:400px;margin:90px auto;padding:0 18px}
.dt{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
.dt select{width:auto;min-width:84px}
.dtsep{color:var(--muted);font-weight:600}
details.add{margin-top:12px}
details.add summary{cursor:pointer;list-style:none;display:inline-flex}
details.add .box{margin-top:12px}
@media(max-width:860px){
 .app{flex-direction:column}
 .side{width:auto;height:auto;position:static;flex-direction:row;flex-wrap:wrap;align-items:center;border-left:0;border-bottom:1px solid var(--line);padding:12px}
 .brand{padding:0 8px}
 .nav{display:flex;gap:4px;flex-wrap:wrap}
 .side .spacer{display:none}
 .main{padding:18px 14px}
 .stats{grid-template-columns:repeat(2,1fr)}
 .grid3,.how{grid-template-columns:1fr}
 .hero h1{font-size:30px}
}
`;

const ICONS = {
  home: '<path d="M3 11l9-8 9 8v10a1 1 0 0 1-1 1h-5v-7H9v7H4a1 1 0 0 1-1-1z"/>',
  plus: '<circle cx="12" cy="12" r="9"/><path d="M12 8v8M8 12h8"/>',
  list: '<path d="M8 6h13M8 12h13M8 18h13M3 6h.01M3 12h.01M3 18h.01"/>',
  users: '<circle cx="9" cy="8" r="4"/><path d="M2 21a7 7 0 0 1 14 0M17 11a4 4 0 0 0 0-6M22 21a7 7 0 0 0-4-6"/>',
  logout: '<path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4M16 17l5-5-5-5M21 12H9"/>',
  clock: '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
  shield: '<path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z"/>',
  zap: '<path d="M13 2L4 14h7l-1 8 9-12h-7z"/>',
};
const icon = (n) => `<svg class="ic" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">${ICONS[n] || ''}</svg>`;

const page = (title, body) => `<!DOCTYPE html>
<html lang="ar" dir="rtl"><head><meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(title)}</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Cairo:wght@400;500;600;700&display=swap" rel="stylesheet">
<style>${CSS}</style></head><body>${body}</body></html>`;

/* ---------- public pages ---------- */

app.get('/', (req, res) => res.sendFile(path.join(__dirname, 'index.html')));
app.get('/privacy.html', (req, res) => res.sendFile(path.join(__dirname, 'privacy.html')));
app.get('/terms.html', (req, res) => res.sendFile(path.join(__dirname, 'terms.html')));
app.get('/healthz', (req, res) => res.send('ok'));

// TikTok URL verification file (tiktokXXXX.txt in the project root)
app.get(/^\/(tiktok[A-Za-z0-9_-]+\.txt)$/, (req, res) => {
  res.sendFile(path.join(__dirname, req.params[0]), (err) => {
    if (err) res.status(404).send('Not found');
  });
});

/* ---------- login ---------- */

app.get('/login', (req, res) => {
  res.send(page('تسجيل الدخول', `
    <div class="logincard">
      <div class="brand" style="justify-content:center;padding-bottom:18px"><span class="mark">G</span><span>Gateway Scheduler</span></div>
      <div class="card">
        <h2>تسجيل الدخول</h2>
        <p class="sub">اكتب كلمة السر عشان تدخل لوحة التحكم.</p>
        <form method="post" action="/login">
          <label>كلمة السر</label>
          <input type="password" name="password" required autofocus>
          ${req.query.e ? '<p class="bad-t">كلمة السر غلط</p>' : ''}
          <button type="submit" class="btn lg" style="width:100%;margin-top:14px">دخول</button>
        </form>
      </div>
      <p style="text-align:center"><a href="/">الرئيسية</a></p>
    </div>`));
});

app.post('/login', (req, res) => {
  if (!safeEqual(req.body.password || '', ADMIN_PASSWORD)) return res.redirect('/login?e=1');
  const exp = String(Date.now() + 7 * 24 * 3600 * 1000);
  setCookie(res, 'gs_session', exp + '.' + hmac('session:' + exp), 7 * 24 * 3600);
  res.redirect('/app');
});

app.get('/logout', (req, res) => {
  setCookie(res, 'gs_session', '', 0);
  res.redirect('/');
});

/* ---------- TikTok helpers ---------- */

async function getValidToken(account) {
  const exp = account.expires_at ? new Date(account.expires_at).getTime() : 0;
  if (exp - Date.now() > 5 * 60 * 1000) return account.access_token;
  if (!account.refresh_token) throw new Error('انتهت صلاحية الربط، اربط الحساب من جديد');

  const r = await fetch('https://open.tiktokapis.com/v2/oauth/token/', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      client_key: TIKTOK_CLIENT_KEY,
      client_secret: TIKTOK_CLIENT_SECRET,
      grant_type: 'refresh_token',
      refresh_token: account.refresh_token,
    }),
  });
  const t = await r.json();
  if (!t.access_token) throw new Error('فشل تجديد الربط، اربط الحساب من جديد');
  await supabase.from('tiktok_accounts').update({
    access_token: t.access_token,
    refresh_token: t.refresh_token || account.refresh_token,
    expires_at: new Date(Date.now() + (t.expires_in || 86400) * 1000).toISOString(),
  }).eq('id', account.id);
  return t.access_token;
}

async function loadAccount(id) {
  const { data, error } = await supabase.from('tiktok_accounts').select('*').eq('id', id).single();
  if (error || !data) throw new Error('الحساب غير موجود');
  return data;
}

async function queryCreatorInfo(token) {
  const r = await fetch('https://open.tiktokapis.com/v2/post/publish/creator_info/query/', {
    method: 'POST',
    headers: { Authorization: 'Bearer ' + token, 'Content-Type': 'application/json; charset=UTF-8' },
  });
  const j = await r.json();
  if (!j.error || (j.error.code && j.error.code !== 'ok') || !j.data) {
    const code = j.error && j.error.code;
    if (code === 'spam_risk_too_many_posts' || code === 'reached_active_user_cap') {
      throw new Error('لا يمكن النشر على هذا الحساب الآن، حاول لاحقاً (' + code + ')');
    }
    throw new Error('تعذر جلب بيانات الحساب من تيك توك: ' + ((j.error && (j.error.message || j.error.code)) || r.status));
  }
  return j.data;
}

/* ---------- dashboard ---------- */

const CLIENT_JS = String.raw`
(function () {
  var $ = function (id) { return document.getElementById(id); };
  var info = null;
  var durationOk = true;
  var LABELS = {
    PUBLIC_TO_EVERYONE: 'الجميع (Everyone)',
    MUTUAL_FOLLOW_FRIENDS: 'الأصدقاء (Friends)',
    FOLLOWER_OF_CREATOR: 'المتابعون (Followers)',
    SELF_ONLY: 'أنا فقط (Only me)'
  };
  var MUSIC = 'https://www.tiktok.com/legal/page/global/music-usage-confirmation/en';
  var BRAND = 'https://www.tiktok.com/legal/page/global/bc-policy/en';

  function validate() {
    var commOn = $('comm').checked;
    var commOk = !commOn || $('yb').checked || $('bc').checked;
    $('commWarn').style.display = commOn && !commOk ? 'block' : 'none';
    var ok = !!info && !!$('acc').value && $('video').files.length > 0 && !!$('priv').value &&
      !!$('when').value && durationOk && commOk;
    $('submitBtn').disabled = !ok;
    if (commOn && !commOk) {
      $('submitBtn').title = 'You need to indicate if your content promotes yourself, a third party, or both.';
    } else {
      $('submitBtn').title = '';
    }
  }

  function renderLabels() {
    var commOn = $('comm').checked;
    $('commBox').style.display = commOn ? 'block' : 'none';
    var txt = '';
    if (commOn && $('bc').checked) {
      txt = "Your photo/video will be labeled as 'Paid partnership'";
    } else if (commOn && $('yb').checked) {
      txt = "Your photo/video will be labeled as 'Promotional content'";
    }
    $('labelTxt').textContent = txt;
    var bcOn = commOn && $('bc').checked;
    var selfOpt = $('priv').querySelector('option[value="SELF_ONLY"]');
    if (selfOpt) {
      selfOpt.disabled = bcOn;
      selfOpt.title = bcOn ? 'Branded content visibility cannot be set to private.' : '';
    }
    if (bcOn && $('priv').value === 'SELF_ONLY') {
      $('priv').value = '';
      $('privNote').textContent = 'Visibility for branded content cannot be private. Please choose another option.';
    } else {
      $('privNote').textContent = '';
    }
    var decl = bcOn
      ? "By posting, you agree to TikTok's <a href='" + BRAND + "' target='_blank' rel='noopener'>Branded Content Policy</a> and <a href='" + MUSIC + "' target='_blank' rel='noopener'>Music Usage Confirmation</a>."
      : "By posting, you agree to TikTok's <a href='" + MUSIC + "' target='_blank' rel='noopener'>Music Usage Confirmation</a>.";
    $('decl').innerHTML = decl;
  }

  function renderSettings() {
    var priv = $('priv');
    priv.innerHTML = '';
    var ph = document.createElement('option');
    ph.value = ''; ph.disabled = true; ph.selected = true; ph.textContent = 'اختر من يشاهد الفيديو (مطلوب)';
    priv.appendChild(ph);
    (info.privacy_level_options || []).forEach(function (o) {
      var op = document.createElement('option');
      op.value = o; op.textContent = LABELS[o] || o;
      priv.appendChild(op);
    });
    $('cm').checked = false; $('du').checked = false; $('st').checked = false;
    $('cm').disabled = !!info.comment_disabled;
    $('du').disabled = !!info.duet_disabled;
    $('st').disabled = !!info.stitch_disabled;
    $('comm').checked = false; $('yb').checked = false; $('bc').checked = false;
    var av = info.creator_avatar_url ? '<img class="av" src="' + String(info.creator_avatar_url).replace(/"/g, '') + '" alt=""> ' : '';
    var nick = document.createElement('span');
    nick.textContent = info.creator_nickname || info.creator_username || '';
    $('creator').innerHTML = av;
    $('creator').appendChild(nick);
    $('settings').style.display = 'block';
    renderLabels();
    checkDuration();
    validate();
  }

  function loadInfo() {
    info = null;
    $('settings').style.display = 'none';
    $('infoErr').textContent = '';
    var id = $('acc').value;
    if (!id) { validate(); return; }
    $('infoErr').textContent = 'جاري جلب بيانات الحساب من تيك توك...';
    fetch('/api/creator-info?account_id=' + encodeURIComponent(id), { credentials: 'same-origin' })
      .then(function (r) { return r.json(); })
      .then(function (j) {
        if (j.error) { $('infoErr').textContent = j.error; validate(); return; }
        $('infoErr').textContent = '';
        info = j;
        renderSettings();
      })
      .catch(function () { $('infoErr').textContent = 'تعذر الاتصال بالسيرفر'; validate(); });
  }

  function checkDuration() {
    durationOk = true;
    $('durErr').textContent = '';
    var f = $('video').files[0];
    var pv = $('preview');
    if (!f) { pv.style.display = 'none'; pv.removeAttribute('src'); return; }
    pv.src = URL.createObjectURL(f);
    pv.style.display = 'block';
    pv.onloadedmetadata = function () {
      if (info && info.max_video_post_duration_sec && pv.duration > info.max_video_post_duration_sec) {
        durationOk = false;
        $('durErr').textContent = 'مدة الفيديو أطول من المسموح لهذا الحساب (' + info.max_video_post_duration_sec + ' ثانية).';
      }
      validate();
    };
  }

  $('acc').addEventListener('change', loadInfo);
  $('video').addEventListener('change', function () { checkDuration(); validate(); });
  ['priv', 'when', 'cm', 'du', 'st', 'yb', 'bc'].forEach(function (id) {
    $(id).addEventListener('change', function () { renderLabels(); validate(); });
  });
  $('comm').addEventListener('change', function () {
    if (!$('comm').checked) { $('yb').checked = false; $('bc').checked = false; }
    renderLabels(); validate();
  });
  $('f').addEventListener('submit', function (e) {
    var v = $('when').value;
    validate();
    if ($('submitBtn').disabled || !v) { e.preventDefault(); return; }
    $('iso').value = new Date(v).toISOString();
  });
  if ($('acc').value) loadInfo();
  validate();
})();
`;

app.get('/api/creator-info', requireAuthJson, async (req, res) => {
  try {
    const account = await loadAccount(String(req.query.account_id || ''));
    const token = await getValidToken(account);
    const d = await queryCreatorInfo(token);
    res.json({
      creator_nickname: d.creator_nickname,
      creator_username: d.creator_username,
      creator_avatar_url: d.creator_avatar_url,
      privacy_level_options: d.privacy_level_options || [],
      comment_disabled: !!d.comment_disabled,
      duet_disabled: !!d.duet_disabled,
      stitch_disabled: !!d.stitch_disabled,
      max_video_post_duration_sec: d.max_video_post_duration_sec,
    });
  } catch (e) {
    res.json({ error: e.message });
  }
});

app.get('/app', requireAuth, async (req, res) => {
  const { data: accounts } = await supabase.from('tiktok_accounts').select('id,display_name,avatar_url,open_id').order('created_at');
  const { data: posts } = await supabase
    .from('scheduled_posts')
    .select('id,caption,scheduled_at,status,error,account_id,privacy_level')
    .order('scheduled_at', { ascending: false })
    .limit(50);

  const igAccRes = await supabase.from('ig_accounts').select('id,ig_user_id,username,access_token').order('created_at');
  const igAccs = igAccRes.data || [];
  const igList = igAccs.map((a) => ({ id: a.id, ig_user_id: a.ig_user_id, token: a.access_token, label: '@' + (a.username || a.ig_user_id), env: false }));
  if (IG_ENABLED && !igAccs.some((a) => a.ig_user_id === IG_USER_ID)) {
    igList.unshift({ id: 'env', ig_user_id: IG_USER_ID, token: IG_TOKEN, label: 'الحساب الأساسي', env: true });
  }
  const igChecks = await Promise.all(igList.map((a) => igCheck(a.token, a.ig_user_id)));
  igList.forEach((a, i) => {
    if (igChecks[i].ok && a.env) a.label = '@' + igChecks[i].username;
  });
  const igLabel = {};
  igList.forEach((a) => (igLabel[a.id] = a.label));
  const igAccountsHtml = igList.length
    ? igList.map((a, i) => {
        const st = igChecks[i].ok
          ? '<span class="pill done">متصل</span>'
          : `<span class="pill failed">غير متصل</span> <span class="hint">${esc(igChecks[i].msg)}</span>`;
        const btn = a.env ? '' : '<button type="submit" class="btn danger sm">إلغاء الربط</button>';
        return `<form class="acc" method="post" action="/ig/accounts/${esc(a.id)}/disconnect" onsubmit="return confirm('سيتم إلغاء ربط هذا الحساب وحذف منشوراته المجدولة. هل أنت متأكد؟')"><span class="who"><span class="av0">IG</span><span>${esc(a.label)}<br>${st}</span></span>${btn}</form>`;
      }).join('')
    : '<div class="empty">لا يوجد حساب انستجرام مربوط بعد.</div>';
  const igOptions = igList.map((a) => `<option value="${esc(a.id)}">${esc(a.label)}</option>`).join('');
  const igRes = await supabase.from('ig_posts').select('id,caption,scheduled_at,status,error,account_id').order('scheduled_at', { ascending: false }).limit(20);
  const igPosts = igRes.data || [];
  const igRows = igPosts
    .map((p) => {
      const cls = p.status === 'published' ? 'done' : p.status === 'failed' ? 'failed' : p.status === 'pending' ? 'pending' : 'working';
      const when = new Date(p.scheduled_at).toLocaleString('ar-SA', { timeZone: 'Asia/Riyadh' });
      return `<tr>
        <td>${esc(igLabel[p.account_id || 'env'] || '')}</td>
        <td>${esc(p.caption || '')}</td>
        <td>${esc(when)}</td>
        <td><span class="pill ${cls}">${esc(STATUS_AR[p.status] || p.status)}</span>${p.error ? '<div class="err">' + esc(p.error) + '</div>' : ''}</td>
        <td>${p.status === 'pending' ? `<form method="post" action="/ig/posts/${esc(p.id)}/delete" style="margin:0"><button type="submit" class="btn ghost sm">إلغاء</button></form>` : ''}</td>
      </tr>`;
    })
    .join('');

  const fbPagesRes = await supabase.from('fb_pages').select('id,page_id,name').order('created_at');
  const fbPages = fbPagesRes.data || [];
  const fbName = {};
  fbPages.forEach((p) => (fbName[p.id] = p.name));
  const fbPagesHtml = fbPages.length
    ? fbPages.map((p) => `<form class="acc" method="post" action="/fb/pages/${esc(p.id)}/disconnect" onsubmit="return confirm('سيتم إلغاء ربط هذه الصفحة وحذف منشوراتها المجدولة. هل أنت متأكد؟')"><span class="who"><span class="av0">f</span><span>${esc(p.name)}<br><span class="hint">Facebook Page</span></span></span><button type="submit" class="btn danger sm">إلغاء الربط</button></form>`).join('')
    : '<div class="empty">لا توجد صفحات فيسبوك مربوطة بعد.</div>';
  const fbOptions = fbPages.map((p) => `<option value="${esc(p.id)}">${esc(p.name)}</option>`).join('');
  const fbPostsRes = await supabase.from('fb_posts').select('id,caption,scheduled_at,status,error,page_row_id').order('scheduled_at', { ascending: false }).limit(20);
  const fbRows = (fbPostsRes.data || [])
    .map((p) => {
      const cls = p.status === 'published' ? 'done' : p.status === 'failed' ? 'failed' : p.status === 'pending' ? 'pending' : 'working';
      const when = new Date(p.scheduled_at).toLocaleString('ar-SA', { timeZone: 'Asia/Riyadh' });
      return `<tr>
        <td>${esc(fbName[p.page_row_id] || '')}</td>
        <td>${esc(p.caption || '')}</td>
        <td>${esc(when)}</td>
        <td><span class="pill ${cls}">${esc(STATUS_AR[p.status] || p.status)}</span>${p.error ? '<div class="err">' + esc(p.error) + '</div>' : ''}</td>
        <td>${p.status === 'pending' ? `<form method="post" action="/fb/posts/${esc(p.id)}/delete" style="margin:0"><button type="submit" class="btn ghost sm">إلغاء</button></form>` : ''}</td>
      </tr>`;
    })
    .join('');

  const accMap = {};
  (accounts || []).forEach((a) => (accMap[a.id] = a));
  const list = posts || [];
  const cnt = (f) => list.filter(f).length;
  const nPending = cnt((p) => p.status === 'pending');
  const nDone = cnt((p) => ['published', 'sent', 'inbox'].includes(p.status));
  const nFail = cnt((p) => p.status === 'failed');

  const accountsHtml = (accounts || []).length
    ? accounts.map((a) => `<form class="acc" method="post" action="/accounts/${esc(a.id)}/disconnect" onsubmit="return confirm('سيتم إلغاء ربط هذا الحساب وحذف منشوراته المجدولة وسجلها من الموقع. هل أنت متأكد؟')"><span class="who">${a.avatar_url ? `<img class="av" src="${esc(a.avatar_url)}" alt="">` : `<span class="av0">T</span>`}<span>${esc(a.display_name || a.open_id)}<br><span class="hint">TikTok</span></span></span><button type="submit" class="btn danger sm">إلغاء الربط</button></form>`).join('')
    : '<div class="empty">لا يوجد حساب مربوط بعد. اضغط "ربط حساب تيك توك" للبدء.</div>';

  const options = (accounts || []).map((a) => `<option value="${esc(a.id)}">${esc(a.display_name || a.open_id)}</option>`).join('');

  const rows = list
    .map((p) => {
      const cls = ['published', 'sent', 'inbox'].includes(p.status) ? 'done' : p.status === 'failed' ? 'failed' : p.status === 'pending' ? 'pending' : 'working';
      const when = new Date(p.scheduled_at).toLocaleString('ar-SA', { timeZone: 'Asia/Riyadh' });
      return `<tr>
        <td>${esc(accMap[p.account_id] ? accMap[p.account_id].display_name : '')}</td>
        <td>${esc(p.caption || '')}</td>
        <td>${esc(when)}</td>
        <td><span class="pill ${cls}">${esc(STATUS_AR[p.status] || p.status)}</span>${p.error ? '<div class="err">' + esc(p.error) + '</div>' : ''}</td>
        <td>${p.status === 'pending' ? `<form method="post" action="/posts/${esc(p.id)}/delete" style="margin:0"><button type="submit" class="btn ghost sm">إلغاء</button></form>` : ''}</td>
      </tr>`;
    })
    .join('');

  res.send(page('لوحة التحكم', `
  <div class="app">
    <aside class="side">
      <div class="brand"><span class="mark">G</span><span>Gateway Scheduler</span></div>
      <nav class="nav">
        <a href="#top">${icon('home')}الرئيسية</a>
        <a href="#accounts">${icon('users')}الحسابات</a>
        <a href="#new">${icon('plus')}منشور تيك توك</a>
        <a href="#ig">${icon('plus')}ريلز انستجرام</a>
        <a href="#fb">${icon('plus')}فيسبوك</a>
        <a href="#posts">${icon('list')}المنشورات</a>
      </nav>
      <div class="spacer"></div>
      <nav class="nav">
        <a href="/privacy.html">${icon('shield')}الخصوصية</a>
        <a href="/terms.html">${icon('list')}الشروط</a>
        <a href="/logout">${icon('logout')}خروج</a>
      </nav>
    </aside>
    <main class="main" id="top">
      <div class="top">
        <div><h1>أهلاً بلبل 👋</h1><p>جدول فيديوهاتك على تيك توك في 3 خطوات بس.</p></div>
        <a class="btn" href="#new">${icon('plus')}منشور جديد</a>
      </div>
      ${req.query.msg ? `<div class="flash ok">${esc(req.query.msg)}</div>` : ''}
      ${req.query.err ? `<div class="flash bad">${esc(req.query.err)}</div>` : ''}

      <div class="stats">
        <div class="stat pr"><div class="n">${(accounts || []).length}</div><div class="l">حسابات مربوطة</div></div>
        <div class="stat warn"><div class="n">${nPending}</div><div class="l">في الانتظار</div></div>
        <div class="stat ok"><div class="n">${nDone}</div><div class="l">تم نشرها</div></div>
        <div class="stat bad"><div class="n">${nFail}</div><div class="l">فشلت</div></div>
      </div>

      <section class="card" id="accounts">
        <h2>الحسابات المربوطة</h2>
        <p class="sub">الحسابات اللي تقدر تنشر عليها.</p>
        ${accountsHtml}
        <a class="btn" href="/auth/tiktok">ربط حساب تيك توك</a>
      </section>

      <section class="card" id="new">
        <h2>جدولة فيديو جديد على تيك توك</h2>
        <p class="sub">املأ الخطوات بالترتيب وبعدين اضغط "جدولة".</p>
        <form method="post" action="/posts" enctype="multipart/form-data" id="f">
          <div class="step"><div class="sn">1</div><div class="sb">
            <h3>اختر الحساب</h3>
            <select name="account_id" id="acc" required>
              <option value="" selected disabled>اختر الحساب</option>
              ${options}
            </select>
            <div id="infoErr" class="hint warn-t"></div>
          </div></div>

          <div class="step"><div class="sn">2</div><div class="sb">
            <h3>الفيديو والعنوان</h3>
            <label>الفيديو (mp4 أو mov، حتى 50MB)</label>
            <input type="file" name="video" id="video" accept="video/mp4,video/quicktime" required>
            <div id="durErr" class="bad-t"></div>
            <video id="preview" controls style="display:none"></video>
            <label>العنوان / الكابشن (يمكنك تعديله، يدعم الهاشتاق)</label>
            <input type="text" name="caption" id="title" maxlength="2200">
          </div></div>

          <div class="step"><div class="sn">3</div><div class="sb">
            <h3>الموعد والإعدادات</h3>
            <label>موعد النشر (بتوقيتك)</label>
            ${dtPicker('tk')}
            <input type="hidden" id="when">
            <input type="hidden" name="scheduled_at" id="iso">

            <div id="settings" class="box" style="display:none">
              <div class="creator">سيُنشر على حساب: <strong id="creator"></strong></div>

              <label>من يمكنه مشاهدة هذا الفيديو</label>
              <select name="privacy_level" id="priv" required></select>
              <div id="privNote" class="hint warn-t"></div>

              <label>التفاعل (غير مفعّل افتراضياً)</label>
              <span class="row"><input type="checkbox" name="allow_comment" id="cm" value="1"><label for="cm">السماح بالتعليقات (Allow Comment)</label></span>
              <span class="row"><input type="checkbox" name="allow_duet" id="du" value="1"><label for="du">السماح بـ Duet</label></span>
              <span class="row"><input type="checkbox" name="allow_stitch" id="st" value="1"><label for="st">السماح بـ Stitch</label></span>

              <span class="row"><input type="checkbox" name="commercial" id="comm" value="1"><label for="comm">إفصاح عن محتوى تجاري (Commercial content disclosure)</label></span>
              <div id="commBox" style="display:none">
                <span class="row"><input type="checkbox" name="brand_organic" id="yb" value="1"><label for="yb">Your brand</label></span>
                <span class="row"><input type="checkbox" name="brand_content" id="bc" value="1"><label for="bc">Branded content</label></span>
                <div id="labelTxt" class="en"></div>
                <div id="commWarn" class="bad-t en" style="display:none">You need to indicate if your content promotes yourself, a third party, or both.</div>
              </div>

              <p id="decl" class="en"></p>
              <p class="en">After publishing, it may take a few minutes for your content to finish processing and appear on your profile.</p>
            </div>
          </div></div>

          <button type="submit" id="submitBtn" class="btn lg" disabled>جدولة</button>
        </form>
      </section>

      <section class="card" id="ig">
        <h2>حسابات انستجرام وجدولة الريلز</h2>
        <p class="sub">اربط حساب لكل عميل، وبعدين اختار الحساب وانت بتجدول.</p>
        ${igAccountsHtml}
        <a class="btn" href="/auth/instagram" style="margin-top:6px">ربط حساب انستجرام</a>
        <details class="add">
          <summary class="btn ghost">إضافة يدوية بالرمز (احتياطي)</summary>
          <div class="box">
            <p class="hint">1) ضيف صاحب الحساب كـ Instagram Tester في تطبيق ميتا وهو يقبل الدعوة. 2) من صفحة التطبيق دوس "إنشاء رمز" جنب حسابه. 3) الصق رقم الحساب والرمز هنا.</p>
            <form method="post" action="/ig/accounts" autocomplete="off">
              <label>رقم الحساب (ID)</label>
              <input type="text" name="ig_user_id" required>
              <label>الرمز (Access token)</label>
              <input type="password" name="access_token" required autocomplete="new-password">
              <button type="submit" class="btn" style="margin-top:14px">ربط الحساب</button>
            </form>
          </div>
        </details>

        <h3 style="margin:26px 0 6px">جدولة ريلز جديد</h3>
        <form method="post" action="/ig/posts" enctype="multipart/form-data" id="igf">
          <label>الحساب</label>
          <select name="account_id" required>
            <option value="" selected disabled>اختر الحساب</option>
            ${igOptions}
          </select>
          <label>الفيديو (mp4 أو mov، حتى 50MB، يفضّل طولي 9:16)</label>
          <input type="file" name="video" id="igVideo" accept="video/mp4,video/quicktime" required>
          <label>الكابشن (يدعم الهاشتاق)</label>
          <input type="text" name="caption" maxlength="2200">
          <label>موعد النشر (بتوقيتك)</label>
          ${dtPicker('ig')}
          <input type="hidden" id="igWhen">
          <input type="hidden" name="scheduled_at" id="igIso">
          <button type="submit" class="btn lg" style="margin-top:16px">جدولة على انستجرام</button>
        </form>
        <div class="tbl" style="margin-top:20px"><table><tr><th>الحساب</th><th>الكابشن</th><th>الموعد</th><th>الحالة</th><th></th></tr>${igRows || '<tr><td colspan="5" class="empty">لا يوجد</td></tr>'}</table></div>
      </section>

      <section class="card" id="fb">
        <h2>صفحات فيسبوك وجدولة الفيديو</h2>
        <p class="sub">اربط صفحات فيسبوك، وبعدين اختار الصفحة وانت بتجدول.</p>
        ${fbPagesHtml}
        <details class="add">
          <summary class="btn ghost">+ ربط صفحات فيسبوك</summary>
          <div class="box">
            <p class="hint">من أداة Graph API Explorer: اختار التطبيق Gateway Scheduler Social، ودوس Generate Access Token ووافق على الصفحات، وانسخ الرمز من خانة "رمز الوصول" والصقه هنا. الموقع هيحوّله لرمز دايم ويجيب كل الصفحات لوحده.</p>
            <form method="post" action="/fb/connect" autocomplete="off">
              <label>رمز المستخدم (Access token)</label>
              <input type="password" name="user_token" required autocomplete="new-password">
              <button type="submit" class="btn" style="margin-top:14px">ربط الصفحات</button>
            </form>
          </div>
        </details>

        <h3 style="margin:26px 0 6px">جدولة فيديو جديد</h3>
        <form method="post" action="/fb/posts" enctype="multipart/form-data" id="fbf">
          <label>الصفحة</label>
          <select name="page_row_id" required>
            <option value="" selected disabled>اختر الصفحة</option>
            ${fbOptions}
          </select>
          <label>الفيديو (mp4 أو mov، حتى 50MB)</label>
          <input type="file" name="video" accept="video/mp4,video/quicktime" required>
          <label>النص المصاحب</label>
          <input type="text" name="caption" maxlength="5000">
          <label>موعد النشر (بتوقيتك)</label>
          ${dtPicker('fb')}
          <input type="hidden" id="fbWhen">
          <input type="hidden" name="scheduled_at" id="fbIso">
          <button type="submit" class="btn lg" style="margin-top:16px">جدولة على فيسبوك</button>
        </form>
        <div class="tbl" style="margin-top:20px"><table><tr><th>الصفحة</th><th>النص</th><th>الموعد</th><th>الحالة</th><th></th></tr>${fbRows || '<tr><td colspan="5" class="empty">لا يوجد</td></tr>'}</table></div>
      </section>

      <section class="card" id="posts">
        <h2>المنشورات المجدولة</h2>
        <p class="sub">آخر 50 منشور.</p>
        <div class="tbl"><table><tr><th>الحساب</th><th>العنوان</th><th>الموعد</th><th>الحالة</th><th></th></tr>${rows || '<tr><td colspan="5" class="empty">لا يوجد</td></tr>'}</table></div>
      </section>
    </main>
  </div>
  <script>${DT_JS}</script>
  <script>initPicker('tk','when');initPicker('ig','igWhen');initPicker('fb','fbWhen');</script>
  <script>${CLIENT_JS}</script>
  <script>document.getElementById('igf').addEventListener('submit',function(e){var v=document.getElementById('igWhen').value;if(!v){e.preventDefault();return;}document.getElementById('igIso').value=new Date(v).toISOString();});document.getElementById('fbf').addEventListener('submit',function(e){var v=document.getElementById('fbWhen').value;if(!v){e.preventDefault();return;}document.getElementById('fbIso').value=new Date(v).toISOString();});</script>`));
});

app.post('/posts', requireAuth, (req, res, next) => {
  upload.single('video')(req, res, (err) => {
    if (err) return res.redirect('/app?err=' + encodeURIComponent('تعذر رفع الفيديو: ' + err.message));
    next();
  });
}, async (req, res) => {
  try {
    const b = req.body;
    if (!req.file) throw new Error('لم يتم اختيار فيديو');
    if (!['video/mp4', 'video/quicktime'].includes(req.file.mimetype)) throw new Error('الصيغة غير مدعومة');
    const when = new Date(b.scheduled_at);
    if (isNaN(when.getTime())) throw new Error('الموعد غير صحيح');
    if (!b.account_id) throw new Error('اختر الحساب');
    if (!PRIVACY_LEVELS.includes(b.privacy_level)) throw new Error('اختر من يمكنه مشاهدة الفيديو');

    const commercial = b.commercial === '1';
    const brandOrganic = commercial && b.brand_organic === '1';
    const brandContent = commercial && b.brand_content === '1';
    if (commercial && !brandOrganic && !brandContent) {
      throw new Error('You need to indicate if your content promotes yourself, a third party, or both.');
    }
    if (brandContent && b.privacy_level === 'SELF_ONLY') {
      throw new Error('Branded content visibility cannot be set to private.');
    }

    const ext = req.file.mimetype === 'video/quicktime' ? 'mov' : 'mp4';
    const videoPath = `${Date.now()}-${crypto.randomBytes(6).toString('hex')}.${ext}`;
    const up = await supabase.storage.from('videos').upload(videoPath, req.file.buffer, { contentType: req.file.mimetype });
    if (up.error) throw new Error('فشل تخزين الفيديو: ' + up.error.message);

    const ins = await supabase.from('scheduled_posts').insert({
      account_id: b.account_id,
      video_path: videoPath,
      caption: (b.caption || '').slice(0, 2200),
      scheduled_at: when.toISOString(),
      mode: 'direct',
      privacy_level: b.privacy_level,
      disable_comment: b.allow_comment !== '1',
      disable_duet: b.allow_duet !== '1',
      disable_stitch: b.allow_stitch !== '1',
      brand_organic: brandOrganic,
      brand_content: brandContent,
    });
    if (ins.error) throw new Error(ins.error.message);
    res.redirect('/app?msg=' + encodeURIComponent('تمت الجدولة'));
  } catch (e) {
    res.redirect('/app?err=' + encodeURIComponent(e.message));
  }
});

app.post('/posts/:id/delete', requireAuth, async (req, res) => {
  const { data } = await supabase.from('scheduled_posts').select('video_path,status').eq('id', req.params.id).single();
  if (data && data.status === 'pending') {
    await supabase.storage.from('videos').remove([data.video_path]);
    await supabase.from('scheduled_posts').delete().eq('id', req.params.id);
  }
  res.redirect('/app?msg=' + encodeURIComponent('تم الإلغاء'));
});

app.post('/accounts/:id/disconnect', requireAuth, async (req, res) => {
  try {
    const { data: account } = await supabase.from('tiktok_accounts').select('*').eq('id', req.params.id).single();
    if (!account) throw new Error('الحساب غير موجود');

    // 1) revoke the token at TikTok (best effort)
    try {
      await fetch('https://open.tiktokapis.com/v2/oauth/revoke/', {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          client_key: TIKTOK_CLIENT_KEY,
          client_secret: TIKTOK_CLIENT_SECRET,
          token: account.access_token,
        }),
      });
    } catch (e) {
      console.error('revoke error', e.message);
    }

    // 2) remove videos still waiting in storage for this account
    const { data: posts } = await supabase.from('scheduled_posts').select('video_path,status').eq('account_id', account.id);
    const paths = (posts || []).filter((p) => p.status === 'pending' || p.status === 'processing').map((p) => p.video_path);
    if (paths.length) await supabase.storage.from('videos').remove(paths);

    // 3) delete the account (its posts are deleted with it)
    const del = await supabase.from('tiktok_accounts').delete().eq('id', account.id);
    if (del.error) throw new Error(del.error.message);
    res.redirect('/app?msg=' + encodeURIComponent('تم إلغاء ربط الحساب'));
  } catch (e) {
    res.redirect('/app?err=' + encodeURIComponent(e.message));
  }
});

/* ---------- Instagram ---------- */

async function igCall(token, method, pathPart, params, timeoutMs) {
  const all = Object.assign({}, params || {}, { access_token: token });
  const opts = { method };
  if (timeoutMs) opts.signal = AbortSignal.timeout(timeoutMs);
  let url = GRAPH + pathPart;
  if (method === 'GET') {
    url += '?' + new URLSearchParams(all).toString();
  } else {
    opts.headers = { 'Content-Type': 'application/x-www-form-urlencoded' };
    opts.body = new URLSearchParams(all);
  }
  const r = await fetch(url, opts);
  const j = await r.json().catch(() => ({}));
  if (!r.ok || j.error) {
    throw new Error('Instagram: ' + ((j.error && (j.error.error_user_msg || j.error.message)) || r.status));
  }
  return j;
}

async function igCheck(token, igUserId) {
  try {
    const j = await igCall(token, 'GET', '/' + igUserId, { fields: 'username' }, 5000);
    return { ok: true, username: j.username || igUserId };
  } catch (e) {
    return { ok: false, msg: e.message };
  }
}

async function processIg() {
  const { data: accs } = await supabase.from('ig_accounts').select('id,ig_user_id,access_token');
  const byId = {};
  (accs || []).forEach((a) => (byId[a.id] = a));
  const credsFor = (post) => {
    if (post.account_id) {
      const a = byId[post.account_id];
      return a ? { id: a.ig_user_id, token: a.access_token } : null;
    }
    return IG_ENABLED ? { id: IG_USER_ID, token: IG_TOKEN } : null;
  };

  // 1) start due reels: create the media container
  const { data: due } = await supabase
    .from('ig_posts')
    .select('*')
    .eq('status', 'pending')
    .lte('scheduled_at', new Date().toISOString())
    .order('scheduled_at')
    .limit(3);

  for (const post of due || []) {
    const claim = await supabase.from('ig_posts').update({ status: 'processing' }).eq('id', post.id).eq('status', 'pending').select();
    if (!claim.data || !claim.data.length) continue;
    try {
      const c = credsFor(post);
      if (!c) throw new Error('حساب انستجرام غير موجود أو غير مربوط');
      const signed = await supabase.storage.from('videos').createSignedUrl(post.video_path, 6 * 3600);
      if (signed.error || !signed.data) throw new Error('تعذر تجهيز رابط الفيديو');
      const j = await igCall(c.token, 'POST', '/' + c.id + '/media', {
        media_type: 'REELS',
        video_url: signed.data.signedUrl,
        caption: post.caption || '',
        share_to_feed: 'true',
      });
      await supabase.from('ig_posts').update({ status: 'ig_processing', creation_id: j.id, error: null }).eq('id', post.id);
    } catch (e) {
      await supabase.from('ig_posts').update({ status: 'failed', error: String(e.message).slice(0, 500) }).eq('id', post.id);
      await supabase.storage.from('videos').remove([post.video_path]);
    }
  }

  // 2) check containers and publish when Instagram finished processing
  const { data: waiting } = await supabase
    .from('ig_posts')
    .select('*')
    .eq('status', 'ig_processing')
    .limit(5);

  for (const post of waiting || []) {
    try {
      const c = credsFor(post);
      if (!c) throw new Error('حساب انستجرام غير موجود أو غير مربوط');
      const st = await igCall(c.token, 'GET', '/' + post.creation_id, { fields: 'status_code,status' });
      if (st.status_code === 'FINISHED') {
        const pub = await igCall(c.token, 'POST', '/' + c.id + '/media_publish', { creation_id: post.creation_id });
        await supabase.from('ig_posts').update({ status: 'published', media_id: pub.id || null, error: null }).eq('id', post.id);
        await supabase.storage.from('videos').remove([post.video_path]);
      } else if (st.status_code === 'ERROR' || st.status_code === 'EXPIRED') {
        await supabase.from('ig_posts').update({ status: 'failed', error: String(st.status || st.status_code).slice(0, 500) }).eq('id', post.id);
        await supabase.storage.from('videos').remove([post.video_path]);
      }
    } catch (e) {
      console.error('ig poll error', e.message);
    }
  }
}

app.get('/auth/instagram', requireAuth, (req, res) => {
  if (!FB_ENABLED) return res.redirect('/app?err=' + encodeURIComponent('مفاتيح ميتا غير مضبوطة في Render') + '#ig');
  const state = crypto.randomBytes(16).toString('hex');
  setCookie(res, 'gs_igstate', state, 600);
  const url = new URL('https://www.facebook.com/dialog/oauth');
  url.searchParams.set('client_id', FB_APP_ID);
  url.searchParams.set('config_id', IG_CONFIG_ID);
  url.searchParams.set('override_default_response_type', 'true');
  url.searchParams.set('redirect_uri', IG_REDIRECT_URI);
  url.searchParams.set('response_type', 'code');
  url.searchParams.set('state', state);
  res.redirect(url.toString());
});

app.get('/auth/instagram/callback', requireAuth, async (req, res) => {
  try {
    const { code, state, error, error_description, error_message } = req.query;
    if (error) throw new Error(error_description || error_message || error);
    if (!state || state !== parseCookies(req).gs_igstate) throw new Error('state mismatch');
    if (!code) throw new Error('no code');

    // 1) exchange the code for an access token
    const tokUrl = GRAPH + '/oauth/access_token?' + new URLSearchParams({
      client_id: FB_APP_ID,
      client_secret: FB_APP_SECRET,
      redirect_uri: IG_REDIRECT_URI,
      code: String(code),
    }).toString();
    const tokRes = await fetch(tokUrl);
    const tok = await tokRes.json().catch(() => ({}));
    if (!tokRes.ok || !tok.access_token) {
      throw new Error('تعذر الحصول على الرمز: ' + ((tok.error && tok.error.message) || tokRes.status));
    }
    const token = tok.access_token;

    // 2) find which Instagram accounts the user shared with the app
    const dbg = await igCall(FB_APP_ID + '|' + FB_APP_SECRET, 'GET', '/debug_token', { input_token: token });
    const scopes = (dbg.data && dbg.data.granular_scopes) || [];
    const ids = new Set();
    scopes.forEach((sc) => {
      if (String(sc.scope || '').startsWith('instagram_')) (sc.target_ids || []).forEach((i) => ids.add(String(i)));
    });
    if (!ids.size) throw new Error('ما تمش اختيار أي حساب انستجرام في شباك ميتا');

    // 3) save every account
    const names = [];
    for (const id of ids) {
      const chk = await igCheck(token, id);
      if (!chk.ok) throw new Error('تعذر التحقق من الحساب ' + id + ': ' + chk.msg);
      const up = await supabase.from('ig_accounts').upsert({ ig_user_id: id, username: chk.username, access_token: token }, { onConflict: 'ig_user_id' });
      if (up.error) throw new Error(up.error.message);
      names.push('@' + chk.username);
    }
    res.redirect('/app?msg=' + encodeURIComponent('تم ربط انستجرام: ' + names.join(' ، ')) + '#ig');
  } catch (e) {
    res.redirect('/app?err=' + encodeURIComponent('فشل ربط انستجرام: ' + e.message) + '#ig');
  }
});

app.post('/ig/accounts', requireAuth, async (req, res) => {
  try {
    const id = String(req.body.ig_user_id || '').trim();
    const token = String(req.body.access_token || '').trim();
    if (!/^\d{5,25}$/.test(id)) throw new Error('رقم الحساب لازم يكون أرقام فقط');
    if (token.length < 20) throw new Error('الرمز غير صحيح');
    const chk = await igCheck(token, id);
    if (!chk.ok) throw new Error('تعذر التحقق من الحساب: ' + chk.msg);
    const { error } = await supabase.from('ig_accounts').upsert({ ig_user_id: id, username: chk.username, access_token: token }, { onConflict: 'ig_user_id' });
    if (error) throw new Error(error.message);
    res.redirect('/app?msg=' + encodeURIComponent('تم ربط حساب انستجرام @' + chk.username) + '#ig');
  } catch (e) {
    res.redirect('/app?err=' + encodeURIComponent(e.message) + '#ig');
  }
});

app.post('/ig/accounts/:id/disconnect', requireAuth, async (req, res) => {
  try {
    const { data: posts } = await supabase.from('ig_posts').select('video_path,status').eq('account_id', req.params.id);
    const paths = (posts || []).filter((p) => ['pending', 'processing', 'ig_processing'].includes(p.status)).map((p) => p.video_path);
    if (paths.length) await supabase.storage.from('videos').remove(paths);
    const del = await supabase.from('ig_accounts').delete().eq('id', req.params.id);
    if (del.error) throw new Error(del.error.message);
    res.redirect('/app?msg=' + encodeURIComponent('تم إلغاء ربط حساب انستجرام') + '#ig');
  } catch (e) {
    res.redirect('/app?err=' + encodeURIComponent(e.message) + '#ig');
  }
});

app.post('/ig/posts', requireAuth, (req, res, next) => {
  upload.single('video')(req, res, (err) => {
    if (err) return res.redirect('/app?err=' + encodeURIComponent('تعذر رفع الفيديو: ' + err.message) + '#ig');
    next();
  });
}, async (req, res) => {
  try {
    const b = req.body;
    if (!b.account_id) throw new Error('اختر حساب انستجرام');
    if (b.account_id === 'env' && !IG_ENABLED) throw new Error('الحساب الأساسي غير مضبوط');
    if (!req.file) throw new Error('لم يتم اختيار فيديو');
    if (!['video/mp4', 'video/quicktime'].includes(req.file.mimetype)) throw new Error('الصيغة غير مدعومة');
    const when = new Date(b.scheduled_at);
    if (isNaN(when.getTime())) throw new Error('الموعد غير صحيح');

    const ext = req.file.mimetype === 'video/quicktime' ? 'mov' : 'mp4';
    const videoPath = `ig-${Date.now()}-${crypto.randomBytes(6).toString('hex')}.${ext}`;
    const up = await supabase.storage.from('videos').upload(videoPath, req.file.buffer, { contentType: req.file.mimetype });
    if (up.error) throw new Error('فشل تخزين الفيديو: ' + up.error.message);

    const ins = await supabase.from('ig_posts').insert({
      account_id: b.account_id === 'env' ? null : b.account_id,
      video_path: videoPath,
      caption: (b.caption || '').slice(0, 2200),
      scheduled_at: when.toISOString(),
    });
    if (ins.error) throw new Error(ins.error.message);
    res.redirect('/app?msg=' + encodeURIComponent('تمت جدولة الريلز على انستجرام') + '#ig');
  } catch (e) {
    res.redirect('/app?err=' + encodeURIComponent(e.message) + '#ig');
  }
});

app.post('/ig/posts/:id/delete', requireAuth, async (req, res) => {
  const { data } = await supabase.from('ig_posts').select('video_path,status').eq('id', req.params.id).single();
  if (data && data.status === 'pending') {
    await supabase.storage.from('videos').remove([data.video_path]);
    await supabase.from('ig_posts').delete().eq('id', req.params.id);
  }
  res.redirect('/app?msg=' + encodeURIComponent('تم الإلغاء') + '#ig');
});

/* ---------- Facebook Pages ---------- */

async function processFb() {
  const { data: pages } = await supabase.from('fb_pages').select('id,page_id,access_token');
  const byId = {};
  (pages || []).forEach((p) => (byId[p.id] = p));

  // 1) start due videos
  const { data: due } = await supabase
    .from('fb_posts')
    .select('*')
    .eq('status', 'pending')
    .lte('scheduled_at', new Date().toISOString())
    .order('scheduled_at')
    .limit(3);

  for (const post of due || []) {
    const claim = await supabase.from('fb_posts').update({ status: 'processing' }).eq('id', post.id).eq('status', 'pending').select();
    if (!claim.data || !claim.data.length) continue;
    try {
      const pg = byId[post.page_row_id];
      if (!pg) throw new Error('الصفحة غير موجودة أو غير مربوطة');
      const signed = await supabase.storage.from('videos').createSignedUrl(post.video_path, 6 * 3600);
      if (signed.error || !signed.data) throw new Error('تعذر تجهيز رابط الفيديو');
      const j = await igCall(pg.access_token, 'POST', '/' + pg.page_id + '/videos', {
        file_url: signed.data.signedUrl,
        description: post.caption || '',
        published: 'true',
      });
      await supabase.from('fb_posts').update({ status: 'fb_processing', fb_video_id: j.id, error: null }).eq('id', post.id);
    } catch (e) {
      await supabase.from('fb_posts').update({ status: 'failed', error: String(e.message).slice(0, 500) }).eq('id', post.id);
      await supabase.storage.from('videos').remove([post.video_path]);
    }
  }

  // 2) check processing videos
  const { data: waiting } = await supabase.from('fb_posts').select('*').eq('status', 'fb_processing').limit(5);
  for (const post of waiting || []) {
    try {
      const pg = byId[post.page_row_id];
      if (!pg) throw new Error('الصفحة غير موجودة أو غير مربوطة');
      const st = await igCall(pg.access_token, 'GET', '/' + post.fb_video_id, { fields: 'status' });
      const vs = st.status && st.status.video_status;
      if (vs === 'ready') {
        await supabase.from('fb_posts').update({ status: 'published', error: null }).eq('id', post.id);
        await supabase.storage.from('videos').remove([post.video_path]);
      } else if (vs === 'error') {
        await supabase.from('fb_posts').update({ status: 'failed', error: 'فشل فيسبوك في معالجة الفيديو' }).eq('id', post.id);
        await supabase.storage.from('videos').remove([post.video_path]);
      }
    } catch (e) {
      console.error('fb poll error', e.message);
    }
  }
}

app.post('/fb/connect', requireAuth, async (req, res) => {
  try {
    if (!FB_ENABLED) throw new Error('مفاتيح فيسبوك (FB_APP_ID و FB_APP_SECRET) غير مضبوطة في Render');
    const userToken = String(req.body.user_token || '').trim();
    if (userToken.length < 20) throw new Error('الرمز غير صحيح');

    // 1) short-lived -> long-lived user token (page tokens made from it never expire)
    const exUrl = GRAPH + '/oauth/access_token?' + new URLSearchParams({
      grant_type: 'fb_exchange_token',
      client_id: FB_APP_ID,
      client_secret: FB_APP_SECRET,
      fb_exchange_token: userToken,
    }).toString();
    const exRes = await fetch(exUrl);
    const ex = await exRes.json().catch(() => ({}));
    if (!exRes.ok || !ex.access_token) {
      throw new Error('تعذر تحويل الرمز: ' + ((ex.error && ex.error.message) || exRes.status));
    }

    // 2) list the pages with their tokens
    const acc = await igCall(ex.access_token, 'GET', '/me/accounts', { fields: 'id,name,access_token', limit: '100' });
    const pages = (acc.data || []).filter((p) => p.access_token);
    if (!pages.length) throw new Error('ما لقيتش صفحات. اتأكد إنك اخترت الصفحات وحافظات الأعمال في شباك الموافقة');
    for (const p of pages) {
      const up = await supabase.from('fb_pages').upsert({ page_id: p.id, name: p.name, access_token: p.access_token }, { onConflict: 'page_id' });
      if (up.error) throw new Error(up.error.message);
    }
    res.redirect('/app?msg=' + encodeURIComponent('تم ربط ' + pages.length + ' صفحة فيسبوك') + '#fb');
  } catch (e) {
    res.redirect('/app?err=' + encodeURIComponent(e.message) + '#fb');
  }
});

app.post('/fb/pages/:id/disconnect', requireAuth, async (req, res) => {
  try {
    const { data: posts } = await supabase.from('fb_posts').select('video_path,status').eq('page_row_id', req.params.id);
    const paths = (posts || []).filter((p) => ['pending', 'processing', 'fb_processing'].includes(p.status)).map((p) => p.video_path);
    if (paths.length) await supabase.storage.from('videos').remove(paths);
    const del = await supabase.from('fb_pages').delete().eq('id', req.params.id);
    if (del.error) throw new Error(del.error.message);
    res.redirect('/app?msg=' + encodeURIComponent('تم إلغاء ربط الصفحة') + '#fb');
  } catch (e) {
    res.redirect('/app?err=' + encodeURIComponent(e.message) + '#fb');
  }
});

app.post('/fb/posts', requireAuth, (req, res, next) => {
  upload.single('video')(req, res, (err) => {
    if (err) return res.redirect('/app?err=' + encodeURIComponent('تعذر رفع الفيديو: ' + err.message) + '#fb');
    next();
  });
}, async (req, res) => {
  try {
    const b = req.body;
    if (!b.page_row_id) throw new Error('اختر الصفحة');
    if (!req.file) throw new Error('لم يتم اختيار فيديو');
    if (!['video/mp4', 'video/quicktime'].includes(req.file.mimetype)) throw new Error('الصيغة غير مدعومة');
    const when = new Date(b.scheduled_at);
    if (isNaN(when.getTime())) throw new Error('الموعد غير صحيح');

    const ext = req.file.mimetype === 'video/quicktime' ? 'mov' : 'mp4';
    const videoPath = `fb-${Date.now()}-${crypto.randomBytes(6).toString('hex')}.${ext}`;
    const up = await supabase.storage.from('videos').upload(videoPath, req.file.buffer, { contentType: req.file.mimetype });
    if (up.error) throw new Error('فشل تخزين الفيديو: ' + up.error.message);

    const ins = await supabase.from('fb_posts').insert({
      page_row_id: b.page_row_id,
      video_path: videoPath,
      caption: (b.caption || '').slice(0, 5000),
      scheduled_at: when.toISOString(),
    });
    if (ins.error) throw new Error(ins.error.message);
    res.redirect('/app?msg=' + encodeURIComponent('تمت جدولة الفيديو على فيسبوك') + '#fb');
  } catch (e) {
    res.redirect('/app?err=' + encodeURIComponent(e.message) + '#fb');
  }
});

app.post('/fb/posts/:id/delete', requireAuth, async (req, res) => {
  const { data } = await supabase.from('fb_posts').select('video_path,status').eq('id', req.params.id).single();
  if (data && data.status === 'pending') {
    await supabase.storage.from('videos').remove([data.video_path]);
    await supabase.from('fb_posts').delete().eq('id', req.params.id);
  }
  res.redirect('/app?msg=' + encodeURIComponent('تم الإلغاء') + '#fb');
});

/* ---------- TikTok OAuth ---------- */

app.get('/auth/tiktok', requireAuth, (req, res) => {
  const state = crypto.randomBytes(16).toString('hex');
  setCookie(res, 'gs_state', state, 600);
  const url = new URL('https://www.tiktok.com/v2/auth/authorize/');
  url.searchParams.set('client_key', TIKTOK_CLIENT_KEY);
  url.searchParams.set('scope', 'user.info.basic,video.upload,video.publish');
  url.searchParams.set('response_type', 'code');
  url.searchParams.set('redirect_uri', REDIRECT_URI);
  url.searchParams.set('state', state);
  res.redirect(url.toString());
});

app.get('/auth/tiktok/callback', requireAuth, async (req, res) => {
  try {
    const { code, state, error, error_description } = req.query;
    if (error) throw new Error(error_description || error);
    if (!state || state !== parseCookies(req).gs_state) throw new Error('state mismatch');
    if (!code) throw new Error('no code');

    const tokenRes = await fetch('https://open.tiktokapis.com/v2/oauth/token/', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        client_key: TIKTOK_CLIENT_KEY,
        client_secret: TIKTOK_CLIENT_SECRET,
        code: String(code),
        grant_type: 'authorization_code',
        redirect_uri: REDIRECT_URI,
      }),
    });
    const tok = await tokenRes.json();
    if (!tok.access_token) throw new Error(tok.error_description || tok.error || 'token exchange failed');

    const uiRes = await fetch('https://open.tiktokapis.com/v2/user/info/?fields=open_id,avatar_url,display_name', {
      headers: { Authorization: 'Bearer ' + tok.access_token },
    });
    const ui = await uiRes.json();
    const user = (ui.data && ui.data.user) || {};

    const row = {
      open_id: tok.open_id || user.open_id,
      display_name: user.display_name || null,
      avatar_url: user.avatar_url || null,
      access_token: tok.access_token,
      refresh_token: tok.refresh_token || null,
      expires_at: new Date(Date.now() + (tok.expires_in || 86400) * 1000).toISOString(),
    };
    const { error: dbErr } = await supabase.from('tiktok_accounts').upsert(row, { onConflict: 'open_id' });
    if (dbErr) throw new Error(dbErr.message);
    res.redirect('/app?msg=' + encodeURIComponent('تم ربط الحساب'));
  } catch (e) {
    res.redirect('/app?err=' + encodeURIComponent('فشل الربط: ' + e.message));
  }
});

/* ---------- publishing ---------- */

async function putVideo(uploadUrl, buf) {
  const size = buf.length;
  const putRes = await fetch(uploadUrl, {
    method: 'PUT',
    headers: { 'Content-Type': 'video/mp4', 'Content-Range': `bytes 0-${size - 1}/${size}` },
    body: buf,
  });
  if (!putRes.ok) throw new Error('فشل رفع الفيديو لتيك توك: ' + putRes.status);
}

// Returns { publishId, mode }
async function sendToTikTok(post) {
  const account = await loadAccount(post.account_id);
  const token = await getValidToken(account);

  const dl = await supabase.storage.from('videos').download(post.video_path);
  if (dl.error) throw new Error('تعذر قراءة الفيديو: ' + dl.error.message);
  const buf = Buffer.from(await dl.data.arrayBuffer());
  const size = buf.length;
  const source_info = { source: 'FILE_UPLOAD', video_size: size, chunk_size: size, total_chunk_count: 1 };

  if (post.mode === 'draft') {
    const initRes = await fetch('https://open.tiktokapis.com/v2/post/publish/inbox/video/init/', {
      method: 'POST',
      headers: { Authorization: 'Bearer ' + token, 'Content-Type': 'application/json; charset=UTF-8' },
      body: JSON.stringify({ source_info }),
    });
    const init = await initRes.json();
    if (!initRes.ok || (init.error && init.error.code && init.error.code !== 'ok')) {
      throw new Error('TikTok init: ' + JSON.stringify(init.error || init));
    }
    if (!init.data || !init.data.upload_url) throw new Error('TikTok لم يرجع رابط الرفع');
    await putVideo(init.data.upload_url, buf);
    return { publishId: init.data.publish_id || null };
  }

  // Direct Post: re-check creator info right before posting
  const creator = await queryCreatorInfo(token);
  if (!(creator.privacy_level_options || []).includes(post.privacy_level)) {
    throw new Error('خيار الخصوصية لم يعد متاحاً لهذا الحساب (privacy_level_option_mismatch)');
  }
  const post_info = {
    title: post.caption || '',
    privacy_level: post.privacy_level,
    disable_comment: !!post.disable_comment || !!creator.comment_disabled,
    disable_duet: !!post.disable_duet || !!creator.duet_disabled,
    disable_stitch: !!post.disable_stitch || !!creator.stitch_disabled,
    brand_content_toggle: !!post.brand_content,
    brand_organic_toggle: !!post.brand_organic,
  };
  const initRes = await fetch('https://open.tiktokapis.com/v2/post/publish/video/init/', {
    method: 'POST',
    headers: { Authorization: 'Bearer ' + token, 'Content-Type': 'application/json; charset=UTF-8' },
    body: JSON.stringify({ post_info, source_info }),
  });
  const init = await initRes.json();
  if (!initRes.ok || (init.error && init.error.code && init.error.code !== 'ok')) {
    throw new Error('TikTok init: ' + JSON.stringify(init.error || init));
  }
  if (!init.data || !init.data.upload_url) throw new Error('TikTok لم يرجع رابط الرفع');
  await putVideo(init.data.upload_url, buf);
  return { publishId: init.data.publish_id || null };
}

async function pollStatuses() {
  const { data: rows } = await supabase
    .from('scheduled_posts')
    .select('id,account_id,publish_id,mode')
    .eq('status', 'uploaded')
    .not('publish_id', 'is', null)
    .limit(10);

  for (const row of rows || []) {
    try {
      const account = await loadAccount(row.account_id);
      const token = await getValidToken(account);
      const r = await fetch('https://open.tiktokapis.com/v2/post/publish/status/fetch/', {
        method: 'POST',
        headers: { Authorization: 'Bearer ' + token, 'Content-Type': 'application/json; charset=UTF-8' },
        body: JSON.stringify({ publish_id: row.publish_id }),
      });
      const j = await r.json();
      const st = j.data && j.data.status;
      if (st === 'PUBLISH_COMPLETE') {
        await supabase.from('scheduled_posts').update({ status: 'published', error: null }).eq('id', row.id);
      } else if (st === 'SEND_TO_USER_INBOX') {
        await supabase.from('scheduled_posts').update({ status: 'inbox', error: null }).eq('id', row.id);
      } else if (st === 'FAILED') {
        await supabase.from('scheduled_posts').update({ status: 'failed', error: String((j.data && j.data.fail_reason) || 'FAILED').slice(0, 500) }).eq('id', row.id);
      }
    } catch (e) {
      console.error('poll error', e.message);
    }
  }
}

let running = false;
async function processDue() {
  if (running) return;
  running = true;
  try {
    const { data: due } = await supabase
      .from('scheduled_posts')
      .select('*')
      .eq('status', 'pending')
      .lte('scheduled_at', new Date().toISOString())
      .order('scheduled_at')
      .limit(5);

    for (const post of due || []) {
      const claim = await supabase.from('scheduled_posts').update({ status: 'processing' }).eq('id', post.id).eq('status', 'pending').select();
      if (!claim.data || !claim.data.length) continue;
      try {
        const { publishId } = await sendToTikTok(post);
        await supabase.from('scheduled_posts').update({ status: 'uploaded', publish_id: publishId, error: null }).eq('id', post.id);
        await supabase.storage.from('videos').remove([post.video_path]);
      } catch (e) {
        await supabase.from('scheduled_posts').update({ status: 'failed', error: String(e.message).slice(0, 500) }).eq('id', post.id);
      }
    }
    await pollStatuses();
    try { await processIg(); } catch (e) { console.error('processIg error', e.message); }
    try { await processFb(); } catch (e) { console.error('processFb error', e.message); }
  } catch (e) {
    console.error('processDue error', e);
  } finally {
    running = false;
  }
}

// Called every minute by an external free cron service (it also wakes the server up)
app.get('/cron/run', (req, res) => {
  if (!req.query.key || !safeEqual(req.query.key, CRON_SECRET)) return res.status(403).send('forbidden');
  res.send('started');
  processDue();
});

const port = process.env.PORT || 3000;
app.listen(port, () => console.log('Gateway Scheduler listening on ' + port));
