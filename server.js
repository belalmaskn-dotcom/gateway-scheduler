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

const PRIVACY_LEVELS = ['PUBLIC_TO_EVERYONE', 'MUTUAL_FOLLOW_FRIENDS', 'FOLLOWER_OF_CREATOR', 'SELF_ONLY'];

const STATUS_AR = {
  pending: 'في الانتظار',
  processing: 'جاري الإرسال',
  uploaded: 'تم الرفع، تيك توك يعالجه',
  published: 'تم النشر',
  inbox: 'وصل كمسودة في تيك توك',
  sent: 'تم الإرسال',
  failed: 'فشل',
};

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

const page = (title, body) => `<!DOCTYPE html>
<html lang="ar" dir="rtl"><head><meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(title)}</title>
<style>
body{font-family:Tahoma,Arial,sans-serif;background:#0a1224;color:#eaf2ff;margin:0;line-height:1.7}
.wrap{max-width:820px;margin:0 auto;padding:32px 18px}
h1,h2{color:#3fb6f0}
a{color:#3fb6f0}
.box{background:#101c36;border-radius:12px;padding:18px;margin:16px 0}
input,select,button{font:inherit;padding:10px;border-radius:8px;border:1px solid #23355c;background:#0a1224;color:#eaf2ff;width:100%;box-sizing:border-box;margin:6px 0}
input[type=checkbox]{width:auto;margin:0 0 0 8px;vertical-align:middle}
button,.btn{background:#3fb6f0;color:#06101f;border:0;cursor:pointer;font-weight:bold;display:inline-block;text-decoration:none;padding:10px 16px;border-radius:8px;width:auto}
button:disabled{opacity:.4;cursor:not-allowed}
table{width:100%;border-collapse:collapse}
td,th{padding:8px;border-bottom:1px solid #23355c;text-align:right;font-size:14px}
.ok{color:#5be08a}.bad{color:#ff7a7a}.warn{color:#ffd166}
img.av{width:40px;height:40px;border-radius:50%;vertical-align:middle}
.row{display:block;margin:6px 0}
.en{direction:ltr;text-align:left;font-size:13px;opacity:.9}
video{max-width:100%;max-height:320px;border-radius:8px;margin-top:8px}
</style></head><body><div class="wrap">${body}</div></body></html>`;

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
    <h1>Gateway Scheduler</h1>
    <div class="box">
      <form method="post" action="/login">
        <label>كلمة السر</label>
        <input type="password" name="password" required autofocus>
        <button type="submit">دخول</button>
      </form>
      ${req.query.e ? '<p class="bad">كلمة السر غلط</p>' : ''}
    </div>
    <p><a href="/">الرئيسية</a></p>`));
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

  const accMap = {};
  (accounts || []).forEach((a) => (accMap[a.id] = a));

  const accountsHtml = (accounts || []).length
    ? accounts.map((a) => `<form method="post" action="/accounts/${esc(a.id)}/disconnect" onsubmit="return confirm('سيتم إلغاء ربط هذا الحساب وحذف منشوراته المجدولة وسجلها من الموقع. هل أنت متأكد؟')" style="margin:6px 0"><span>${a.avatar_url ? `<img class="av" src="${esc(a.avatar_url)}" alt="">` : ''} ${esc(a.display_name || a.open_id)}</span> <button type="submit" style="padding:4px 12px;background:#ff7a7a">إلغاء الربط</button></form>`).join('')
    : '<p class="warn">لا يوجد حساب مربوط بعد.</p>';

  const options = (accounts || []).map((a) => `<option value="${esc(a.id)}">${esc(a.display_name || a.open_id)}</option>`).join('');

  const rows = (posts || [])
    .map((p) => {
      const cls = p.status === 'published' || p.status === 'sent' || p.status === 'inbox' ? 'ok' : p.status === 'failed' ? 'bad' : 'warn';
      const when = new Date(p.scheduled_at).toLocaleString('ar-SA', { timeZone: 'Asia/Riyadh' });
      return `<tr>
        <td>${esc(accMap[p.account_id] ? accMap[p.account_id].display_name : '')}</td>
        <td>${esc(p.caption || '')}</td>
        <td>${esc(when)}</td>
        <td class="${cls}">${esc(STATUS_AR[p.status] || p.status)}${p.error ? '<br><small>' + esc(p.error) + '</small>' : ''}</td>
        <td>${p.status === 'pending' ? `<form method="post" action="/posts/${esc(p.id)}/delete" style="margin:0"><button type="submit" style="padding:4px 10px">إلغاء</button></form>` : ''}</td>
      </tr>`;
    })
    .join('');

  res.send(page('لوحة التحكم', `
    <h1>Gateway Scheduler</h1>
    <p><a href="/logout">خروج</a> · <a href="/privacy.html">الخصوصية</a> · <a href="/terms.html">الشروط</a></p>
    ${req.query.msg ? `<div class="box ok">${esc(req.query.msg)}</div>` : ''}
    ${req.query.err ? `<div class="box bad">${esc(req.query.err)}</div>` : ''}

    <div class="box">
      <h2>الحسابات المربوطة</h2>
      ${accountsHtml}
      <a class="btn" href="/auth/tiktok">ربط حساب تيك توك</a>
    </div>

    <div class="box">
      <h2>جدولة فيديو جديد على تيك توك</h2>
      <form method="post" action="/posts" enctype="multipart/form-data" id="f">
        <label>الحساب الذي سيُنشر عليه</label>
        <select name="account_id" id="acc" required>
          <option value="" selected disabled>اختر الحساب</option>
          ${options}
        </select>
        <div id="infoErr" class="warn"></div>

        <label>الفيديو (mp4 أو mov، حتى 50MB)</label>
        <input type="file" name="video" id="video" accept="video/mp4,video/quicktime" required>
        <div id="durErr" class="bad"></div>
        <video id="preview" controls style="display:none"></video>

        <label>العنوان / الكابشن (يمكنك تعديله، يدعم الهاشتاق)</label>
        <input type="text" name="caption" id="title" maxlength="2200">

        <label>موعد النشر (بتوقيتك)</label>
        <input type="datetime-local" id="when" required>
        <input type="hidden" name="scheduled_at" id="iso">

        <div id="settings" style="display:none">
          <p>سيُنشر على حساب: <strong id="creator"></strong></p>

          <label>من يمكنه مشاهدة هذا الفيديو</label>
          <select name="privacy_level" id="priv" required></select>
          <div id="privNote" class="warn"></div>

          <label>التفاعل (غير مفعّل افتراضياً)</label>
          <span class="row"><input type="checkbox" name="allow_comment" id="cm" value="1"><label for="cm" style="display:inline">السماح بالتعليقات (Allow Comment)</label></span>
          <span class="row"><input type="checkbox" name="allow_duet" id="du" value="1"><label for="du" style="display:inline">السماح بـ Duet</label></span>
          <span class="row"><input type="checkbox" name="allow_stitch" id="st" value="1"><label for="st" style="display:inline">السماح بـ Stitch</label></span>

          <span class="row"><input type="checkbox" name="commercial" id="comm" value="1"><label for="comm" style="display:inline">إفصاح عن محتوى تجاري (Commercial content disclosure)</label></span>
          <div id="commBox" style="display:none">
            <span class="row"><input type="checkbox" name="brand_organic" id="yb" value="1"><label for="yb" style="display:inline">Your brand</label></span>
            <span class="row"><input type="checkbox" name="brand_content" id="bc" value="1"><label for="bc" style="display:inline">Branded content</label></span>
            <div id="labelTxt" class="en"></div>
            <div id="commWarn" class="bad en" style="display:none">You need to indicate if your content promotes yourself, a third party, or both.</div>
          </div>

          <p id="decl" class="en"></p>
          <p class="en">After publishing, it may take a few minutes for your content to finish processing and appear on your profile.</p>
        </div>

        <button type="submit" id="submitBtn" disabled>جدولة</button>
      </form>
    </div>

    <div class="box">
      <h2>المنشورات المجدولة</h2>
      <table><tr><th>الحساب</th><th>العنوان</th><th>الموعد</th><th>الحالة</th><th></th></tr>${rows || '<tr><td colspan="5">لا يوجد</td></tr>'}</table>
    </div>

    <script>${CLIENT_JS}</script>`));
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
