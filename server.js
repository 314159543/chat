const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const archiver = require('archiver');

const DATA_FILE = path.join(__dirname, 'chat.json');
const PUBLIC_DIR = path.join(__dirname, 'public');
const TOKEN_TTL = 30 * 24 * 3600 * 1000;
const PORT = 3000;
const RENAME_GAP = 7 * 24 * 3600 * 1000;
const BAN_MS = 365 * 24 * 3600 * 1000;
const ONLINE_TTL = 60 * 1000;
const TYPING_TTL = 6000;          // [升级] 正在输入有效期
const RATE_WINDOW = 10 * 1000;    // [升级] 限流窗口 10s
const RATE_MAX = 40;              // [升级] 每窗口每用户最多 40 次写请求
const PAGE_DEFAULT = 30;          // [升级] 历史分页默认条数
const PAGE_MAX = 100;

const onlineMap = new Map();
const typingMap = new Map();      // [升级] key: user|group -> { at }
const rateMap = new Map();        // [升级] key: user -> { start, count }

// ===== 工具 =====
function hashPwd(pwd, salt) {
  return crypto.createHash('sha256').update(salt + pwd).digest('hex');
}
function newId() { return crypto.randomBytes(8).toString('hex'); }
function clean(s, max) { return String(s == null ? '' : s).slice(0, max || 100000); }

// [升级] XSS 粗过滤：只做存储层转义，渲染由前端处理；这里防脚本注入到 JSON 时污染
function sanitizeText(s, max) {
  let t = String(s == null ? '' : s);
  if (max) t = t.slice(0, max);
  return t.replace(/<\s*\/?\s*(script|iframe|object|embed|meta|link|style)/gi, '&lt;$1');
}

// [升级] 简单限流：返回 true 表示被限
function isRateLimited(user) {
  if (!user) return false;
  const now = Date.now();
  let rec = rateMap.get(user);
  if (!rec || now - rec.start > RATE_WINDOW) { rec = { start: now, count: 0 }; rateMap.set(user, rec); }
  rec.count++;
  return rec.count > RATE_MAX;
}

// ===== 数据读写 =====
function readData() {
  let d;
  try { d = JSON.parse(fs.readFileSync(DATA_FILE, 'utf8')); } catch (e) { d = {}; }
  let dirty = false;
  if (!d.users) { d.users = {}; dirty = true; }
  if (!d.tokens) { d.tokens = {}; dirty = true; }
  if (!d.groups) { d.groups = [{ id: 'lobby', name: '大厅', owner: 'system', members: [] }]; dirty = true; }
  if (!d.messages) { d.messages = []; dirty = true; }
  if (!d.bens) { d.bens = []; dirty = true; }
  if (!d.notices) { d.notices = []; dirty = true; }
  if (!d.posts) { d.posts = []; dirty = true; }
  if (!d.announcements) { d.announcements = {}; dirty = true; }
  if (!d.siteAdmins) { d.siteAdmins = []; dirty = true; }
  if (!d.banned) { d.banned = {}; dirty = true; }
  if (!d.readMap) { d.readMap = {}; dirty = true; }        // [升级] 已读状态 { group: { user: lastReadTime } }
  if (!d.dmUnread) { d.dmUnread = {}; dirty = true; }      // [升级] 私信未读 { user: { gid: count } }
  if (!d.siteOwner) {
    const keys = Object.keys(d.users);
    d.siteOwner = keys.length ? keys[0] : null;
    dirty = true;
  }
  d.groups.forEach(function(g){ if (!g.admins) { g.admins = []; dirty = true; } });
  d.messages.forEach(function(m){ if (!m.id) { m.id = crypto.randomBytes(8).toString('hex'); dirty = true; } });
  d.bens.forEach(function(b){
    if (!b.id) { b.id = crypto.randomBytes(8).toString('hex'); dirty = true; }
    if (!b.comments) { b.comments = []; dirty = true; }
    b.comments.forEach(function(c){ if (!c.id) { c.id = crypto.randomBytes(8).toString('hex'); dirty = true; } });
  });
  d.posts.forEach(function(p){
    if (!p.id) { p.id = crypto.randomBytes(8).toString('hex'); dirty = true; }
    if (!p.replies) { p.replies = []; dirty = true; }
    p.replies.forEach(function(r){ if (!r.id) { r.id = crypto.randomBytes(8).toString('hex'); dirty = true; } });
  });
  const now = Date.now();
  for (const k in d.tokens) {
    const rec = d.tokens[k];
    if (typeof rec === 'object' && rec.exp && rec.exp < now) { delete d.tokens[k]; dirty = true; }
  }
  if (dirty) writeData(d);
  return d;
}
function writeData(d) {
  const tmp = DATA_FILE + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(d, null, 2));
  fs.renameSync(tmp, DATA_FILE);
}
function body(req, cb) {
  let s = '';
  req.on('data', c => s += c);
  req.on('end', function(){ try { cb(JSON.parse(s || '{}')); } catch (e) { cb({}); } });
}
function json(res, code, obj, extraHeaders) {
  const h = Object.assign({'Content-Type':'application/json; charset=utf-8'}, extraHeaders || {});
  res.writeHead(code, h);
  res.end(JSON.stringify(obj));
}
function getToken(req) {
  const cookie = req.headers['cookie'] || '';
  const m = cookie.match(/token=([a-f0-9]+)/);
  return m ? m[1] : null;
}
function getUser(req, d) {
  const t = getToken(req);
  if (!t || !d.tokens[t]) return null;
  const rec = d.tokens[t];
  return typeof rec === 'string' ? rec : rec.user;
}
function addNotice(d, to, from, type, text) {
  if (!to || to === from) return;
  d.notices.push({
    id: newId(), to: to, from: from, type: type,
    kind: type, text: sanitizeText(text, 300),
    time: Date.now(), read: false
  });
  if (d.notices.length > 2000) d.notices = d.notices.slice(-2000);
}
function addSysMsg(d, groupId, text) {
  d.messages.push({
    id: newId(), user: 'system', text: '', group: groupId,
    time: Date.now(), deleted: false, quote: null,
    sys: text
  });
  if (d.messages.length > 5000) d.messages = d.messages.slice(-5000);
}
function isManager(g, who) {
  if (!g) return false;
  if (g.owner === who) return true;
  return (g.admins || []).indexOf(who) >= 0;
}
function isSiteOwner(d, who) { return !!who && d.siteOwner === who; }
function isSiteAdmin(d, who) {
  if (!who) return false;
  if (d.siteOwner === who) return true;
  return (d.siteAdmins || []).indexOf(who) >= 0;
}
function nickOf(d, who) {
  if (!who) return who;
  const u = d.users[who];
  if (u && u.nick) return u.nick;
  return who;
}
function roleOf(d, who) {
  if (!who) return '';
  if (d.siteOwner === who) return 'owner';
  if ((d.siteAdmins || []).indexOf(who) >= 0) return 'admin';
  return '';
}
function canManageGroup(d, g, who) { return isManager(g, who) || isSiteAdmin(d, who); }
function getBanInfo(d, user) {
  const b = d.banned && d.banned[user];
  if (!b) return null;
  if (b.until && b.until < Date.now()) return null;
  return b;
}
// [升级] 判断某用户能否访问某群/私聊
function canAccessGroup(d, g, who) {
  if (!g || !who) return false;
  if (g.id === 'lobby') return true;
  return (g.members || []).indexOf(who) >= 0 || isSiteAdmin(d, who);
}
// [升级] 判断是否私聊群
function isDmGroup(id) { return typeof id === 'string' && id.indexOf('dm_') === 0; }
// [升级] 给私信双方刷未读（发送方除外）
function bumpDmUnread(d, g, from) {
  if (!isDmGroup(g.id)) return;
  if (!d.dmUnread) d.dmUnread = {};
  (g.members || []).forEach(function(u){
    if (u === from) return;
    if (!d.dmUnread[u]) d.dmUnread[u] = {};
    d.dmUnread[u][g.id] = (d.dmUnread[u][g.id] || 0) + 1;
  });
}

const PUBLIC_PATHS = [
  '/api/register', '/api/login', '/api/logout',
  '/api/appeal', '/api/ban-status', '/api/me', '/login.html'
];

const server = http.createServer(function(req, res){
  const u = req.url.split('?')[0];

  // ===== 封禁拦截 + [升级] 鉴权统一 + 限流 =====
  if (u.indexOf('/api/') === 0) {
    const _d = readData();
    const _who = getUser(req, _d);
    const isPublic = PUBLIC_PATHS.indexOf(u) >= 0;
    if (!isPublic && !_who && u !== '/api/register' && u !== '/api/login') {
      return json(res, 401, { error: '未登录' });
    }
    if (_who) {
      const _ban = getBanInfo(_d, _who);
      if (_ban && !isPublic) {
        return json(res, 403, {
          banned: true,
          reason: _ban.reason,
          until: _ban.until,
          daysLeft: Math.max(0, Math.ceil((_ban.until - Date.now()) / 86400000)),
          appeal: _ban.appeal || { status: 'none' }
        });
      }
      // [升级] 写操作限流
      if (req.method === 'POST' && isRateLimited(_who)) {
        return json(res, 429, { error: '请求过于频繁，请稍后再试' });
      }
    }
  }

  if (req.method === 'POST' && u === '/api/register') {
    return body(req, function(b){
      const name = (b.username || '').trim();
      const pwd = b.password || '';
      if (!name || !pwd) return json(res, 200, { ok: false, msg: '账号密码不能为空' });
      if (name.length > 16) return json(res, 200, { ok: false, msg: '账号最长16字' });
      if (!/^[A-Za-z0-9_\u4e00-\u9fa5]+$/.test(name))
        return json(res, 200, { ok: false, msg: '账号只能含中英文、数字、下划线' });
      const d = readData();
      if (d.users[name]) return json(res, 200, { ok: false, msg: '账号已存在' });
      const salt = crypto.randomBytes(8).toString('hex');
      d.users[name] = { salt: salt, pwd: hashPwd(pwd, salt) };
      if (!d.siteOwner) d.siteOwner = name;
      writeData(d);
      json(res, 200, { ok: true });
    });
  }

  if (req.method === 'POST' && u === '/api/login') {
    return body(req, function(b){
      const name = (b.username || '').trim();
      const pwd = b.password || '';
      const d = readData();
      const rec = d.users[name];
      let pass = false;
      if (rec) {
        if (rec.salt) pass = (hashPwd(pwd, rec.salt) === rec.pwd);
        else pass = (rec.pwd === pwd);
      }
      if (!pass) return json(res, 200, { ok: false, msg: '账号或密码错误' });
      const ban = getBanInfo(d, name);
      if (ban) {
        return json(res, 200, {
          ok: false, banned: true,
          reason: ban.reason,
          msg: '你已被封禁，剩余 ' + Math.max(0, Math.ceil((ban.until - Date.now()) / 86400000)) + ' 天'
        });
      }
      if (!rec.salt) {
        const salt = crypto.randomBytes(8).toString('hex');
        rec.salt = salt;
        rec.pwd = hashPwd(pwd, salt);
      }
      for (const k in d.tokens) {
        const t = d.tokens[k];
        const owner = typeof t === 'string' ? t : t.user;
        if (owner === name) delete d.tokens[k];
      }
      const token = crypto.randomBytes(16).toString('hex');
      d.tokens[token] = { user: name, exp: Date.now() + TOKEN_TTL };
      writeData(d);
      json(res, 200, { ok: true, username: name }, {
        'Set-Cookie': 'token=' + token + '; Path=/; HttpOnly; SameSite=Lax; Max-Age=2592000'
      });
    });
  }

  if (req.method === 'POST' && u === '/api/logout') {
    const d = readData();
    const t = getToken(req);
    if (t && d.tokens[t]) { delete d.tokens[t]; writeData(d); }
    return json(res, 200, { ok: true }, {
      'Set-Cookie': 'token=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0'
    });
  }

  if (req.method === 'GET' && u === '/api/me') {
    const d = readData();
    const who = getUser(req, d);
    if (!who) return json(res, 401, { error: '未登录' });
    const rec = d.users[who] || {};
    return json(res, 200, {
      username: who,
      nick: nickOf(d, who),
      siteOwner: isSiteOwner(d, who),
      siteAdmin: isSiteAdmin(d, who),
      lastRenameAt: rec.lastRenameAt || 0,
      renameGap: RENAME_GAP
    });
  }

  // ===== 在线心跳 =====
  if (req.method === 'POST' && u === '/api/heartbeat') {
    const d = readData();
    const who = getUser(req, d);
    if (!who) return json(res, 401, { error: '未登录' });
    onlineMap.set(who, Date.now());
    return json(res, 200, { ok: true });
  }

  if (req.method === 'GET' && u === '/api/online') {
    const d = readData();
    const who = getUser(req, d);
    if (!who) return json(res, 401, { error: '未登录' });
    const now = Date.now();
    const list = [];
    onlineMap.forEach(function(t, name){
      if (now - t < ONLINE_TTL) list.push(name);
      else onlineMap.delete(name);
    });
    return json(res, 200, { online: list });
  }

  // ===== [升级] 正在输入 =====
  if (req.method === 'POST' && u === '/api/typing') {
    return body(req, function(b){
      const d = readData();
      const who = getUser(req, d);
      if (!who) return json(res, 401, { error: '未登录' });
      const gid = b.group || 'lobby';
      typingMap.set(who + '|' + gid, Date.now());
      return json(res, 200, { ok: true });
    });
  }
  if (req.method === 'GET' && u === '/api/typing') {
    const d = readData();
    const who = getUser(req, d);
    if (!who) return json(res, 401, { error: '未登录' });
    const q = new URL('http://x' + req.url).searchParams;
    const gid = q.get('group') || 'lobby';
    const now = Date.now();
    const list = [];
    typingMap.forEach(function(t, key){
      const parts = key.split('|');
      if (parts[1] !== gid) return;
      if (parts[0] === who) return;
      if (now - t <= TYPING_TTL) list.push(parts[0]);
      else typingMap.delete(key);
    });
    return json(res, 200, { typing: list });
  }

  if (req.method === 'GET' && u === '/api/profile') {
    const d = readData();
    const who = getUser(req, d);
    if (!who) return json(res, 401, { error: '未登录' });
    const q = new URL('http://x' + req.url).searchParams;
    const target = String(q.get('user') || '').trim();
    if (!target || !d.users[target]) {
      return json(res, 200, { ok: false, msg: '用户不存在' });
    }
    const ban = getBanInfo(d, target);
    const benCount = d.bens.filter(function(x){ return x.user === target; }).length;
    const postCount = d.posts.filter(function(x){ return x.user === target; }).length;
    return json(res, 200, {
      ok: true,
      user: target,
      nick: nickOf(d, target),
      isOwner: d.siteOwner === target,
      isAdmin: (d.siteAdmins || []).indexOf(target) >= 0,
      banned: !!ban,
      banReason: ban ? ban.reason : '',
      benCount: benCount,
      postCount: postCount
    });
  }

  if (req.method === 'POST' && u === '/api/rename') {
    return body(req, function(b){
      const d = readData();
      const who = getUser(req, d);
      if (!who) return json(res, 401, { error: '未登录' });
      const nick = String(b.nick || '').trim();
      if (!nick) return json(res, 200, { ok: false, msg: '昵称不能为空' });
      if (nick.length > 16) return json(res, 200, { ok: false, msg: '昵称最长16字' });
      const rec = d.users[who];
      if (!rec) return json(res, 200, { ok: false, msg: '用户不存在' });
      const now = Date.now();
      if (rec.lastRenameAt && now - rec.lastRenameAt < RENAME_GAP) {
        const days = Math.ceil((RENAME_GAP - (now - rec.lastRenameAt)) / (24 * 3600 * 1000));
        return json(res, 200, { ok: false, msg: '改名冷却中，' + days + ' 天后可再次修改' });
      }
      rec.nick = nick;
      rec.lastRenameAt = now;
      writeData(d);
      return json(res, 200, { ok: true, nick: nick });
    });
  }

  if (req.method === 'GET' && u === '/api/site-roles') {
    const d = readData();
    const who = getUser(req, d);
    if (!who) return json(res, 401, { error: '未登录' });
    const map = {};
    Object.keys(d.users).forEach(function(name){ map[name] = roleOf(d, name); });
    return json(res, 200, { roles: map, siteOwner: d.siteOwner, siteAdmins: d.siteAdmins || [] });
  }

  if (req.method === 'POST' && u === '/api/set-site-admin') {
    return body(req, function(b){
      const d = readData();
      const who = getUser(req, d);
      if (!who) return json(res, 401, { error: '未登录' });
      if (!isSiteOwner(d, who)) return json(res, 200, { ok: false, msg: '只有站长能设置全站管理员' });
      const target = String(b.member || '').trim();
      if (!target) return json(res, 200, { ok: false, msg: '参数不完整' });
      if (!d.users[target]) return json(res, 200, { ok: false, msg: '该用户不存在' });
      if (target === d.siteOwner) return json(res, 200, { ok: false, msg: '站长无需设为管理员' });
      const on = (b.enable !== false);
      const idx = d.siteAdmins.indexOf(target);
      if (on && idx < 0) d.siteAdmins.push(target);
      if (!on && idx >= 0) d.siteAdmins.splice(idx, 1);
      writeData(d);
      return json(res, 200, { ok: true, msg: on ? '已设为全站管理员' : '已取消全站管理员' });
    });
  }

  if (req.method === 'GET' && u === '/api/site-users') {
    const d = readData();
    const who = getUser(req, d);
    if (!who) return json(res, 401, { error: '未登录' });
    if (!isSiteOwner(d, who) && !isSiteAdmin(d, who))
      return json(res, 403, { error: '仅站长或全站管理员可见' });
    const list = Object.keys(d.users).sort().map(function(name){
      return {
        user: name, nick: nickOf(d, name),
        role: roleOf(d, name),
        isOwner: d.siteOwner === name,
        banned: !!getBanInfo(d, name)
      };
    });
    return json(res, 200, { list: list });
  }

  if (req.method === 'POST' && u === '/api/ban-user') {
    return body(req, function(b){
      const d = readData();
      const who = getUser(req, d);
      if (!who) return json(res, 401, { error: '未登录' });
      if (!isSiteAdmin(d, who)) return json(res, 200, { ok: false, msg: '只有站长或全站管理员能封禁用户' });
      const target = String(b.target || '').trim();
      if (!target) return json(res, 200, { ok: false, msg: '参数不完整' });
      if (!d.users[target]) return json(res, 200, { ok: false, msg: '用户不存在' });
      if (target === d.siteOwner) return json(res, 200, { ok: false, msg: '不能封禁站长' });
      if (target === who) return json(res, 200, { ok: false, msg: '不能封禁自己' });
      if (!d.banned) d.banned = {};
      d.banned[target] = {
        until: Date.now() + BAN_MS,
        reason: String(b.reason || '').slice(0, 200),
        by: who,
        at: Date.now(),
        appeal: { text: '', status: 'none', time: 0 }
      };
      for (const k in d.tokens) {
        const t = d.tokens[k];
        const owner = typeof t === 'string' ? t : t.user;
        if (owner === target) delete d.tokens[k];
      }
      writeData(d);
      return json(res, 200, { ok: true, msg: '已封禁一年' });
    });
  }

  if (req.method === 'POST' && u === '/api/unban-user') {
    return body(req, function(b){
      const d = readData();
      const who = getUser(req, d);
      if (!who) return json(res, 401, { error: '未登录' });
      if (!isSiteAdmin(d, who)) return json(res, 200, { ok: false, msg: '只有站长或全站管理员能解封' });
      const target = String(b.target || '').trim();
      if (!target) return json(res, 200, { ok: false, msg: '参数不完整' });
      if (d.banned && d.banned[target]) {
        delete d.banned[target];
        writeData(d);
        return json(res, 200, { ok: true, msg: '已解封' });
      }
      return json(res, 200, { ok: false, msg: '该用户未被封禁' });
    });
  }

  if (req.method === 'GET' && u === '/api/ban-list') {
    const d = readData();
    const who = getUser(req, d);
    if (!who) return json(res, 401, { error: '未登录' });
    if (!isSiteAdmin(d, who)) return json(res, 403, { error: '仅站长或全站管理员可见' });
    const list = Object.keys(d.banned || {}).map(function(user){
      const b = d.banned[user];
      return {
        user: user,
        nick: nickOf(d, user),
        until: b.until,
        reason: b.reason,
        by: b.by,
        byNick: nickOf(d, b.by),
        at: b.at,
        daysLeft: Math.max(0, Math.ceil((b.until - Date.now()) / 86400000)),
        appeal: b.appeal || { text: '', status: 'none', time: 0 }
      };
    });
    return json(res, 200, { list: list });
  }

  if (req.method === 'POST' && u === '/api/appeal') {
    return body(req, function(b){
      const d = readData();
      const target = String(b.user || '').trim();
      if (!target) return json(res, 200, { ok: false, msg: '参数不完整' });
      const ban = d.banned && d.banned[target];
      if (!ban) return json(res, 200, { ok: false, msg: '该用户未被封禁' });
      const text = String(b.text || '').trim();
      if (text.length < 50) return json(res, 200, { ok: false, msg: '检讨至少50字' });
      if (text.length > 5000) return json(res, 200, { ok: false, msg: '检讨最长5000字' });
      ban.appeal = { text: text, status: 'pending', time: Date.now() };
      writeData(d);
      return json(res, 200, { ok: true, msg: '检讨已提交，等待管理员审阅' });
    });
  }

  if (req.method === 'POST' && u === '/api/review-appeal') {
    return body(req, function(b){
      const d = readData();
      const who = getUser(req, d);
      if (!who) return json(res, 401, { error: '未登录' });
      if (!isSiteAdmin(d, who)) return json(res, 200, { ok: false, msg: '只有站长或全站管理员能审阅' });
      const target = String(b.target || '').trim();
      const ban = d.banned && d.banned[target];
      if (!ban) return json(res, 200, { ok: false, msg: '该用户未被封禁' });
      if (b.action === 'approve') {
        delete d.banned[target];
        writeData(d);
        return json(res, 200, { ok: true, msg: '已通过并解封' });
      } else {
        ban.appeal = ban.appeal || {};
        ban.appeal.status = 'rejected';
        writeData(d);
        return json(res, 200, { ok: true, msg: '已驳回' });
      }
    });
  }

  if (req.method === 'GET' && u === '/api/ban-status') {
    const d = readData();
    const who = getUser(req, d);
    if (!who) return json(res, 401, { error: '未登录' });
    const ban = getBanInfo(d, who);
    if (!ban) return json(res, 200, { banned: false });
    return json(res, 200, {
      banned: true,
      reason: ban.reason,
      until: ban.until,
      daysLeft: Math.max(0, Math.ceil((ban.until - Date.now()) / 86400000)),
      appeal: ban.appeal || { status: 'none' }
    });
  }

  if (req.method === 'GET' && u === '/api/download-chat') {
    const d = readData();
    const who = getUser(req, d);
    if (!who) {
      res.writeHead(401, {'Content-Type':'text/plain; charset=utf-8'});
      return res.end('未登录');
    }
    const rootDir = __dirname;
    res.writeHead(200, {
      'Content-Type': 'application/zip',
      'Content-Disposition': 'attachment; filename="chat.zip"'
    });
    const archive = archiver('zip', { zlib: { level: 9 } });
    archive.on('error', function(err){ try { res.destroy(err); } catch(e){} });
    archive.pipe(res);
    const EXCLUDE_DIRS = ['node_modules', '.git'];
    const EXCLUDE_FILES = ['chat.json'];
    function walk(dir, relBase) {
      const items = fs.readdirSync(dir, { withFileTypes: true });
      items.forEach(function(it){
        const abs = path.join(dir, it.name);
        const rel = relBase ? relBase + '/' + it.name : it.name;
        if (it.isDirectory()) {
          if (EXCLUDE_DIRS.indexOf(it.name) >= 0) return;
          walk(abs, rel);
        } else {
          if (EXCLUDE_FILES.indexOf(it.name) >= 0) return;
          if (/\.zip$/i.test(it.name)) return;
          archive.file(abs, { name: 'chat/' + rel });
        }
      });
    }
    try { walk(rootDir, ''); archive.finalize(); }
    catch (e) { try { archive.abort(); } catch(_e){} try { res.destroy(e); } catch(_e){} }
    return;
  }

  // ===== [升级] 消息列表：权限校验 + 支持分页 =====
  if (req.method === 'GET' && u === '/api/messages') {
    const d = readData();
    const who = getUser(req, d);
    if (!who) return json(res, 401, { error: '未登录' });
    const q = new URL('http://x' + req.url).searchParams;
    const gid = q.get('group') || 'lobby';
    const g = d.groups.filter(function(x){ return x.id === gid; })[0];
    if (!g) return json(res, 404, { error: '群不存在' });
    if (!canAccessGroup(d, g, who)) return json(res, 403, { error: '无权访问该会话' });
    // 参数：before=时间戳（取更早的），limit=条数
    const before = parseInt(q.get('before') || '0', 10);
    let limit = parseInt(q.get('limit') || '0', 10);
    if (limit <= 0) limit = 0; // 0 表示不限制（默认全量，兼容老前端）
    if (limit > PAGE_MAX) limit = PAGE_MAX;

    let all = d.messages.filter(function(m){ return (m.group || 'lobby') === gid; });
    if (before > 0) all = all.filter(function(m){ return m.time < before; });
    let hasMore = false;
    if (limit > 0 && all.length > limit) { all = all.slice(all.length - limit); hasMore = true; }

    const list = all.map(function(m){
      // [升级] 已读状态：谁读过（仅私聊和普通消息，不做逐条太细，按最后已读时间推断）
      const readBy = [];
      if (d.readMap[gid]) {
        Object.keys(d.readMap[gid]).forEach(function(u2){
          if (d.readMap[gid][u2] >= m.time && u2 !== m.user) readBy.push(u2);
        });
      }
      return {
        id: m.id, user: m.user, nick: nickOf(d, m.user), role: roleOf(d, m.user),
        text: m.deleted ? '' : m.text,
        group: m.group, time: m.time, deleted: !!m.deleted,
        quote: m.quote || null, sys: m.sys || null,
        readBy: readBy
      };
    });
    return json(res, 200, { messages: list, hasMore: hasMore });
  }

  if (req.method === 'POST' && u === '/api/messages') {
    return body(req, function(b){
      const d = readData();
      const who = getUser(req, d);
      if (!who) return json(res, 401, { error: '未登录' });
      const gid = b.group || 'lobby';
      const g = d.groups.filter(function(x){ return x.id === gid; })[0];
      if (!g) return json(res, 404, { error: '群不存在' });
      if (!canAccessGroup(d, g, who)) return json(res, 403, { error: '无权在此会话发言' });
      let quote = null;
      if (b.quote && (b.quote.user || b.quote.text)) {
        quote = {
          user: String(b.quote.user || '').slice(0, 32),
          nick: String(b.quote.nick || b.quote.user || '').slice(0, 32),
          text: sanitizeText(b.quote.text, 200)
        };
      }
      const rawText = String(b.text || '');
      const isImgMsg = /^!\[.*?\]\(data:image\//.test(rawText);
      const text = isImgMsg ? rawText.slice(0, 5 * 1024 * 1024) : sanitizeText(rawText, 5000);
      d.messages.push({
        id: newId(), user: who, text: text, group: gid,
        time: Date.now(), deleted: false, quote: quote
      });
      if (d.messages.length > 5000) d.messages = d.messages.slice(-5000);
      // [升级] 私信未读累加
      bumpDmUnread(d, g, who);
      // [升级] 发送后清自己的正在输入
      typingMap.delete(who + '|' + gid);
      // 引用通知
      if (quote && quote.user && quote.user !== who && d.users[quote.user]) {
        addNotice(d, quote.user, who, 'msg-quote', '在讨论区引用了你的消息：' + text);
      }
      // @ 提醒
      var mentionMatches = String(text).matchAll(/@([A-Za-z0-9_\u4e00-\u9fa5]+)/g);
      var mentioned = [];
      for (var mm of mentionMatches) {
        var mname = mm[1];
        if (mname !== who && d.users[mname] && mentioned.indexOf(mname) < 0) mentioned.push(mname);
      }
      mentioned.forEach(function(mname){
        addNotice(d, mname, who, 'mention', '在聊天里 @ 了你：' + String(text).slice(0, 60));
      });
      // [升级] 私信通知（私聊对方不在群里被 @ 也能收到）
      if (isDmGroup(gid)) {
        (g.members || []).forEach(function(peer){
          if (peer !== who) addNotice(d, peer, who, 'dm', '给你发来一条私信：' + String(text).slice(0, 60));
        });
      }
      writeData(d);
      json(res, 200, { ok: true });
    });
  }

  // ===== [升级] 已读上报 =====
  if (req.method === 'POST' && u === '/api/read') {
    return body(req, function(b){
      const d = readData();
      const who = getUser(req, d);
      if (!who) return json(res, 401, { error: '未登录' });
      const gid = b.group || 'lobby';
      if (!d.readMap[gid]) d.readMap[gid] = {};
      d.readMap[gid][who] = Date.now();
      // 清私信未读
      if (d.dmUnread[who] && d.dmUnread[who][gid]) d.dmUnread[who][gid] = 0;
      writeData(d);
      return json(res, 200, { ok: true });
    });
  }

  // ===== [升级] 各会话未读数汇总（私信） =====
  if (req.method === 'GET' && u === '/api/unread') {
    const d = readData();
    const who = getUser(req, d);
    if (!who) return json(res, 401, { error: '未登录' });
    const mine = (d.dmUnread && d.dmUnread[who]) || {};
    // 通知未读
    const noticeUnread = d.notices.filter(function(n){ return n.to === who && !n.read; }).length;
    return json(res, 200, { dm: mine, notice: noticeUnread });
  }

  // ===== [升级] 全局搜索：用户 / 消息 / 群 =====
  if (req.method === 'GET' && u === '/api/search') {
    const d = readData();
    const who = getUser(req, d);
    if (!who) return json(res, 401, { error: '未登录' });
    const q = new URL('http://x' + req.url).searchParams;
    const kw = String(q.get('q') || '').trim();
    const type = q.get('type') || 'all';
    if (!kw) return json(res, 200, { users: [], messages: [], groups: [] });
    const lower = kw.toLowerCase();
    const users = [];
    if (type === 'all' || type === 'user') {
      Object.keys(d.users).forEach(function(name){
        const nick = nickOf(d, name);
        if (name.toLowerCase().indexOf(lower) >= 0 || String(nick).toLowerCase().indexOf(lower) >= 0) {
          users.push({ user: name, nick: nick, role: roleOf(d, name) });
        }
      });
    }
    const groups = [];
    if (type === 'all' || type === 'group') {
      d.groups.forEach(function(g){
        if (isDmGroup(g.id)) return;
        if (g.name.toLowerCase().indexOf(lower) >= 0) {
          groups.push({ id: g.id, name: g.name, count: g.members.length });
        }
      });
    }
    const messages = [];
    if (type === 'all' || type === 'msg') {
      const myGroups = d.groups.filter(function(g){ return canAccessGroup(d, g, who); })
        .map(function(g){ return g.id; });
      d.messages.forEach(function(m){
        if (m.deleted || m.sys) return;
        if (myGroups.indexOf(m.group || 'lobby') < 0) return;
        if ((m.text || '').toLowerCase().indexOf(lower) < 0) return;
        messages.push({
          id: m.id, group: m.group, groupName: (d.groups.filter(function(g){ return g.id === m.group; })[0] || {}).name || m.group,
          user: m.user, nick: nickOf(d, m.user), text: m.text, time: m.time
        });
      });
      messages.sort(function(a, b){ return b.time - a.time; });
      if (messages.length > 50) messages.length = 50;
    }
    return json(res, 200, { users: users.slice(0, 30), messages: messages, groups: groups.slice(0, 30) });
  }

  if (req.method === 'POST' && u === '/api/recall') {
    return body(req, function(b){
      const d = readData();
      const who = getUser(req, d);
      if (!who) return json(res, 401, { error: '未登录' });
      const targetId = b.id;
      const targetGroup = b.group || 'lobby';
      if (!targetId) return json(res, 400, { error: '缺少消息id，无法撤回' });
      let hit = null;
      for (let i = 0; i < d.messages.length; i++) {
        const m = d.messages[i];
        if (m.id === targetId && (m.group || 'lobby') === targetGroup) { hit = m; break; }
      }
      if (!hit) return json(res, 404, { error: '消息不存在' });
      if (hit.user !== who && !isSiteAdmin(d, who)) return json(res, 403, { error: '只能撤回自己的消息' });
      hit.deleted = true;
      hit.text = '';
      writeData(d);
      return json(res, 200, { ok: true });
    });
  }

  if (req.method === 'GET' && u === '/api/groups') {
    const d = readData();
    return json(res, 200, { groups: d.groups
      .filter(function(g){ return g.id.indexOf('dm_') !== 0; })
      .map(function(g){
        return { id: g.id, name: g.name, owner: g.owner, count: g.members.length };
      }) });
  }

  if (req.method === 'POST' && u === '/api/groups') {
    return body(req, function(b){
      const d = readData();
      const who = getUser(req, d);
      if (!who) return json(res, 401, { error: '未登录' });
      const name = (b.name || '').trim();
      if (!name) return json(res, 200, { ok: false, msg: '群名不能为空' });
      const id = 'g' + Date.now();
      d.groups.push({ id: id, name: name, owner: who, members: [who], admins: [] });
      writeData(d);
      json(res, 200, { ok: true, id: id });
    });
  }

  if (req.method === 'POST' && u === '/api/join') {
    return body(req, function(b){
      const d = readData();
      const who = getUser(req, d);
      if (!who) return json(res, 401, { error: '未登录' });
      const g = d.groups.filter(function(x){ return x.id === b.group; })[0];
      if (!g) return json(res, 404, { error: '群不存在' });
      if (isDmGroup(g.id)) return json(res, 200, { ok: false, msg: '私聊不能主动加入' });
      if (g.members.indexOf(who) < 0) {
        g.members.push(who);
        addSysMsg(d, b.group, nickOf(d, who) + ' 加入了群聊');
      }
      writeData(d);
      json(res, 200, { ok: true });
    });
  }

  if (req.method === 'POST' && u === '/api/dm') {
    return body(req, function(b){
      const d = readData();
      const who = getUser(req, d);
      if (!who) return json(res, 401, { error: '未登录' });
      const peer = (b.peer || '').trim();
      if (!peer) return json(res, 200, { ok: false, msg: '对方不能为空' });
      if (peer === who) return json(res, 200, { ok: false, msg: '不能和自己私聊' });
      if (!d.users[peer]) return json(res, 200, { ok: false, msg: '用户不存在' });
      const pair = [who, peer].sort();
      const gid = 'dm_' + pair[0] + '_' + pair[1];
      let g = d.groups.filter(function(x){ return x.id === gid; })[0];
      if (!g) {
        g = { id: gid, name: '私聊：' + nickOf(d, peer), owner: 'dm', members: pair, admins: [] };
        d.groups.push(g);
        writeData(d);
      } else {
        let add = false;
        pair.forEach(function(p){ if (g.members.indexOf(p) < 0) { g.members.push(p); add = true; } });
        if (add) writeData(d);
      }
      return json(res, 200, { ok: true, id: gid });
    });
  }

  // ===== [升级] 私信列表：带未读数、最后一条、按时间排序 =====
  if (req.method === 'GET' && u === '/api/dm-list') {
    const d = readData();
    const who = getUser(req, d);
    if (!who) return json(res, 401, { error: '未登录' });
    const mine = (d.dmUnread && d.dmUnread[who]) || {};
    const list = d.groups
      .filter(function(g){ return g.id.indexOf('dm_') === 0 && g.members.indexOf(who) >= 0; })
      .map(function(g){
        const peer = g.members.filter(function(m){ return m !== who; })[0] || '';
        let last = null;
        for (let i = d.messages.length - 1; i >= 0; i--) {
          if ((d.messages[i].group || 'lobby') === g.id) { last = d.messages[i]; break; }
        }
        return {
          id: g.id, peer: peer, peerNick: nickOf(d, peer), peerRole: roleOf(d, peer),
          unread: mine[g.id] || 0,
          lastTime: last ? last.time : 0,
          lastText: last ? (last.deleted ? '[已撤回]' : (last.sys || last.text)) : ''
        };
      })
      .sort(function(a, b){ return b.lastTime - a.lastTime; });
    return json(res, 200, { dms: list });
  }

  // ===== [升级] 群列表带最后消息用于排序（前端可选用） =====
  if (req.method === 'GET' && u === '/api/group-list') {
    const d = readData();
    const who = getUser(req, d);
    if (!who) return json(res, 401, { error: '未登录' });
    const list = d.groups
      .filter(function(g){ return !isDmGroup(g.id); })
      .filter(function(g){ return g.members.indexOf(who) >= 0 || g.id === 'lobby'; })
      .map(function(g){
        let last = null;
        for (let i = d.messages.length - 1; i >= 0; i--) {
          if ((d.messages[i].group || 'lobby') === g.id) { last = d.messages[i]; break; }
        }
        return {
          id: g.id, name: g.name, owner: g.owner, count: g.members.length,
          lastTime: last ? last.time : 0,
          lastText: last ? (last.deleted ? '[已撤回]' : (last.sys || last.text)) : ''
        };
      })
      .sort(function(a, b){ return b.lastTime - a.lastTime; });
    return json(res, 200, { groups: list });
  }

  if (req.method === 'GET' && u === '/api/members') {
    const q = new URL('http://x' + req.url).searchParams;
    const d = readData();
    const g = d.groups.filter(function(x){ return x.id === q.get('group'); })[0];
    if (!g) return json(res, 404, { ok: false, msg: '群不存在', members: [] });
    return json(res, 200, {
      members: g.members.map(function(m){ return { user: m, nick: nickOf(d, m), role: roleOf(d, m), banned: !!getBanInfo(d, m) }; }),
      owner: g.owner, admins: g.admins || [],
      myRole: roleOf(d, getUser(req, d))
    });
  }

  if (req.method === 'POST' && u === '/api/quit-group') {
    return body(req, function(b){
      const d = readData();
      const who = getUser(req, d);
      if (!who) return json(res, 401, { error: '未登录' });
      if (String(b.group).indexOf('dm_') === 0) return json(res, 200, { ok: false, msg: '私聊不能退出' });
      if (b.group === 'lobby') return json(res, 200, { ok: false, msg: '大厅不能退出' });
      const g = d.groups.filter(function(x){ return x.id === b.group; })[0];
      if (!g) return json(res, 200, { ok: false, msg: '群不存在' });
      if (g.owner === who) return json(res, 200, { ok: false, msg: '群主请使用解散' });
      if (g.members.indexOf(who) < 0) return json(res, 200, { ok: false, msg: '你不在该群' });
      g.members = g.members.filter(function(m){ return m !== who; });
      if (g.admins) g.admins = g.admins.filter(function(m){ return m !== who; });
      addSysMsg(d, b.group, nickOf(d, who) + ' 退出了群聊');
      writeData(d);
      json(res, 200, { ok: true, msg: '已退出群聊' });
    });
  }

  if (req.method === 'POST' && u === '/api/dissolve-group') {
    return body(req, function(b){
      const d = readData();
      const who = getUser(req, d);
      if (!who) return json(res, 401, { error: '未登录' });
      if (String(b.group).indexOf('dm_') === 0) return json(res, 200, { ok: false, msg: '私聊不能解散' });
      if (b.group === 'lobby') return json(res, 200, { ok: false, msg: '大厅不能解散' });
      let idx = -1;
      for (let i = 0; i < d.groups.length; i++) { if (d.groups[i].id === b.group) { idx = i; break; } }
      if (idx < 0) return json(res, 200, { ok: false, msg: '群不存在' });
      if (d.groups[idx].owner !== who && !isSiteAdmin(d, who)) return json(res, 200, { ok: false, msg: '只有群主能解散' });
      d.groups.splice(idx, 1);
      d.messages = d.messages.filter(function(m){ return (m.group || 'lobby') !== b.group; });
      if (d.announcements) delete d.announcements[b.group];
      writeData(d);
      json(res, 200, { ok: true, msg: '群已解散' });
    });
  }

  if (req.method === 'POST' && u === '/api/kick-member') {
    return body(req, function(b){
      const d = readData();
      const who = getUser(req, d);
      if (!who) return json(res, 401, { error: '未登录' });
      if (!b.group || !b.member) return json(res, 200, { ok: false, msg: '参数不完整' });
      if (String(b.group).indexOf('dm_') === 0) return json(res, 200, { ok: false, msg: '私聊不能踢人' });
      if (b.group === 'lobby') return json(res, 200, { ok: false, msg: '大厅不能踢人' });
      const g = d.groups.filter(function(x){ return x.id === b.group; })[0];
      if (!g) return json(res, 200, { ok: false, msg: '群不存在' });
      if (!canManageGroup(d, g, who)) return json(res, 200, { ok: false, msg: '只有群主、群管理员或全站管理员能移除成员' });
      if (b.member === g.owner) return json(res, 200, { ok: false, msg: '不能移除群主' });
      if (b.member === d.siteOwner && !isSiteOwner(d, who)) return json(res, 200, { ok: false, msg: '不能移除站长' });
      if (g.members.indexOf(b.member) < 0) return json(res, 200, { ok: false, msg: '该成员不在群里' });
      g.members = g.members.filter(function(m){ return m !== b.member; });
      if (g.admins) g.admins = g.admins.filter(function(m){ return m !== b.member; });
      addSysMsg(d, b.group, nickOf(d, b.member) + ' 被移出群聊');
      writeData(d);
      json(res, 200, { ok: true, msg: '已移除成员' });
    });
  }

  if (req.method === 'POST' && u === '/api/invite-member') {
    return body(req, function(b){
      const d = readData();
      const who = getUser(req, d);
      if (!who) return json(res, 401, { error: '未登录' });
      if (!b.group || !b.member) return json(res, 200, { ok: false, msg: '参数不完整' });
      if (String(b.group).indexOf('dm_') === 0) return json(res, 200, { ok: false, msg: '私聊不能拉人' });
      if (b.group === 'lobby') return json(res, 200, { ok: false, msg: '大厅不能拉人' });
      const g = d.groups.filter(function(x){ return x.id === b.group; })[0];
      if (!g) return json(res, 200, { ok: false, msg: '群不存在' });
      if (!canManageGroup(d, g, who)) return json(res, 200, { ok: false, msg: '只有群主、群管理员或全站管理员能拉人' });
      const target = String(b.member).trim();
      if (!target) return json(res, 200, { ok: false, msg: '账号不能为空' });
      if (!d.users[target]) return json(res, 200, { ok: false, msg: '该用户不存在' });
      if (g.members.indexOf(target) >= 0) return json(res, 200, { ok: false, msg: '该用户已在群里' });
      g.members.push(target);
      addSysMsg(d, b.group, nickOf(d, who) + ' 邀请 ' + nickOf(d, target) + ' 加入了群聊');
      writeData(d);
      json(res, 200, { ok: true, msg: '已拉入群' });
    });
  }

  if (req.method === 'GET' && u === '/api/announcement') {
    const d = readData();
    const who = getUser(req, d);
    if (!who) return json(res, 401, { error: '未登录' });
    const q = new URL('http://x' + req.url).searchParams;
    const gid = q.get('group') || 'lobby';
    const g = d.groups.filter(function(x){ return x.id === gid; })[0];
    if (!g) return json(res, 404, { error: '群不存在' });
    const a = d.announcements[gid] || null;
    return json(res, 200, { announcement: a });
  }

  if (req.method === 'POST' && u === '/api/announcement') {
    return body(req, function(b){
      const d = readData();
      const who = getUser(req, d);
      if (!who) return json(res, 401, { error: '未登录' });
      const gid = b.group || 'lobby';
      if (String(gid).indexOf('dm_') === 0) return json(res, 200, { ok: false, msg: '私聊没有群公告' });
      const g = d.groups.filter(function(x){ return x.id === gid; })[0];
      if (!g) return json(res, 200, { ok: false, msg: '群不存在' });
      if (!canManageGroup(d, g, who)) return json(res, 200, { ok: false, msg: '只有群主、群管理员或全站管理员能编辑公告' });
      const text = String(b.text || '').trim();
      if (text.length > 1000) return json(res, 200, { ok: false, msg: '公告最长1000字' });
      if (!text) { delete d.announcements[gid]; }
      else { d.announcements[gid] = { text: text, user: who, nick: nickOf(d, who), time: Date.now() }; }
      writeData(d);
      return json(res, 200, { ok: true });
    });
  }

  if (req.method === 'POST' && u === '/api/set-admin') {
    return body(req, function(b){
      const d = readData();
      const who = getUser(req, d);
      if (!who) return json(res, 401, { error: '未登录' });
      if (!b.group || !b.member) return json(res, 200, { ok: false, msg: '参数不完整' });
      const gid = b.group;
      if (String(gid).indexOf('dm_') === 0) return json(res, 200, { ok: false, msg: '私聊不能设管理员' });
      if (gid === 'lobby') return json(res, 200, { ok: false, msg: '大厅不能设管理员' });
      const g = d.groups.filter(function(x){ return x.id === gid; })[0];
      if (!g) return json(res, 200, { ok: false, msg: '群不存在' });
      if (g.owner !== who) return json(res, 200, { ok: false, msg: '只有群主能设置管理员' });
      if (b.member === g.owner) return json(res, 200, { ok: false, msg: '群主无需设为管理员' });
      if (g.members.indexOf(b.member) < 0) return json(res, 200, { ok: false, msg: '该成员不在群里' });
      if (!g.admins) g.admins = [];
      const on = (b.enable !== false);
      const idx = g.admins.indexOf(b.member);
      if (on && idx < 0) g.admins.push(b.member);
      if (!on && idx >= 0) g.admins.splice(idx, 1);
      writeData(d);
      return json(res, 200, { ok: true, msg: on ? '已设为管理员' : '已取消管理员' });
    });
  }

  if (req.method === 'GET' && u === '/api/bens') {
    const d = readData();
    const who = getUser(req, d);
    if (!who) return json(res, 401, { error: '未登录' });
    const list = d.bens.slice().reverse().map(function(b){
      return {
        id: b.id, user: b.user, nick: nickOf(d, b.user), role: roleOf(d, b.user),
        text: b.text, time: b.time,
        quote: b.quote || null,
        comments: (b.comments || []).map(function(c){
          return { id: c.id, user: c.user, nick: nickOf(d, c.user), role: roleOf(d, c.user), text: c.text, time: c.time };
        })
      };
    });
    return json(res, 200, { bens: list });
  }

  if (req.method === 'POST' && u === '/api/bens') {
    return body(req, function(b){
      const d = readData();
      const who = getUser(req, d);
      if (!who) return json(res, 401, { error: '未登录' });
      const text = String(b.text || '').trim();
      if (!text) return json(res, 200, { ok: false, msg: '犇犇内容不能为空' });
      if (text.length > 500) return json(res, 200, { ok: false, msg: '犇犇最长500字' });
      let quote = null;
      if (b.quote && (b.quote.user || b.quote.text)) {
        quote = {
          user: String(b.quote.user || '').slice(0, 32),
          nick: String(b.quote.nick || b.quote.user || '').slice(0, 32),
          text: sanitizeText(b.quote.text, 200)
        };
      }
      d.bens.push({
        id: newId(), user: who, text: sanitizeText(text, 500), time: Date.now(), quote: quote, comments: []
      });
      if (d.bens.length > 500) d.bens = d.bens.slice(-500);
      if (quote && quote.user && quote.user !== who && d.users[quote.user]) {
        addNotice(d, quote.user, who, 'ben-quote', '在犇犇里引用了你的犇犇：' + text);
      }
      writeData(d);
      json(res, 200, { ok: true });
    });
  }

  if (req.method === 'POST' && u === '/api/ben-delete') {
    return body(req, function(b){
      const d = readData();
      const who = getUser(req, d);
      if (!who) return json(res, 401, { error: '未登录' });
      if (!b.id) return json(res, 200, { ok: false, msg: '缺少犇犇id' });
      let idx = -1;
      for (let i = 0; i < d.bens.length; i++) { if (d.bens[i].id === b.id) { idx = i; break; } }
      if (idx < 0) return json(res, 200, { ok: false, msg: '犇犇不存在（可能已被删除）' });
      if (d.bens[idx].user !== who && !isSiteAdmin(d, who)) return json(res, 200, { ok: false, msg: '只能删除自己的犇犇' });
      d.bens.splice(idx, 1);
      writeData(d);
      json(res, 200, { ok: true, msg: '已删除' });
    });
  }

  if (req.method === 'POST' && u === '/api/ben-comment') {
    return body(req, function(b){
      const d = readData();
      const who = getUser(req, d);
      if (!who) return json(res, 401, { error: '未登录' });
      if (!b.id) return json(res, 200, { ok: false, msg: '缺少犇犇id' });
      const text = String(b.text || '').trim();
      if (!text) return json(res, 200, { ok: false, msg: '评论不能为空' });
      if (text.length > 200) return json(res, 200, { ok: false, msg: '评论最长200字' });
      const ben = d.bens.filter(function(x){ return x.id === b.id; })[0];
      if (!ben) return json(res, 200, { ok: false, msg: '犇犇不存在' });
      if (!ben.comments) ben.comments = [];
      ben.comments.push({ id: newId(), user: who, text: sanitizeText(text, 200), time: Date.now() });
      if (ben.user && ben.user !== who && d.users[ben.user]) {
        addNotice(d, ben.user, who, 'ben-comment', '评论了你的犇犇：' + text);
      }
      writeData(d);
      json(res, 200, { ok: true });
    });
  }

  if (req.method === 'GET' && u === '/api/posts') {
    const d = readData();
    const who = getUser(req, d);
    if (!who) return json(res, 401, { error: '未登录' });
    const list = d.posts.slice().reverse().map(function(p){
      const last = (p.replies || []).length ? p.replies[p.replies.length-1].time : p.time;
      return {
        id: p.id, title: p.title, user: p.user, nick: nickOf(d, p.user), role: roleOf(d, p.user),
        time: p.time, replyCount: (p.replies || []).length, lastTime: last
      };
    });
    return json(res, 200, { posts: list });
  }

  if (req.method === 'GET' && u === '/api/post') {
    const q = new URL('http://x' + req.url).searchParams;
    const d = readData();
    const who = getUser(req, d);
    if (!who) return json(res, 401, { error: '未登录' });
    const p = d.posts.filter(function(x){ return x.id === q.get('id'); })[0];
    if (!p) return json(res, 404, { error: '帖子不存在' });
    return json(res, 200, { post: {
      id: p.id, title: p.title, text: p.text, user: p.user, nick: nickOf(d, p.user), role: roleOf(d, p.user), time: p.time,
      replies: (p.replies || []).map(function(r){
        return { id: r.id, user: r.user, nick: nickOf(d, r.user), role: roleOf(d, r.user), text: r.text, time: r.time, to: r.to || null };
      })
    } });
  }

  if (req.method === 'POST' && u === '/api/post') {
    return body(req, function(b){
      const d = readData();
      const who = getUser(req, d);
      if (!who) return json(res, 401, { error: '未登录' });
      const title = String(b.title || '').trim();
      const text = String(b.text || '').trim();
      if (!title) return json(res, 200, { ok: false, msg: '标题不能为空' });
      if (title.length > 60) return json(res, 200, { ok: false, msg: '标题最长60字' });
      if (!text) return json(res, 200, { ok: false, msg: '正文不能为空' });
      if (text.length > 5000) return json(res, 200, { ok: false, msg: '正文最长5000字' });
      d.posts.push({
        id: newId(), title: sanitizeText(title, 60), text: sanitizeText(text, 5000),
        user: who, time: Date.now(), replies: []
      });
      if (d.posts.length > 300) d.posts = d.posts.slice(-300);
      writeData(d);
      json(res, 200, { ok: true });
    });
  }

  if (req.method === 'POST' && u === '/api/post-reply') {
    return body(req, function(b){
      const d = readData();
      const who = getUser(req, d);
      if (!who) return json(res, 401, { error: '未登录' });
      const p = d.posts.filter(function(x){ return x.id === b.id; })[0];
      if (!p) return json(res, 200, { ok: false, msg: '帖子不存在' });
      const text = String(b.text || '').trim();
      if (!text) return json(res, 200, { ok: false, msg: '回复不能为空' });
      if (text.length > 1000) return json(res, 200, { ok: false, msg: '回复最长1000字' });
      let to = b.to ? String(b.to) : null;
      if (!p.replies) p.replies = [];
      p.replies.push({ id: newId(), user: who, text: sanitizeText(text, 1000), time: Date.now(), to: to });
      if (to) {
        if (d.users[to]) addNotice(d, to, who, 'post-reply', '回复了你在《' + p.title + '》的回复：' + text);
      } else {
        if (p.user && d.users[p.user]) addNotice(d, p.user, who, 'post-reply', '回复了你的帖子《' + p.title + '》：' + text);
      }
      writeData(d);
      json(res, 200, { ok: true });
    });
  }

  if (req.method === 'POST' && u === '/api/post-delete') {
    return body(req, function(b){
      const d = readData();
      const who = getUser(req, d);
      if (!who) return json(res, 401, { error: '未登录' });
      let idx = -1;
      for (let i = 0; i < d.posts.length; i++) { if (d.posts[i].id === b.id) { idx = i; break; } }
      if (idx < 0) return json(res, 200, { ok: false, msg: '帖子不存在' });
      if (d.posts[idx].user !== who && !isSiteAdmin(d, who)) return json(res, 200, { ok: false, msg: '只能删除自己的帖子' });
      d.posts.splice(idx, 1);
      writeData(d);
      json(res, 200, { ok: true, msg: '已删除' });
    });
  }

  // ===== [升级] 通知：支持 type 过滤 + 分页 + 附带类型统计 =====
  if (req.method === 'GET' && u === '/api/notices') {
    const d = readData();
    const who = getUser(req, d);
    if (!who) return json(res, 401, { error: '未登录' });
    const q = new URL('http://x' + req.url).searchParams;
    const typeFilter = q.get('type') || 'all';
    let list = d.notices.filter(function(n){ return n.to === who; });
    const total = list.length;
    const allUnread = list.filter(function(n){ return !n.read; }).length;
    // 按类型统计未读
    const unreadByType = {};
    list.forEach(function(n){
      if (n.read) return;
      const k = normalizeNoticeType(n.type);
      unreadByType[k] = (unreadByType[k] || 0) + 1;
    });
    if (typeFilter !== 'all') {
      list = list.filter(function(n){ return normalizeNoticeType(n.type) === typeFilter; });
    }
    list = list.slice().reverse().map(function(n){
      return { id: n.id, to: n.to, from: n.from, fromNick: nickOf(d, n.from),
               type: n.type, kind: normalizeNoticeType(n.type), text: n.text, time: n.time, read: n.read };
    });
    return json(res, 200, { notices: list, unread: allUnread, total: total, unreadByType: unreadByType });
  }

  if (req.method === 'POST' && u === '/api/notices-read') {
    return body(req, function(b){
      const d = readData();
      const who = getUser(req, d);
      if (!who) return json(res, 401, { error: '未登录' });
      d.notices.forEach(function(n){
        if (n.to === who && (!b.id || n.id === b.id)) n.read = true;
      });
      writeData(d);
      json(res, 200, { ok: true });
    });
  }

  if (req.method === 'POST' && u === '/api/notices-clear') {
    return body(req, function(b){
      const d = readData();
      const who = getUser(req, d);
      if (!who) return json(res, 401, { error: '未登录' });
      d.notices = d.notices.filter(function(n){ return n.to !== who; });
      writeData(d);
      json(res, 200, { ok: true });
    });
  }

  // ===== [升级] 静态文件服务（追加了深色/移动端支持的 mime 不变，逻辑不变） =====
  let f = (u === '/' ? '/login.html' : u);
  const fp = path.join(PUBLIC_DIR, f);
  const resolvedBase = path.resolve(PUBLIC_DIR);
  const resolvedFp = path.resolve(fp);
  if (resolvedFp !== resolvedBase && resolvedFp.indexOf(resolvedBase + path.sep) !== 0) {
    res.writeHead(403, {'Content-Type':'text/html; charset=utf-8'});
    return res.end('<h1>403 Forbidden</h1>');
  }
  if (fs.existsSync(resolvedFp) && fs.statSync(resolvedFp).isFile()) {
    const ext = path.extname(resolvedFp).toLowerCase();
    const mime = { '.html':'text/html', '.js':'application/javascript', '.css':'text/css',
                   '.json':'application/json', '.png':'image/png', '.svg':'image/svg+xml',
                   '.jpg':'image/jpeg', '.jpeg':'image/jpeg', '.gif':'image/gif',
                   '.ico':'image/x-icon', '.woff':'font/woff', '.woff2':'font/woff2' }[ext] || 'text/plain';
    res.writeHead(200, {'Content-Type': mime + '; charset=utf-8'});
    return res.end(fs.readFileSync(resolvedFp));
  }
  res.writeHead(404, {'Content-Type':'text/html; charset=utf-8'});
  res.end('<h1>404 Not Found</h1>');
});

// ===== [升级] 通知类型归一化 =====
function normalizeNoticeType(t) {
  if (t === 'msg-quote' || t === 'ben-quote' || t === 'post-reply') return 'quote';
  if (t === 'mention') return 'mention';
  if (t === 'ben-comment') return 'comment';
  if (t === 'dm') return 'dm';
  return 'other';
}

server.listen(PORT, function(){ console.log('服务器已启动: http://localhost:' + PORT); });
