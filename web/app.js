/* 拾光密码库 · 自建前端（直接对接 vaultwarden 内核 API，不使用上游前端与补丁） */
'use strict';

/* ============ 基础工具 ============ */
const enc = new TextEncoder();
const dec = new TextDecoder();

const b64 = {
  to(buf) {
    const b = new Uint8Array(buf);
    let s = '';
    for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode.apply(null, b.subarray(i, i + 0x8000));
    return btoa(s);
  },
  from(str) {
    const s = atob(str.replace(/-/g, '+').replace(/_/g, '/'));
    const out = new Uint8Array(s.length);
    for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
    return out;
  },
  eq(a, b) {
    if (a.length !== b.length) return false;
    let d = 0;
    for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i];
    return d === 0;
  },
};

function uuid() {
  if (crypto.randomUUID) return crypto.randomUUID();
  const b = crypto.getRandomValues(new Uint8Array(16));
  b[6] = (b[6] & 0x0f) | 0x40;
  b[8] = (b[8] & 0x3f) | 0x80;
  const h = [...b].map((x) => x.toString(16).padStart(2, '0')).join('');
  return h.slice(0, 8) + '-' + h.slice(8, 12) + '-' + h.slice(12, 16) + '-' + h.slice(16, 20) + '-' + h.slice(20);
}

function esc(s) {
  return String(s == null ? '' : s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

function $(sel, root) { return (root || document).querySelector(sel); }
function $$(sel, root) { return [...(root || document).querySelectorAll(sel)]; }

/* ============ 加密（与 Bitwarden / vaultwarden 协议一致） ============ */
const KDF_PBKDF2 = 0;
const KDF_ARGON2 = 1;

const cryptoBox = {
  async pbkdf2(password, salt, iterations) {
    const pwBytes = typeof password === 'string' ? enc.encode(password) : password;
    const base = await crypto.subtle.importKey('raw', pwBytes, 'PBKDF2', false, ['deriveBits']);
    const bits = await crypto.subtle.deriveBits(
      { name: 'PBKDF2', salt: typeof salt === 'string' ? enc.encode(salt) : salt, iterations, hash: 'SHA-256' }, base, 256);
    return new Uint8Array(bits);
  },

  async hmacKey(raw) {
    return crypto.subtle.importKey('raw', raw, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']);
  },

  /* HKDF-Expand(prk, info, 32)：只输出一个块，等价于 HMAC(prk, info || 0x01) */
  async hkdfExpand(prk, info) {
    const k = await this.hmacKey(prk);
    const data = new Uint8Array(info.length + 1);
    data.set(info, 0);
    data[info.length] = 1;
    return new Uint8Array(await crypto.subtle.sign('HMAC', k, data));
  },

  async aesKey(raw, usage) {
    return crypto.subtle.importKey('raw', raw, { name: 'AES-CBC' }, false, [usage]);
  },

  /* "2.iv|data|mac" → 原始字节 */
  async decryptRaw(str, encKey, macKey) {
    if (!str) return new Uint8Array(0);
    const s = String(str);
    const dot = s.indexOf('.');
    if (dot < 0) return enc.encode(s); // 明文（旧数据）
    const seg = s.slice(dot + 1).split('|');
    if (seg.length < 3) return enc.encode(s);
    const iv = b64.from(seg[0]);
    const ct = b64.from(seg[1]);
    const mac = b64.from(seg[2]);
    const hk = await this.hmacKey(macKey);
    const buf = new Uint8Array(iv.length + ct.length);
    buf.set(iv, 0); buf.set(ct, iv.length);
    const ok = await crypto.subtle.verify('HMAC', hk, mac, buf);
    if (!ok) throw new Error('校验失败：数据可能被改动');
    const key = await this.aesKey(encKey, 'decrypt');
    return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-CBC', iv }, key, ct));
  },

  async decryptString(str, encKey, macKey) {
    const raw = await this.decryptRaw(str, encKey, macKey);
    return dec.decode(raw);
  },

  async encryptRaw(bytes, encKey, macKey) {
    const iv = crypto.getRandomValues(new Uint8Array(16));
    const key = await this.aesKey(encKey, 'encrypt');
    const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-CBC', iv }, key, bytes));
    const hk = await this.hmacKey(macKey);
    const buf = new Uint8Array(iv.length + ct.length);
    buf.set(iv, 0); buf.set(ct, iv.length);
    const mac = new Uint8Array(await crypto.subtle.sign('HMAC', hk, buf));
    return '2.' + b64.to(iv) + '|' + b64.to(ct) + '|' + b64.to(mac);
  },

  async encryptString(text, encKey, macKey) {
    return this.encryptRaw(enc.encode(String(text == null ? '' : text)), encKey, macKey);
  },

  /* 由主密码派生 masterKey 与「拉伸后」的 enc/mac（解 user key 用） */
  async deriveMaster(password, email, kdf, iterations, memory, parallelism) {
    const salt = email.trim().toLowerCase();
    if (kdf === KDF_ARGON2) throw new Error('ARGON2');
    const masterKey = await this.pbkdf2(password, salt, iterations || 600000);
    const encKey = await this.hkdfExpand(masterKey, enc.encode('enc'));
    const macKey = await this.hkdfExpand(masterKey, enc.encode('mac'));
    const hash = await this.pbkdf2(masterKey, password, 1);
    return { masterKey, encKey, macKey, masterPasswordHash: b64.to(hash) };
  },

  /* 解出 64 字节 user key */
  async unwrapUserKey(protectedKey, encKey, macKey) {
    const bin = await this.decryptRaw(protectedKey, encKey, macKey);
    if (bin.length < 64) throw new Error('密钥长度异常');
    return { encKey: bin.slice(0, 32), macKey: bin.slice(32, 64) };
  },

  /* 注册/改密时需要把 user key 包起来 */
  async wrapUserKey(userKey, encKey, macKey) {
    return this.encryptRaw(userKey, encKey, macKey);
  },
};

/* ============ 接口 ============ */
const CLIENT_VERSION = '2026.12.0';

/* 后端协议层沿用上游英文错误文案，界面上统一翻成中文；已是中文的原样返回 */
const ERROR_ZH = [
  [/username or password is incorrect/i, '邮箱或主密码不正确，请重试'],
  [/invalid master password|master password is invalid/i, '主密码不正确'],
  [/invalid password/i, '密码不正确'],
  [/passkey login is not available/i, '这台设备不支持通行密钥登录'],
  [/no twofactor email registered/i, '该账号还没有绑定验证邮箱'],
  [/invalid verification token/i, '验证码不正确或已过期'],
  [/invalid.*two.?factor|two.?factor.*invalid/i, '两步验证未通过，请重新输入'],
  [/registration not allowed or user already exists/i, '该邮箱已经注册过了，或本站已关闭注册'],
  [/expired link/i, '链接已过期，请重新注册或直接登录'],
  [/invalid refresh token|token has expired|token is invalid/i, '登录状态已失效，请重新解锁'],
  [/not found/i, '内容不存在或已被删除'],
  [/already exists/i, '该内容已经存在'],
  [/cannot deserialize|invalid model|missing field|invalid type/i, '提交的数据格式不正确'],
  [/rate limit|too many requests/i, '操作太频繁，请稍后再试'],
  [/unable to (save|delete)/i, '保存失败，请稍后再试'],
];

function translateError(msg) {
  if (!msg) return msg;
  if (/[\u4e00-\u9fa5]/.test(msg)) return msg;
  for (let i = 0; i < ERROR_ZH.length; i++) {
    if (ERROR_ZH[i][0].test(msg)) return ERROR_ZH[i][1];
  }
  return msg;
}

const api = {
  token: null,
  deviceId: localStorage.getItem('sg.device') || (() => {
    const v = uuid();
    localStorage.setItem('sg.device', v);
    return v;
  })(),

  async call(path, opts) {
    opts = opts || {};
    const headers = Object.assign({
      'Content-Type': 'application/json',
      'Bitwarden-Client-Version': CLIENT_VERSION,
      'Device-Type': '10',
    }, opts.headers || {});
    if (this.token) headers.Authorization = 'Bearer ' + this.token;
    const res = await fetch(path, Object.assign({}, opts, { headers }));
    if (res.status === 401) {
      const err = new Error('登录已过期，请重新解锁');
      err.code = 401;
      throw err;
    }
    if (!res.ok) {
      let msg = '请求失败（' + res.status + '）';
      try { const j = await res.json(); if (j && (j.errorModel || j.Message || j.message)) msg = (j.errorModel && (j.errorModel.message || j.errorModel.Message)) || j.message || j.Message; } catch (e) { }
      msg = translateError(msg);
      const err = new Error(msg);
      err.code = res.status;
      throw err;
    }
    if (opts.raw) return res;
    const text = await res.text();
    return text ? JSON.parse(text) : null;
  },

  prelogin(email) {
    return this.call('/identity/accounts/prelogin', { method: 'POST', body: JSON.stringify({ email }) });
  },

  async login(email, masterPasswordHash, kdf, iterations) {
    const body = new URLSearchParams({
      grant_type: 'password',
      username: email,
      password: masterPasswordHash,
      scope: 'api offline_access',
      client_id: 'web',
      deviceType: '10',
      deviceIdentifier: this.deviceId,
      deviceName: '拾光密码库 · 网页',
    });
    const res = await fetch('/identity/connect/token', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        'Bitwarden-Client-Version': CLIENT_VERSION,
        'Device-Type': '10',
      },
      body,
    });
    if (!res.ok) {
      let msg = '邮箱或主密码不正确';
      try {
        const j = await res.json();
        if (j && j.error === 'invalid_grant') msg = '邮箱或主密码不正确';
        else if (j && j.TwoFactorProviders) msg = '该账户启用了两步验证，请在官方客户端登录';
        else if (j && (j.error_description || (j.ErrorModel && j.ErrorModel.Message))) msg = j.error_description || j.ErrorModel.Message;
      } catch (e) { }
      throw new Error(translateError(msg));
    }
    return res.json();
  },

  sync() { return this.call('/api/sync'); },
  profile() { return this.call('/api/accounts/profile'); },
  updateProfile(body) { return this.call('/api/accounts/profile', { method: 'PUT', body: JSON.stringify(body) }); },
  createCipher(body) { return this.call('/api/ciphers', { method: 'POST', body: JSON.stringify(body) }); },
  updateCipher(id, body) { return this.call('/api/ciphers/' + id, { method: 'PUT', body: JSON.stringify(body) }); },
  deleteCipher(id) { return this.call('/api/ciphers/' + id, { method: 'DELETE' }); },
  createFolder(body) { return this.call('/api/folders', { method: 'POST', body: JSON.stringify(body) }); },
  updateFolder(id, body) { return this.call('/api/folders/' + id, { method: 'PUT', body: JSON.stringify(body) }); },
  deleteFolder(id) { return this.call('/api/folders/' + id, { method: 'DELETE' }); },
};

/* ============ 状态 ============ */
const S = {
  email: '',
  kdf: KDF_PBKDF2,
  iterations: 600000,
  userKey: null,        // {encKey, macKey}
  profile: null,
  folders: [],
  folderOrder: [],      // 文件夹手动排序（只存 id 数组，落在本机 localStorage）
  ciphers: [],
  filter: { kind: 'all', value: null },
  q: '',
  sel: null,
  loaded: false,
  impTarget: 'keep',
};

const FOLDER_ORDER_STORE = 'sg.folderOrder';

function readFolderOrder() {
  try {
    const v = JSON.parse(localStorage.getItem(FOLDER_ORDER_STORE) || '[]');
    return Array.isArray(v) ? v : [];
  } catch (e) { return []; }
}

function saveFolderOrder(order) {
  S.folderOrder = order;
  try { localStorage.setItem(FOLDER_ORDER_STORE, JSON.stringify(order)); } catch (e) { }
}

// 按用户拖出来的顺序排文件夹，没排过的按名称排在后面
function folderSorted() {
  const order = S.folderOrder || [];
  const rank = (id) => {
    const i = order.indexOf(id);
    return i < 0 ? Number.MAX_SAFE_INTEGER : i;
  };
  return S.folders.slice().sort((a, b) => {
    const d = rank(a.id) - rank(b.id);
    if (d !== 0) return d;
    return String(a.name || '').localeCompare(String(b.name || ''), 'zh');
  });
}

const KEY_STORE = 'sg.key';
const SESSION_STORE = 'sg.session';

function saveSession(extra) {
  const data = Object.assign({
    email: S.email, kdf: S.kdf, iterations: S.iterations,
    accessToken: api.token, refreshToken: api.refreshToken,
  }, extra || {});
  localStorage.setItem(SESSION_STORE, JSON.stringify(data));
}

function readSession() {
  try { return JSON.parse(localStorage.getItem(SESSION_STORE) || 'null'); } catch (e) { return null; }
}

function saveKey(uk) {
  if (!uk) { sessionStorage.removeItem(KEY_STORE); return; }
  // 用户选择「刷新页面需重新输入主密码」时，密钥只保留在内存里
  if (localStorage.getItem('sg.lockPolicy') === 'refresh') { sessionStorage.removeItem(KEY_STORE); return; }
  sessionStorage.setItem(KEY_STORE, JSON.stringify({ e: b64.to(uk.encKey), m: b64.to(uk.macKey) }));
}

function readKey() {
  try {
    const j = JSON.parse(sessionStorage.getItem(KEY_STORE) || 'null');
    if (!j) return null;
    return { encKey: b64.from(j.e), macKey: b64.from(j.m) };
  } catch (e) { return null; }
}

function logout() {
  const um = document.getElementById('usermenu');
  if (um) um.remove();
  localStorage.removeItem(SESSION_STORE);
  sessionStorage.removeItem(KEY_STORE);
  api.token = null;
  S.userKey = null;
  S.profile = null;
  S.ciphers = [];
  S.folders = [];
  S.sends = [];
  S.sendsLoaded = false;
  S.reportKind = null;
  S.loaded = false;
  S.sel = null;
  location.hash = '#/login';
  render();
}

/* ============ 数据层 ============ */
const TYPE = {
  1: { name: '登录', icon: 'key' },
  2: { name: '安全笔记', icon: 'note' },
  3: { name: '支付卡', icon: 'card' },
  4: { name: '身份', icon: 'id' },
  5: { name: 'SSH 密钥', icon: 'key' },
};

async function decryptCipher(c) {
  const uk = S.userKey;
  const out = Object.assign({}, c, { _plain: {} });
  // v2 信封（新版客户端写入的 data blob）：字段整体加密，本端暂不解，标记出来
  if (typeof c.data === 'string' && c.data.indexOf('format_version') >= 0) {
    let meta = {};
    try { meta = JSON.parse(c.data); } catch (e) { }
    out._v2 = true;
    out._plain.name = '新版加密条目';
    out._plain.notes = '';
    out._v2meta = meta;
    return out;
  }
  const d = (v) => cryptoBox.decryptString(v, uk.encKey, uk.macKey);
  out._plain.name = await d(c.name);
  out._plain.notes = c.notes ? await d(c.notes) : '';
  if (c.login) {
    out.login = Object.assign({}, c.login, { _plain: {} });
    out.login._plain.username = c.login.username ? await d(c.login.username) : '';
    out.login._plain.password = c.login.password ? await d(c.login.password) : '';
    out.login._plain.totp = c.login.totp ? await d(c.login.totp) : '';
    out.login._plain.uris = [];
    for (const u of c.login.uris || []) {
      out.login._plain.uris.push({ uri: u.uri ? await d(u.uri) : '', match: u.match });
    }
  }
  if (c.card) {
    out.card = Object.assign({}, c.card, { _plain: {} });
    for (const k of ['cardholderName', 'brand', 'number', 'expMonth', 'expYear', 'code']) {
      out.card._plain[k] = c.card[k] ? await d(c.card[k]) : '';
    }
  }
  if (c.identity) {
    out.identity = Object.assign({}, c.identity, { _plain: {} });
    for (const k of ['title', 'firstName', 'middleName', 'lastName', 'address1', 'city', 'state', 'postalCode', 'country', 'phone', 'email', 'company', 'ssn', 'passportNumber', 'licenseNumber']) {
      out.identity._plain[k] = c.identity[k] ? await d(c.identity[k]) : '';
    }
  }
  if (c.sshKey) {
    out.sshKey = Object.assign({}, c.sshKey, { _plain: {} });
    for (const k of ['privateKey', 'publicKey', 'keyFingerprint']) {
      out.sshKey._plain[k] = c.sshKey[k] ? await d(c.sshKey[k]) : '';
    }
  }
  out.fields = [];
  for (const f of c.fields || []) {
    out.fields.push({ name: f.name ? await d(f.name) : '', value: f.value ? await d(f.value) : '', type: f.type });
  }
  return out;
}

async function loadVault() {
  const sync = await api.sync();
  S.profile = sync.profile || {};
  S.folders = (sync.folders || []).map((f) => ({ id: f.id, name: '' , _raw: f }));
  for (const f of S.folders) {
    try { f.name = await cryptoBox.decryptString(f._raw.name, S.userKey.encKey, S.userKey.macKey); } catch (e) { f.name = '(无法解密)'; }
  }
  const list = [];
  for (const c of sync.ciphers || []) list.push(await decryptCipher(c));
  S.ciphers = list;
  S.loaded = true;
}

async function encryptFields(payload) {
  const uk = S.userKey;
  const e = (v) => cryptoBox.encryptString(v, uk.encKey, uk.macKey);
  const body = {
    type: payload.type,
    name: await e(payload.name || ''),
    notes: payload.notes ? await e(payload.notes) : null,
    favorite: !!payload.favorite,
    folderId: payload.folderId || null,
    fields: [],
    reprompt: 0,
  };
  if (payload.type === 1) {
    body.login = {
      uris: [],
      username: payload.username ? await e(payload.username) : null,
      password: payload.password ? await e(payload.password) : null,
      totp: payload.totp ? await e(payload.totp) : null,
      passwordRevisionDate: null,
    };
    if (payload.uri) body.login.uris.push({ uri: await e(payload.uri), match: null });
  }
  if (payload.type === 2) {
    // 安全笔记：正文仍放 notes，但后端要求 secureNote 对象必须存在，否则报 Data missing
    body.secureNote = { type: 0 };
  }
  if (payload.type === 3) {
    body.card = {
      cardholderName: payload.cardholderName ? await e(payload.cardholderName) : null,
      brand: payload.brand ? await e(payload.brand) : null,
      number: payload.number ? await e(payload.number) : null,
      expMonth: payload.expMonth ? await e(payload.expMonth) : null,
      expYear: payload.expYear ? await e(payload.expYear) : null,
      code: payload.code ? await e(payload.code) : null,
    };
  }
  if (payload.type === 4) {
    const keys = ['title', 'firstName', 'lastName', 'address1', 'city', 'state', 'postalCode', 'country', 'phone', 'email', 'company'];
    body.identity = {};
    for (const k of keys) body.identity[k] = payload[k] ? await e(payload[k]) : null;
  }
  if (payload.type === 5) {
    // SSH 密钥：后端要求 type=5 必须带 sshKey 对象，否则报 Data missing
    body.sshKey = {
      privateKey: payload.privateKey ? await e(payload.privateKey) : null,
      publicKey: payload.publicKey ? await e(payload.publicKey) : null,
      keyFingerprint: payload.keyFingerprint ? await e(payload.keyFingerprint) : null,
    };
  }
  for (const f of payload.fields || []) {
    body.fields.push({ name: await e(f.name || ''), value: await e(f.value || ''), type: 0, linkedId: null });
  }
  return body;
}

/* ============ 图标 ============ */
const ICON = {
  vault: '<rect x="3" y="6" width="18" height="14" rx="2"/><path d="M3 10h18M8 6V4h8v2"/>',
  gen: '<path d="M4 7h7M4 12h5M4 17h7"/><path d="M15 8l3 2-3 2"/><circle cx="19" cy="17" r="2"/>',
  import: '<path d="M12 3v10"/><path d="M8 9l4 4 4-4"/><path d="M4 17h16v3H4z"/>',
  export: '<path d="M12 14V4"/><path d="M8 8l4-4 4 4"/><path d="M4 17h16v3H4z"/>',
  report: '<path d="M5 3h9l5 5v13H5z"/><path d="M14 3v5h5"/><path d="M8 13h8M8 17h5"/>',
  gear: '<circle cx="12" cy="12" r="3"/><path d="M19 12a7 7 0 0 0-.1-1.2l2-1.5-2-3.4-2.3 1a7 7 0 0 0-2-1.2L14 3h-4l-.6 2.7a7 7 0 0 0-2 1.2l-2.3-1-2 3.4 2 1.5a7 7 0 0 0 0 2.4l-2 1.5 2 3.4 2.3-1a7 7 0 0 0 2 1.2L10 21h4l.6-2.7a7 7 0 0 0 2-1.2l2.3 1 2-3.4-2-1.5c.06-.4.1-.8.1-1.2z"/>',
  key: '<circle cx="8" cy="12" r="4"/><path d="M12 12h9M17 12v4M20 12v3"/>',
  note: '<path d="M6 3h8l4 4v14H6z"/><path d="M14 3v4h4"/><path d="M9 12h6M9 16h4"/>',
  card: '<rect x="3" y="6" width="18" height="12" rx="2"/><path d="M3 10h18"/>',
  id: '<rect x="3" y="5" width="18" height="14" rx="2"/><circle cx="9" cy="12" r="2"/><path d="M14 11h4M14 14h4M6 17c.6-1.4 1.7-2 3-2s2.4.6 3 2"/>',
  search: '<circle cx="11" cy="11" r="6"/><path d="M16 16l4 4"/>',
  lock: '<rect x="4" y="10" width="16" height="10" rx="2"/><path d="M8 10V7a4 4 0 018 0v3"/>',
  copy: '<rect x="9" y="9" width="11" height="11" rx="2"/><path d="M15 5H6a1 1 0 00-1 1v9"/>',
  eye: '<path d="M2 12s4-6 10-6 10 6 10 6-4 6-10 6S2 12 2 12z"/><circle cx="12" cy="12" r="2.5"/>',
  plus: '<path d="M12 5v14M5 12h14"/>',
  close: '<path d="M6 6l12 12M18 6L6 18"/>',
  edit: '<path d="M4 20h4l10-10-4-4L4 16z"/><path d="M14 6l4 4"/>',
  trash: '<path d="M4 7h16"/><path d="M9 7V5h6v2"/><path d="M6 7l1 13h10l1-13"/>',
  shield: '<path d="M12 3l8 3v6c0 5-3.4 8.4-8 9.7C7.4 20.4 4 17 4 12V6l8-3z"/>',
  chev: '<path d="M9 6l6 6-6 6"/>',
  refresh: '<path d="M20 12a8 8 0 11-2.3-5.7"/><path d="M20 4v5h-5"/>',
  upload: '<path d="M12 16V6"/><path d="M8 10l4-4 4 4"/><path d="M4 18h16v3H4z"/>',
  globe: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c3 3.5 3 14 0 18-3-4-3-14.5 0-18z"/>',
  folder: '<path d="M3 7.5h6l2 2h10v8.5a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1z"/>',
  file: '<path d="M6 3h7l5 5v13H6z"/><path d="M13 3v5h5"/>',
  grip: '<circle cx="9" cy="7" r="1.1"/><circle cx="15" cy="7" r="1.1"/><circle cx="9" cy="12" r="1.1"/><circle cx="15" cy="12" r="1.1"/><circle cx="9" cy="17" r="1.1"/><circle cx="15" cy="17" r="1.1"/>',
};

function svg(name, size) {
  const s = size || 16;
  return '<svg class="ico" viewBox="0 0 24 24" style="width:' + s + 'px;height:' + s + 'px">' + (ICON[name] || '') + '</svg>';
}

/* ============ 提示 ============ */
let toastTimer = null;
function toast(msg, kind) {
  const old = $('.toast');
  if (old) old.remove();
  const el = document.createElement('div');
  el.className = 'toast' + (kind ? ' ' + kind : '');
  el.textContent = msg;
  document.body.appendChild(el);
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.remove(), 2600);
}

/* ============ 路由 ============ */
function route() {
  const h = (location.hash.replace(/^#\/?/, '') || 'vault').split('?')[0];
  return h.split('/')[0];
}

function go(path) {
  if (location.hash === '#/' + path) render();
  else location.hash = '#/' + path;
}

/* ============ 登录 / 解锁 ============ */
function viewLogin() {
  const s = readSession();
  return '<div class="auth">' +
    '<div class="auth-art"><span class="rings"></span>' +
      '<div class="auth-brand"><span class="brand-mark"><img src="assets/logo.png" alt=""></span><b>拾光密码库</b></div>' +
      '<div class="auth-copy"><h2>你的密码，<br>只留在你自己的服务器上。</h2>' +
        '<p>自托管的密码管理服务。数据存在你部署的机器里，同步走你自己的域名，没有第三方经手。</p>' +
        '<div class="auth-points">' +
          '<div>' + svg('lock') + '端到端加密，服务端也读不到明文</div>' +
          '<div>' + svg('globe') + '只走你自己的域名，不接第三方</div>' +
          '<div>' + svg('shield') + '兼容官方浏览器插件与手机客户端</div>' +
        '</div></div>' +
      '<div style="position:relative;font-size:11px;color:#7d8ba1">拾光 · 自建服务 · 2026</div>' +
    '</div>' +
    '<div class="auth-form"><div class="auth-card">' +
      '<h1>登录</h1><p class="sub">使用你的账户主密码解锁密码库</p>' +
      '<div class="field"><label>电子邮箱</label><input id="f-email" class="input" type="text" autocomplete="username" value="' + esc(s && s.email || '') + '" placeholder="you@example.com"></div>' +
      '<div class="field"><label>主密码</label><input id="f-pass" class="input" type="password" autocomplete="current-password" placeholder="输入主密码"></div>' +
      '<div class="auth-foot"><label style="display:flex;gap:7px;align-items:center"><input id="f-remember" type="checkbox" checked style="accent-color:var(--accent)">记住邮箱</label>' +
        '<a class="link" data-act="forgot">忘记主密码？</a></div>' +
      '<button class="btn btn-pri" id="f-login" style="width:100%;height:40px;margin-top:16px">解锁密码库</button>' +
      '<div id="f-msg" style="margin-top:10px;font-size:12px;color:var(--bad);min-height:16px"></div>' +
      '<div class="auth-alt">没有账户？<a class="link" data-act="invite">联系管理员获取邀请</a></div>' +
    '</div></div>' +
  '</div>';
}

function viewLock() {
  const s = readSession() || {};
  return '<div class="lock">' +
    '<div class="lock-brand"><span class="brand-mark"><img src="assets/logo.png" alt=""></span><b>拾光密码库</b></div>' +
    '<div class="lock-card">' +
    '<div class="ava">' + svg('lock', 24) + '</div>' +
    '<h2>密码库已锁定</h2><p>' + esc(s.email || S.email || '') + '</p>' +
    '<input id="l-pass" class="input" type="password" placeholder="输入主密码" autocomplete="current-password">' +
    '<button class="btn btn-pri" id="l-unlock">解锁</button>' +
    '<div id="l-msg" style="margin-top:10px;font-size:12px;color:var(--bad);min-height:16px"></div>' +
    '<div style="margin-top:6px;font-size:12px"><a class="link" data-act="logout">切换账户</a></div>' +
  '</div></div>';
}

async function doLogin() {
  const email = ($('#f-email') || {}).value ? $('#f-email').value.trim() : '';
  const pass = ($('#f-pass') || {}).value || '';
  const msg = $('#f-msg');
  const btn = $('#f-login');
  if (!email || !pass) { msg.textContent = '请填写邮箱和主密码'; return; }
  btn.disabled = true; btn.textContent = '正在解锁…';
  msg.textContent = '';
  try {
    const pre = await api.prelogin(email);
    const kdf = pre.Kdf != null ? pre.Kdf : KDF_PBKDF2;
    const iters = pre.KdfIterations || 600000;
    if (kdf === KDF_ARGON2) throw new Error('ARGON2');
    const d = await cryptoBox.deriveMaster(pass, email, kdf, iters);
    const tok = await api.login(email, d.masterPasswordHash, kdf, iters);
    api.token = tok.access_token;
    api.refreshToken = tok.refresh_token;
    const uk = await cryptoBox.unwrapUserKey(tok.Key, d.encKey, d.macKey);
    S.email = email; S.kdf = kdf; S.iterations = iters;
    S.userKey = uk;
    saveKey(uk);
    if ($('#f-remember') && !$('#f-remember').checked) localStorage.removeItem(SESSION_STORE);
    else saveSession();
    await loadVault();
    location.hash = '#/vault';
    render();
  } catch (e) {
    if (e.message === 'ARGON2') msg.textContent = '该账户使用 Argon2 派生，当前网页端暂不支持，请在后台把 KDF 改为 PBKDF2。';
    else msg.textContent = e.message || '登录失败';
  } finally {
    btn.disabled = false; btn.textContent = '解锁密码库';
  }
}

async function doUnlock() {
  const pass = ($('#l-pass') || {}).value || '';
  const msg = $('#l-msg');
  if (!pass) { msg.textContent = '请输入主密码'; return; }
  const s = readSession() || {};
  const email = s.email || S.email;
  msg.textContent = '';
  try {
    const d = await cryptoBox.deriveMaster(pass, email, s.kdf || KDF_PBKDF2, s.iterations || 600000);
    const tok = await api.login(email, d.masterPasswordHash, s.kdf, s.iterations);
    api.token = tok.access_token;
    api.refreshToken = tok.refresh_token;
    S.email = email; S.kdf = s.kdf; S.iterations = s.iterations;
    S.userKey = await cryptoBox.unwrapUserKey(tok.Key, d.encKey, d.macKey);
    saveKey(S.userKey);
    saveSession();
    await loadVault();
    location.hash = '#/vault';
    render();
  } catch (e) {
    msg.textContent = e.message === 'ARGON2' ? '暂不支持 Argon2 派生' : (e.message || '解锁失败');
  }
}

/* ============ 外壳 ============ */
function avatarHtml(extraClass) {
  const url = localStorage.getItem('sg.avatar');
  return '<span class="ava ' + (extraClass || '') + '">' +
    (url ? '<img src="' + esc(url) + '" alt="">' : '<img src="assets/logo.png" alt="">') + '</span>';
}

function navBadge() { return S.ciphers.length; }

function shell(inner, active) {
  const name = (S.profile && (S.profile.name || (S.profile.email || '').split('@')[0])) || S.email.split('@')[0];
  const isAdmin = false;
  const item = (id, icon, label, extra) =>
    '<button class="nav-item ' + (active === id ? 'on' : '') + '" data-nav="' + id + '">' + svg(icon) + label +
    (extra || '') + '</button>';
  return '<div class="app">' +
    '<aside class="side">' +
      '<div class="brand"><span class="brand-mark"><img src="assets/logo.png" alt=""></span>' +
        '<div class="brand-txt"><b>拾光密码库</b><span>自建密码管理</span></div></div>' +
      '<nav class="nav">' +
        '<div class="nav-cap">我的密码库</div>' +
        item('vault', 'vault', '密码库', '<span class="badge num">' + navBadge() + '</span>') +
        '<div class="nav-cap">工具与服务</div>' +
        item('generator', 'gen', '生成器') +
        item('import', 'import', '导入') +
        item('export', 'export', '导出') +
        item('reports', 'report', '报告') +
        item('sends', 'upload', '发送') +
      '</nav>' +
      '<div class="side-foot">' +
        '<div class="user-chip ' + (active === 'settings' ? 'on' : '') + '">' +
          '<div class="uc-main">' +
            avatarHtml() +
            '<span class="uc-txt"><b>' + esc(name) + '</b></span>' +
          '</div>' +
          '<button type="button" class="uc-gear" data-act="user-menu" title="设置与退出">' + svg('gear', 18) + '</button>' +
        '</div>' +
      '</div>' +
    '</aside>' +
    '<main class="main">' + inner + '</main>' +
  '</div>';
}

/* ============ 侧栏用户菜单 ============ */
function openUserMenu(anchor) {
  const old = document.getElementById('usermenu');
  if (old) { old.remove(); return; }
  const m = document.createElement('div');
  m.id = 'usermenu';
  m.className = 'usermenu';
  m.innerHTML =
    '<button data-set="account">' + svg('id', 15) + '我的账户</button>' +
    '<button data-set="security">' + svg('shield', 15) + '安全</button>' +
    '<button data-set="options">' + svg('eye', 15) + '外观</button>' +
    '<button data-set="domain">' + svg('globe', 15) + '域名规则</button>' +
    '<div class="sep"></div>' +
    '<button class="danger" data-act="logout">' + svg('lock', 15) + '退出账号</button>';
  document.body.appendChild(m);
  const r = anchor && anchor.getBoundingClientRect ? anchor.getBoundingClientRect() : { left: 16, top: 600 };
  m.style.left = Math.max(8, Math.round(r.left)) + 'px';
  m.style.bottom = Math.max(8, Math.round(window.innerHeight - r.top + 8)) + 'px';
}

/* ============ 列表 ============ */
function folderName(id) {
  const f = S.folders.find((x) => x.id === id);
  return f ? f.name : '';
}

function filtered() {
  const q = S.q.trim().toLowerCase();
  return S.ciphers.filter((c) => {
    if (S.filter.kind === 'type' && c.type !== S.filter.value) return false;
    if (S.filter.kind === 'folder') {
      if (S.filter.value === '__none') { if (c.folderId) return false; }
      else if (c.folderId !== S.filter.value) return false;
    }
    if (!q) return true;
    const hay = [c._plain.name, c.login && c.login._plain.username, (c.login && c.login._plain.uris || []).map((u) => u.uri).join(' '), c._plain.notes]
      .join(' ').toLowerCase();
    return hay.indexOf(q) >= 0;
  });
}

function counts() {
  const byType = {};
  let noneFolder = 0;
  for (const c of S.ciphers) {
    byType[c.type] = (byType[c.type] || 0) + 1;
    if (!c.folderId) noneFolder++;
  }
  const byFolder = {};
  for (const c of S.ciphers) if (c.folderId) byFolder[c.folderId] = (byFolder[c.folderId] || 0) + 1;
  return { all: S.ciphers.length, byType, byFolder, noneFolder };
}

function fmtTime(iso) {
  if (!iso) return '';
  const d = new Date(iso);
  if (isNaN(d)) return '';
  const p = (n) => String(n).padStart(2, '0');
  return (d.getMonth() + 1) + '-' + p(d.getDate()) + ' ' + p(d.getHours()) + ':' + p(d.getMinutes());
}

function viewVault() {
  const cnt = counts();
  const list = filtered();
  const t = TYPE;
  const filterItem = (kind, value, label, n, icon) =>
    '<button class="fitem ' + (S.filter.kind === kind && String(S.filter.value) === String(value) ? 'on' : '') +
    '" data-filter="' + kind + ':' + esc(String(value)) + '">' + (icon ? svg(icon, 14) : '') + esc(label) +
    '<span class="cnt num">' + n + '</span></button>';

  const rows = list.map((c) => {
    const nm = c._plain.name || '(未命名)';
    const sub = c._v2 ? '旧版加密格式 · 建议重新导入以迁移' :
      c.type === 1 ? (c.login && c.login._plain.username || (c.login && c.login._plain.uris[0] && c.login._plain.uris[0].uri) || '') :
      c.type === 2 ? '安全笔记' : c.type === 3 ? '支付卡' : c.type === 4 ? '身份' : 'SSH 密钥';
    return '<tr data-open="' + c.id + '"' + (S.sel === c.id ? ' class="on"' : '') + '>' +
      '<td><div class="cell-name"><span class="tico">' + svg(t[c.type] ? t[c.type].icon : 'key', 15) + '</span>' +
      '<span class="cell-txt"><b>' + esc(nm) + '</b><small>' + esc(sub) + '</small></span></div></td>' +
      '<td>' + (c.folderId ? '<span class="tag">' + esc(folderName(c.folderId)) + '</span>' : '') + '</td>' +
      '<td><span class="tag me">我</span></td>' +
      '<td class="num">' + fmtTime(c.revisionDate) + '</td>' +
      '<td style="text-align:right;padding-right:10px">' +
        '<button class="icon-btn" data-open="' + c.id + '" title="查看">' + svg('chev', 14) + '</button></td>' +
    '</tr>';
  }).join('');

  const body = list.length ? '<table><thead><tr><th>名称</th><th style="width:96px">文件夹</th>' +
    '<th style="width:68px">所有者</th><th style="width:106px">更新时间</th><th style="width:36px"></th></tr></thead>' +
    '<tbody>' + rows + '</tbody></table>' :
    '<div class="state"><div class="art">' + svg('shield', 26) + '</div><h3>' + (S.ciphers.length ? '没有匹配的条目' : '密码库中没有项目') + '</h3>' +
    '<p>' + (S.ciphers.length ? '换个关键词或筛选条件试试。' : '在这里安全地存储登录、支付卡、身份和安全笔记。') + '</p>' +
    '<button class="btn btn-pri" data-act="new">' + svg('plus', 14) + '添加项目</button></div>';

  const title = S.filter.kind === 'type' ? (TYPE[S.filter.value] ? TYPE[S.filter.value].name : '密码库') :
    S.filter.kind === 'folder' ? (S.filter.value === '__none' ? '无文件夹' : folderName(S.filter.value) || '密码库') : '所有密码库';

  const inner =
    '<div class="head"><div><h1>' + esc(title) + '</h1><p>共 ' + list.length + ' 条条目 · 仅你可见</p></div>' +
      '<div class="right"><span class="pill">条目 <b class="num">' + cnt.all + '</b><i></i>文件夹 <b class="num">' + S.folders.length + '</b></span>' +
      '<button class="btn btn-pri" data-act="new">' + svg('plus', 14) + '添加</button></div></div>' +
    '<div class="split"><div class="panel filter">' +
      '<div class="search">' + svg('search', 15) + '<input id="q" class="input" placeholder="搜索名称、用户名" value="' + esc(S.q) + '"></div>' +
      '<div class="fgroup"><h3>密码库</h3>' +
        filterItem('all', '', '所有密码库', cnt.all, 'vault') +
        filterItem('folder', '__none', '无文件夹', cnt.noneFolder) +
      '</div>' +
      '<div class="fgroup"><h3>类型</h3>' +
        [1, 2, 3, 4, 5].map((tp) => filterItem('type', tp, TYPE[tp].name, cnt.byType[tp] || 0)).join('') +
      '</div>' +
      '<div class="fgroup"><div class="fgroup-head"><h3>文件夹</h3>' +
        '<button class="icon-btn fadd" data-act="new-folder" title="新建文件夹">' + svg('plus', 13) + '</button></div>' +
        (S.folders.length ? folderSorted().map((f) =>
          '<div class="fwrap" data-fid="' + esc(f.id) + '">' +
          '<button class="fdrag" data-drag-folder="' + esc(f.id) + '" title="拖动调整顺序" aria-label="拖动调整顺序">' + svg('grip', 12) + '</button>' +
          '<button class="fitem ' +
            (S.filter.kind === 'folder' && String(S.filter.value) === String(f.id) ? 'on' : '') +
            '" data-filter="folder:' + esc(f.id) + '">' + esc(f.name) +
            '<span class="cnt num">' + (cnt.byFolder[f.id] || 0) + '</span></button>' +
          '<button class="icon-btn fren" data-act="rename-folder" data-id="' + esc(f.id) + '" title="重命名文件夹">' + svg('edit', 13) + '</button>' +
          '<button class="icon-btn fdel" data-act="del-folder" data-id="' + esc(f.id) + '" title="删除文件夹">' + svg('trash', 13) + '</button></div>'
        ).join('') :
          '<div style="padding:6px 10px;font-size:12px;color:var(--ink-4)">还没有文件夹</div>') +
      '</div>' +
    '</div>' +
    '<div class="listwrap">' + '<div class="listmain">' + body + '</div>' +
      (S.sel ? drawerHtml() : '') +
    '</div></div>';

  return shell(inner, 'vault');
}

function drawerHtml() {
  const c = S.ciphers.find((x) => x.id === S.sel);
  if (!c) return '';
  const p = c._plain;
  const rows = [];
  if (c._v2) {
    rows.push('<div class="kv-row"><label>状态</label><span class="val">该条目由新版客户端以信封格式写入，当前页面无法读取其内容。</span></div>');
    rows.push('<div class="kv-row"><label>建议</label><span class="val">用“导入”重新导入原始 JSON/CSV，即可转为可编辑格式；或直接删除此条。</span></div>');
    rows.push('<div class="kv-row"><label>更新</label><span class="val">' + fmtTime(c.revisionDate) + '</span></div>');
    return '<aside class="drawer"><div class="drawer-head">' +
      '<span class="tico">' + svg('lock', 15) + '</span><h2>新版加密条目</h2>' +
      '<button class="icon-btn" data-act="del" title="删除">' + svg('trash', 14) + '</button>' +
      '<button class="icon-btn" data-act="close-drawer" title="关闭">' + svg('close', 14) + '</button>' +
      '</div><div class="drawer-body"><div class="kv">' + rows.join('') + '</div></div></aside>';
  }
  const row = (label, val, masked, copyable) => {
    if (!val) return '';
    return '<div class="kv-row"><label>' + label + '</label><span class="val' + (masked ? ' secret' : '') + '" data-secret="' + esc(val) + '">' +
      esc(masked ? '••••••••••' : val) + '</span>' +
      (masked ? '<button class="icon-btn" data-act="reveal" title="显示/隐藏">' + svg('eye', 14) + '</button>' : '') +
      (copyable ? '<button class="icon-btn" data-copy="' + esc(val) + '" title="复制">' + svg('copy', 14) + '</button>' : '') + '</div>';
  };
  rows.push(row('名称', p.name));
  if (c.type === 1 && c.login) {
    rows.push(row('用户名', c.login._plain.username, false, true));
    rows.push(row('密码', c.login._plain.password, true, true));
    for (const u of c.login._plain.uris || []) rows.push(row('网址', u.uri));
  }
  if (c.type === 2) rows.push(row('笔记', p.notes));
  if (c.type === 3 && c.card) {
    rows.push(row('持卡人', c.card._plain.cardholderName));
    rows.push(row('卡号', c.card._plain.number, true, true));
    rows.push(row('有效期', (c.card._plain.expMonth || '') + '/' + (c.card._plain.expYear || '')));
    rows.push(row('安全码', c.card._plain.code, true));
  }
  if (c.type === 4 && c.identity) {
    rows.push(row('姓名', [c.identity._plain.firstName, c.identity._plain.lastName].filter(Boolean).join(' ')));
    rows.push(row('邮箱', c.identity._plain.email));
    rows.push(row('电话', c.identity._plain.phone));
    rows.push(row('地址', [c.identity._plain.address1, c.identity._plain.city].filter(Boolean).join(' ')));
  }
  if (c.type === 5 && c.sshKey) {
    rows.push(row('公钥', c.sshKey._plain.publicKey, true, true));
    rows.push(row('指纹', c.sshKey._plain.keyFingerprint));
    rows.push(row('私钥', c.sshKey._plain.privateKey, true, true));
  }
  if (c.folderId) rows.push(row('文件夹', folderName(c.folderId)));
  if (p.notes && c.type !== 2) rows.push(row('备注', p.notes));
  rows.push(row('更新', fmtTime(c.revisionDate)));

  return '<aside class="drawer"><div class="drawer-head">' +
      '<span class="tico">' + svg(TYPE[c.type] ? TYPE[c.type].icon : 'key', 15) + '</span>' +
      '<h2>' + esc(p.name || '条目') + '</h2>' +
      '<button class="icon-btn" data-act="edit" title="编辑">' + svg('edit', 14) + '</button>' +
      '<button class="icon-btn" data-act="del" title="删除">' + svg('trash', 14) + '</button>' +
      '<button class="icon-btn" data-act="close-drawer" title="关闭">' + svg('close', 14) + '</button>' +
    '</div><div class="drawer-body"><div class="kv">' + rows.join('') + '</div></div></aside>';
}

/* ============ 生成器 ============ */
const GEN = { len: 20, upper: true, lower: true, digit: true, sym: true, phrase: false, words: 4, mode: 'pw', style: 'name' };

const USER_FIRST = ['lily', 'eric', 'nina', 'owen', 'iris', 'leo', 'maya', 'ryan', 'zoe', 'alex', 'cole', 'luna', 'neil', 'vera', 'hank', 'june', 'kyle', 'rose', 'toby', 'wade'];
const USER_LAST = ['chen', 'wang', 'liu', 'zhao', 'sun', 'zhou', 'wu', 'zheng', 'feng', 'han', 'guo', 'lin', 'tang', 'ma', 'deng', 'cao', 'peng', 'xie', 'xu', 'jin'];

function rnd(n) {
  const a = new Uint32Array(1); crypto.getRandomValues(a);
  return a[0] % n;
}
function genUsername() {
  if (GEN.style === 'acct') {
    const pool = 'abcdefghijkmnopqrstuvwxyz23456789';
    const buf = new Uint32Array(9); crypto.getRandomValues(buf);
    let s = '';
    for (let i = 0; i < 9; i++) s += pool[buf[i] % pool.length];
    return s;
  }
  const f = USER_FIRST[rnd(USER_FIRST.length)];
  const l = USER_LAST[rnd(USER_LAST.length)];
  const sep = ['.', '_', ''][rnd(3)];
  return f + sep + l + (10 + rnd(90));
}

function readHist() {
  try { return JSON.parse(localStorage.getItem('sg.genh') || '[]'); } catch (e) { return []; }
}
function pushHist(kindLabel, value) {
  if (!value) return;
  const list = readHist();
  if (list[0] && list[0].v === value) return;
  list.unshift({ k: kindLabel, v: value, at: Date.now() });
  localStorage.setItem('sg.genh', JSON.stringify(list.slice(0, 30)));
}
function genCurrent() {
  if (GEN.mode === 'user') return genUsername();
  return genPassword();
}

function genPassword() {
  if (GEN.phrase) {
    const words = ['river', 'cobalt', 'harbor', 'summit', 'lantern', 'velvet', 'orbit', 'maple', 'tundra', 'quartz', 'willow', 'ember', 'cactus', 'marble', 'nimbus', 'olive', 'pixel', 'raven', 'sable', 'thistle'];
    const pick = () => {
      const a = new Uint32Array(1); crypto.getRandomValues(a);
      return words[a[0] % words.length];
    };
    const parts = [];
    for (let i = 0; i < GEN.words; i++) parts.push(pick());
    return parts.join('-');
  }
  let pool = '';
  if (GEN.upper) pool += 'ABCDEFGHJKLMNPQRSTUVWXYZ';
  if (GEN.lower) pool += 'abcdefghijkmnopqrstuvwxyz';
  if (GEN.digit) pool += '23456789';
  if (GEN.sym) pool += '!@#$%^&*-_=+?';
  if (!pool) pool = 'abcdefghijkmnopqrstuvwxyz';
  const out = [];
  const buf = new Uint32Array(GEN.len);
  crypto.getRandomValues(buf);
  for (let i = 0; i < GEN.len; i++) out.push(pool[buf[i] % pool.length]);
  return out.join('');
}

function genStrength(pw) {
  let score = 0;
  if (pw.length >= 12) score++;
  if (pw.length >= 18) score++;
  if (/[A-Z]/.test(pw) && /[a-z]/.test(pw)) score++;
  if (/\d/.test(pw)) score++;
  if (/[^A-Za-z0-9]/.test(pw)) score++;
  return Math.min(5, score);
}

function viewGenerator() {
  const mode = GEN.mode;
  const cur = S._gen || (S._gen = genCurrent());
  const st = genStrength(cur);
  const label = ['很弱', '弱', '一般', '较强', '强', '很强'][st];
  const kindNow = mode === 'user' ? '用户名' : mode === 'phrase' ? '密码短语' : '密码';
  const hist = readHist().filter((h) => h.k === kindNow);
  const isUser = mode === 'user';
  const inner = '<div class="head"><div><h1>生成器</h1><p>在本地生成，不会发往服务器</p></div></div>' +
    '<div class="panel" style="max-width:720px"><div class="panel-body">' +
      '<div class="seg" style="margin-bottom:16px">' +
        '<button class="' + (mode === 'pw' ? 'on' : '') + '" data-gen="mode" data-v="pw">随机密码</button>' +
        '<button class="' + (mode === 'phrase' ? 'on' : '') + '" data-gen="mode" data-v="phrase">密码短语</button>' +
        '<button class="' + (mode === 'user' ? 'on' : '') + '" data-gen="mode" data-v="user">用户名</button>' +
      '</div>' +
      '<div class="gen-out"><span id="gen-val">' + esc(cur) + '</span><span class="acts">' +
        '<button class="btn btn-sec btn-sm" data-gen="copy">' + svg('copy', 14) + '复制</button>' +
        '<button class="btn btn-sec btn-sm" data-gen="regen">' + svg('refresh', 14) + '重新生成</button></span></div>' +
      (isUser ? '' :
      '<div class="strength"><span>强度</span><span class="bars">' +
        [0, 1, 2, 3, 4].map((i) => '<i class="' + (i < st ? 'on' : '') + '"></i>').join('') + '</span><span>' + label + '</span></div>') +
      '<div style="margin-top:20px">' +
        (isUser ?
          '<div class="field"><label>用户名样式</label><div class="seg">' +
            '<button class="' + (GEN.style === 'name' ? 'on' : '') + '" data-gen="style" data-v="name">姓名式</button>' +
            '<button class="' + (GEN.style === 'acct' ? 'on' : '') + '" data-gen="style" data-v="acct">账号式</button></div>' +
            '<div class="help">姓名式：lily.chen42；账号式：无规律 9 位字母数字。</div></div>' :
        GEN.phrase ?
          '<div class="field"><label>单词数量：<b id="gen-len">' + GEN.words + '</b></label>' +
          '<input class="slider" type="range" min="3" max="8" value="' + GEN.words + '" data-gen="words"></div>' :
          '<div class="field"><label>长度：<b id="gen-len">' + GEN.len + '</b></label>' +
          '<input class="slider" type="range" min="8" max="64" value="' + GEN.len + '" data-gen="len"></div>' +
          '<div class="row2" style="grid-template-columns:repeat(2,minmax(0,1fr));max-width:420px">' +
            '<label class="check"><input type="checkbox" data-gen="chk" data-v="upper" ' + (GEN.upper ? 'checked' : '') + '><span><b>大写字母</b></span></label>' +
            '<label class="check"><input type="checkbox" data-gen="chk" data-v="lower" ' + (GEN.lower ? 'checked' : '') + '><span><b>小写字母</b></span></label>' +
            '<label class="check"><input type="checkbox" data-gen="chk" data-v="digit" ' + (GEN.digit ? 'checked' : '') + '><span><b>数字</b></span></label>' +
            '<label class="check"><input type="checkbox" data-gen="chk" data-v="sym" ' + (GEN.sym ? 'checked' : '') + '><span><b>符号</b></span></label>' +
          '</div>') +
      '</div>' +
    '</div></div>' +
    '<div class="panel" style="max-width:720px;margin-top:16px"><div class="panel-head"><h2>' + kindNow + '历史</h2>' +
      '<span class="hint">本机保留最近 30 条 · 只显示当前分类</span>' +
      (hist.length ? '<button class="btn btn-ghost btn-sm" style="margin-left:auto" data-act="clear-hist" data-kind="' + kindNow + '">' + svg('trash', 13) + '清空</button>' : '') +
      '</div><div class="panel-body" style="padding:0">' +
      (hist.length ?
        '<div class="hist">' + hist.map((h) =>
          '<div class="hist-row"><span class="tag">' + esc(h.k) + '</span>' +
          '<code class="hist-val">' + esc(h.v) + '</code>' +
          '<span class="hist-at num">' + fmtTime(new Date(h.at).toISOString()) + '</span>' +
          '<button class="icon-btn" data-copy="' + esc(h.v) + '" title="复制">' + svg('copy', 14) + '</button></div>').join('') + '</div>' :
        '<div class="state" style="padding:26px 18px"><p>这里还没有' + kindNow + '记录。在这个分类下点“重新生成”就会记到本机。</p></div>') +
    '</div></div>';
  return shell(inner, 'generator');
}

/* ============ 导入 / 导出 ============ */
function viewImport() {
  const target = S.impTarget || 'keep';
  const folderOpts =
    '<option value="keep"' + (target === 'keep' ? ' selected' : '') + '>跟随导入文件里的文件夹</option>' +
    '<option value="none"' + (target === 'none' ? ' selected' : '') + '>全部放进“无文件夹”</option>' +
    S.folders.map((f) => '<option value="' + esc(f.id) + '"' + (target === f.id ? ' selected' : '') + '>全部放进：' + esc(f.name) + '</option>').join('') +
    '<option value="__new"' + (target === '__new' ? ' selected' : '') + '>新建文件夹后导入…</option>';
  const inner = '<div class="head"><div><h1>导入</h1><p>支持 Bitwarden / 拾光导出的 JSON</p></div></div>' +
    '<div class="panel" style="max-width:720px"><div class="panel-body">' +
      '<div class="note info">' + svg('lock') +
        '<span>导入在本地解密并重新加密后写入你的密码库，原始文件不会上传。</span></div>' +
      '<div class="row2" style="margin-top:18px">' +
        '<div class="field"><label>导入到密码库</label>' +
          '<select class="input" disabled><option>我的密码库</option></select>' +
          '<div class="help">当前只有一个个人密码库。</div></div>' +
        '<div class="field"><label>目标文件夹</label>' +
          '<select class="input" id="imp-target" data-imp="target">' + folderOpts + '</select>' +
          '<div class="help">选固定文件夹时，导入文件里的文件夹名会被忽略。</div></div>' +
      '</div>' +
      '<div class="field"><label>选择文件</label>' +
        '<div class="filepick">' + svg('file', 16) +
          '<span class="fname" id="imp-name">未选择任何文件</span>' +
          '<button class="btn btn-sec btn-sm" data-act="pick-file">' + svg('folder', 13) + '选择文件</button>' +
        '</div>' +
        '<input id="imp-file" type="file" accept=".json,application/json" hidden>' +
        '<div class="help">支持 .json 格式，单个文件；条目与文件夹会一并导入。</div>' +
      '</div>' +
      '<div class="form-actions"><button class="btn btn-pri" data-act="do-import">' + svg('import', 14) + '开始导入</button></div>' +
      '<div id="imp-msg" style="margin-top:12px;font-size:12.5px;color:var(--ink-3)"></div>' +
    '</div></div>';
  return shell(inner, 'import');
}

function viewExport() {
  const inner = '<div class="head"><div><h1>导出</h1><p>导出的是明文副本，请妥善保管</p></div></div>' +
    '<div class="panel" style="max-width:720px"><div class="panel-body">' +
      '<div class="note">' + svg('shield') +
        '<span>导出的文件不加密，拿到文件的人可以直接看到所有密码。用完请立刻删除。</span></div>' +
      '<div class="field" style="margin-top:18px"><label>格式</label><div class="seg">' +
        '<button class="on" data-exp="json">JSON（可再导入）</button>' +
        '<button data-exp="csv">CSV（表格查看）</button></div>' +
        '<div class="help">JSON 能原样导回本程序；CSV 适合用 Excel 或表格软件打开核对。</div></div>' +
      '<div class="form-actions"><button class="btn btn-pri" data-act="do-export">' + svg('export', 14) + '导出明文</button></div>' +
    '</div></div>';
  return shell(inner, 'export');
}

/* ============ 报告 ============ */
function viewReports() {
  const all = S.ciphers;
  const weak = all.filter((c) => c.type === 1 && c.login && c.login._plain.password && genStrength(c.login._plain.password) <= 1);
  const reused = (() => {
    const map = {};
    for (const c of all) {
      const p = c.type === 1 && c.login && c.login._plain.password;
      if (!p) continue;
      map[p] = (map[p] || 0) + 1;
    }
    return all.filter((c) => c.type === 1 && c.login && c.login._plain.password && map[c.login._plain.password] > 1);
  })();
  const noTotp = all.filter((c) => c.type === 1 && c.login && !c.login._plain.totp);
  const old = all.filter((c) => {
    if (!c.revisionDate) return false;
    return (Date.now() - new Date(c.revisionDate).getTime()) > 1000 * 60 * 60 * 24 * 180;
  });

  const card = (kind, icon, title, n, desc) =>
    '<div class="rcard ' + kind + '"><span class="rico">' + svg(icon, 18) + '</span><div style="min-width:0">' +
      '<h3>' + title + ' <span class="tag ' + (n ? (kind || 'warn') : 'ok') + '">' + n + '</span></h3>' +
      '<p>' + desc + '</p></div></div>';

  const GROUPS = {
    weak: { label: '弱密码', icon: 'shield', list: weak, hint: '长度或复杂度不足，建议用生成器重设' },
    reused: { label: '重复使用', icon: 'copy', list: reused, hint: '多个条目共用同一个密码' },
    noTotp: { label: '未开启两步验证', icon: 'key', list: noTotp, hint: '登录类条目里还没有填 TOTP' },
    old: { label: '长期未更新', icon: 'refresh', list: old, hint: '超过 180 天没有修改过' },
  };
  const kind = S.reportKind || 'weak';
  const g = GROUPS[kind] || GROUPS.weak;
  const rows = g.list;

  const segBtn = (k, label, n) =>
    '<button class="' + (k === kind ? 'on' : '') + '" data-rkind="' + k + '">' + label +
    ' <span class="cnt num">' + n + '</span></button>';

  const inner = '<div class="head"><div><h1>安全报告</h1><p>基于当前密码库本地计算，数据不外传</p></div>' +
    '<div class="right"><span class="pill">共 <b class="num">' + all.length + '</b> 条</span></div></div>' +
    '<div class="cards">' +
      card(weak.length ? 'warn' : 'ok', 'shield', '弱密码', weak.length, weak.length ? '长度或复杂度不足，建议用生成器重设' : '没有明显弱密码') +
      card(reused.length ? 'bad' : 'ok', 'copy', '重复使用', reused.length, reused.length ? '多个条目共用同一个密码' : '没有重复密码') +
      card('warn', 'key', '未开启两步验证', noTotp.length, '登录类条目里没有填 TOTP 的数量（仅统计）') +
      card('warn', 'refresh', '长期未更新', old.length, '超过 180 天没有修改过的条目') +
    '</div>' +
    '<div class="panel"><div class="panel-head"><h2>分类查看</h2>' +
      '<span class="hint">' + esc(g.hint) + '</span></div>' +
      '<div class="panel-body" style="padding:14px 18px 0">' +
        '<div class="seg">' +
          '<button class="' + (kind === 'all' ? 'on' : '') + '" data-rkind="all">全部 <span class="cnt num">' + all.length + '</span></button>' +
          segBtn('weak', '弱密码', weak.length) +
          segBtn('reused', '重复使用', reused.length) +
          segBtn('noTotp', '未开启两步验证', noTotp.length) +
          segBtn('old', '长期未更新', old.length) +
        '</div>' +
      '</div>' +
      '<div class="panel-body" style="padding:0">' +
        (kind === 'all'
          ? '<table><thead><tr><th>条目</th><th style="width:180px">类型</th><th style="width:120px">更新时间</th></tr></thead><tbody>' +
            all.map((c) => '<tr data-open="' + c.id + '"><td><div class="cell-name"><span class="tico">' +
              svg((TYPE[c.type] && TYPE[c.type].icon) || 'key', 15) + '</span><span><b>' + esc(c._plain.name) + '</b>' +
              '<small>' + esc((c.login && c.login._plain.username) || '') + '</small></span></div></td>' +
              '<td>' + esc((TYPE[c.type] && TYPE[c.type].name) || '条目') + '</td>' +
              '<td class="num">' + fmtTime(c.revisionDate) + '</td></tr>').join('') +
            '</tbody></table>'
          : (rows.length
            ? '<table><thead><tr><th>条目</th><th style="width:220px">' + esc(g.label) + '</th><th style="width:120px">更新时间</th></tr></thead><tbody>' +
              rows.map((c) => '<tr data-open="' + c.id + '"><td><div class="cell-name"><span class="tico">' +
                svg('key', 15) + '</span><span><b>' + esc(c._plain.name) + '</b>' +
                '<small>' + esc((c.login && c.login._plain.username) || '') + '</small></span></div></td>' +
                '<td>' + reportMark(kind, c) + '</td>' +
                '<td class="num">' + fmtTime(c.revisionDate) + '</td></tr>').join('') +
              '</tbody></table>'
            : '<div class="state"><div class="art">' + svg('shield', 26) + '</div><h3>' + esc(g.label) + '：暂无</h3>' +
              '<p>这一类里没有需要处理的条目。</p></div>')) +
      '</div></div>';
  return shell(inner, 'reports');
}

function reportMark(kind, c) {
  if (kind === 'weak') {
    const s = genStrength((c.login && c.login._plain.password) || '');
    return '<span class="tag ' + (s <= 0 ? 'bad' : 'warn') + '">' + (s <= 0 ? '非常弱' : '偏弱') + '</span>';
  }
  if (kind === 'reused') {
    const p = (c.login && c.login._plain.password) || '';
    const n = S.ciphers.filter((x) => x.type === 1 && x.login && x.login._plain.password === p).length;
    return '<span class="tag bad">共用 ' + n + ' 处</span>';
  }
  if (kind === 'noTotp') return '<span class="tag warn">未填 TOTP</span>';
  if (kind === 'old') {
    const days = Math.floor((Date.now() - new Date(c.revisionDate).getTime()) / 86400000);
    return '<span class="tag warn">' + days + ' 天未更新</span>';
  }
  return '';
}

/* ============ 设置 ============ */
const SETTINGS_TABS = [
  ['account', '我的账户'],
  ['security', '安全'],
  ['options', '外观'],
  ['domain', '域名规则'],
];

function viewSettings(tab) {
  tab = tab || 'account';
  const p = S.profile || {};
  const subnav = '<div class="subnav">' + SETTINGS_TABS.map(([k, label]) =>
    '<button class="' + (k === tab ? 'on' : '') + '" data-set="' + k + '">' + label + '</button>').join('') + '</div>';

  let body = '';
  if (tab === 'account') {
    body = '<div class="panel"><div class="panel-head"><h2>我的账户</h2></div><div class="panel-body">' +
      '<div class="row2" style="margin-bottom:18px;align-items:center">' +
        '<div style="display:flex;align-items:center;gap:14px">' +
          '<span class="ava" style="width:56px;height:56px;flex:0 0 56px;border-radius:14px">' +
          (localStorage.getItem('sg.avatar') ? '<img src="' + esc(localStorage.getItem('sg.avatar')) + '">' : '<img src="assets/logo.png">') + '</span>' +
          '<div><b style="display:block;font-size:14px">' + esc(p.name || '') + '</b>' +
          '<small style="color:var(--ink-4);font-size:12px">' + esc(p.email || S.email) + '</small></div>' +
        '</div>' +
        '<div style="display:flex;gap:8px;justify-content:flex-end">' +
          '<button class="btn btn-sec" data-act="pick-avatar">' + svg('edit', 14) + '自定义</button>' +
          '<button class="btn btn-ghost btn-sm" data-act="reset-avatar">恢复默认</button>' +
        '</div>' +
      '</div>' +
      '<div class="form">' +
        '<div class="field"><label>名称</label><input id="set-name" class="input" value="' + esc(p.name || '') + '"></div>' +
        '<div class="field"><label>电子邮箱</label><input class="input" value="' + esc(p.email || S.email) + '" disabled></div>' +
        '<div class="form-actions"><button class="btn btn-pri" data-act="save-name">保存</button></div>' +
      '</div>' +
    '</div></div>';
  } else if (tab === 'security') {
    const lockPolicy = localStorage.getItem('sg.lockPolicy') || 'session';
    const idleMin = Number(localStorage.getItem('sg.idleMin') || 0);
    const tf = !!p.twoFactorEnabled;
    const seg = (on, attr, label) => '<button class="' + (on ? 'on' : '') + '" ' + attr + '>' + label + '</button>';
    body =
      '<div class="panel"><div class="panel-head"><h2>主密码</h2><span class="hint">修改后需用新主密码重新登录</span></div><div class="panel-body">' +
        '<div class="kv" style="max-width:560px">' +
          '<div class="kv-row"><label>加密方式</label><span class="val">AES-256-CBC + HMAC-SHA256</span></div>' +
          '<div class="kv-row"><label>密钥派生</label><span class="val">PBKDF2-SHA256 · ' + S.iterations + ' 次</span></div>' +
        '</div>' +
        '<div class="form-actions" style="margin-top:14px"><button class="btn btn-sec" data-act="pwd-form-on">修改主密码</button></div>' +
        '<div id="pwd-form" style="display:none;margin-top:16px;max-width:560px">' +
          '<div class="field"><label>当前主密码</label><input id="pw-old" class="input" type="password" autocomplete="current-password"></div>' +
          '<div class="field"><label>新主密码</label><input id="pw-new" class="input" type="password" autocomplete="new-password"></div>' +
          '<div class="field"><label>确认新主密码</label><input id="pw-new2" class="input" type="password" autocomplete="new-password"></div>' +
          '<div class="note warn">' + svg('shield') + '<span>忘记新主密码将无法找回，只能由管理员重置；请先记在安全的地方。</span></div>' +
          '<div class="form-actions"><button class="btn btn-ghost" data-act="pwd-form-off">取消</button><button class="btn btn-pri" data-act="change-pwd">确认修改</button></div>' +
        '</div>' +
      '</div></div>' +
      '<div class="panel"><div class="panel-head"><h2>会话</h2><span class="hint">锁定与超时</span></div><div class="panel-body">' +
        '<div class="field"><label>刷新页面后</label><div class="seg">' +
          seg(lockPolicy === 'session', 'data-lock="session"', '保持解锁') +
          seg(lockPolicy === 'refresh', 'data-lock="refresh"', '重新输入主密码') +
        '</div><div class="help">「保持解锁」只在当前标签页有效，关闭标签页即失效；密钥不会长期写入磁盘。</div></div>' +
        '<div class="field" style="margin-top:18px"><label>空闲自动锁定</label><div class="seg">' +
          [[0, '不锁定'], [15, '15 分钟'], [30, '30 分钟'], [60, '1 小时']].map(function (x) {
            return seg(idleMin === x[0], 'data-idle="' + x[0] + '"', x[1]);
          }).join('') +
        '</div><div class="help">超过设定时间没有任何操作会自动锁定，需要重新输入主密码。</div></div>' +
      '</div></div>' +
      '<div class="panel"><div class="panel-head"><h2>两步登录</h2><span class="hint">身份验证器（TOTP）</span></div><div class="panel-body">' +
        '<div class="kv" style="max-width:560px">' +
          '<div class="kv-row"><label>身份验证器</label><span class="val">' +
            (tf ? '<span class="tag ok">已开启</span>' : '<span class="tag warn">未开启</span>') + '</span></div>' +
        '</div>' +
        '<div class="form-actions" style="margin-top:14px">' +
          (tf ? '<button class="btn btn-ghost" data-act="tf-off">关闭两步登录</button>'
              : '<button class="btn btn-pri" data-act="tf-on">启用身份验证器</button>') +
        '</div>' +
        '<div id="tf-box" style="margin-top:16px;max-width:560px"></div>' +
        '<div class="note info" style="margin-top:12px;max-width:640px">' + svg('shield') +
          '<span>开启后登录需要额外的 6 位动态码。当前支持身份验证器（TOTP），密钥只保存在你自己手里。</span></div>' +
      '</div></div>' +
      '<div class="panel"><div class="panel-head"><h2>设备密钥</h2><span class="hint">已登录的设备</span></div><div class="panel-body">' +
        '<div id="dev-box" style="max-width:680px"><div class="help">加载中…</div></div>' +
      '</div></div>' +
      '<div class="panel"><div class="panel-head"><h2>危险操作</h2><span class="hint">不可恢复</span></div><div class="panel-body">' +
        '<div class="kv" style="max-width:680px">' +
          '<div class="kv-row"><label>清空密码库</label><span class="val">删除全部 ' + S.ciphers.length + ' 条条目与文件夹，账号保留</span></div>' +
          '<div class="kv-row"><label>注销账户</label><span class="val">永久删除账号与全部数据，无法恢复</span></div>' +
        '</div>' +
        '<div class="form-actions" style="margin-top:14px">' +
          '<button class="btn btn-ghost danger" data-act="clear-vault">' + svg('trash', 14) + '清空密码库</button>' +
          '<button class="btn btn-ghost danger" data-act="delete-account">注销账户</button>' +
          '<button class="btn btn-sec" data-act="logout">' + svg('lock', 14) + '锁定并退出</button>' +
        '</div>' +
      '</div></div>';
  } else if (tab === 'options') {
    const curTheme = readTheme();
    body = '<div class="panel"><div class="panel-head"><h2>外观</h2></div><div class="panel-body">' +
      '<div class="field"><label>主题</label><div class="seg">' +
        '<button class="' + (curTheme === 'light' ? 'on' : '') + '" data-theme="light">浅色</button>' +
        '<button class="' + (curTheme === 'glass' ? 'on' : '') + '" data-theme="glass">玻璃</button>' +
      '</div><div class="help">玻璃：深底 + 磨砂半透明卡片，与拾光接口站同一套配色。</div></div>' +
      '<div class="note info" style="margin-top:8px;max-width:620px">' + svg('shield') +
        '<span>主题只在本机生效，不会同步到其他设备。</span></div>' +
    '</div></div>';
  } else {
    body = '<div class="panel"><div class="panel-head"><h2>域名规则</h2><span class="hint">决定哪些站点会自动匹配到条目</span></div>' +
      '<div class="panel-body">' +
        '<div class="field"><label>默认匹配方式</label><div class="seg">' +
          '<button class="on">基础域名</button><button disabled style="opacity:.5">精确</button><button disabled style="opacity:.5">主机</button>' +
        '</div><div class="help">例如在 login.example.com 保存的条目，可在 example.com 的登录页自动填充。</div></div>' +
        '<div class="field" style="margin-top:18px"><label>自定义等效域名</label>' +
          '<div style="display:flex;gap:8px"><input class="input" placeholder="例如 example.com" id="dom-a"><input class="input" placeholder="例如 example.cn" id="dom-b">' +
          '<button class="btn btn-sec" data-act="add-domain">添加</button></div>' +
          '<div class="help" id="dom-list">' + ((JSON.parse(localStorage.getItem('sg.domains') || '[]')).length ?
            JSON.parse(localStorage.getItem('sg.domains') || '[]').map((d) => esc(d[0] + ' ≡ ' + d[1])).join('　') : '暂无自定义规则') +
          '</div></div>' +
      '</div></div>';
  }

  const inner = '<div class="head"><div><h1>设置</h1><p>账户与界面偏好</p></div></div>' +
    '<div class="settings">' + subnav + '<div class="settings-body">' + body + '</div></div>';
  return shell(inner, 'settings');
}

/* ============ 弹窗：新建/编辑 ============ */
function openEditor(cipher) {
  const c = cipher || null;
  // 新建时：如果左侧正筛选着某个类型，就直接用该类型打开表单，省一次点选
  const filteredType = S.filter && S.filter.kind === 'type' ? Number(S.filter.value) : 0;
  const type = c ? c.type : (filteredType && TYPE[filteredType] ? filteredType : 1);
  const pl = c ? c._plain : {};
  const lg = c && c.login ? c.login._plain : {};
  const root = $('#modal-root');
  root.innerHTML = '<div class="mask"><div class="modal wide" data-stop="1">' +
    '<div class="modal-head"><h2>' + (c ? '编辑条目' : '新建条目') + '</h2>' +
      '<button class="icon-btn" data-act="close-modal">' + svg('close', 14) + '</button></div>' +
    '<div class="modal-body">' +
      '<div class="types">' +
        [[1, '登录', 'key'], [2, '安全笔记', 'note'], [3, '支付卡', 'card'], [4, '身份', 'id'], [5, 'SSH 密钥', 'key']].map(([tp, label, icon]) =>
          '<button class="type ' + (tp === type ? 'on' : '') + '" data-type="' + tp + '">' + svg(icon, 18) + label + '</button>').join('') +
      '</div>' +
      '<div class="form" style="max-width:none">' +
        '<div class="field"><label>名称 <span class="req">*</span></label><input id="e-name" class="input" value="' + esc(pl.name || '') + '"></div>' +
        '<div id="e-fields"></div>' +
        '<div class="field"><label>文件夹</label><select id="e-folder" class="input">' +
          '<option value="">无文件夹</option>' +
          S.folders.map((f) => '<option value="' + f.id + '"' + (c && c.folderId === f.id ? ' selected' : '') + '>' + esc(f.name) + '</option>').join('') +
          '<option value="__new">+ 新建文件夹…</option>' +
        '</select></div>' +
        '<div class="field"><label>备注</label><textarea id="e-notes" class="input" rows="3">' + esc(pl.notes || '') + '</textarea></div>' +
      '</div>' +
    '</div>' +
    '<div class="modal-foot">' +
      (c ? '<button class="btn btn-ghost" data-act="del">' + svg('trash', 14) + '删除</button>' : '') +
      '<button class="btn btn-sec" data-act="close-modal">取消</button>' +
      '<button class="btn btn-pri" data-act="save-cipher" data-id="' + (c ? c.id : '') + '" data-type="' + type + '">保存</button>' +
    '</div></div></div>';
  renderEditorFields(type, c);
}

function renderEditorFields(type, c) {
  const box = $('#e-fields');
  if (!box) return;
  const lg = c && c.login ? c.login._plain : {};
  if (type === 1) {
    box.innerHTML =
      '<div class="row2"><div class="field"><label>用户名</label><input id="e-user" class="input" value="' + esc(lg.username || '') + '"></div>' +
      '<div class="field"><label>密码</label><div style="display:flex;gap:8px"><input id="e-pass" class="input" value="' + esc(lg.password || '') + '">' +
      '<button class="btn btn-sec btn-sm" data-act="gen-inline" title="生成">' + svg('refresh', 14) + '</button></div></div></div>' +
      '<div class="field"><label>网址</label><input id="e-uri" class="input" value="' + esc((lg.uris && lg.uris[0] && lg.uris[0].uri) || '') + '" placeholder="https://"></div>' +
      '<div class="field"><label>两步验证密钥（TOTP）</label><input id="e-totp" class="input" value="' + esc(lg.totp || '') + '" placeholder="可选"></div>';
  } else if (type === 2) {
    box.innerHTML = '<div class="note info" style="margin-bottom:14px">' + svg('note') + '<span>安全笔记的正文存放在“备注”里，同样端到端加密。</span></div>';
  } else if (type === 3) {
    const cd = c && c.card ? c.card._plain : {};
    box.innerHTML = '<div class="row2"><div class="field"><label>持卡人</label><input id="e-cardname" class="input" value="' + esc(cd.cardholderName || '') + '"></div>' +
      '<div class="field"><label>卡号</label><input id="e-cardno" class="input" value="' + esc(cd.number || '') + '"></div></div>' +
      '<div class="row2"><div class="field"><label>有效期（月/年）</label><div style="display:flex;gap:8px">' +
      '<input id="e-expm" class="input" placeholder="MM" value="' + esc(cd.expMonth || '') + '"><input id="e-expy" class="input" placeholder="YYYY" value="' + esc(cd.expYear || '') + '"></div></div>' +
      '<div class="field"><label>安全码</label><input id="e-cvc" class="input" value="' + esc(cd.code || '') + '"></div></div>';
  } else if (type === 5) {
    const sk = c && c.sshKey ? c.sshKey._plain : {};
    box.innerHTML = '<div class="field"><label>私钥</label><textarea id="e-ssh-priv" class="input mono" rows="6" placeholder="-----BEGIN OPENSSH PRIVATE KEY-----">' + esc(sk.privateKey || '') + '</textarea></div>' +
      '<div class="field"><label>公钥</label><textarea id="e-ssh-pub" class="input mono" rows="3" placeholder="ssh-ed25519 AAAA... 备注">' + esc(sk.publicKey || '') + '</textarea></div>' +
      '<div class="field"><label>指纹</label><input id="e-ssh-fp" class="input" value="' + esc(sk.keyFingerprint || '') + '" placeholder="例如 SHA256:xxxx，可留空"></div>';
  } else {
    const id = c && c.identity ? c.identity._plain : {};
    box.innerHTML = '<div class="row2"><div class="field"><label>姓</label><input id="e-last" class="input" value="' + esc(id.lastName || '') + '"></div>' +
      '<div class="field"><label>名</label><input id="e-first" class="input" value="' + esc(id.firstName || '') + '"></div></div>' +
      '<div class="row2"><div class="field"><label>邮箱</label><input id="e-email2" class="input" value="' + esc(id.email || '') + '"></div>' +
      '<div class="field"><label>电话</label><input id="e-phone" class="input" value="' + esc(id.phone || '') + '"></div></div>' +
      '<div class="field"><label>地址</label><input id="e-addr" class="input" value="' + esc(id.address1 || '') + '"></div>' +
      '<div class="row2"><div class="field"><label>城市</label><input id="e-city" class="input" value="' + esc(id.city || '') + '"></div>' +
      '<div class="field"><label>邮编</label><input id="e-postal" class="input" value="' + esc(id.postalCode || '') + '"></div></div>';
  }
}

function closeModal() { $('#modal-root').innerHTML = ''; }

/* 应用内确认弹窗（替代浏览器原生 confirm） */
function confirmBox(msg, okText) {
  return new Promise((resolve) => {
    const root = $('#modal-root');
    root.innerHTML = '<div class="mask">' +
      '<div class="modal" style="max-width:392px">' +
      '<div class="modal-head"><h2>确认操作</h2></div>' +
      '<div class="modal-body"><p style="font-size:13.5px;color:var(--ink-2);line-height:1.75;margin:2px 0 4px">' + esc(msg) + '</p></div>' +
      '<div class="modal-foot"><button class="btn btn-ghost" data-act="cf-no">取消</button>' +
      '<button class="btn btn-danger" data-act="cf-yes">' + esc(okText || '确定') + '</button></div>' +
      '</div></div>';
    window.__cfResolve = resolve;
  });
}

/* 应用内输入弹窗（替代浏览器原生 prompt） */
function promptBox(title, placeholder, value, type) {
  return new Promise((resolve) => {
    const root = $('#modal-root');
    root.innerHTML = '<div class="mask">' +
      '<div class="modal" style="max-width:392px" data-stop="1">' +
      '<div class="modal-head"><h2>' + esc(title) + '</h2></div>' +
      '<div class="modal-body"><input class="input" id="pb-input" type="' + (type === 'password' ? 'password' : 'text') + '" placeholder="' + esc(placeholder || '') + '" value="' + esc(value || '') + '"></div>' +
      '<div class="modal-foot"><button class="btn btn-ghost" data-act="pb-no">取消</button>' +
      '<button class="btn btn-pri" data-act="pb-ok">确定</button></div>' +
      '</div></div>';
    window.__pbResolve = resolve;
    const el = $('#pb-input');
    if (el) { el.focus(); el.select(); }
    if (el) el.addEventListener('keydown', (ev) => {
      if (ev.key === 'Enter') { const r = window.__pbResolve; window.__pbResolve = null; closeModal(); r && r(el.value.trim()); }
      if (ev.key === 'Escape') { const r = window.__pbResolve; window.__pbResolve = null; closeModal(); r && r(null); }
    });
  });
}
/* 创建文件夹并返回 {id,name} */
async function createFolderNamed(nm) {
  const name = String(nm || '').trim();
  if (!name) { toast('请填写文件夹名称', 'err'); return null; }
  if (S.folders.some((f) => f.name === name)) { toast('已存在同名文件夹', 'err'); return null; }
  const enc = await cryptoBox.encryptString(name, S.userKey.encKey, S.userKey.macKey);
  const f = await api.createFolder({ name: enc });
  return { id: f.id, name: name, _raw: f };
}

/* ============ 动作 ============ */
async function saveCipher(id, type) {
  const val = (sel) => { const el = $(sel); return el ? el.value.trim() : ''; };
  const payload = {
    type,
    name: val('#e-name'),
    notes: val('#e-notes'),
    folderId: val('#e-folder') || null,
  };
  if (!payload.name) { toast('请填写名称', 'err'); return; }
  if (payload.folderId === '__new') {
    const nm = await promptBox('新建文件夹', '文件夹名称');
    if (nm && nm.trim()) {
      const f = await createFolderNamed(nm);
      payload.folderId = f ? f.id : null;
      if (f) S.folders.push(f);
    } else payload.folderId = null;
  }
  if (type === 1) {
    payload.username = val('#e-user');
    payload.password = val('#e-pass');
    payload.uri = val('#e-uri');
    payload.totp = val('#e-totp');
  } else if (type === 3) {
    payload.cardholderName = val('#e-cardname');
    payload.number = val('#e-cardno');
    payload.expMonth = val('#e-expm');
    payload.expYear = val('#e-expy');
    payload.code = val('#e-cvc');
  } else if (type === 4) {
    payload.lastName = val('#e-last');
    payload.firstName = val('#e-first');
    payload.email = val('#e-email2');
    payload.phone = val('#e-phone');
    payload.address1 = val('#e-addr');
    payload.city = val('#e-city');
    payload.postalCode = val('#e-postal');
  } else if (type === 5) {
    payload.privateKey = val('#e-ssh-priv');
    payload.publicKey = val('#e-ssh-pub');
    payload.keyFingerprint = val('#e-ssh-fp');
  }
  const btn = $('[data-act="save-cipher"]');
  if (btn) { btn.disabled = true; btn.textContent = '保存中…'; }
  try {
    const body = await encryptFields(payload);
    if (id) {
      const old = S.ciphers.find((x) => x.id === id);
      Object.assign(body, { id: id, organizationId: null });
      await api.updateCipher(id, body);
      toast('已保存', 'ok');
    } else {
      await api.createCipher(body);
      toast('已添加', 'ok');
    }
    closeModal();
    await loadVault();
    render();
  } catch (e) {
    toast(e.message || '保存失败', 'err');
    if (btn) { btn.disabled = false; btn.textContent = '保存'; }
  }
}

async function delCipher(id) {
  if (!(await confirmBox('确定删除这条记录？删除后无法恢复。', '删除'))) return;
  try {
    await api.deleteCipher(id);
    S.sel = null;
    closeModal();
    await loadVault();
    render();
    toast('已删除', 'ok');
  } catch (e) { toast(e.message || '删除失败', 'err'); }
}

function download(name, text, mime) {
  const blob = new Blob([text], { type: mime || 'application/json' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 3000);
}

function exportJson() {
  const items = S.ciphers.map((c) => ({
    type: c.type,
    name: c._plain.name,
    notes: c._plain.notes || '',
    favorite: !!c.favorite,
    folderId: c.folderId || null,
    login: c.type === 1 ? {
      username: c.login._plain.username,
      password: c.login._plain.password,
      totp: c.login._plain.totp || null,
      uris: (c.login._plain.uris || []).map((u) => ({ uri: u.uri })),
    } : undefined,
    card: c.type === 3 && c.card ? c.card._plain : undefined,
    identity: c.type === 4 && c.identity ? c.identity._plain : undefined,
  }));
  download('shiguang-vault-' + new Date().toISOString().slice(0, 10) + '.json',
    JSON.stringify({ encrypted: false, folders: S.folders.map((f) => ({ id: f.id, name: f.name })), items }, null, 2));
  toast('已导出', 'ok');
}

function exportCsv() {
  const head = ['folder', 'favorite', 'type', 'name', 'notes', 'fields', 'reprompt', 'login_uri', 'login_username', 'login_password', 'login_totp'];
  const rows = [head.join(',')];
  const q = (s) => '"' + String(s == null ? '' : s).replace(/"/g, '""') + '"';
  for (const c of S.ciphers) {
    rows.push([
      q(folderName(c.folderId)), q(c.favorite ? '1' : ''), q(TYPE[c.type] ? TYPE[c.type].name : ''),
      q(c._plain.name), q(c._plain.notes || ''), q(''), q(''),
      q(c.type === 1 ? (c.login._plain.uris[0] && c.login._plain.uris[0].uri) || '' : ''),
      q(c.type === 1 ? c.login._plain.username : ''),
      q(c.type === 1 ? c.login._plain.password : ''),
      q(c.type === 1 ? c.login._plain.totp || '' : ''),
    ].join(','));
  }
  download('shiguang-vault-' + new Date().toISOString().slice(0, 10) + '.csv', '\ufeff' + rows.join('\r\n'), 'text/csv');
  toast('已导出', 'ok');
}

async function doImport() {
  const input = $('#imp-file');
  const msg = $('#imp-msg');
  if (!input || !input.files || !input.files[0]) { msg.textContent = '请先选择一个 JSON 文件'; return; }
  msg.textContent = '正在导入…';
  try {
    const text = await input.files[0].text();
    const data = JSON.parse(text);
    const items = data.items || data.ciphers || (Array.isArray(data) ? data : []);
    const folders = data.folders || [];

    // 目标文件夹：keep=跟随文件；none=无文件夹；<id>=固定；__new=新建
    let target = S.impTarget || 'keep';
    let overrideFolder = null;
    if (target === '__new') {
      const nm = await promptBox('新建文件夹并导入', '文件夹名称');
      if (nm) {
        const nf = await createFolderNamed(nm);
        if (nf) { S.folders.push(nf); overrideFolder = nf.id; }
        else target = 'keep';
      } else target = 'keep';
      if (overrideFolder) target = overrideFolder;
    }

    const fmap = {};
    let fok = 0;
    if (target === 'keep') {
      for (const f of folders) {
        try {
          const encName = await cryptoBox.encryptString(f.name || '(未命名)', S.userKey.encKey, S.userKey.macKey);
          const r = await api.createFolder({ name: encName });
          if (r && r.id) { fmap[f.id] = r.id; fok++; S.folders.push({ id: r.id, name: f.name || '(未命名)', _raw: r }); }
        } catch (e) { }
      }
    }
    let ok = 0, fail = 0;
    for (const it of items) {
      try {
        const type = it.type || 1;
        let fid = null;
        if (target === 'keep') fid = it.folderId ? (fmap[it.folderId] || null) : null;
        else if (target === 'none') fid = null;
        else fid = target;
        const payload = {
          type,
          name: it.name || '(导入)',
          notes: it.notes || '',
          folderId: fid,
          username: it.login ? (it.login.username || '') : '',
          password: it.login ? (it.login.password || '') : '',
          uri: it.login && it.login.uris && it.login.uris[0] ? (it.login.uris[0].uri || '') : '',
          totp: it.login ? (it.login.totp || '') : '',
        };
        if (type === 3 && it.card) Object.assign(payload, it.card);
        if (type === 4 && it.identity) Object.assign(payload, it.identity);
        if (type === 5 && it.sshKey) {
          payload.privateKey = it.sshKey.privateKey || '';
          payload.publicKey = it.sshKey.publicKey || '';
          payload.keyFingerprint = it.sshKey.keyFingerprint || '';
        }
        const body = await encryptFields(payload);
        await api.createCipher(body);
        ok++;
      } catch (e) { fail++; }
    }
    await loadVault();
    render();
    msg.textContent = '导入完成：文件夹 ' + fok + ' 个，条目成功 ' + ok + ' 条' + (fail ? '，失败 ' + fail + ' 条' : '') +
      (target === 'keep' ? '' : '（已指定目标文件夹）');
    toast('导入完成', 'ok');
    input.value = '';
    const nmEl = $('#imp-name');
    if (nmEl) { nmEl.textContent = '未选择任何文件'; nmEl.classList.remove('has'); }
  } catch (e) {
    msg.textContent = '导入失败：' + (e.message || '文件格式不正确');
  }
}

/* ============ 渲染 ============ */
/* ============ 主题 ============ */
function readTheme() {
  return localStorage.getItem('sg.theme') === 'glass' ? 'glass' : 'light';
}
function applyTheme(t) {
  const v = t || readTheme();
  document.documentElement.classList.toggle('theme-glass', v === 'glass');
  const meta = document.querySelector('meta[name="theme-color"]');
  if (meta) meta.setAttribute('content', v === 'glass' ? '#0b0f1a' : '#ffffff');
}

function render() {
  const root = $('#root');
  if (!root) return;
  const rawHash = location.hash.replace(/^#\/?/, '');
  if (rawHash.indexOf('send/') === 0) { renderSendAccess(rawHash.slice(5).split('/')); return; }
  const r = route();
  const hasKey = !!S.userKey || !!readKey();

  if (r === 'login') { root.innerHTML = viewLogin(); return; }
  if (r === 'lock') { root.innerHTML = viewLock(); return; }

  if (!S.userKey) {
    const k = readKey();
    const s = readSession();
    if (k && s && s.accessToken) {
      S.userKey = k; api.token = s.accessToken; S.email = s.email || S.email; S.kdf = s.kdf; S.iterations = s.iterations;
      if (!S.loaded) {
        loadVault().then(() => render()).catch(() => { location.hash = '#/lock'; render(); });
        root.innerHTML = '<div class="lock"><div class="lock-card"><div class="spinner"></div><p style="margin-top:14px">正在读取你的密码库…</p></div></div>';
        return;
      }
    } else {
      location.hash = s ? '#/lock' : '#/login';
      root.innerHTML = s ? viewLock() : viewLogin();
      return;
    }
  }

  if (!S.loaded) {
    root.innerHTML = '<div class="lock"><div class="lock-card"><div class="spinner"></div><p style="margin-top:14px">正在读取你的密码库…</p></div></div>';
    loadVault().then(() => render()).catch((e) => { toast(e.message || '读取失败', 'err'); });
    return;
  }

  switch (r) {
    case 'vault': root.innerHTML = viewVault(); break;
    case 'generator': root.innerHTML = viewGenerator(); break;
    case 'import': root.innerHTML = viewImport(); break;
    case 'export': root.innerHTML = viewExport(); break;
    case 'reports': root.innerHTML = viewReports(); break;
    case 'sends': {
      root.innerHTML = viewSends();
      if (!S.sendsLoaded) loadSends();
      break;
    }
    case 'settings': {
      const tab = (location.hash.split('/')[2] || 'account');
      root.innerHTML = viewSettings(tab);
      if (tab === 'security') loadDevices();
      break;
    }
    default: root.innerHTML = viewVault();
  }
}

/* ============ 文件夹拖动排序 ============ */
let folderDrag = null;

function initFolderDrag() {
  document.addEventListener('pointerdown', (e) => {
    const h = e.target.closest ? e.target.closest('[data-drag-folder]') : null;
    if (!h) return;
    const wrap = h.closest('.fwrap');
    if (!wrap) return;
    e.preventDefault();
    folderDrag = { id: h.dataset.dragFolder, wrap: wrap, startY: e.clientY, moved: false, target: null };
    wrap.classList.add('dragging');
    document.body.classList.add('sg-dragging-folder');
  });

  document.addEventListener('pointermove', (e) => {
    if (!folderDrag) return;
    if (Math.abs(e.clientY - folderDrag.startY) > 4) folderDrag.moved = true;
    const wraps = Array.prototype.slice.call(document.querySelectorAll('.fwrap'));
    wraps.forEach((w) => w.classList.remove('drop-target'));
    let target = null;
    for (const w of wraps) {
      if (w === folderDrag.wrap) continue;
      const r = w.getBoundingClientRect();
      if (e.clientY < r.top + r.height / 2) { target = w; break; }
    }
    folderDrag.target = target;
    if (target) target.classList.add('drop-target');
  });

  const finish = () => {
    if (!folderDrag) return;
    const st = folderDrag;
    folderDrag = null;
    document.body.classList.remove('sg-dragging-folder');
    Array.prototype.forEach.call(document.querySelectorAll('.fwrap'), (w) => {
      w.classList.remove('dragging');
      w.classList.remove('drop-target');
    });
    if (!st.moved) return;
    const id = st.id;
    // 先按当前顺序取一遍剩余 id，再把被拖的插到落点前（落点为 null 表示末尾）
    const order = folderSorted().map((f) => f.id).filter((x) => x !== id);
    let idx = order.length;
    if (st.target && st.target.dataset.fid) {
      const i = order.indexOf(st.target.dataset.fid);
      if (i >= 0) idx = i;
    }
    order.splice(idx, 0, id);
    saveFolderOrder(order);
    render();
  };
  document.addEventListener('pointerup', finish);
  document.addEventListener('pointercancel', finish);
}

/* ============ 事件 ============ */
document.addEventListener('click', async (e) => {
  // 点遮罩空白处关闭弹窗（遮罩自身不带 data-act，避免点输入框冒泡把表单关掉）
  if (e.target.classList && e.target.classList.contains('mask')) {
    if (window.__cfResolve) { const r0 = window.__cfResolve; window.__cfResolve = null; closeModal(); r0(false); return; }
    if (window.__pbResolve) { const r1 = window.__pbResolve; window.__pbResolve = null; closeModal(); r1(null); return; }
    closeModal();
    return;
  }
  // 点用户菜单以外的地方收起菜单
  const um = document.getElementById('usermenu');
  if (um && !e.target.closest('#usermenu') && !e.target.closest('[data-act="user-menu"]')) um.remove();

  const t = e.target.closest('[data-act],[data-nav],[data-open],[data-filter],[data-type],[data-gen],[data-set],[data-exp],[data-copy],[data-theme],[data-lock],[data-idle],[data-rkind],[data-sdtype],[data-sdexp]');
  if (!t) return;
  const stopInModal = t.closest('[data-stop]');

  if (t.dataset.sdtype != null) {
    SD.type = Number(t.dataset.sdtype);
    Array.prototype.forEach.call(document.querySelectorAll('#sd-type button'), function (b) { b.classList.toggle('on', b === t); });
    const tw = $('#sd-text-wrap'), fw = $('#sd-file-wrap');
    if (tw) tw.style.display = SD.type === 0 ? '' : 'none';
    if (fw) fw.style.display = SD.type === 1 ? '' : 'none';
    return;
  }
  if (t.dataset.sdexp != null) {
    SD.exp = Number(t.dataset.sdexp);
    Array.prototype.forEach.call(document.querySelectorAll('#sd-exp button'), function (b) { b.classList.toggle('on', b === t); });
    return;
  }

  if (t.dataset.rkind) { S.reportKind = t.dataset.rkind; render(); return; }

  if (t.dataset.lock) {
    localStorage.setItem('sg.lockPolicy', t.dataset.lock);
    if (t.dataset.lock === 'refresh') sessionStorage.removeItem(KEY_STORE);
    render();
    toast(t.dataset.lock === 'refresh' ? '已设为刷新时重新输入主密码' : '已设为刷新后保持解锁', 'ok');
    return;
  }
  if (t.dataset.idle != null) {
    localStorage.setItem('sg.idleMin', t.dataset.idle);
    restartIdleTimer();
    render();
    toast(Number(t.dataset.idle) ? '空闲锁定已设为 ' + t.dataset.idle + ' 分钟' : '已关闭空闲锁定', 'ok');
    return;
  }

  if (t.dataset.theme) {
    localStorage.setItem('sg.theme', t.dataset.theme);
    applyTheme(t.dataset.theme);
    render();
    return;
  }
  // 关闭弹窗遮罩
  if (t.matches('.mask') && !stopInModal) {
    if (window.__cfResolve) { const r = window.__cfResolve; window.__cfResolve = null; closeModal(); r(false); return; }
    if (window.__pbResolve) { const r3 = window.__pbResolve; window.__pbResolve = null; closeModal(); r3(null); return; }
    closeModal(); return;
  }

  if (t.dataset.nav) { go(t.dataset.nav === 'settings' ? 'settings/account' : t.dataset.nav); return; }

  if (t.dataset.filter) {
    const [kind, value] = t.dataset.filter.split(':');
    // 类型筛选的取值来自 DOM 属性，是字符串；条目里的 c.type 是数字，
    // 这里必须转成数字，否则严格比较永远不成立，选完类型就是空列表
    S.filter = kind === 'all' ? { kind: 'all', value: null } : { kind, value: kind === 'type' ? Number(value) : value };
    S.sel = null;
    render();
    return;
  }

  if (t.dataset.open) {
    S.sel = t.dataset.open;
    render();
    return;
  }

  if (t.dataset.copy != null) {
    try { await navigator.clipboard.writeText(t.dataset.copy); toast('已复制', 'ok'); } catch (err) { toast('复制失败', 'err'); }
    return;
  }

  if (t.dataset.type && t.classList.contains('type')) {
    const modal = $('.modal');
    if (modal) {
      const id = $('[data-act="save-cipher"]').dataset.id;
      const cur = id ? S.ciphers.find((x) => x.id === id) : null;
      // 切换类型时保留已输入内容
      const keep = {};
      ['e-user', 'e-pass', 'e-uri', 'e-totp', 'e-cardname', 'e-cardno', 'e-expm', 'e-expy', 'e-cvc',
        'e-last', 'e-first', 'e-email2', 'e-phone', 'e-addr', 'e-city', 'e-postal',
        'e-ssh-priv', 'e-ssh-pub', 'e-ssh-fp'].forEach((k) => {
        const el = document.getElementById(k);
        if (el) keep[k] = el.value;
      });
      modal.querySelectorAll('.type').forEach((b) => b.classList.toggle('on', b.dataset.type === t.dataset.type));
      renderEditorFields(Number(t.dataset.type), cur);
      Object.keys(keep).forEach((k) => {
        const el = document.getElementById(k);
        if (el) el.value = keep[k];
      });
      $('[data-act="save-cipher"]').dataset.type = t.dataset.type;
    }
    return;
  }

  if (t.dataset.set) {
    const um = document.getElementById('usermenu');
    if (um) um.remove();
    location.hash = '#/settings/' + t.dataset.set;
    render();
    return;
  }

  if (t.dataset.gen) {
    const k = t.dataset.gen;
    const kindOf = () => (GEN.mode === 'user' ? '用户名' : GEN.mode === 'phrase' ? '密码短语' : '密码');
    if (k === 'regen') { if (S._gen) pushHist(kindOf(), S._gen); S._gen = genCurrent(); }
    else if (k === 'copy') { try { await navigator.clipboard.writeText(S._gen); toast('已复制', 'ok'); } catch (err) { } return; }
    else if (k === 'mode') { GEN.mode = t.dataset.v; GEN.phrase = t.dataset.v === 'phrase'; S._gen = genCurrent(); }
    else if (k === 'style') { GEN.style = t.dataset.v; S._gen = genCurrent(); }
    else if (k === 'chk') { GEN[t.dataset.v] = !GEN[t.dataset.v]; S._gen = genCurrent(); }
    render();
    return;
  }

  const act = t.dataset.act;
  if (!act) return;

  switch (act) {
    case 'forgot': toast('主密码无法找回，只能由管理员重置'); break;
    case 'invite': toast('请联系管理员为你创建账户'); break;
    case 'logout': logout(); break;
    case 'user-menu': openUserMenu(t); break;
    case 'pwd-form-on': { const f = $('#pwd-form'); if (f) f.style.display = 'block'; const o = $('#pw-old'); if (o) o.focus(); break; }
    case 'pwd-form-off': { const f2 = $('#pwd-form'); if (f2) f2.style.display = 'none'; break; }
    case 'change-pwd': await changeMasterPassword(); break;
    case 'tf-on': await startTotp(); break;
    case 'tf-verify': await verifyTotp(t); break;
    case 'tf-off': await stopTotp(); break;
    case 'dev-untrust': await untrustDevice(t.dataset.id); break;
    case 'delete-account': await deleteAccount(); break;
    case 'send-new': openSendEditor(); break;
    case 'sd-create': await createSend(); break;
    case 'sd-pick': {
      const inp = $('#sd-file');
      if (inp) inp.click();
      break;
    }
    case 'send-link': await copySendLink(t.dataset.id); break;
    case 'send-del': await deleteSend(t.dataset.id); break;
    case 'send-copy': {
      try { await navigator.clipboard.writeText(t.dataset.link); toast('链接已复制', 'ok'); }
      catch (e) { toast('复制失败，请手动选择', 'err'); }
      break;
    }
    case 'new': openEditor(null); break;
    case 'edit': { const c = S.ciphers.find((x) => x.id === S.sel); if (c) openEditor(c); break; }
    case 'del': await delCipher(t.dataset.id || S.sel); break;
    case 'close-drawer': S.sel = null; render(); break;
    case 'reveal': {
      const v = t.parentElement.querySelector('.val');
      if (!v) break;
      const on = v.classList.toggle('secret');
      v.textContent = on ? '••••••••••' : (v.dataset.secret || '');
      break;
    }
    case 'close-modal': closeModal(); break;
    case 'save-cipher': await saveCipher(t.dataset.id, Number(t.dataset.type)); break;
    case 'cf-yes': {
      const r = window.__cfResolve; window.__cfResolve = null; closeModal(); if (r) r(true); break;
    }
    case 'cf-no': {
      const r2 = window.__cfResolve; window.__cfResolve = null; closeModal(); if (r2) r2(false); break;
    }
    case 'do-export': { const mode = ($('.seg button.on[data-exp]') || {}).dataset; if (mode && mode.exp === 'csv') exportCsv(); else exportJson(); break; }
    case 'do-import': await doImport(); break;
    case 'pick-file': { const el = $('#imp-file'); if (el) el.click(); break; }
    case 'gen-inline': { const el = $('#e-pass'); if (el) el.value = genPassword(); break; }
    case 'pick-avatar': pickAvatar(); break;
    case 'new-folder': {
      const nm = await promptBox('新建文件夹', '例如 工作、银行');
      if (!nm) break;
      const f = await createFolderNamed(nm);
      if (f) {
        S.folders.push(f);
        // 新建的文件夹排到列表末尾，之后可以拖动调整
        saveFolderOrder((S.folderOrder || []).filter((id) => id !== f.id).concat(f.id));
        render();
        toast('文件夹已创建', 'ok');
      }
      break;
    }
    case 'rename-folder': {
      const rid = t.dataset.id;
      const cur = folderName(rid);
      const nm = await promptBox('重命名文件夹', '输入新的文件夹名称', cur);
      if (nm == null) break;
      const name = String(nm).trim();
      if (!name || name === cur) break;
      if (S.folders.some((f) => f.name === name && f.id !== rid)) { toast('已存在同名文件夹', 'err'); break; }
      try {
        const enc = await cryptoBox.encryptString(name, S.userKey.encKey, S.userKey.macKey);
        await api.updateFolder(rid, { name: enc });
        const f = S.folders.find((x) => x.id === rid);
        if (f) f.name = name;
        render();
        toast('文件夹已重命名', 'ok');
      } catch (e) { toast(e.message || '重命名失败', 'err'); }
      break;
    }
    case 'del-folder': {
      const fid = t.dataset.id;
      const n = S.ciphers.filter((c) => c.folderId === fid).length;
      const nm = folderName(fid);
      const okDel = await confirmBox('删除文件夹「' + nm + '」？' + (n ? '里面的 ' + n + ' 条条目会变成“无文件夹”，不会被删除。' : ''), '删除文件夹');
      if (!okDel) break;
      try {
        await api.deleteFolder(fid);
        S.folders = S.folders.filter((x) => x.id !== fid);
        saveFolderOrder((S.folderOrder || []).filter((id) => id !== fid));
        if (S.filter.kind === 'folder' && String(S.filter.value) === String(fid)) S.filter = { kind: 'all', value: '' };
        await loadVault();
        render();
        toast('文件夹已删除', 'ok');
      } catch (e) { toast(e.message || '删除失败', 'err'); }
      break;
    }
    case 'clear-vault': {
      const total = S.ciphers.length;
      if (!total) { toast('密码库已经是空的'); break; }
      const okClear = await confirmBox('将删除全部 ' + total + ' 条条目，文件夹保留。此操作不可恢复，建议先导出备份。', '清空密码库');
      if (!okClear) break;
      toast('正在清空…');
      let done = 0, bad = 0;
      for (const c of S.ciphers.slice()) {
        try { await api.deleteCipher(c.id); done++; } catch (e) { bad++; }
      }
      S.sel = null;
      S.filter = { kind: 'all', value: '' };
      await loadVault();
      render();
      toast(bad ? '已删除 ' + done + ' 条，' + bad + ' 条失败' : '已清空 ' + done + ' 条', bad ? 'err' : 'ok');
      break;
    }
    case 'clear-hist': {
      const kindH = t.dataset.kind || '';
      const okH = await confirmBox(kindH ? '清空「' + kindH + '」的生成历史？' : '清空本机保存的生成历史？', '清空');
      if (!okH) break;
      if (kindH) {
        localStorage.setItem('sg.genh', JSON.stringify(readHist().filter((h) => h.k !== kindH)));
      } else {
        localStorage.removeItem('sg.genh');
      }
      render();
      toast('历史已清空', 'ok');
      break;
    }
    case 'pb-ok': {
      const el = $('#pb-input');
      const r = window.__pbResolve; window.__pbResolve = null;
      closeModal();
      if (r) r(el ? el.value.trim() : '');
      break;
    }
    case 'pb-no': {
      const r2 = window.__pbResolve; window.__pbResolve = null;
      closeModal();
      if (r2) r2(null);
      break;
    }
    case 'reset-avatar': localStorage.removeItem('sg.avatar'); render(); toast('已恢复默认头像'); break;
    case 'save-name': await saveName(); break;
    case 'add-domain': {
      const a = ($('#dom-a') || {}).value, b = ($('#dom-b') || {}).value;
      if (!a || !b) { toast('两个域名都要填', 'err'); break; }
      const list = JSON.parse(localStorage.getItem('sg.domains') || '[]');
      list.push([a.trim(), b.trim()]);
      localStorage.setItem('sg.domains', JSON.stringify(list));
      render(); toast('已添加', 'ok');
      break;
    }
  }
});

document.addEventListener('change', (e) => {
  const sel = e.target.closest('[data-imp]');
  if (sel) { S.impTarget = sel.value; }
});

document.addEventListener('click', (e) => {
  const seg = e.target.closest('.seg button[data-exp]');
  if (seg) { seg.parentElement.querySelectorAll('button').forEach((b) => b.classList.remove('on')); seg.classList.add('on'); }
});

document.addEventListener('input', (e) => {
  if (e.target.id === 'q') { S.q = e.target.value; render(); const el = $('#q'); if (el) { el.focus(); el.setSelectionRange(el.value.length, el.value.length); } }
});

document.addEventListener('change', (e) => {
  if (e.target.dataset.gen === 'len') { GEN.len = Number(e.target.value); S._gen = genPassword(); render(); }
  if (e.target.dataset.gen === 'words') { GEN.words = Number(e.target.value); S._gen = genPassword(); render(); }
  if (e.target.id === 'imp-file') {
    const nm = $('#imp-name');
    const f = e.target.files && e.target.files[0];
    if (nm) {
      nm.textContent = f ? f.name + ' · ' + (f.size / 1024).toFixed(1) + ' KB' : '未选择任何文件';
      nm.classList.toggle('has', !!f);
    }
    const msg = $('#imp-msg');
    if (msg) msg.textContent = '';
  }
});

document.addEventListener('keydown', (e) => {
  if (e.key === 'Enter' && e.target.id === 'f-pass') { e.preventDefault(); doLogin(); }
  if (e.key === 'Enter' && e.target.id === 'l-pass') { e.preventDefault(); doUnlock(); }
  if (e.key === 'Escape') { const m = $('.modal'); if (m) closeModal(); }
});

window.addEventListener('hashchange', render);

async function saveName() {
  const name = ($('#set-name') || {}).value;
  try {
    const p = await api.updateProfile({ name: name });
    S.profile = Object.assign({}, S.profile, p || { name });
    render();
    toast('已保存', 'ok');
  } catch (e) { toast(e.message || '保存失败', 'err'); }
}

function pickAvatar() {
  const inp = document.createElement('input');
  inp.type = 'file';
  inp.accept = 'image/*';
  inp.onchange = () => {
    const f = inp.files && inp.files[0];
    if (!f) return;
    if (f.size > 512 * 1024) { toast('图片请小于 512KB', 'err'); return; }
    const r = new FileReader();
    r.onload = () => { localStorage.setItem('sg.avatar', String(r.result)); render(); toast('头像已更新', 'ok'); };
    r.readAsDataURL(f);
  };
  inp.click();
}

/* ============ 发送（Sends） ============ */
let SD = { type: 0, file: null, exp: 24 };

function b64u(bytes) {
  return b64.to(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function unb64u(s) {
  s = String(s).replace(/-/g, '+').replace(/_/g, '/');
  while (s.length % 4) s += '=';
  return b64.from(s);
}

async function loadSends() {
  try {
    const r = await api.call('/api/sends');
    S.sends = (r && r.data) || [];
  } catch (e) {
    S.sends = [];
    toast(e.message || '发送列表读取失败', 'err');
  }
  S.sendsLoaded = true;
  render();
}

function viewSends() {
  const list = S.sends || [];
  const row = (s) => {
    const isFile = s.type === 1;
    const cnt = (s.accessCount || 0) + (s.maxAccessCount ? ' / ' + s.maxAccessCount : '');
    const expired = s.deletionDate && new Date(s.deletionDate).getTime() < Date.now();
    return '<tr><td><div class="cell-name"><span class="tico">' + svg(isFile ? 'file' : 'note', 15) + '</span>' +
      '<span><b>' + esc(s.name || '未命名发送') + '</b><small>' + (isFile ? '文件' : '文本') +
        (expired ? ' · <span class="tag bad">已过期</span>' : '') + '</small></span></div></td>' +
      '<td class="num">' + cnt + '</td>' +
      '<td class="num">' + fmtTime(s.deletionDate) + '</td>' +
      '<td style="width:190px;text-align:right">' +
        '<button class="btn btn-ghost btn-sm" data-act="send-link" data-id="' + esc(s.id) + '">复制链接</button>' +
        '<button class="btn btn-ghost btn-sm danger" data-act="send-del" data-id="' + esc(s.id) + '">删除</button>' +
      '</td></tr>';
  };
  const inner = '<div class="head"><div><h1>发送</h1><p>把文本或文件做成一条限时链接，对方无需账号即可查看</p></div>' +
    '<div class="right"><button class="btn btn-pri" data-act="send-new">' + svg('plus', 14) + '新建发送</button></div></div>' +
    '<div class="panel"><div class="panel-head"><h2>我发出的</h2><span class="hint">共 ' + list.length + ' 条</span></div>' +
      '<div class="panel-body" style="padding:0">' +
        (list.length
          ? '<table><thead><tr><th>名称</th><th style="width:110px">访问次数</th><th style="width:150px">到期时间</th><th style="width:190px"></th></tr></thead><tbody>' +
            list.map(row).join('') + '</tbody></table>'
          : '<div class="state"><div class="art">' + svg('upload', 26) + '</div><h3>还没有发送记录</h3>' +
            '<p>点右上角「新建发送」，生成一条分享链接。</p></div>') +
      '</div></div>';
  return shell(inner, 'sends');
}

function openSendEditor() {
  SD = { type: 0, file: null, exp: 24 };
  const root = $('#modal-root');
  root.innerHTML = '<div class="mask"><div class="modal" style="max-width:520px" data-stop="1">' +
    '<div class="modal-head"><h2>新建发送</h2>' +
      '<button class="btn btn-ghost btn-icon" data-act="close-modal">' + svg('close', 16) + '</button></div>' +
    '<div class="modal-body">' +
      '<div class="seg" id="sd-type"><button class="on" data-sdtype="0">文本</button><button data-sdtype="1">文件</button></div>' +
      '<div class="field" style="margin-top:14px"><label>名称</label>' +
        '<input id="sd-name" class="input" placeholder="给对方看的标题"></div>' +
      '<div id="sd-text-wrap" class="field" style="margin-top:12px"><label>要发送的文本</label>' +
        '<textarea id="sd-text" class="input" rows="6" placeholder="粘贴或输入内容"></textarea></div>' +
      '<div id="sd-file-wrap" class="field" style="margin-top:12px;display:none"><label>选择文件</label>' +
        '<div style="display:flex;gap:10px;align-items:center">' +
          '<button class="btn btn-ghost" data-act="sd-pick">' + svg('upload', 14) + '选择文件</button>' +
          '<span id="sd-file-name" class="help">未选择</span></div>' +
        '<input type="file" id="sd-file" style="display:none"></div>' +
      '<div class="field" style="margin-top:12px"><label>有效期</label><div class="seg" id="sd-exp">' +
        '<button data-sdexp="1">1 小时</button><button class="on" data-sdexp="24">1 天</button>' +
        '<button data-sdexp="168">7 天</button><button data-sdexp="720">30 天</button></div></div>' +
      '<div class="field" style="margin-top:12px"><label>最多访问次数</label>' +
        '<input id="sd-max" class="input num" inputmode="numeric" placeholder="留空表示不限"></div>' +
      '<div class="field" style="margin-top:12px"><label>访问密码</label>' +
        '<input id="sd-pass" class="input" type="password" placeholder="留空表示拿到链接即可查看"></div>' +
    '</div>' +
    '<div class="modal-foot"><button class="btn btn-ghost" data-act="close-modal">取消</button>' +
      '<button class="btn btn-pri" data-act="sd-create">创建链接</button></div>' +
    '</div></div>';
  const inp = $('#sd-file');
  if (inp) {
    inp.onchange = function () {
      const f = inp.files && inp.files[0];
      if (!f) return;
      SD.file = f;
      const el = $('#sd-file-name');
      if (el) el.textContent = f.name + ' · ' + (f.size / 1024).toFixed(1) + ' KB';
    };
  }
}

async function createSend() {
  const name = ((($('#sd-name') || {}).value) || '').trim() || (SD.type ? '文件发送' : '文本发送');
  const pass = ((($('#sd-pass') || {}).value) || '').trim();
  const maxRaw = ((($('#sd-max') || {}).value) || '').trim();
  const max = maxRaw ? Number(maxRaw) : 0;
  if (maxRaw && (!Number.isFinite(max) || max <= 0)) { toast('访问次数需为正整数', 'err'); return; }

  const sk = crypto.getRandomValues(new Uint8Array(64));
  const sEnc = sk.slice(0, 32), sMac = sk.slice(32, 64);
  const akey = await cryptoBox.encryptRaw(sk, S.userKey.encKey, S.userKey.macKey);
  const deletionDate = new Date(Date.now() + SD.exp * 3600000).toISOString();
  const authType = pass ? 1 : 2;
  const password = pass ? b64.to(await cryptoBox.pbkdf2(pass, pass, 100000)) : null;

  const base = {
    type: SD.type, authType: authType, key: akey,
    name: name, notes: null,
    deletionDate: deletionDate, expirationDate: null,
    maxAccessCount: max || null, disabled: false, hideEmail: true, emails: null,
  };

  try {
    if (SD.type === 0) {
      const content = ((($('#sd-text') || {}).value) || '');
      if (!content) { toast('请输入要发送的内容', 'err'); return; }
      base.text = { text: await cryptoBox.encryptString(JSON.stringify({ text: content }), sEnc, sMac) };
      base.password = password;
      const r = await api.call('/api/sends', { method: 'POST', body: JSON.stringify(base) });
      await finishSend(r);
    } else {
      if (!SD.file) { toast('请选择文件', 'err'); return; }
      if (SD.file.size > 100 * 1024 * 1024) { toast('文件请小于 100MB', 'err'); return; }
      const raw = new Uint8Array(await SD.file.arrayBuffer());
      const cipher = await cryptoBox.encryptRaw(raw, sEnc, sMac);
      const bytes = new TextEncoder().encode(cipher).length;
      // 服务端会校验 multipart 的文件名必须等于 data.file.fileName（加密后的名字），
      // 所以上传时把加密串直接当作 filename。
      const nameCipher = await cryptoBox.encryptString(JSON.stringify({ fileName: SD.file.name }), sEnc, sMac);
      base.file = { fileName: nameCipher, size: bytes };
      base.fileLength = bytes;
      base.password = password;
      const r = await api.call('/api/sends/file/v2', { method: 'POST', body: JSON.stringify(base) });
      const url = (r && (r.url || r.Url)) || '';
      if (!url) throw new Error('上传地址缺失');
      const fd = new FormData();
      fd.append('data', new Blob([cipher], { type: 'application/octet-stream' }), nameCipher);
      const up = await fetch('/api' + url, {
        method: 'POST',
        headers: { Authorization: 'Bearer ' + api.token },
        body: fd,
      });
      if (!up.ok) {
        let m = '上传失败（' + up.status + '）';
        try { const j = await up.json(); m = (j.errorModel && j.errorModel.message) || j.message || m; } catch (e) { }
        throw new Error(m);
      }
      await finishSend((r && (r.sendResponse || r.SendResponse)) || r);
    }
  } catch (e) { toast(e.message || '创建失败', 'err'); }
}

async function finishSend(send) {
  if (!send || (!send.id && !send.Id)) { toast('创建失败', 'err'); return; }
  let link = '';
  try {
    const sk = await cryptoBox.decryptRaw(send.key || send.Key, S.userKey.encKey, S.userKey.macKey);
    link = location.origin + location.pathname + '#/send/' + (send.accessId || send.AccessId) + '/' + b64u(sk);
  } catch (e) { toast('链接生成失败，请在列表中重试', 'err'); }
  closeModal();
  S.sendsLoaded = false;
  await loadSends();
  if (!link) return;
  const root = $('#modal-root');
  root.innerHTML = '<div class="mask"><div class="modal" style="max-width:520px" data-stop="1">' +
    '<div class="modal-head"><h2>链接已生成</h2></div>' +
    '<div class="modal-body"><p class="help" style="margin:0 0 10px">把下面的链接发给你想分享的人，到期或次数用完后自动失效。</p>' +
      '<input class="input" readonly value="' + esc(link) + '" onclick="this.select()"></div>' +
    '<div class="modal-foot"><button class="btn btn-ghost" data-act="close-modal">关闭</button>' +
      '<button class="btn btn-pri" data-act="send-copy" data-link="' + esc(link) + '">复制链接</button></div>' +
    '</div></div>';
}

async function copySendLink(id) {
  const s = (S.sends || []).find((x) => x.id === id);
  if (!s) return;
  try {
    const sk = await cryptoBox.decryptRaw(s.key, S.userKey.encKey, S.userKey.macKey);
    const link = location.origin + location.pathname + '#/send/' + s.accessId + '/' + b64u(sk);
    await navigator.clipboard.writeText(link);
    toast('链接已复制', 'ok');
  } catch (e) { toast('生成链接失败', 'err'); }
}

async function deleteSend(id) {
  if (!(await confirmBox('删除后该分享链接立即失效，无法恢复。', '删除发送'))) return;
  try {
    await api.call('/api/sends/' + encodeURIComponent(id), { method: 'DELETE' });
    S.sendsLoaded = false;
    await loadSends();
    toast('已删除', 'ok');
  } catch (e) { toast(e.message || '删除失败', 'err'); }
}

/* ---- 访问者页面（无需登录）---- */
async function renderSendAccess(parts) {
  const root = $('#root');
  const accessId = parts[0] || '';
  const keyStr = parts[1] || '';
  const wrap = (html) => { root.innerHTML = '<div class="lock"><div class="lock-card" style="max-width:560px">' + html + '</div></div>'; };

  if (!accessId || !keyStr) { wrap('<h2>链接无效</h2><p class="help">链接不完整，请让发送者重新发一次。</p>'); return; }
  wrap('<div class="spinner"></div><p style="margin-top:14px">正在打开…</p>');

  const sk = unb64u(keyStr);
  if (sk.length < 64) { wrap('<h2>链接无效</h2><p class="help">密钥长度异常。</p>'); return; }
  const sEnc = sk.slice(0, 32), sMac = sk.slice(32, 64);

  const request = async (password) => {
    const body = { accessId: accessId };
    if (password) body.password = b64.to(await cryptoBox.pbkdf2(password, password, 100000));
    const t = await fetch('/api/sends/access-token', {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body),
    });
    if (!t.ok) {
      let kind = '';
      try { const j = await t.json(); kind = (j.errorModel && j.errorModel.send_access_error_type) || ''; } catch (e) { }
      const err = new Error('无法打开该链接'); err.kind = kind; throw err;
    }
    const tok = await t.json();
    const r = await fetch('/api/sends/access', {
      method: 'POST', headers: { Authorization: 'Bearer ' + tok.access_token },
    });
    if (!r.ok) throw new Error('无法打开该链接');
    return r.json();
  };

  const showPasswordForm = (msg) => {
    root.innerHTML = '<div class="lock"><div class="lock-card" style="max-width:560px">' +
      '<h2>这条发送需要密码</h2><p class="help">' + esc(msg || '请输入发送者告诉你的访问密码。') + '</p>' +
      '<div class="field" style="margin-top:14px"><input id="sa-pass" class="input" type="password" placeholder="访问密码"></div>' +
      '<div class="form-actions"><button class="btn btn-pri" id="sa-go">打开</button></div></div></div>';
    const go = async () => {
      const p = (($('#sa-pass') || {}).value || '').trim();
      if (!p) return;
      try { const d = await request(p); draw(d); }
      catch (e) { showPasswordForm(e.kind === 'password_hash_b64_invalid' ? '密码不正确，请重试。' : '打开失败，请稍后再试。'); }
    };
    const btn = $('#sa-go');
    if (btn) btn.onclick = go;
    const inp = $('#sa-pass');
    if (inp) { inp.focus(); inp.onkeydown = (e) => { if (e.key === 'Enter') go(); }; }
  };

  const draw = (d) => {
    if (d.type === 1) {
      const fid = ((d.file || {}).id) || '';
      root.innerHTML = '<div class="lock"><div class="lock-card" style="max-width:560px">' +
        '<h2 id="sa-name">文件</h2><p class="help" id="sa-size"></p>' +
        '<div class="form-actions" style="margin-top:16px"><button class="btn btn-pri" id="sa-dl">下载文件</button></div>' +
        '<p class="help" id="sa-dlmsg" style="margin-top:12px"></p></div></div>';
      (async () => {
        let fname = 'download';
        try {
          const j = JSON.parse(await cryptoBox.decryptString(d.file.fileName, sEnc, sMac));
          fname = j.fileName || fname;
        } catch (e) { }
        const nm = $('#sa-name'); if (nm) nm.textContent = fname;
        const sz = $('#sa-size'); if (sz) sz.textContent = d.file && d.file.size ? ('大小 ' + d.file.sizeName || '') : '';
        const btn = $('#sa-dl');
        if (btn) btn.onclick = async () => {
          const msg = $('#sa-dlmsg');
          if (msg) msg.textContent = '正在解密…';
          try {
            const body = { accessId: accessId };
            const t = await fetch('/api/sends/access-token', {
              method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body),
            });
            const tok = await t.json();
            const r = await fetch('/api/sends/access/file/' + fid, {
              method: 'POST', headers: { Authorization: 'Bearer ' + tok.access_token },
            });
            if (!r.ok) throw new Error('下载失败');
            const j = await r.json();
            const blobRes = await fetch(j.url);
            const cipherText = await blobRes.text();
            const raw = await cryptoBox.decryptRaw(cipherText, sEnc, sMac);
            const a = document.createElement('a');
            a.href = URL.createObjectURL(new Blob([raw]));
            a.download = fname;
            a.click();
            setTimeout(() => URL.revokeObjectURL(a.href), 4000);
            if (msg) msg.textContent = '已开始下载';
          } catch (e) { if (msg) msg.textContent = '下载失败：' + (e.message || '未知错误'); }
        };
      })();
      return;
    }
    (async () => {
      let text = '';
      try {
        const j = JSON.parse(await cryptoBox.decryptString(d.text.text, sEnc, sMac));
        text = j.text || '';
      } catch (e) { text = ''; }
      root.innerHTML = '<div class="lock"><div class="lock-card" style="max-width:640px">' +
        '<h2>' + esc(d.name || '文本分享') + '</h2>' +
        '<textarea class="input" rows="10" readonly style="margin-top:12px;font-family:var(--mono,monospace)">' + esc(text) + '</textarea>' +
        '<div class="form-actions" style="margin-top:14px"><button class="btn btn-pri" id="sa-copy">复制内容</button></div>' +
        '<p class="help" style="margin-top:12px">这条内容来自拾光密码库的「发送」，到期后自动失效。</p></div></div>';
      const c = $('#sa-copy');
      if (c) c.onclick = async () => {
        try { await navigator.clipboard.writeText(text); toast('已复制', 'ok'); }
        catch (e) { toast('复制失败，请手动选择', 'err'); }
      };
    })();
  };

  try {
    const d = await request(null);
    draw(d);
  } catch (e) {
    if (e.kind === 'password_hash_b64_required') showPasswordForm();
    else wrap('<h2>链接已失效</h2><p class="help">可能已过期、次数用尽或被发送者删除。</p>');
  }
}

/* ============ 安全设置：设备 / 改密 / 两步登录 / 注销 ============ */
const DEVICE_TYPE = {
  0: '其他', 1: '浏览器扩展', 2: '桌面端', 3: '移动端', 4: '浏览器扩展',
  5: '桌面端', 6: '移动端', 7: '网页', 8: '移动端', 9: '移动端', 10: '网页', 11: 'CLI',
};

async function loadDevices() {
  const box = $('#dev-box');
  if (!box) return;
  try {
    const r = await api.call('/api/devices');
    const rows = (r && (r.data || r.Data)) || [];
    if (!rows.length) { box.innerHTML = '<div class="help">暂无设备记录</div>'; return; }
    box.innerHTML = '<table><thead><tr><th>设备</th><th style="width:120px">类型</th><th style="width:150px">最近活动</th><th style="width:84px"></th></tr></thead><tbody>' +
      rows.map(function (d) {
        const nm = d.name || d.Name || '未命名设备';
        const tp = d.type != null ? d.type : d.Type;
        return '<tr><td><b>' + esc(nm) + '</b>' +
            ((d.currentDevice || d.CurrentDevice) ? ' <span class="tag ok">当前</span>' : '') + '</td>' +
          '<td>' + esc(DEVICE_TYPE[tp] || ('类型 ' + (tp == null ? '-' : tp))) + '</td>' +
          '<td class="num">' + fmtTime(d.lastSeenDate || d.LastSeenDate || d.revisionDate || d.RevisionDate || d.creationDate || d.CreationDate) + '</td>' +
          '<td>' + ((d.currentDevice || d.CurrentDevice) ? '' :
            '<button class="btn btn-ghost btn-sm" data-act="dev-untrust" data-id="' + esc(d.id || d.Id) + '">撤销</button>') + '</td></tr>';
      }).join('') + '</tbody></table>';
  } catch (e) {
    box.innerHTML = '<div class="help">设备列表读取失败：' + esc(e.message || '未知错误') + '</div>';
  }
}

async function untrustDevice(id) {
  if (!id) return;
  if (!(await confirmBox('撤销后该设备需要重新登录才能访问密码库。', '撤销设备信任'))) return;
  try {
    await api.call('/api/devices/' + encodeURIComponent(id) + '/untrust', { method: 'POST' });
    toast('已撤销该设备', 'ok');
    loadDevices();
  } catch (e) { toast(e.message || '撤销失败', 'err'); }
}

async function deriveWith(pass) {
  return cryptoBox.deriveMaster(pass, S.email, S.kdf || KDF_PBKDF2, S.iterations || 600000);
}

async function changeMasterPassword() {
  const o = ($('#pw-old') || {}).value || '';
  const n = ($('#pw-new') || {}).value || '';
  const n2 = ($('#pw-new2') || {}).value || '';
  if (!o || !n) { toast('请填写当前与新主密码', 'err'); return; }
  if (n !== n2) { toast('两次输入的新主密码不一致', 'err'); return; }
  if (n.length < 8) { toast('新主密码至少 8 位', 'err'); return; }
  if (n === o) { toast('新主密码不能与当前相同', 'err'); return; }
  if (!(await confirmBox('修改后需要用新主密码重新登录，其他设备也会退出。', '修改主密码'))) return;
  try {
    const d1 = await deriveWith(o);
    const d2 = await deriveWith(n);
    const uk = new Uint8Array(64);
    uk.set(S.userKey.encKey, 0);
    uk.set(S.userKey.macKey, 32);
    const wrapped = await cryptoBox.wrapUserKey(uk, d2.encKey, d2.macKey);
    await api.call('/api/accounts/password', {
      method: 'POST',
      body: JSON.stringify({
        masterPasswordHash: d1.masterPasswordHash,
        newMasterPasswordHash: d2.masterPasswordHash,
        key: wrapped,
      }),
    });
    toast('主密码已修改，请用新密码登录', 'ok');
    setTimeout(logout, 900);
  } catch (e) { toast(e.message || '修改失败', 'err'); }
}

async function startTotp() {
  const pass = await promptBox('请输入主密码以继续', '主密码', '', 'password');
  if (!pass) return;
  try {
    const d = await deriveWith(pass);
    const r = await api.call('/api/two-factor/get-authenticator', {
      method: 'POST', body: JSON.stringify({ masterPasswordHash: d.masterPasswordHash }),
    });
    const auth = (r && r.authenticator) || {};
    if (auth.enabled) { toast('身份验证器已开启', 'ok'); S.profile.twoFactorEnabled = true; render(); return; }
    const secret = auth.key || '';
    const uri = 'otpauth://totp/' + encodeURIComponent('拾光密码库:' + S.email) +
      '?secret=' + secret + '&issuer=' + encodeURIComponent('拾光密码库') + '&algorithm=SHA1&digits=6&period=30';
    const box = $('#tf-box');
    if (!box) return;
    box.innerHTML =
      '<div class="note info">' + svg('key') + '<span>在身份验证器 App 里手动添加密钥（TOTP · 6 位 · 30 秒），再输入一次动态码完成开启。</span></div>' +
      '<div class="field" style="margin-top:12px"><label>密钥（Base32）</label><input class="input" readonly value="' + esc(secret) + '"></div>' +
      '<div class="field"><label>otpauth 链接</label><input class="input" readonly value="' + esc(uri) + '"></div>' +
      '<div class="field"><label>动态验证码</label><div style="display:flex;gap:8px">' +
        '<input id="tf-code" class="input num" inputmode="numeric" maxlength="6" placeholder="6 位数字" style="flex:1">' +
        '<button class="btn btn-pri" data-act="tf-verify" data-key="' + esc(secret) + '" data-uvt="' + esc(r.userVerificationToken || '') + '">开启</button>' +
      '</div></div>';
  } catch (e) { toast(e.message || '操作失败', 'err'); }
}

async function verifyTotp(btn) {
  const key = btn.dataset.key;
  const uvt = btn.dataset.uvt;
  const code = (($('#tf-code') || {}).value || '').trim();
  if (!/^\d{6}$/.test(code)) { toast('请输入 6 位数字验证码', 'err'); return; }
  try {
    await api.call('/api/two-factor/authenticator', {
      method: 'POST',
      body: JSON.stringify({ key: key, token: code, userVerificationToken: uvt }),
    });
    toast('两步登录已开启', 'ok');
    if (S.profile) S.profile.twoFactorEnabled = true;
    render();
  } catch (e) { toast(e.message || '验证码校验失败', 'err'); }
}

async function stopTotp() {
  const pass = await promptBox('请输入主密码以关闭两步登录', '主密码', '', 'password');
  if (!pass) return;
  try {
    const d = await deriveWith(pass);
    await api.call('/api/two-factor/authenticator', {
      method: 'DELETE', body: JSON.stringify({ masterPasswordHash: d.masterPasswordHash }),
    });
    toast('两步登录已关闭', 'ok');
    if (S.profile) S.profile.twoFactorEnabled = false;
    render();
  } catch (e) { toast(e.message || '关闭失败', 'err'); }
}

async function deleteAccount() {
  if (!(await confirmBox('将永久删除账号与全部密码数据，无法恢复。确定继续？', '注销账户'))) return;
  const pass = await promptBox('请输入主密码确认注销', '主密码', '', 'password');
  if (!pass) return;
  try {
    const d = await deriveWith(pass);
    await api.call('/api/accounts', {
      method: 'DELETE', body: JSON.stringify({ masterPasswordHash: d.masterPasswordHash }),
    });
    toast('账户已注销', 'ok');
    setTimeout(logout, 600);
  } catch (e) { toast(e.message || '注销失败', 'err'); }
}

/* 空闲自动锁定 */
let idleTimer = null;
function restartIdleTimer() {
  clearTimeout(idleTimer);
  const min = Number(localStorage.getItem('sg.idleMin') || 0);
  if (!min || !S.userKey) return;
  idleTimer = setTimeout(function () {
    if (!S.userKey) return;
    toast('长时间未操作，已自动锁定', 'ok');
    logout();
  }, min * 60000);
}
['click', 'keydown', 'mousemove', 'touchstart'].forEach(function (ev) {
  document.addEventListener(ev, restartIdleTimer, { passive: true });
});

/* 启动 */
(function boot() {
  applyTheme();
  restartIdleTimer();
  S.folderOrder = readFolderOrder();
  initFolderDrag();
  const s = readSession();
  if (s) { S.email = s.email || ''; S.kdf = s.kdf != null ? s.kdf : KDF_PBKDF2; S.iterations = s.iterations || 600000; }
  if (!location.hash) location.hash = s ? '#/vault' : '#/login';
  render();
  document.addEventListener('click', (e) => {
    if (e.target.id === 'f-login') doLogin();
    if (e.target.id === 'l-unlock') doUnlock();
  });
})();

