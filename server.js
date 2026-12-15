'use strict';
/*
 * Morebem: site + painel admin.
 * Servidor sem dependências obrigatórias (Node 18+).
 * Sessão: cookie assinado com HMAC (padrão do painel Caro Vargas).
 * Equipe, papéis e convites: padrão MecProAI / Shadia.
 * Armazenamento: arquivo JSON em DATA_DIR, ou Postgres se DATABASE_URL e o pacote "pg" existirem.
 */
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const ROOT = __dirname;
const PORT = Number(process.env.PORT) || 3000;
const DATA_DIR = process.env.DATA_DIR || path.join(ROOT, 'data');
const DB_FILE = path.join(DATA_DIR, 'db.json');
const SESSION_MS = 7 * 24 * 3600 * 1000;
const INVITE_MS = 7 * 24 * 3600 * 1000;
const ROLES = ['superadmin', 'admin', 'corretor'];
const TIPOS = ['venda', 'anual', 'temporada'];
const SITUACOES = ['disponivel', 'locado', 'vendido', 'reservado', 'inativo'];
const STAGES = ['novo', 'contato', 'visita', 'proposta', 'fechado', 'perdido'];

/* ---------------- armazenamento ---------------- */
let db = null;
let pgPool = null;
let saving = Promise.resolve();

const DEFAULT_WHATS = process.env.WHATSAPP || '5547999465824';
function emptyDb() {
  return { meta: { secret: crypto.randomBytes(32).toString('hex') }, users: [], invites: [], imoveis: [], leads: [], audit: [], config: { whats: DEFAULT_WHATS, ig: 'morebem_bc', creci: 'CRECI-SC 23319', corretor: 'Michel Leal' } };
}
async function loadDb() {
  if (process.env.DATABASE_URL) {
    try {
      const { Pool } = require('pg');
      pgPool = new Pool({ connectionString: process.env.DATABASE_URL, ssl: process.env.PGSSL === 'off' ? false : { rejectUnauthorized: false } });
      await pgPool.query('CREATE TABLE IF NOT EXISTS kv (k text PRIMARY KEY, v jsonb NOT NULL)');
      const r = await pgPool.query("SELECT v FROM kv WHERE k='db'");
      db = r.rows[0] ? r.rows[0].v : emptyDb();
      console.log('Armazenamento: Postgres');
      return;
    } catch (e) { console.error('Postgres indisponível, usando arquivo:', e.message); pgPool = null; }
  }
  fs.mkdirSync(DATA_DIR, { recursive: true });
  try { db = JSON.parse(fs.readFileSync(DB_FILE, 'utf8')); } catch { db = emptyDb(); }
  console.log('Armazenamento: arquivo em ' + DB_FILE);
}
function save() {
  const snap = JSON.stringify(db);
  saving = saving.then(async () => {
    if (pgPool) { await pgPool.query("INSERT INTO kv(k,v) VALUES('db',$1) ON CONFLICT (k) DO UPDATE SET v=EXCLUDED.v", [snap]); return; }
    const tmp = DB_FILE + '.tmp';
    fs.writeFileSync(tmp, snap); fs.renameSync(tmp, DB_FILE);
  }).catch(e => console.error('Falha ao salvar:', e.message));
  return saving;
}

/* ---------------- utilidades ---------------- */
const uid = () => crypto.randomBytes(9).toString('base64url');
const now = () => new Date().toISOString();
const clean = (s, n = 300) => (typeof s === 'string' ? s.trim().slice(0, n) : '');
const num = v => { if (v === '' || v == null) return null; const n = Number(v); return Number.isFinite(n) ? n : null; };
const sha = s => crypto.createHash('sha256').update(s).digest('hex');

function hashPw(pw, salt = crypto.randomBytes(16).toString('hex')) {
  return { salt, hash: crypto.scryptSync(pw, salt, 64).toString('hex') };
}
function checkPw(pw, u) {
  const h = crypto.scryptSync(pw, u.salt, 64);
  const b = Buffer.from(u.hash, 'hex');
  return b.length === h.length && crypto.timingSafeEqual(h, b);
}
function sign(payload) { return crypto.createHmac('sha256', db.meta.secret).update(payload).digest('base64url'); }
function makeToken(userId) {
  const p = Buffer.from(JSON.stringify({ u: userId, e: Date.now() + SESSION_MS })).toString('base64url');
  return p + '.' + sign(p);
}
function readToken(tok) {
  if (!tok) return null;
  const [p, s] = tok.split('.');
  if (!p || !s) return null;
  const a = Buffer.from(s), b = Buffer.from(sign(p));
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  try { const o = JSON.parse(Buffer.from(p, 'base64url').toString()); return o.e > Date.now() ? o : null; } catch { return null; }
}
function cookies(req) {
  const o = {};
  (req.headers.cookie || '').split(';').forEach(c => { const i = c.indexOf('='); if (i > 0) o[c.slice(0, i).trim()] = decodeURIComponent(c.slice(i + 1).trim()); });
  return o;
}
function userOf(req) {
  const t = readToken(cookies(req).mb_admin);
  if (!t) return null;
  const u = db.users.find(x => x.id === t.u && x.ativo !== false);
  return u || null;
}
const pubUser = u => ({ id: u.id, email: u.email, nome: u.nome, role: u.role, ativo: u.ativo !== false, criado: u.criado });
const can = {
  edit: u => !!u,
  admin: u => u && (u.role === 'admin' || u.role === 'superadmin'),
  team: u => u && u.role === 'superadmin'
};
function log(u, acao, alvo, detalhe) {
  db.audit.push({ t: now(), uid: u ? u.id : null, quem: u ? u.nome : 'visitante', acao, alvo: alvo || '', detalhe: detalhe || '' });
  if (db.audit.length > 3000) db.audit.splice(0, db.audit.length - 3000);
}

const buckets = new Map();
function limited(key, max, windowMs) {
  const t = Date.now();
  const arr = (buckets.get(key) || []).filter(x => t - x < windowMs);
  if (arr.length >= max) { buckets.set(key, arr); return true; }
  arr.push(t); buckets.set(key, arr);
  return false;
}
setInterval(() => { const t = Date.now(); for (const [k, v] of buckets) if (!v.some(x => t - x < 3600e3)) buckets.delete(k); }, 600e3).unref();
const ipOf = req => (req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').split(',')[0].trim();

/* ---------------- imóveis ---------------- */
function deriveTags(r) {
  const t = [];
  const txt = [r.empreendimento, r.localizacao, r.obs].join(' ');
  const exato = v => String(v || '').trim().toLowerCase();
  if (r.regiao === 'Frente Mar' || /frente\s*(ao\s*)?mar\b/i.test(txt) || exato(r.obs) === 'frente' || exato(r.localizacao) === 'frente') t.push('Frente mar');
  if (exato(r.obs) === 'diferenciado') t.push('Diferenciado');
  if (/kit\s?net|studio|estúdio/i.test(txt)) t.push('Kitnet');
  return t;
}
function autoPublishable(r) {
  if (r.situacao && r.situacao !== 'disponivel') return false;
  if (r.categoria === 'Garagem') return false;
  if (!r.regiao || !r.valor) return false;
  if (r.tipo === 'venda' && r.valor < 10000) return false;
  return true;
}
const refNum = ref => Number(String(ref).replace(/\D/g, '')) || 0;
/* Em par de duplicados (marcado na importação), o cadastro mais recente fica fora do site. */
function dupHidden(r) {
  for (const f of r.flags || []) {
    const m = /^possível duplicado: (.+)$/.exec(f);
    if (!m) continue;
    const par = db.imoveis.find(x => x.ref === m[1]);
    if (par && autoPublishable(par) && refNum(r.ref) > refNum(par.ref)) return true;
  }
  return false;
}
function isPublic(r) {
  if (r.publicar === false) return false;
  if (r.publicar === true) return !!r.valor && (!r.situacao || r.situacao === 'disponivel');
  return autoPublishable(r) && !dupHidden(r);
}
function toPublic(r) {
  const o = { r: r.ref, t: r.tipo, c: r.categoria, n: r.empreendimento, z: r.regiao, v: r.valor };
  if (r.dorm != null) o.d = r.dorm;
  if (r.suites) o.s = r.suites;
  if (r.vagas != null) o.g = r.vagas;
  if (r.area) o.a = r.area;
  if (r.tags && r.tags.length) o.tg = r.tags;
  if (r.tipo === 'temporada' && r.min && r.max) { o.mn = r.min; o.mx = r.max; }
  if (/^(rua|av)/i.test(r.localizacao || '')) o.via = r.localizacao;
  return o;
}
function normImovel(b, base = {}) {
  const r = { ...base };
  const S = ['categoria', 'empreendimento', 'apto', 'regiao', 'localizacao', 'captador', 'cocaptador'];
  S.forEach(k => { if (k in b) r[k] = clean(b[k]) || null; });
  if ('obs' in b) r.obs = clean(b.obs, 1000) || null;
  ['dorm', 'suites', 'vagas', 'valor', 'min', 'max', 'area'].forEach(k => { if (k in b) r[k] = num(b[k]); });
  if ('tipo' in b && TIPOS.includes(b.tipo)) r.tipo = b.tipo;
  if ('situacao' in b && SITUACOES.includes(b.situacao)) r.situacao = b.situacao;
  if ('fones' in b) r.fones = (Array.isArray(b.fones) ? b.fones : String(b.fones || '').split(/[,;\n]/)).map(x => clean(String(x), 30)).filter(Boolean).slice(0, 6);
  if ('tags' in b) r.tags = (Array.isArray(b.tags) ? b.tags : String(b.tags || '').split(',')).map(x => clean(String(x), 30)).filter(Boolean).slice(0, 8);
  if ('publicar' in b) r.publicar = b.publicar === null ? undefined : !!b.publicar;
  if ('revisado' in b) r.revisado = !!b.revisado;
  if (!r.situacao) r.situacao = 'disponivel';
  if (!r.tags) r.tags = deriveTags(r);
  r.atualizado = now();
  return r;
}
function problemas(r) {
  const p = [];
  let erro = false;
  if (!r.valor) { p.push('sem valor'); erro = true; }
  else if (r.tipo === 'venda' && r.valor < 10000) { p.push('valor suspeito para venda'); erro = true; }
  if (!r.regiao) { p.push('sem região'); erro = true; }
  if (!r.captador) p.push('sem captador');
  if (r.categoria === 'Apartamento' && r.dorm == null) p.push('sem dormitórios');
  if (r.tipo === 'temporada' && r.min && r.max && r.min > r.max) { p.push('faixa de diária invertida'); erro = true; }
  (r.flags || []).forEach(f => { if (!p.includes(f) && !/^(valor suspeito|sem valor|sem regi)/i.test(f)) p.push(f); });
  return { p, erro };
}
function qualidade() {
  const seen = new Map();
  db.imoveis.forEach(r => { const k = [r.tipo, r.empreendimento, r.apto].join('|').toLowerCase(); if (r.apto) seen.set(k, (seen.get(k) || 0) + 1); });
  const items = [];
  let ok = 0, parcial = 0, erro = 0;
  db.imoveis.forEach(r => {
    const { p, erro: e } = problemas(r);
    if (r.apto && seen.get([r.tipo, r.empreendimento, r.apto].join('|').toLowerCase()) > 1) p.push('possível duplicado');
    if (r.revisado && !e) { ok++; return; }
    if (!p.length) { ok++; return; }
    if (e) erro++; else parcial++;
    items.push({ ref: r.ref, empreendimento: r.empreendimento, tipo: r.tipo, saude: e ? 'erro' : 'parcial', problemas: p });
  });
  items.sort((a, b) => (a.saude === 'erro' ? 0 : 1) - (b.saude === 'erro' ? 0 : 1));
  return { total: db.imoveis.length, ok, parcial, erro, items };
}
function dashboard(days) {
  const by = t => db.imoveis.filter(r => r.tipo === t);
  const pub = db.imoveis.filter(isPublic);
  const reg = {};
  pub.forEach(r => { reg[r.regiao] = (reg[r.regiao] || 0) + 1; });
  const funil = {}; STAGES.forEach(s => { funil[s] = db.leads.filter(l => l.stage === s).length; });
  const since = Date.now() - days * 864e5;
  const porDia = {};
  for (let i = days - 1; i >= 0; i--) porDia[new Date(Date.now() - i * 864e5).toISOString().slice(0, 10)] = 0;
  db.leads.forEach(l => { const d = (l.criado || '').slice(0, 10); if (d in porDia) porDia[d]++; });
  const q = qualidade();
  return {
    totais: { imoveis: db.imoveis.length, publicados: pub.length, venda: by('venda').length, anual: by('anual').length, temporada: by('temporada').length, revisar: q.erro + q.parcial },
    regioes: Object.entries(reg).sort((a, b) => b[1] - a[1]).slice(0, 8),
    funil, leadsNovos: funil.novo, leadsPeriodo: db.leads.filter(l => new Date(l.criado).getTime() >= since).length,
    porDia: Object.entries(porDia), ultimosLeads: db.leads.slice(-6).reverse(),
    atividade: db.audit.slice(-8).reverse()
  };
}

/* ---------------- HTTP ---------------- */
const MIME = { '.html': 'text/html; charset=utf-8', '.json': 'application/json; charset=utf-8' };
function send(res, code, body, headers = {}) {
  const isObj = body !== null && typeof body === 'object' && !Buffer.isBuffer(body);
  const data = isObj ? JSON.stringify(body) : body;
  res.writeHead(code, { 'Content-Type': isObj ? MIME['.json'] : 'text/plain; charset=utf-8', 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'same-origin', ...headers });
  res.end(data);
}
function body(req) {
  return new Promise((resolve, reject) => {
    const chunks = []; let n = 0;
    req.on('data', c => { n += c.length; if (n > 8e6) { reject(Object.assign(new Error('Corpo muito grande'), { code: 413 })); req.destroy(); } else chunks.push(c); });
    req.on('end', () => { try { resolve(chunks.length ? JSON.parse(Buffer.concat(chunks).toString()) : {}); } catch { reject(Object.assign(new Error('JSON inválido'), { code: 400 })); } });
  });
}
function setSession(req, res, userId) {
  const secure = (req.headers['x-forwarded-proto'] || '') === 'https' ? '; Secure' : '';
  res.setHeader('Set-Cookie', `mb_admin=${makeToken(userId)}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${SESSION_MS / 1000}${secure}`);
}
function serveFile(res, file, extra = {}) {
  try { send(res, 200, fs.readFileSync(path.join(ROOT, file)), { 'Content-Type': MIME[path.extname(file)] || 'application/octet-stream', ...extra }); }
  catch { send(res, 404, { erro: 'Não encontrado' }); }
}

const routes = [];
const R = (method, re, fn, auth) => routes.push({ method, re: new RegExp('^' + re + '$'), fn, auth });

/* públicas */
R('GET', '/api/public/config', async (c) => ({ whats: db.config.whats || DEFAULT_WHATS, ig: db.config.ig || 'morebem_bc', creci: db.config.creci || '' }));
R('POST', '/api/public/lead', async (c) => {
  if (c.b.site) return { ok: true }; // honeypot
  if (limited('lead:' + c.ip, 5, 3600e3)) throw Object.assign(new Error('Muitas tentativas. Tente mais tarde.'), { code: 429 });
  const nome = clean(c.b.nome, 120), tel = clean(c.b.telefone, 30).replace(/[^\d+() -]/g, ''), email = clean(c.b.email, 120);
  if (!nome || (tel.replace(/\D/g, '').length < 8 && !/^\S+@\S+\.\S+$/.test(email))) throw Object.assign(new Error('Informe seu nome e um telefone ou e-mail válido.'), { code: 400 });
  db.leads.push({ id: uid(), nome, telefone: tel, email, nota: clean(c.b.mensagem, 1000), refs: c.b.ref ? [clean(c.b.ref, 40)] : [], origem: 'site', stage: 'novo', criado: now(), atualizado: now() });
  log(null, 'lead.site', nome);
  await save();
  return { ok: true };
});
R('GET', '/api/invite/([\\w-]+)', async (c) => {
  const i = db.invites.find(x => x.token === c.m[1] && !x.usado && new Date(x.expira) > new Date());
  if (!i) throw Object.assign(new Error('Convite inválido ou expirado'), { code: 404 });
  return { email: i.email, role: i.role };
});
R('POST', '/api/invite/([\\w-]+)/accept', async (c, req, res) => {
  const i = db.invites.find(x => x.token === c.m[1] && !x.usado && new Date(x.expira) > new Date());
  if (!i) throw Object.assign(new Error('Convite inválido ou expirado'), { code: 404 });
  const nome = clean(c.b.nome, 80), senha = String(c.b.senha || '');
  if (!nome || senha.length < 8) throw Object.assign(new Error('Informe seu nome e uma senha com 8 caracteres ou mais.'), { code: 400 });
  if (db.users.some(u => u.email === i.email)) throw Object.assign(new Error('Já existe usuário com esse e-mail'), { code: 409 });
  const u = { id: uid(), email: i.email, nome, role: i.role, ativo: true, criado: now(), ...hashPw(senha) };
  db.users.push(u); i.usado = true;
  log(u, 'convite.aceito', u.email);
  await save();
  setSession(req, res, u.id);
  return { user: pubUser(u) };
});
R('POST', '/api/login', async (c, req, res) => {
  if (limited('login:' + c.ip, 8, 600e3)) throw Object.assign(new Error('Muitas tentativas. Aguarde alguns minutos.'), { code: 429 });
  const email = clean(c.b.email, 120).toLowerCase();
  const u = db.users.find(x => x.email === email && x.ativo !== false);
  if (!u || !checkPw(String(c.b.senha || ''), u)) throw Object.assign(new Error('E-mail ou senha incorretos'), { code: 401 });
  setSession(req, res, u.id);
  log(u, 'login', u.email);
  await save();
  return { user: pubUser(u) };
});
R('POST', '/api/logout', async (c, req, res) => {
  res.setHeader('Set-Cookie', 'mb_admin=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0');
  return { ok: true };
});

/* autenticadas */
R('GET', '/api/me', async (c) => ({ user: pubUser(c.u) }), can.edit);
R('POST', '/api/me/senha', async (c) => {
  const nova = String(c.b.nova || '');
  if (!checkPw(String(c.b.atual || ''), c.u)) throw Object.assign(new Error('Senha atual incorreta'), { code: 400 });
  if (nova.length < 8) throw Object.assign(new Error('A nova senha precisa ter 8 caracteres ou mais'), { code: 400 });
  Object.assign(c.u, hashPw(nova)); log(c.u, 'senha.alterada', c.u.email); await save(); return { ok: true };
}, can.edit);
R('GET', '/api/dashboard', async (c) => dashboard(Math.min(Math.max(Number(c.q.get('dias')) || 30, 7), 365)), can.edit);
R('GET', '/api/qualidade', async () => qualidade(), can.edit);
R('GET', '/api/audit', async (c) => ({ itens: db.audit.slice(-Math.min(Number(c.q.get('limit')) || 200, 1000)).reverse() }), can.edit);

R('GET', '/api/imoveis', async () => ({ itens: db.imoveis.map(r => ({ ...r, publico: isPublic(r) })) }), can.edit);
R('POST', '/api/imoveis', async (c) => {
  const r = normImovel(c.b);
  if (!r.tipo) throw Object.assign(new Error('Escolha o tipo (venda, anual ou temporada)'), { code: 400 });
  r.ref = clean(c.b.ref, 40) || ({ venda: 'MBV', anual: 'LA', temporada: 'LT' }[r.tipo] + ' ' + (900 + db.imoveis.length + 1));
  if (db.imoveis.some(x => x.ref === r.ref)) throw Object.assign(new Error('Já existe imóvel com essa referência'), { code: 409 });
  r.criado = now(); db.imoveis.push(r); log(c.u, 'imovel.criado', r.ref); await save();
  return { item: { ...r, publico: isPublic(r) } };
}, can.edit);
R('PUT', '/api/imoveis/([^/]+)', async (c) => {
  const ref = decodeURIComponent(c.m[1]);
  const i = db.imoveis.findIndex(x => x.ref === ref);
  if (i < 0) throw Object.assign(new Error('Imóvel não encontrado'), { code: 404 });
  const antes = db.imoveis[i];
  const r = normImovel(c.b, antes); r.ref = antes.ref;
  db.imoveis[i] = r;
  const mudou = Object.keys(c.b).filter(k => JSON.stringify(antes[k]) !== JSON.stringify(r[k]));
  log(c.u, 'imovel.editado', ref, mudou.join(', '));
  await save();
  return { item: { ...r, publico: isPublic(r) } };
}, can.edit);
R('DELETE', '/api/imoveis/([^/]+)', async (c) => {
  const ref = decodeURIComponent(c.m[1]);
  const n = db.imoveis.length;
  db.imoveis = db.imoveis.filter(x => x.ref !== ref);
  if (db.imoveis.length === n) throw Object.assign(new Error('Imóvel não encontrado'), { code: 404 });
  log(c.u, 'imovel.excluido', ref); await save(); return { ok: true };
}, can.admin);
R('POST', '/api/imoveis/import', async (c) => {
  const recs = Array.isArray(c.b.records) ? c.b.records : null;
  if (!recs || !recs.length || recs.length > 5000) throw Object.assign(new Error('Arquivo sem imóveis válidos (máximo 5000)'), { code: 400 });
  const replace = c.b.mode === 'replace';
  if (replace) db.imoveis = [];
  let novos = 0, atualizados = 0, ignorados = 0;
  for (const x of recs) {
    const ref = clean(x && x.ref, 40);
    if (!ref || !TIPOS.includes(x.tipo)) { ignorados++; continue; }
    const i = db.imoveis.findIndex(y => y.ref === ref);
    const keep = i >= 0 ? { publicar: db.imoveis[i].publicar, revisado: db.imoveis[i].revisado, tags: db.imoveis[i].tags, criado: db.imoveis[i].criado } : { criado: now() };
    const bx = { ...x }; if (x.tags || keep.tags) bx.tags = x.tags || keep.tags; else delete bx.tags;
    const r = normImovel(bx, {});
    r.ref = ref; Object.assign(r, Object.fromEntries(Object.entries(keep).filter(([, v]) => v !== undefined)));
    r.flags = Array.isArray(x.flags) ? x.flags.map(f => clean(String(f), 80)).slice(0, 10) : [];
    if (i >= 0) { db.imoveis[i] = r; atualizados++; } else { db.imoveis.push(r); novos++; }
  }
  log(c.u, 'imovel.importacao', `${novos} novos, ${atualizados} atualizados`, replace ? 'substituindo tudo' : 'mesclando');
  await save();
  return { novos, atualizados, ignorados, total: db.imoveis.length };
}, can.admin);

R('GET', '/api/leads', async () => ({ itens: db.leads }), can.edit);
function normLead(b, base = {}) {
  const l = { ...base };
  ['nome', 'telefone', 'email', 'bairro', 'interesse', 'origem'].forEach(k => { if (k in b) l[k] = clean(b[k], 120); });
  if ('nota' in b) l.nota = clean(b.nota, 2000);
  if ('orcamento' in b) l.orcamento = num(b.orcamento);
  if ('dorm' in b) l.dorm = num(b.dorm);
  if ('refs' in b) l.refs = (Array.isArray(b.refs) ? b.refs : String(b.refs || '').split(',')).map(x => clean(String(x), 40)).filter(Boolean).slice(0, 12);
  if ('stage' in b && STAGES.includes(b.stage)) l.stage = b.stage;
  l.atualizado = now();
  return l;
}
R('POST', '/api/leads', async (c) => {
  const l = normLead(c.b); if (!l.nome) throw Object.assign(new Error('Informe o nome'), { code: 400 });
  l.id = uid(); l.stage = l.stage || 'novo'; l.origem = l.origem || 'manual'; l.criado = now();
  db.leads.push(l); log(c.u, 'lead.criado', l.nome); await save(); return { item: l };
}, can.edit);
R('PUT', '/api/leads/([\\w-]+)', async (c) => {
  const i = db.leads.findIndex(x => x.id === c.m[1]);
  if (i < 0) throw Object.assign(new Error('Lead não encontrado'), { code: 404 });
  const antes = db.leads[i].stage;
  db.leads[i] = normLead(c.b, db.leads[i]);
  if (antes !== db.leads[i].stage) log(c.u, 'lead.etapa', db.leads[i].nome, `${antes} → ${db.leads[i].stage}`);
  await save(); return { item: db.leads[i] };
}, can.edit);
R('DELETE', '/api/leads/([\\w-]+)', async (c) => {
  const l = db.leads.find(x => x.id === c.m[1]);
  if (!l) throw Object.assign(new Error('Lead não encontrado'), { code: 404 });
  db.leads = db.leads.filter(x => x.id !== c.m[1]); log(c.u, 'lead.excluido', l.nome); await save(); return { ok: true };
}, can.admin);

R('GET', '/api/config', async () => ({ config: db.config }), can.edit);
R('PUT', '/api/config', async (c) => {
  const w = clean(String(c.b.whats || ''), 20).replace(/\D/g, '');
  if (w && (w.length < 12 || w.length > 13 || !w.startsWith('55'))) throw Object.assign(new Error('WhatsApp: use DDI 55 + DDD + número, só dígitos (ex.: 5547999999999)'), { code: 400 });
  db.config = { whats: w, ig: clean(c.b.ig, 40).replace(/^@/, '') || 'morebem_bc', creci: clean(c.b.creci, 40), corretor: clean(c.b.corretor, 80) };
  log(c.u, 'config.alterada', ''); await save(); return { config: db.config };
}, can.admin);

R('GET', '/api/users', async () => ({ itens: db.users.map(pubUser), convites: db.invites.filter(i => !i.usado && new Date(i.expira) > new Date()).map(i => ({ token: i.token, email: i.email, role: i.role, expira: i.expira })) }), can.team);
R('POST', '/api/users/invite', async (c) => {
  const email = clean(c.b.email, 120).toLowerCase();
  if (!/^\S+@\S+\.\S+$/.test(email)) throw Object.assign(new Error('E-mail inválido'), { code: 400 });
  if (!ROLES.includes(c.b.role)) throw Object.assign(new Error('Papel inválido'), { code: 400 });
  if (db.users.some(u => u.email === email)) throw Object.assign(new Error('Já existe usuário com esse e-mail'), { code: 409 });
  db.invites = db.invites.filter(i => !(i.email === email && !i.usado));
  const inv = { token: crypto.randomBytes(24).toString('base64url'), email, role: c.b.role, expira: new Date(Date.now() + INVITE_MS).toISOString() };
  db.invites.push(inv); log(c.u, 'convite.criado', email, c.b.role); await save(); return { token: inv.token };
}, can.team);
R('DELETE', '/api/users/invite/([\\w-]+)', async (c) => {
  db.invites = db.invites.filter(i => i.token !== c.m[1]); log(c.u, 'convite.cancelado', ''); await save(); return { ok: true };
}, can.team);
R('PUT', '/api/users/([\\w-]+)', async (c) => {
  const u = db.users.find(x => x.id === c.m[1]);
  if (!u) throw Object.assign(new Error('Usuário não encontrado'), { code: 404 });
  if (u.id === c.u.id) throw Object.assign(new Error('Você não pode alterar o próprio papel ou acesso'), { code: 400 });
  if ('role' in c.b) { if (!ROLES.includes(c.b.role)) throw Object.assign(new Error('Papel inválido'), { code: 400 }); u.role = c.b.role; }
  if ('ativo' in c.b) u.ativo = !!c.b.ativo;
  log(c.u, 'usuario.alterado', u.email, `${u.role}${u.ativo === false ? ', desativado' : ''}`); await save(); return { user: pubUser(u) };
}, can.team);

/* servidor */
const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, 'http://x');
    const p = url.pathname;
    if (p.startsWith('/api/')) {
      res.setHeader('Cache-Control', 'no-store');
      res.setHeader('X-Frame-Options', 'DENY');
      if (req.method !== 'GET' && req.method !== 'HEAD' && !/application\/json/.test(req.headers['content-type'] || '')) return send(res, 415, { erro: 'Use application/json' });
      for (const r of routes) {
        if (r.method !== req.method) continue;
        const m = p.match(r.re);
        if (!m) continue;
        const u = userOf(req);
        if (r.auth && !u) return send(res, 401, { erro: 'Sessão expirada. Entre novamente.' });
        if (r.auth && !r.auth(u)) return send(res, 403, { erro: 'Sem permissão para esta ação' });
        const b = req.method === 'GET' || req.method === 'DELETE' ? {} : await body(req);
        const out = await r.fn({ u, b, m, q: url.searchParams, ip: ipOf(req) }, req, res);
        return send(res, 200, out);
      }
      return send(res, 404, { erro: 'Rota não encontrada' });
    }
    if (req.method !== 'GET' && req.method !== 'HEAD') return send(res, 405, 'Método não permitido');
    if (p === '/imoveis-publico.json') {
      if (!db.imoveis.length) return serveFile(res, 'imoveis-publico.json', { 'Cache-Control': 'public, max-age=60' });
      return send(res, 200, db.imoveis.filter(isPublic).map(toPublic), { 'Cache-Control': 'public, max-age=60' });
    }
    if (p === '/' || p === '/index.html') return serveFile(res, 'index.html');
    if (p === '/admin') { res.writeHead(302, { Location: '/admin/' }); return res.end(); }
    if (p === '/admin/' || p === '/admin/index.html') return serveFile(res, 'admin/index.html', { 'X-Frame-Options': 'DENY', 'Cache-Control': 'no-store' });
    if (p === '/healthz') return send(res, 200, 'ok');
    return send(res, 404, 'Não encontrado');
  } catch (e) {
    const code = e.code && Number.isInteger(e.code) ? e.code : 500;
    if (code === 500) console.error(e);
    send(res, code, { erro: code === 500 ? 'Erro interno' : e.message });
  }
});

async function seed() {
  if (db.users.length) return;
  const email = (process.env.ADMIN_EMAIL || 'admin@morebem.local').toLowerCase();
  let pw = process.env.ADMIN_PASSWORD, gerada = false;
  if (!pw) { pw = crypto.randomBytes(9).toString('base64url'); gerada = true; }
  db.users.push({ id: uid(), email, nome: 'Michel Leal', role: 'superadmin', ativo: true, criado: now(), ...hashPw(pw) });
  await save();
  console.log(`Superadmin criado: ${email}` + (gerada ? `  senha provisória: ${pw}  (troque no primeiro acesso, em Configurações)` : ''));
}

if (require.main === module) {
  loadDb().then(seed).then(() => server.listen(PORT, () => console.log('Morebem em http://localhost:' + PORT)));
}
module.exports = { toPublic, isPublic, deriveTags };
