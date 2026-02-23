const express = require('express');
const cors = require('cors');
const multer = require('multer');
const fs = require('fs');
const fsp = require('fs').promises;
const path = require('path');
const unzipper = require('unzipper');
const acorn = require('acorn');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');

const app = express();
app.use(cors());
app.use(express.json({limit: '5mb'}));

const PORT = process.env.PORT || 3000;
const STORAGE = path.join(__dirname, 'projects');
if (!fs.existsSync(STORAGE)) fs.mkdirSync(STORAGE, { recursive: true });

const USERS_FILE = path.join(__dirname, 'users.json');
if (!fs.existsSync(USERS_FILE)) fs.writeFileSync(USERS_FILE, JSON.stringify({}), 'utf8');

const JWT_SECRET = process.env.JWT_SECRET || 'infinix0_dev_secret';

async function readUsers() {
  try {
    const raw = await fsp.readFile(USERS_FILE, 'utf8');
    return JSON.parse(raw || '{}');
  } catch (e) { return {}; }
}

async function writeUsers(obj) {
  await fsp.writeFile(USERS_FILE, JSON.stringify(obj, null, 2), 'utf8');
}

const PROJECTS_FILE = path.join(__dirname, 'projects.json');
if (!fs.existsSync(PROJECTS_FILE)) fs.writeFileSync(PROJECTS_FILE, JSON.stringify({}), 'utf8');

async function readProjects() { try { const raw = await fsp.readFile(PROJECTS_FILE,'utf8'); return JSON.parse(raw||'{}'); } catch(e){ return {}; } }
async function writeProjects(obj) { await fsp.writeFile(PROJECTS_FILE, JSON.stringify(obj,null,2),'utf8'); }

const upload = multer({ dest: path.join(__dirname, 'tmp') });

function safeJoin(base, target) {
  const targetPath = path.join(base, target);
  if (!targetPath.startsWith(base)) throw new Error('Invalid path');
  return targetPath;
}

app.post('/projects/create', async (req, res) => {
  try {
    return res.status(400).json({ error: 'use authenticated endpoint /projects/create-auth' });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.post('/projects/create-auth', authMiddleware, async (req,res)=>{
  try{
    const { name } = req.body;
    if(!name) return res.status(400).json({ error: 'name required' });
    const dir = safeJoin(STORAGE, name);
    await fsp.mkdir(dir, { recursive: true });
    const projects = await readProjects();
    projects[name] = { owner: req.user.username, createdAt: Date.now() };
    await writeProjects(projects);
    res.json({ ok:true, path:`/projects/${name}` });
  }catch(err){ res.status(500).json({ error: err.message }); }
});

// auth middleware to protect project routes
function authMiddleware(req, res, next) {
  const auth = req.headers.authorization || req.headers.Authorization;
  if (!auth || !auth.startsWith('Bearer ')) return res.status(401).json({ error: 'missing token' });
  const token = auth.slice(7);
  try {
    const data = jwt.verify(token, JWT_SECRET);
    req.user = data;
    return next();
  } catch (e) {
    return res.status(401).json({ error: 'invalid token' });
  }
}

// --- AUTH endpoints ---
app.post('/auth/register', async (req, res) => {
  try {
    const { username, password, helpHint } = req.body;
    if (!username || !password) return res.status(400).json({ error: 'username and password required' });
    const users = await readUsers();
    if (users[username]) return res.status(400).json({ error: 'username exists' });
    const hash = await bcrypt.hash(password, 10);
    users[username] = { passwordHash: hash, helpHint: helpHint || '' };
    await writeUsers(users);
    res.json({ ok: true });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.post('/auth/login', async (req, res) => {
  try {
    const { username, password } = req.body;
    if (!username || !password) return res.status(400).json({ error: 'username and password required' });
    const users = await readUsers();
    const u = users[username];
    if (!u) return res.status(400).json({ error: 'invalid credentials' });
    const ok = await bcrypt.compare(password, u.passwordHash);
    if (!ok) return res.status(400).json({ error: 'invalid credentials' });
    const token = jwt.sign({ username }, JWT_SECRET, { expiresIn: '7d' });
    res.json({ ok: true, token, username });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.get('/auth/help', async (req, res) => {
  try {
    const username = req.query.username;
    if (!username) return res.status(400).json({ error: 'username query required' });
    const users = await readUsers();
    const u = users[username];
    if (!u) return res.status(404).json({ error: 'user not found' });
    // Prototype: return help hint if set
    if (u.helpHint && u.helpHint.length) return res.json({ ok: true, helpHint: u.helpHint });
    return res.json({ ok: true, helpHint: null });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// --- Password reset (prototype: code-based) ---
function makeResetCode() {
  return Math.floor(100000 + Math.random() * 900000).toString();
}

app.post('/auth/request-reset', async (req, res) => {
  try {
    const { username } = req.body;
    if (!username) return res.status(400).json({ error: 'username required' });
    const users = await readUsers();
    const u = users[username];
    if (!u) return res.status(404).json({ error: 'user not found' });
    const code = makeResetCode();
    const expiresAt = Date.now() + 15 * 60 * 1000; // 15 minutes
    u.resetCode = code;
    u.resetExpires = expiresAt;
    await writeUsers(users);
    // In a real app we would email the code. For prototype we return it in the response.
    res.json({ ok: true, resetCode: code, expiresAt });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.post('/auth/reset', async (req, res) => {
  try {
    const { username, code, newPassword } = req.body;
    if (!username || !code || !newPassword) return res.status(400).json({ error: 'username, code and newPassword required' });
    const users = await readUsers();
    const u = users[username];
    if (!u) return res.status(404).json({ error: 'user not found' });
    if (!u.resetCode || !u.resetExpires) return res.status(400).json({ error: 'no reset requested' });
    if (Date.now() > u.resetExpires) return res.status(400).json({ error: 'code expired' });
    if (u.resetCode !== code) return res.status(400).json({ error: 'invalid code' });
    const hash = await bcrypt.hash(newPassword, 10);
    u.passwordHash = hash;
    delete u.resetCode; delete u.resetExpires;
    await writeUsers(users);
    res.json({ ok: true });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.post('/projects/:name/upload-zip', authMiddleware, ownerMiddleware, upload.single('zip'), async (req, res) => {
  try {
    const name = req.params.name;
    const dir = safeJoin(STORAGE, name);
    if (!fs.existsSync(dir)) await fsp.mkdir(dir, { recursive: true });
    const file = req.file;
    if (!file) return res.status(400).json({ error: 'zip file required' });
    const stream = fs.createReadStream(file.path).pipe(unzipper.Extract({ path: dir }));
    stream.on('close', async () => {
      await fsp.unlink(file.path).catch(()=>{});
      res.json({ ok: true });
    });
    stream.on('error', (e) => res.status(500).json({ error: e.message }));
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// owner check middleware
async function ownerMiddleware(req,res,next){
  try{
    const name = req.params.name || req.body.name;
    if(!name) return res.status(400).json({ error: 'project name required' });
    const projects = await readProjects();
    const p = projects[name];
    if(!p) return res.status(404).json({ error: 'project not found' });
    if(p.owner !== req.user.username) return res.status(403).json({ error: 'not project owner' });
    return next();
  }catch(e){ return res.status(500).json({ error: e.message }); }
}

async function listFilesRecursive(rootDir) {
  const results = [];
  async function walk(dir) {
    const entries = await fsp.readdir(dir, { withFileTypes: true });
    for (const ent of entries) {
      const full = path.join(dir, ent.name);
      const rel = path.relative(rootDir, full);
      if (ent.isDirectory()) {
        results.push({ type: 'dir', path: rel });
        await walk(full);
      } else {
        results.push({ type: 'file', path: rel });
      }
    }
  }
  await walk(rootDir);
  return results;
}

app.get('/projects/:name/files', authMiddleware, ownerMiddleware, async (req, res) => {
  try {
    const name = req.params.name;
    const dir = safeJoin(STORAGE, name);
    if (!fs.existsSync(dir)) return res.status(404).json({ error: 'project not found' });
    const list = await listFilesRecursive(dir);
    res.json({ ok: true, files: list });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/projects/:name/file', authMiddleware, ownerMiddleware, async (req, res) => {
  try {
    const name = req.params.name;
    const p = req.query.path;
    if (!p) return res.status(400).json({ error: 'path query required' });
    const dir = safeJoin(STORAGE, name);
    const full = safeJoin(dir, p);
    if (!fs.existsSync(full)) return res.status(404).json({ error: 'file not found' });
    const data = await fsp.readFile(full, 'utf8');
    res.json({ ok: true, content: data });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/projects/:name/save-file', authMiddleware, ownerMiddleware, async (req, res) => {
  try {
    const name = req.params.name;
    const { path: relPath, content } = req.body;
    if (!relPath) return res.status(400).json({ error: 'path required' });
    const dir = safeJoin(STORAGE, name);
    const full = safeJoin(dir, relPath);
    await fsp.mkdir(path.dirname(full), { recursive: true });
    await fsp.writeFile(full, content || '', 'utf8');
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/lint', async (req, res) => {
  try {
    const { content, type } = req.body;
    if (!content) return res.status(400).json({ error: 'content required' });
    const out = { ok: true, errors: [] };
    if (type === 'js') {
      try {
        acorn.parse(content, { ecmaVersion: 'latest', sourceType: 'module' });
      } catch (err) {
        out.errors.push({ message: err.message, loc: err.loc || null });
      }
    } else if (type === 'html') {
      // very simple tag balance check
      const selfClosing = new Set(['area','base','br','col','embed','hr','img','input','link','meta','param','source','track','wbr']);
      const tagRe = /<\s*\/??\s*([a-zA-Z0-9\-]+)[^>]*>/g;
      const stack = [];
      let m;
      let line = 1;
      const lines = content.split(/\r?\n/);
      // iterate by matches while tracking position
      while ((m = tagRe.exec(content)) !== null) {
        const raw = m[0];
        const tag = m[1].toLowerCase();
        const isClosing = /^<\s*\//.test(raw);
        const isSelf = raw.endsWith('/>') || selfClosing.has(tag);
        if (!isClosing && !isSelf) {
          stack.push({ tag, idx: m.index });
        } else if (isClosing) {
          if (stack.length === 0) {
            out.errors.push({ message: `Tag de cierre sin apertura: </${tag}>`, pos: m.index });
            break;
          }
          const last = stack.pop();
          if (last.tag !== tag) {
            out.errors.push({ message: `Etiqueta cerrada incorrecta: expected </${last.tag}> but found </${tag}>`, pos: m.index });
            break;
          }
        }
      }
      if (stack.length > 0 && out.errors.length === 0) {
        out.errors.push({ message: `Falta cerrar: <${stack[stack.length-1].tag}>`, pos: stack[stack.length-1].idx });
      }
    } else {
      out.warnings = ['Lint no implementado para este tipo, solo js/html'];
    }
    res.json(out);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.use('/static', express.static(STORAGE));

// Servir frontend estático (interfaz) desde la carpeta infinix0-frontend
const FRONTEND_DIR = path.join(__dirname, '..', 'infinix0-frontend');
if (fs.existsSync(FRONTEND_DIR)) {
  app.use('/', express.static(FRONTEND_DIR));
}

app.listen(PORT, () => {
  console.log(`Infinix0 backend listening on http://localhost:${PORT}`);
});
