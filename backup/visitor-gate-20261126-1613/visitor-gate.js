/**
 * MT CNC-Group - Visitor Gate Pass
 *
 * Flow:  Entry applied (Security at gate, or host pre-registers)
 *        -> Host (requester) approves  [Emp Code + last 4 digits of registered mobile]
 *           or Security records the host's approval taken on intercom/phone
 *        -> Security allows the visitor inside (ID seen, pass/badge issued)
 *        -> Visitor surrenders the pass at the Security gate before going out
 *
 * Data: runtime/visitor-register.json (atomic writes, .bak copy)
 *       runtime/visitor-gate-auth.json (bcrypt hash of the Security gate password)
 * Only the last 4 characters of a visitor's ID document are stored.
 */
const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const STATUSES = ['Pending Approval', 'Approved', 'Inside', 'Checked Out', 'Rejected', 'Cancelled'];
const FINAL = new Set(['Checked Out', 'Rejected', 'Cancelled']);
const ID_TYPES = ['Aadhaar', 'PAN', 'Driving Licence', 'Voter ID', 'Passport', 'Company ID', 'Other Govt ID'];
const PURPOSES = ['Official meeting', 'Customer visit / audit', 'Vendor / supplier', 'Interview', 'Service / maintenance', 'Contractor work', 'Material delivery / pickup', 'Government / statutory', 'Training', 'Personal', 'Other'];
const UNITS = ['UNIT 1', 'UNIT 2', 'UNIT 2A', 'UNIT 3', 'UNIT 4', 'MPIPL', 'CORPORATE'];
const VEHICLES = ['None', 'Two-wheeler', 'Car', 'Van / Truck', 'Other'];
const ITEMS = ['Laptop', 'Camera / mobile with camera', 'Tools', 'Material / samples', 'Storage media (USB / HDD)', 'Other'];
const ITEMS_NEED_DETAIL = new Set(['Laptop', 'Tools', 'Material / samples', 'Storage media (USB / HDD)', 'Other']);

const ctrl = /[\u0000-\u001f\u007f]/;
const text = (v, min, max) => typeof v === 'string' && v.trim().length >= min && v.length <= max && !ctrl.test(v);
const optText = (v, max) => v == null || v === '' || text(v, 0, max);
const clean = (v) => (typeof v === 'string' ? v.trim().replace(/\s+/g, ' ') : '');
const pad = (n) => String(n).padStart(2, '0');
const localDate = (d = new Date()) => `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
const isDate = (v) => typeof v === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(v) && localDate(new Date(v + 'T00:00:00')) === v;
const isTime = (v) => typeof v === 'string' && /^([01]\d|2[0-3]):[0-5]\d$/.test(v);
const addDays = (iso, n) => { const d = new Date(iso + 'T00:00:00'); d.setDate(d.getDate() + n); return localDate(d); };

module.exports = function createVisitorRouter({ verifyToken, requireAdmin, dataDir, jwtSecret, employeeRows, employeeColumns }) {
  const router = express.Router();
  const REGISTER = path.join(dataDir, 'visitor-register.json');
  const GATE_AUTH = path.join(dataDir, 'visitor-gate-auth.json');
  const RETENTION_DAYS = Math.max(30, Number(process.env.VISITOR_RETENTION_DAYS) || 365);
  fs.mkdirSync(dataDir, { recursive: true });

  /* ---------- employees (hosts) ---------- */
  const col = (name) => employeeColumns.indexOf(name);
  const C = { no: col('EmpNo'), name: col('EmpName'), div: col('Division'), dept: col('Department'), desig: col('Designation'), mob: col('Mobile No'), wa: col('Watsapp No') };
  const hosts = new Map();
  for (const r of employeeRows) {
    const no = String(r[C.no] || '').trim();
    if (!/^\d{8}$/.test(no)) continue;
    const digits = [r[C.mob], r[C.wa]].map((m) => String(m || '').replace(/\D/g, '')).filter((m) => m.length >= 10);
    hosts.set(no, {
      emp_no: no, name: String(r[C.name] || '').trim(), department: String(r[C.dept] || '').trim(),
      unit: String(r[C.div] || '').trim(), designation: String(r[C.desig] || '').trim(),
      last4: digits.map((m) => m.slice(-4))
    });
  }
  const publicHost = (h) => ({ emp_no: h.emp_no, name: h.name, department: h.department, unit: h.unit, designation: h.designation });

  /* ---------- storage ---------- */
  const atomicWrite = (file, obj) => {
    const tmp = `${file}.${process.pid}.${crypto.randomBytes(6).toString('hex')}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(obj, null, 1) + '\n', { encoding: 'utf8', flag: 'wx', mode: 0o600 });
    try {
      if (fs.existsSync(file)) fs.copyFileSync(file, file + '.bak');
      fs.renameSync(tmp, file);
    } catch (err) { try { fs.unlinkSync(tmp); } catch (_) {} throw err; }
  };
  let state = { version: 1, visits: [] };
  let loadError = null;
  try {
    if (fs.existsSync(REGISTER)) {
      const parsed = JSON.parse(fs.readFileSync(REGISTER, 'utf8'));
      if (!parsed || parsed.version !== 1 || !Array.isArray(parsed.visits) ||
          parsed.visits.some((v) => !v || typeof v.id !== 'string' || !STATUSES.includes(v.status))) throw new Error('invalid');
      state = parsed;
    }
  } catch (_) { loadError = 'Visitor register file is invalid. Restore runtime/visitor-register.json.bak and restart.'; }

  const prune = () => {
    const cutoff = addDays(localDate(), -RETENTION_DAYS);
    state.visits = state.visits.filter((v) => !FINAL.has(v.status) || v.visit_date >= cutoff);
  };
  const save = () => { prune(); atomicWrite(REGISTER, state); };

  let gate = { hash: '', tokenVersion: 0 };
  try { if (fs.existsSync(GATE_AUTH)) gate = JSON.parse(fs.readFileSync(GATE_AUTH, 'utf8')); } catch (_) { gate = { hash: '', tokenVersion: 0 }; }
  const gateConfigured = () => /^\$2[aby]\$\d\d\$[./A-Za-z0-9]{53}$/.test(gate.hash || '');

  /* ---------- sessions ---------- */
  const readCookie = (req, name) => {
    const item = (req.headers.cookie || '').split(';').map((p) => p.trim()).find((p) => p.startsWith(name + '='));
    return item ? item.slice(name.length + 1) : '';
  };
  const cookieFlags = () => `; Path=/; HttpOnly; SameSite=Strict${process.env.COOKIE_SECURE === 'true' ? '; Secure' : ''}`;
  const gateSession = (req) => {
    const token = readCookie(req, 'mt_gate_session');
    if (!token) return null;
    try {
      const d = jwt.verify(token, jwtSecret);
      if (d.auth_source !== 'gate' || d.role !== 'security-gate' || d.tv !== gate.tokenVersion) return null;
      return { guard: String(d.guard || 'Security') };
    } catch (_) { return null; }
  };
  const isAdmin = (req) => !!(req.user && req.user.role === 'admin');
  const requireGate = (req, res, next) => {
    if (loadError) return res.status(503).json({ success: false, message: loadError });
    const g = gateSession(req);
    if (g) { req.gate = g; return next(); }
    if (isAdmin(req)) { req.gate = { guard: 'Admin' }; return next(); }
    return res.status(401).json({ success: false, gateLogin: true, message: 'Security gate login required.' });
  };
  const notBroken = (req, res, next) => loadError ? res.status(503).json({ success: false, message: loadError }) : next();

  /* ---------- rate limits (keyed by client IP behind IIS, and by Emp Code) ---------- */
  const buckets = new Map();
  const limited = (key, max, windowMs) => {
    const now = Date.now();
    let b = buckets.get(key);
    if (!b || now >= b.reset) { b = { n: 0, reset: now + windowMs }; buckets.set(key, b); }
    if (buckets.size > 5000) for (const [k, v] of buckets) if (now >= v.reset) buckets.delete(k);
    b.n += 1;
    return b.n > max;
  };
  const hostFails = new Map();
  const verifyHost = (req) => {
    const empNo = String(req.body && req.body.empNo || '').trim();
    const last4 = String(req.body && req.body.last4 || '').trim();
    if (!/^\d{8}$/.test(empNo) || !/^\d{4}$/.test(last4)) return { error: 'Enter your 8-digit Emp Code and the last 4 digits of your registered mobile number.', code: 400 };
    if (limited('hv:' + req.ip, 60, 15 * 60 * 1000)) return { error: 'Too many attempts from this computer. Try again in 15 minutes.', code: 429 };
    const f = hostFails.get(empNo);
    if (f && f.until > Date.now()) return { error: 'This Emp Code is locked for 15 minutes after wrong attempts. Ask Security to take your approval on intercom.', code: 429 };
    const host = hosts.get(empNo);
    if (!host) return { error: 'Emp Code not found in the employee master.', code: 404 };
    if (!host.last4.length) return { error: 'No mobile number is registered for this Emp Code. Ask HR to update it, or approve on intercom with Security.', code: 409 };
    const ok = host.last4.some((x) => crypto.timingSafeEqual(Buffer.from(x), Buffer.from(last4)));
    if (!ok) {
      const n = (f && f.until <= Date.now() ? 0 : (f ? f.n : 0)) + 1;
      hostFails.set(empNo, { n, until: n >= 5 ? Date.now() + 15 * 60 * 1000 : 0 });
      return { error: `Emp Code and mobile digits do not match.${n >= 5 ? ' Locked for 15 minutes.' : ''}`, code: 403 };
    }
    hostFails.delete(empNo);
    return { host };
  };

  /* ---------- validation of the mandatory visitor details ---------- */
  function validateVisitor(b, { forceToday }) {
    const e = [];
    const today = localDate();
    const v = {
      visitor_name: clean(b.visitor_name), mobile: String(b.mobile || '').replace(/[\s\-()]/g, ''),
      email: clean(b.email).toLowerCase(), company: clean(b.company), designation: clean(b.designation),
      address: clean(b.address), nationality: b.nationality === 'Foreign' ? 'Foreign' : 'Indian', country: clean(b.country),
      id_type: b.id_type, id_last4: String(b.id_last4 || '').trim().toUpperCase(),
      persons_count: Number(b.persons_count), companions: clean(b.companions),
      purpose: b.purpose, purpose_detail: clean(b.purpose_detail),
      visit_unit: b.visit_unit, area: clean(b.area),
      visit_date: forceToday ? today : b.visit_date, expected_in: b.expected_in, expected_out: b.expected_out,
      vehicle_type: b.vehicle_type || 'None', vehicle_no: clean(b.vehicle_no).toUpperCase(),
      items: Array.isArray(b.items) ? b.items.filter((x) => ITEMS.includes(x)) : [], items_detail: clean(b.items_detail),
      emergency_contact: clean(b.emergency_contact),
      safety_ack: b.safety_ack === true, privacy_consent: b.privacy_consent === true
    };
    if (!text(v.visitor_name, 2, 80) || !/^[\p{L} .'\-]+$/u.test(v.visitor_name)) e.push('Visitor name (letters only, 2-80)');
    if (!/^\+?\d{10,15}$/.test(v.mobile)) e.push('Mobile number (10-15 digits)');
    if (v.email && !/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(v.email)) e.push('E-mail');
    if (!text(v.company, 2, 120)) e.push('Company / organisation');
    if (!optText(v.designation, 80)) e.push('Designation');
    if (!text(v.address, 3, 200)) e.push('Address / city');
    if (v.nationality === 'Foreign' && !text(v.country, 2, 60)) e.push('Country (foreign national)');
    if (!ID_TYPES.includes(v.id_type)) e.push('ID proof type');
    if (v.nationality === 'Foreign' && v.id_type !== 'Passport') e.push('Foreign nationals must show a Passport');
    if (!/^[A-Z0-9]{4}$/.test(v.id_last4)) e.push('ID number - last 4 characters');
    if (!Number.isInteger(v.persons_count) || v.persons_count < 1 || v.persons_count > 50) e.push('Number of persons (1-50)');
    if (v.persons_count > 1 && !text(v.companions, 2, 600)) e.push('Names of accompanying persons');
    if (!PURPOSES.includes(v.purpose)) e.push('Purpose of visit');
    if (!text(v.purpose_detail, 3, 300)) e.push('Purpose details');
    if (!UNITS.includes(v.visit_unit)) e.push('Unit to visit');
    if (!optText(v.area, 120)) e.push('Area / department to visit');
    if (!isDate(v.visit_date) || v.visit_date < today || v.visit_date > addDays(today, 30)) e.push('Visit date (today to 30 days ahead)');
    if (!isTime(v.expected_in) || !isTime(v.expected_out) || v.expected_out <= v.expected_in) e.push('Expected in / out time (out after in)');
    if (!VEHICLES.includes(v.vehicle_type)) e.push('Vehicle type');
    if (v.vehicle_type !== 'None' && !/^[A-Z0-9][A-Z0-9 \-]{3,14}$/.test(v.vehicle_no)) e.push('Vehicle number');
    if (v.vehicle_type === 'None') v.vehicle_no = '';
    if (v.items.some((x) => ITEMS_NEED_DETAIL.has(x)) && !text(v.items_detail, 3, 400)) e.push('Details / serial numbers of items carried');
    if (!optText(v.emergency_contact, 80)) e.push('Emergency contact');
    if (!v.safety_ack) e.push('Safety rules acknowledgement');
    if (!v.privacy_consent) e.push('Visitor consent to record details');
    return { v, errors: e };
  }

  const now = () => new Date().toISOString();
  const newPassNo = (date) => {
    const prefix = 'VP-' + date.replace(/-/g, '').slice(2) + '-';
    const n = state.visits.filter((x) => x.pass_no && x.pass_no.startsWith(prefix)).length + 1;
    return prefix + String(n).padStart(3, '0');
  };
  const find = (id) => state.visits.find((x) => x.id === id);
  const emit = (req, evt, payload) => { const io = req.app.get('io'); if (io) io.emit(evt, payload); };
  const commit = (req, res, record, undo, extra = {}) => {
    try { save(); } catch (_) { undo(); return res.status(500).json({ success: false, message: 'Could not save. Check that the server can write to the runtime folder.' }); }
    emit(req, 'visitor:changed', { id: record.id, status: record.status });
    return res.json({ success: true, data: record, ...extra });
  };
  const snapshot = (r) => JSON.parse(JSON.stringify(r));
  const restore = (r, snap) => { for (const k of Object.keys(r)) delete r[k]; Object.assign(r, snap); };
  const hostView = (r) => {
    const { history, ...rest } = r;
    return rest;
  };
  const overstay = (r) => r.status === 'Inside' && (localDate() > r.visit_date || `${pad(new Date().getHours())}:${pad(new Date().getMinutes())}` > r.expected_out);
  const withFlags = (r) => ({ ...r, overstay: overstay(r) });

  /* ======================= routes ======================= */
  router.get('/options', verifyToken, (req, res) => res.json({ success: true, idTypes: ID_TYPES, purposes: PURPOSES, units: UNITS, vehicles: VEHICLES, items: ITEMS, today: localDate() }));

  router.get('/hosts', verifyToken, (req, res) => {
    const q = clean(String(req.query.q || '')).toLowerCase();
    if (q.length < 2 || q.length > 60) return res.json({ success: true, data: [] });
    const data = [];
    for (const h of hosts.values()) {
      if (h.emp_no.includes(q) || h.name.toLowerCase().includes(q)) data.push(publicHost(h));
      if (data.length >= 15) break;
    }
    res.json({ success: true, data });
  });

  /* ----- Security gate login ----- */
  router.get('/gate/status', verifyToken, (req, res) => {
    const g = gateSession(req);
    res.json({ success: true, configured: gateConfigured(), authenticated: !!g, guard: g ? g.guard : null, admin: isAdmin(req) });
  });
  router.post('/gate/login', verifyToken, async (req, res) => {
    if (limited('gl:' + req.ip, 10, 15 * 60 * 1000)) return res.status(429).json({ success: false, message: 'Too many login attempts. Try again in 15 minutes.' });
    if (!gateConfigured()) return res.status(409).json({ success: false, message: 'The Security gate password has not been set. Ask the IT Admin to set it on this page.' });
    const guard = clean(req.body.guardName);
    if (!text(guard, 2, 60)) return res.status(400).json({ success: false, message: 'Enter the security guard name on duty.' });
    const pw = typeof req.body.password === 'string' ? req.body.password : '';
    if (!pw || pw.length > 72 || !(await bcrypt.compare(pw, gate.hash))) return res.status(403).json({ success: false, message: 'Wrong Security gate password.' });
    const token = jwt.sign({ auth_source: 'gate', role: 'security-gate', tv: gate.tokenVersion, guard }, jwtSecret, { expiresIn: '12h' });
    res.setHeader('Set-Cookie', `mt_gate_session=${token}${cookieFlags()}; Max-Age=43200`);
    res.json({ success: true, guard });
  });
  router.post('/gate/logout', verifyToken, (req, res) => {
    res.setHeader('Set-Cookie', `mt_gate_session=${cookieFlags()}; Max-Age=0`);
    res.json({ success: true });
  });
  router.post('/gate/password', verifyToken, requireAdmin, async (req, res) => {
    const pw = typeof req.body.password === 'string' ? req.body.password : '';
    if (pw.length < 8 || pw.length > 72 || !/[A-Za-z]/.test(pw) || !/\d/.test(pw)) return res.status(400).json({ success: false, message: 'Use at least 8 characters with letters and numbers.' });
    const next = { hash: await bcrypt.hash(pw, 12), tokenVersion: (gate.tokenVersion || 0) + 1, updated_at: now() };
    try { atomicWrite(GATE_AUTH, next); } catch (_) { return res.status(500).json({ success: false, message: 'Password could not be saved to the runtime folder.' }); }
    gate = next;
    res.json({ success: true, message: 'Security gate password saved. Any open gate sessions were signed out.' });
  });

  /* ----- Host (requester) ----- */
  router.post('/host/my-visitors', verifyToken, notBroken, (req, res) => {
    const r = verifyHost(req);
    if (r.error) return res.status(r.code).json({ success: false, message: r.error });
    const from = addDays(localDate(), -30);
    const data = state.visits.filter((v) => v.host.emp_no === r.host.emp_no && (v.visit_date >= from || !FINAL.has(v.status)))
      .sort((a, b) => b.created_at.localeCompare(a.created_at)).map((v) => withFlags(hostView(v)));
    res.json({ success: true, host: publicHost(r.host), data });
  });

  router.post('/host/pre-register', verifyToken, notBroken, (req, res) => {
    const r = verifyHost(req);
    if (r.error) return res.status(r.code).json({ success: false, message: r.error });
    const { v, errors } = validateVisitor(req.body.visitor || {}, { forceToday: false });
    if (errors.length) return res.status(400).json({ success: false, message: 'Please check: ' + errors.join(', ') + '.', fields: errors });
    const record = {
      id: crypto.randomBytes(12).toString('hex'), pass_no: newPassNo(v.visit_date), status: 'Approved', ...v,
      host: publicHost(r.host), created_by: 'Host pre-registration', created_at: now(),
      approval: { decision: 'Approved', method: 'Pre-registered by host (Emp Code + mobile verified)', by_emp_no: r.host.emp_no, by_name: r.host.name, at: now(), remarks: clean(req.body.remarks).slice(0, 300) },
      history: [{ at: now(), action: 'Pre-registered and approved by host', by: `${r.host.name} (${r.host.emp_no})` }]
    };
    state.visits.push(record);
    return commit(req, res, record, () => state.visits.pop());
  });

  router.post('/:id/host-decision', verifyToken, notBroken, (req, res) => {
    const r = verifyHost(req);
    if (r.error) return res.status(r.code).json({ success: false, message: r.error });
    const rec = find(req.params.id);
    if (!rec || rec.host.emp_no !== r.host.emp_no) return res.status(404).json({ success: false, message: 'Visitor request not found for this Emp Code.' });
    if (rec.status !== 'Pending Approval') return res.status(409).json({ success: false, message: `This request is already ${rec.status}.` });
    const decision = req.body.decision === 'approve' ? 'Approved' : req.body.decision === 'reject' ? 'Rejected' : null;
    const remarks = clean(req.body.remarks);
    if (!decision) return res.status(400).json({ success: false, message: 'Choose approve or reject.' });
    if (decision === 'Rejected' && !text(remarks, 3, 300)) return res.status(400).json({ success: false, message: 'Give a reason for rejecting.' });
    const snap = snapshot(rec);
    rec.status = decision;
    rec.approval = { decision, method: 'Host on intranet (Emp Code + mobile verified)', by_emp_no: r.host.emp_no, by_name: r.host.name, at: now(), remarks: remarks.slice(0, 300) };
    rec.history.push({ at: now(), action: `${decision} by host`, by: `${r.host.name} (${r.host.emp_no})` });
    return commit(req, res, rec, () => restore(rec, snap));
  });

  /* ----- Security gate ----- */
  router.get('/', verifyToken, requireGate, (req, res) => {
    const today = localDate();
    const date = isDate(req.query.date) ? req.query.date : today;
    const data = state.visits.filter((v) => v.visit_date === date || (date === today && !FINAL.has(v.status) && v.visit_date <= today))
      .sort((a, b) => (a.expected_in || '').localeCompare(b.expected_in || '') || a.created_at.localeCompare(b.created_at)).map(withFlags);
    const all = state.visits.filter((v) => v.visit_date === today || (!FINAL.has(v.status) && v.visit_date <= today)).map(withFlags);
    const stats = {
      pending: all.filter((v) => v.status === 'Pending Approval').length,
      approved: all.filter((v) => v.status === 'Approved').length,
      inside: all.filter((v) => v.status === 'Inside').length,
      persons_inside: all.filter((v) => v.status === 'Inside').reduce((s, v) => s + (v.persons_count || 1), 0),
      overstay: all.filter((v) => v.overstay).length,
      out_today: state.visits.filter((v) => v.status === 'Checked Out' && v.checkout && localDate(new Date(v.checkout.at)) === today).length
    };
    res.json({ success: true, date, guard: req.gate.guard, stats, data });
  });

  router.post('/', verifyToken, requireGate, (req, res) => {
    const host = hosts.get(String(req.body.host_emp_no || '').trim());
    const { v, errors } = validateVisitor(req.body, { forceToday: true });
    if (!host) errors.unshift('Host employee (person to meet)');
    if (errors.length) return res.status(400).json({ success: false, message: 'Please check: ' + errors.join(', ') + '.', fields: errors });
    const record = {
      id: crypto.randomBytes(12).toString('hex'), pass_no: newPassNo(v.visit_date), status: 'Pending Approval', ...v,
      host: publicHost(host), created_by: `Security gate - ${req.gate.guard}`, created_at: now(), approval: null,
      history: [{ at: now(), action: 'Entry applied at gate - waiting for host approval', by: req.gate.guard }]
    };
    state.visits.push(record);
    const out = commit(req, res, record, () => state.visits.pop());
    if (res.statusCode === 200) emit(req, 'visitor:waiting', { host_name: host.name, host_department: host.department, unit: v.visit_unit });
    return out;
  });

  router.post('/:id/gate-approve', verifyToken, requireGate, (req, res) => {
    const rec = find(req.params.id);
    if (!rec) return res.status(404).json({ success: false, message: 'Visitor not found.' });
    if (rec.status !== 'Pending Approval') return res.status(409).json({ success: false, message: `This request is already ${rec.status}.` });
    const approver = clean(req.body.approverName), ext = clean(req.body.intercomExt), remarks = clean(req.body.remarks);
    if (!text(approver, 2, 80)) return res.status(400).json({ success: false, message: 'Enter the name of the person who approved on the phone.' });
    if (!/^[0-9+\-\s]{3,15}$/.test(ext)) return res.status(400).json({ success: false, message: 'Enter the intercom extension or mobile number used.' });
    const snap = snapshot(rec);
    rec.status = 'Approved';
    rec.approval = { decision: 'Approved', method: `Intercom / phone, recorded by Security (${req.gate.guard})`, by_emp_no: '', by_name: approver, phone: ext, at: now(), remarks: remarks.slice(0, 300) };
    rec.history.push({ at: now(), action: `Approval taken on intercom ${ext} from ${approver}`, by: req.gate.guard });
    return commit(req, res, rec, () => restore(rec, snap));
  });

  router.post('/:id/check-in', verifyToken, requireGate, (req, res) => {
    const rec = find(req.params.id);
    if (!rec) return res.status(404).json({ success: false, message: 'Visitor not found.' });
    if (rec.status !== 'Approved') return res.status(409).json({ success: false, message: rec.status === 'Pending Approval' ? 'Host approval is required before allowing inside.' : `Cannot allow inside: status is ${rec.status}.` });
    if (rec.visit_date !== localDate()) return res.status(409).json({ success: false, message: `This pass is for ${rec.visit_date}, not today.` });
    if (req.body.idVerified !== true) return res.status(400).json({ success: false, message: 'Confirm that the original ID proof was checked.' });
    if (req.body.itemsChecked !== true) return res.status(400).json({ success: false, message: 'Confirm that the items carried were checked against the declaration.' });
    if (req.body.safetyBriefed !== true) return res.status(400).json({ success: false, message: 'Confirm that the safety rules were explained and PPE issued where needed.' });
    const badge = clean(req.body.badgeNo).toUpperCase();
    if (!/^[A-Z0-9\-]{1,15}$/.test(badge)) return res.status(400).json({ success: false, message: 'Enter the visitor badge / card number handed over.' });
    if (state.visits.some((v) => v.status === 'Inside' && v.checkin && v.checkin.badge_no === badge)) return res.status(409).json({ success: false, message: `Badge ${badge} is already with a visitor inside.` });
    const snap = snapshot(rec);
    rec.status = 'Inside';
    rec.checkin = { at: now(), badge_no: badge, guard: req.gate.guard, id_verified: true, items_checked: true, safety_briefed: true, remarks: clean(req.body.remarks).slice(0, 300) };
    rec.history.push({ at: now(), action: `Allowed inside, badge ${badge} issued`, by: req.gate.guard });
    return commit(req, res, rec, () => restore(rec, snap));
  });

  router.post('/:id/check-out', verifyToken, requireGate, (req, res) => {
    const rec = find(req.params.id);
    if (!rec) return res.status(404).json({ success: false, message: 'Visitor not found.' });
    if (rec.status !== 'Inside') return res.status(409).json({ success: false, message: `Cannot check out: status is ${rec.status}.` });
    if (req.body.passSurrendered !== true) return res.status(400).json({ success: false, message: 'The visitor must surrender the pass / badge at the gate before going out.' });
    const itemsOk = req.body.itemsReturned === true;
    const remarks = clean(req.body.remarks);
    if (!itemsOk && !text(remarks, 3, 300)) return res.status(400).json({ success: false, message: 'Items do not match: write what is missing or extra in remarks.' });
    const snap = snapshot(rec);
    rec.status = 'Checked Out';
    rec.checkout = { at: now(), guard: req.gate.guard, pass_surrendered: true, badge_no: rec.checkin.badge_no, items_verified: itemsOk, remarks: remarks.slice(0, 300) };
    rec.history.push({ at: now(), action: `Pass ${rec.checkin.badge_no} surrendered, checked out${itemsOk ? '' : ' - ITEM MISMATCH'}`, by: req.gate.guard });
    return commit(req, res, rec, () => restore(rec, snap));
  });

  router.post('/:id/cancel', verifyToken, requireGate, (req, res) => {
    const rec = find(req.params.id);
    if (!rec) return res.status(404).json({ success: false, message: 'Visitor not found.' });
    if (!['Pending Approval', 'Approved'].includes(rec.status)) return res.status(409).json({ success: false, message: `Cannot cancel: status is ${rec.status}.` });
    const remarks = clean(req.body.remarks);
    if (!text(remarks, 3, 300)) return res.status(400).json({ success: false, message: 'Give a reason (e.g. host not available, visitor left).' });
    const snap = snapshot(rec);
    rec.status = 'Cancelled';
    rec.cancel = { at: now(), by: req.gate.guard, remarks };
    rec.history.push({ at: now(), action: 'Cancelled at gate: ' + remarks, by: req.gate.guard });
    return commit(req, res, rec, () => restore(rec, snap));
  });

  router.get('/export.csv', verifyToken, requireGate, (req, res) => {
    const to = isDate(req.query.to) ? req.query.to : localDate();
    const from = isDate(req.query.from) ? req.query.from : addDays(to, -30);
    const t = (iso) => (iso ? new Date(iso).toLocaleString('en-IN', { hour12: false }) : '');
    const cols = [
      ['Pass No', (r) => r.pass_no], ['Visit Date', (r) => r.visit_date], ['Status', (r) => r.status],
      ['Visitor Name', (r) => r.visitor_name], ['Mobile', (r) => r.mobile], ['E-mail', (r) => r.email], ['Company', (r) => r.company], ['Designation', (r) => r.designation],
      ['Address / City', (r) => r.address], ['Nationality', (r) => r.nationality + (r.country ? ' - ' + r.country : '')],
      ['ID Proof', (r) => r.id_type], ['ID Last 4', (r) => r.id_last4], ['Persons', (r) => r.persons_count], ['Accompanying', (r) => r.companions],
      ['Purpose', (r) => r.purpose], ['Purpose Details', (r) => r.purpose_detail], ['Unit', (r) => r.visit_unit], ['Area', (r) => r.area],
      ['Host Emp Code', (r) => r.host.emp_no], ['Host Name', (r) => r.host.name], ['Host Department', (r) => r.host.department],
      ['Expected In', (r) => r.expected_in], ['Expected Out', (r) => r.expected_out],
      ['Vehicle', (r) => r.vehicle_type + (r.vehicle_no ? ' ' + r.vehicle_no : '')], ['Items Carried', (r) => r.items.join('; ')], ['Item Details', (r) => r.items_detail],
      ['Approved / Rejected By', (r) => r.approval ? `${r.approval.by_name}${r.approval.by_emp_no ? ' (' + r.approval.by_emp_no + ')' : ''}` : ''],
      ['Approval Method', (r) => r.approval ? r.approval.method : ''], ['Approval Time', (r) => t(r.approval && r.approval.at)],
      ['Badge No', (r) => r.checkin ? r.checkin.badge_no : ''], ['Actual In', (r) => t(r.checkin && r.checkin.at)], ['In Guard', (r) => r.checkin ? r.checkin.guard : ''],
      ['Actual Out', (r) => t(r.checkout && r.checkout.at)], ['Out Guard', (r) => r.checkout ? r.checkout.guard : ''],
      ['Pass Surrendered', (r) => r.checkout ? 'Yes' : ''], ['Items Verified at Out', (r) => r.checkout ? (r.checkout.items_verified ? 'Yes' : 'NO') : ''],
      ['Remarks', (r) => [r.approval && r.approval.remarks, r.checkin && r.checkin.remarks, r.checkout && r.checkout.remarks, r.cancel && r.cancel.remarks].filter(Boolean).join(' | ')]
    ];
    const q = (v) => { let s = String(v == null ? '' : v); if (/^[=+\-@\t\r]/.test(s)) s = "'" + s; return '"' + s.replace(/"/g, '""') + '"'; };
    const rows = state.visits.filter((r) => r.visit_date >= from && r.visit_date <= to).sort((a, b) => a.visit_date.localeCompare(b.visit_date) || a.pass_no.localeCompare(b.pass_no));
    const csv = '\uFEFF' + [cols.map((c) => q(c[0])).join(',')].concat(rows.map((r) => cols.map((c) => q(c[1](r))).join(','))).join('\r\n');
    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="Visitor-Register-${from}-to-${to}.csv"`);
    res.send(csv);
  });

  return router;
};
