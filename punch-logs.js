/**
 * MT CNC-Group - Live Punch Logs (read-only copy of eTimeTrack "Device Logs List")
 *
 * eTimeTrackLite page used:  /iclock/Manage/DeviceLogList.aspx?Device=0&FromDay=27&ToDay=27&Month=11&Year=2026
 *                            &VerifyMode=0&SortBy=LogDate&SortOrder=Desc&PageSize=500
 * (the page's own Filter button redirects to exactly this address).
 * Each grid row (tr.ob_gR / tr.ob_gRA) has 15 cells:
 *   0 DeviceLogId, 1 DownloadDate, 2 DeviceId, 3 UserId, 4 LogDate, 5 DeviceName, 6 SerialNo,
 *   7 AttState, 8 VerifyMode, 9-13 other, 14 source table (DeviceLogs_11_2026)
 * Dates are written "27-11-2026 12:31:03 27 Nov 2026 12:31:03".
 *
 * Capture:
 *   every 30 s  - newest 500 punches of today
 *   every 5 min - all of today
 *   every 30 min- the last 3 days (devices that were offline upload old punches later)
 *   background  - every earlier day back to 1 January of the oldest year eTimeTrack offers
 * Storage: runtime/punch-logs/YYYY-MM.json, one file per month, key = table:DeviceLogId (no duplicates).
 * Sign-in uses ETIME_USER / ETIME_PASSWORD from .env (use a view-only eTimeTrack user).
 */
const express = require('express');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const pad = (n) => String(n).padStart(2, '0');
const ymd = (d) => `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
const isDate = (v) => typeof v === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(v) && ymd(new Date(v + 'T00:00:00')) === v;
const addDays = (iso, n) => { const d = new Date(iso + 'T00:00:00'); d.setDate(d.getDate() + n); return ymd(d); };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const decode = (s) => String(s).replace(/<[^>]+>/g, ' ').replace(/&nbsp;|&#160;/gi, ' ').replace(/&amp;/g, '&')
  .replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/\s+/g, ' ').trim();
const toIso = (cell) => {            // "27-11-2026 12:31:03 ..." -> "2026-11-27 12:31:03"
  const m = /(\d{2})-(\d{2})-(\d{4}) (\d{2}:\d{2}:\d{2})/.exec(cell || '');
  return m ? `${m[3]}-${m[2]}-${m[1]} ${m[4]}` : '';
};

/** Parse the DeviceLogList grid. Returns { rows, total } or throws with code PARSE. */
function parseLogPage(html) {
  const rows = [];
  const chunks = String(html).split(/<tr\b[^>]*class="ob_gRA?"[^>]*>/i).slice(1);
  for (const ch of chunks) {
    const end = ch.search(/<\/tr>/i);
    const body = end >= 0 ? ch.slice(0, end) : ch;
    const c = [...body.matchAll(/<td\b[^>]*class="ob_gC[^"]*"[^>]*>([\s\S]*?)<\/td>/gi)].map((m) => decode(m[1]));
    if (c.length < 9) continue;
    const log = toIso(c[4]);
    if (!log || !/^\d+$/.test(c[0])) continue;
    rows.push({ key: `${c[14] || 'DeviceLogs'}:${c[0]}`, log, user: c[3], device: c[5], serial: c[6],
      state: c[7] || '', mode: c[8] || '', dl: toIso(c[1]) });
  }
  const m = /Records:\s*\d+\s*-\s*\d+\s*of\s*(\d+)/i.exec(decode(html.replace(/<script[\s\S]*?<\/script>/gi, ' ')));
  const total = m ? Number(m[1]) : null;
  if (!rows.length && total) {
    const err = new Error('eTimeTrack shows ' + total + ' records but the rows could not be read - the page layout may have changed.');
    err.code = 'PARSE'; throw err;
  }
  return { rows, total: total || 0 };
}

module.exports = function createPunchLogs({ verifyToken, requireAdmin, departmentSessionFromRequest, dataDir,
  etimeUser, etimePassword, etimeUrl, logsUrl, buildLoginForm, employees, getIo, logDir }) {
  const router = express.Router();
  const DIR = path.join(dataDir, 'punch-logs');
  const STATE_FILE = path.join(DIR, 'state.json');
  fs.mkdirSync(DIR, { recursive: true });
  const LOGS_URL = logsUrl || (() => {
    const u = new URL(etimeUrl || 'http://time.microtechcnc.in:9002/iclock/Main.aspx');
    return /\/iclock\//i.test(u.pathname) ? new URL('Manage/DeviceLogList.aspx', u).href : u.origin + '/iclock/Manage/DeviceLogList.aspx';
  })();
  const VIEW_DEPTS = String(process.env.PUNCH_LOG_DEPARTMENTS || 'hr').split(',').map((s) => s.trim().toLowerCase()).filter(Boolean);

  /* ---------------- storage: one JSON file per month ---------------- */
  const months = new Map();           // 'YYYY-MM' -> { rows: Map(key -> row), dirty, at }
  const monthFile = (m) => path.join(DIR, m + '.json');
  function loadMonth(m) {
    let rec = months.get(m);
    if (rec) { rec.at = Date.now(); return rec; }
    rec = { rows: new Map(), dirty: false, at: Date.now() };
    try {
      if (fs.existsSync(monthFile(m))) {
        const data = JSON.parse(fs.readFileSync(monthFile(m), 'utf8'));
        for (const r of data.rows || []) rec.rows.set(r[0], { key: r[0], log: r[1], user: r[2], device: r[3], serial: r[4], state: r[5], mode: r[6], dl: r[7] });
      }
    } catch (e) { console.error('Punch logs: could not read', m, e.message); }
    months.set(m, rec);
    // keep the current and previous month plus the 4 most recently used months in memory
    if (months.size > 6) {
      const keep = new Set([ymd(new Date()).slice(0, 7), addDays(ymd(new Date()).slice(0, 7) + '-01', -1).slice(0, 7)]);
      const old = [...months].filter(([k, v]) => !keep.has(k) && !v.dirty).sort((a, b) => a[1].at - b[1].at);
      while (months.size > 6 && old.length) months.delete(old.shift()[0]);
    }
    return rec;
  }
  function saveDirty() {
    for (const [m, rec] of months) {
      if (!rec.dirty) continue;
      const rows = [...rec.rows.values()].sort((a, b) => (a.log < b.log ? 1 : -1))
        .map((r) => [r.key, r.log, r.user, r.device, r.serial, r.state, r.mode, r.dl]);
      const tmp = monthFile(m) + '.' + crypto.randomBytes(4).toString('hex') + '.tmp';
      try {
        fs.writeFileSync(tmp, JSON.stringify({ version: 1, month: m, count: rows.length, rows }));
        fs.renameSync(tmp, monthFile(m));
        rec.dirty = false;
      } catch (e) { try { fs.unlinkSync(tmp); } catch (_) {} console.error('Punch logs: could not save', m, e.message); }
    }
  }
  function addRows(rows) {
    let added = 0;
    for (const r of rows) {
      const rec = loadMonth(r.log.slice(0, 7));
      const old = rec.rows.get(r.key);
      if (!old) added++;
      if (!old || old.log !== r.log || old.device !== r.device || old.user !== r.user) { rec.rows.set(r.key, r); rec.dirty = true; }
    }
    if ([...months.values()].some((x) => x.dirty)) saveDirty();
    return added;
  }

  let state = { backfillCursor: null, backfillDoneAt: null, oldestYear: null };
  try { if (fs.existsSync(STATE_FILE)) state = Object.assign(state, JSON.parse(fs.readFileSync(STATE_FILE, 'utf8'))); } catch (_) {}
  const saveState = () => { try { fs.writeFileSync(STATE_FILE, JSON.stringify(state, null, 1)); } catch (_) {} };

  const status = { lastOk: null, lastError: null, lastErrorAt: null, lastNew: 0, polls: 0, backfill: '', running: false };

  /* ---------------- eTimeTrack session ---------------- */
  const jar = new Map();
  const cookieHeader = () => [...jar].map(([k, v]) => k + '=' + v).join('; ');
  async function request(url, method = 'GET', form = null) {
    let current = new URL(url, LOGS_URL).href;
    for (let hop = 0; hop < 6; hop++) {
      const ctl = new AbortController();
      const timer = setTimeout(() => ctl.abort(), 120000);
      let res;
      try {
        res = await fetch(current, { method, redirect: 'manual', signal: ctl.signal,
          headers: Object.assign({ 'User-Agent': 'MTCNC-Intranet/1.0 (read-only punch logs)', Cookie: cookieHeader() },
            form ? { 'Content-Type': 'application/x-www-form-urlencoded' } : {}),
          body: form ? new URLSearchParams(form).toString() : undefined });
      } finally { clearTimeout(timer); }
      const list = typeof res.headers.getSetCookie === 'function' ? res.headers.getSetCookie() : [];
      for (const c of list) { const m = /^\s*([^=;]+)=([^;]*)/.exec(c); if (m) jar.set(m[1].trim(), m[2]); }
      if (res.status >= 300 && res.status < 400 && res.headers.get('location')) {
        current = new URL(res.headers.get('location'), current).href; method = 'GET'; form = null; continue;
      }
      return { url: current, status: res.status, html: await res.text() };
    }
    throw new Error('Too many redirects from eTimeTrack.');
  }
  const isLogin = (p) => /<input\b[^>]*type\s*=\s*["']?password/i.test(p.html);

  async function fetchDay(iso, pageSize) {
    if (!etimeUser || !etimePassword) {
      const e = new Error('eTimeTrack sign-in is not set up. Add ETIME_USER and ETIME_PASSWORD (a view-only eTimeTrack user) to .env.');
      e.code = 'NOT_CONFIGURED'; throw e;
    }
    const [y, m, d] = iso.split('-');
    const q = new URLSearchParams({ Device: '0', FromDay: d, ToDay: d, Month: m, Year: y, VerifyMode: '0',
      SortBy: 'LogDate', SortOrder: 'Desc', PageSize: String(pageSize) });
    const url = LOGS_URL + '?' + q.toString();
    const onLogs = (p) => /DeviceLogList\.aspx/i.test(new URL(p.url).pathname) && !isLogin(p);
    let page = await request(url);
    if (!onLogs(page)) {
      // Not signed in: eTimeTrack sends us to LogOut.aspx / Default.aspx. Sign in on Default.aspx.
      if (!isLogin(page)) page = await request(new URL('../Default.aspx', LOGS_URL).href);
      const login = buildLoginForm(page);
      if (!login) { const e = new Error('The eTimeTrack sign-in form could not be read.'); e.code = 'LOGIN_FORM'; throw e; }
      page = await request(login.action, 'POST', login.fields);
      if (isLogin(page)) { const e = new Error('eTimeTrack did not accept ETIME_USER / ETIME_PASSWORD in .env.'); e.code = 'LOGIN_FAILED'; throw e; }
      page = await request(url);
      if (!onLogs(page)) { const e = new Error('Signed in, but eTimeTrack did not open the Device Logs page (it went to ' + new URL(page.url).pathname + ').'); e.code = 'LOGIN_LOOP'; throw e; }
    }
    if (page.status >= 400) { const e = new Error('eTimeTrack answered with HTTP ' + page.status + '.'); e.code = 'HTTP_' + page.status; throw e; }
    if (!state.oldestYear) {
      const years = [...page.html.matchAll(/<option[^>]*value="(\d{4})"/gi)].map((x) => Number(x[1])).filter((n) => n > 2000 && n < 2100);
      if (years.length) { state.oldestYear = Math.min(...years); saveState(); }
    }
    try {
      const parsed = parseLogPage(page.html);
      return parsed.rows;
    } catch (e) {
      try { fs.mkdirSync(logDir, { recursive: true }); fs.writeFileSync(path.join(logDir, 'etime-punch-page.html'), page.html.slice(0, 2000000)); } catch (_) {}
      throw e;
    }
  }

  /* ---------------- capture loops ---------------- */
  let busy = Promise.resolve();
  const serial = (fn) => (busy = busy.then(fn, fn));     // one eTimeTrack request at a time
  let tick = 0, lastDay = ymd(new Date());

  async function capture(iso, pageSize, label) {
    try {
      const rows = await fetchDay(iso, pageSize);
      const added = addRows(rows);
      status.lastOk = new Date().toISOString(); status.lastError = null;
      if (added) {
        status.lastNew = added;
        const io = getIo && getIo();
        if (io) io.emit('punch:new', { count: added, day: iso });
      }
      return added;
    } catch (e) {
      status.lastError = (e.name === 'AbortError' ? 'eTimeTrack did not answer in time.' : e.message) + (label ? ` (${label})` : '');
      status.lastErrorAt = new Date().toISOString();
      if (!/^(NOT_CONFIGURED)$/.test(e.code)) console.error('Punch logs:', status.lastError);
      return -1;
    }
  }

  async function liveLoop() {
    tick++; status.polls++;
    const today = ymd(new Date());
    if (today !== lastDay) { await serial(() => capture(lastDay, 100000, 'yesterday')); lastDay = today; }
    if (tick % 60 === 1) {                                       // every 30 min: last 3 days
      for (let i = 1; i <= 3; i++) await serial(() => capture(addDays(today, -i), 100000, 'recheck'));
    }
    await serial(() => capture(today, tick % 10 === 1 ? 100000 : 500, 'today'));
  }

  async function backfillStep() {
    if (status.lastError && /sign-in|ETIME_|accept/i.test(status.lastError)) return;   // wait until login works
    const oldest = `${state.oldestYear || new Date().getFullYear() - 1}-01-01`;
    const cursor = state.backfillCursor || addDays(ymd(new Date()), -1);
    if (cursor < oldest) { status.backfill = 'complete'; if (!state.backfillDoneAt) { state.backfillDoneAt = new Date().toISOString(); saveState(); } return; }
    const r = await serial(() => capture(cursor, 100000, 'history ' + cursor));
    if (r >= 0) { state.backfillCursor = addDays(cursor, -1); saveState(); }
    status.backfill = `collecting history - reached ${cursor} (back to ${oldest})`;
  }

  let timers = [];
  function start() {
    if (!etimeUser || !etimePassword) { status.lastError = 'eTimeTrack sign-in is not set up. Add ETIME_USER and ETIME_PASSWORD to .env.'; return; }
    status.running = true;
    const live = async () => { try { await liveLoop(); } catch (e) { console.error('Punch logs live:', e.message); } };
    const back = async () => { try { await backfillStep(); } catch (e) { console.error('Punch logs history:', e.message); } };
    setTimeout(live, 3000);
    timers.push(setInterval(live, 30000));
    timers.push(setInterval(back, 4000));
  }
  start();
  process.on('exit', saveDirty);

  /* ---------------- reading ---------------- */
  const empMap = employees;          // Map EmpNo -> { name, department, unit }
  function rowsBetween(from, to) {
    const out = [];
    let m = from.slice(0, 7);
    while (m <= to.slice(0, 7)) {
      for (const r of loadMonth(m).rows.values()) { const d = r.log.slice(0, 10); if (d >= from && d <= to) out.push(r); }
      const next = new Date(m + '-01T00:00:00'); next.setMonth(next.getMonth() + 1); m = ymd(next).slice(0, 7);
    }
    return out.sort((a, b) => (a.log < b.log ? 1 : a.log > b.log ? -1 : (a.key < b.key ? 1 : -1)));
  }
  function filtered(q) {
    const today = ymd(new Date());
    const to = isDate(q.to) ? q.to : (isDate(q.from) ? q.from : today);
    let from = isDate(q.from) ? q.from : to;
    if (from > to) from = to;
    if (addDays(from, 92) < to) from = addDays(to, -92);       // at most ~3 months per query
    const device = String(q.device || ''), unit = String(q.unit || ''), text = String(q.q || '').trim().toLowerCase();
    const rows = rowsBetween(from, to).filter((r) => {
      if (device && r.device !== device) return false;
      const e = empMap.get(r.user);
      if (unit && (!e || e.unit !== unit)) return false;
      if (text && !(r.user.toLowerCase().includes(text) || (e && e.name.toLowerCase().includes(text)))) return false;
      return true;
    });
    return { from, to, rows };
  }
  const withEmp = (r) => { const e = empMap.get(r.user) || {}; return { ...r, name: e.name || '', department: e.department || '', unit: e.unit || '' }; };

  const canView = (req, res, next) => {
    if (req.user && req.user.role === 'admin') return next();
    const d = departmentSessionFromRequest(req);
    if (d && VIEW_DEPTS.includes(d.key)) return next();
    return res.status(403).json({ success: false, message: 'Punch logs are for the IT Admin and HR. Log in as Admin or with the HR department login.' });
  };

  router.get('/status', verifyToken, canView, (req, res) => {
    const cur = loadMonth(ymd(new Date()).slice(0, 7));
    const files = fs.readdirSync(DIR).filter((f) => /^\d{4}-\d{2}\.json$/.test(f)).sort();
    res.json({ success: true, ...status, source: LOGS_URL.replace(/^(https?:\/\/[^/]+).*/, '$1'), monthsStored: files.map((f) => f.slice(0, 7)),
      thisMonth: cur.rows.size, backfillCursor: state.backfillCursor, oldestYear: state.oldestYear });
  });

  router.get('/', verifyToken, canView, (req, res) => {
    const { from, to, rows } = filtered(req.query);
    const limit = Math.min(Math.max(parseInt(req.query.limit, 10) || 300, 1), 2000);
    const offset = Math.max(parseInt(req.query.offset, 10) || 0, 0);
    const devices = [...new Set(rowsBetween(addDays(to, -7), to).map((r) => r.device))].sort();
    const units = [...new Set([...empMap.values()].map((e) => e.unit).filter(Boolean))].sort();
    const persons = new Set(rows.map((r) => r.user)).size;
    res.json({ success: true, from, to, total: rows.length, persons, offset, limit,
      data: rows.slice(offset, offset + limit).map(withEmp), devices, units, status });
  });

  router.get('/export.csv', verifyToken, canView, (req, res) => {
    const { from, to, rows } = filtered(req.query);
    const q = (v) => { let s = String(v == null ? '' : v); if (/^[=+\-@\t\r]/.test(s)) s = "'" + s; return '"' + s.replace(/"/g, '""') + '"'; };
    const head = ['Log Date', 'Log Time', 'Emp Code', 'Employee Name', 'Department', 'Unit', 'Device Name', 'Serial No', 'Verify Mode', 'Att State', 'Downloaded'];
    const lines = rows.map((r) => { const e = withEmp(r); return [r.log.slice(0, 10), r.log.slice(11), r.user, e.name, e.department, e.unit, r.device, r.serial, r.mode, r.state, r.dl].map(q).join(','); });
    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="Punch-Logs-${from}-to-${to}.csv"`);
    res.send('\uFEFF' + [head.map(q).join(',')].concat(lines).join('\r\n'));
  });

  return router;
};
module.exports.parseLogPage = parseLogPage;
