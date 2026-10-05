import { Router } from 'express';
import multer from 'multer';
import { parseFiles, FORMATS } from '../parsers/index.js';
import { analyze } from '../analyze.js';
import { saveAnalysis, listUploads, getUpload, getIncident, searchEvents, deleteUpload, getAnnotated, getLines } from '../store.js';
import { generate } from '../../scripts/generate-logs.js';
import { matchSamples, evaluate } from '../evaluate.js';

const MAX_FILE_MB = 25;
const MAX_EVENTS = 250_000;

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: MAX_FILE_MB * 1024 * 1024, files: 10 },
});

function httpError(status, message) {
  const err = new Error(message);
  err.status = status;
  err.expose = true;
  return err;
}

const idParam = (req) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id <= 0) throw httpError(400, 'Invalid upload id (must be positive integer)');
  return id;
};

function buildMarkdownReport(inc, evidence) {
  const evidenceMap = new Map((evidence || []).map((e) => [e.seq, e]));
  const lines = [
    `# AegisTrace Forensic Report: ${inc.title} (${inc.ref})`,
    '',
    `- **Severity**: ${String(inc.severity).toUpperCase()} (Risk Score: ${inc.score}/100)`,
    `- **Timeline**: ${new Date(inc.first_seen).toISOString()} → ${new Date(inc.last_seen).toISOString()}`,
    `- **Originating IPs**: ${inc.ips?.length ? inc.ips.join(', ') : 'None identified'}`,
    `- **Compromised Accounts**: ${inc.users?.length ? inc.users.join(', ') : 'None identified'}`,
    `- **Kill-Chain Stages**: ${inc.stages?.length ? inc.stages.join(' → ') : 'N/A'}`,
    '',
    '## Executive Narrative',
    inc.story?.summary || 'No narrative generated.',
    '',
    '## Forensic Evidence & Attack Breakdown',
  ];

  (inc.alerts || []).forEach((a, i) => {
    const mitre = (a.meta?.mitre || []).map((m) => `${m.id} (${m.name})`).join(', ');
    lines.push(`### Step ${i + 1}: ${a.title}`);
    lines.push(`- **Stage**: ${a.stage} | **Severity**: ${a.severity}`);
    if (mitre) lines.push(`- **MITRE ATT&CK**: ${mitre}`);
    lines.push(`- **Description**: ${a.description}`);
    lines.push('', '```log');
    const seqs = a.evidence || [];
    for (const s of seqs.slice(0, 15)) {
      const ev = evidenceMap.get(s);
      if (ev) lines.push(ev.raw);
    }
    if (seqs.length > 15) lines.push(`... [${seqs.length - 15} additional log lines omitted for brevity]`);
    lines.push('```', '');
  });

  if (inc.story?.recommendations?.length) {
    lines.push('## Recommended Actions', ...inc.story.recommendations.map((r) => `- [ ] ${r}`), '');
  }

  if (inc.story?.fixes?.length) {
    lines.push('## Immediate Incident Remediation Commands', '');
    for (const f of inc.story.fixes) {
      lines.push(`**${f.title}**: ${f.why}`, '```bash', f.command, '```', '');
    }
  }

  lines.push('---', '_Generated automatically by AegisTrace Forensic Engine_');
  return lines.join('\n');
}

async function runAndSave(name, files, year) {
  const { events, files: fileInfo } = parseFiles(files, { year });
  if (!events.length) {
    const detail = fileInfo.map((f) => `${f.name}: ${f.format ?? 'unknown format'}, ${f.skipped} unreadable line(s)`).join('; ');
    throw httpError(422, `No log events could be parsed. ${detail}`);
  }
  if (events.length > MAX_EVENTS) {
    throw httpError(413, `Too many events (${events.length}); maximum supported limit is ${MAX_EVENTS}`);
  }

  const started = Date.now();
  const result = analyze(events);
  const analysisMs = Date.now() - started;

  const truth = matchSamples(files);
  if (truth) result.evaluation = evaluate(events, result.alerts, result.incidents, truth);

  const id = await saveAnalysis({ name, files: fileInfo, events, result });
  return { id, files: fileInfo, stats: result.stats, analysisMs };
}

export const uploadsRouter = Router();

uploadsRouter.get('/', async (_req, res) => {
  res.json(await listUploads());
});

uploadsRouter.post('/', upload.array('files', 10), async (req, res) => {
  if (!req.files?.length) throw httpError(400, 'Attach at least one log file in the "files" field');

  const overrides = String(req.body.formats || '').split(',');
  const files = req.files.map((f, i) => {
    const text = f.buffer.toString('utf8');
    if (text.includes('\u0000')) throw httpError(415, `${f.originalname} contains null bytes and appears to be binary`);
    const fmt = overrides[i]?.trim();
    return { name: f.originalname, text, format: FORMATS.includes(fmt) ? fmt : undefined };
  });

  let year = new Date().getUTCFullYear();
  if (req.body.year !== undefined && req.body.year !== '') {
    const parsedYear = Number(req.body.year);
    if (!Number.isInteger(parsedYear) || parsedYear < 1970 || parsedYear > 2100) {
      throw httpError(400, 'Invalid year parameter (must be an integer between 1970 and 2100)');
    }
    year = parsedYear;
  }

  const name = (req.body.name || files.map((f) => f.name).join(' + ')).slice(0, 200);
  res.status(201).json(await runAndSave(name, files, year));
});

export const SAMPLES = {
  'attack.log': () => generate({ seed: 42 }).auth,
  'normal.log': () => generate({ seed: 7, attack: false, distractors: false }).auth,
};

uploadsRouter.post('/sample', async (req, res) => {
  const name = req.query.name;
  if (name) {
    if (!SAMPLES[name]) throw httpError(404, `Unknown sample log "${name}"`);
    const files = [{ name, text: SAMPLES[name](), format: 'auth' }];
    return res.status(201).json(await runAndSave(name, files, 2026));
  }
  const { auth, access } = generate();
  const files = [
    { name: 'auth.log', text: auth, format: 'auth' },
    { name: 'access.log', text: access, format: 'web' },
  ];
  res.status(201).json(await runAndSave('Sample: web01 auth.log + access.log', files, 2026));
});

uploadsRouter.get('/:id', async (req, res) => {
  const data = await getUpload(idParam(req));
  if (!data) throw httpError(404, 'Upload not found');
  res.json(data);
});

uploadsRouter.get('/:id/incidents/:ref', async (req, res) => {
  const data = await getIncident(idParam(req), req.params.ref);
  if (!data) throw httpError(404, 'Incident not found');
  res.json(data);
});

// Forensic export endpoint for security teams and automation
uploadsRouter.get('/:id/incidents/:ref/export', async (req, res) => {
  const data = await getIncident(idParam(req), req.params.ref);
  if (!data) throw httpError(404, 'Incident not found');

  const format = (req.query.format || 'markdown').toLowerCase();
  const markdown = buildMarkdownReport(data, data.evidence);

  if (format === 'json') {
    return res.json({
      incident: data,
      reportMarkdown: markdown,
      exportedAt: new Date().toISOString(),
    });
  }

  res.setHeader('Content-Type', 'text/markdown; charset=utf-8');
  res.setHeader('Content-Disposition', `attachment; filename="${data.ref}-forensic-report.md"`);
  res.send(markdown);
});

uploadsRouter.get('/:id/annotated', async (req, res) => {
  const data = await getAnnotated(idParam(req));
  if (!data) throw httpError(404, 'Upload not found');
  res.json(data);
});

uploadsRouter.get('/:id/lines', async (req, res) => {
  const from = Number(req.query.from);
  const to = Number(req.query.to);
  if (!req.query.file || !Number.isInteger(from) || !Number.isInteger(to)) {
    throw httpError(400, 'Parameters "file", "from", and "to" are required and must be valid integers');
  }
  if (from < 1 || to < from) {
    throw httpError(400, 'Invalid line range: "from" must be >= 1 and <= "to"');
  }
  if (to - from > 2000) {
    throw httpError(400, 'Requested line slice is too large (maximum 2,000 lines per request)');
  }
  res.json(await getLines(idParam(req), String(req.query.file), from, to));
});

uploadsRouter.get('/:id/events', async (req, res) => {
  const limit = req.query.limit !== undefined ? Number(req.query.limit) : 100;
  const offset = req.query.offset !== undefined ? Number(req.query.offset) : 0;
  if (!Number.isInteger(limit) || limit < 1 || limit > 500) {
    throw httpError(400, 'Parameter "limit" must be an integer between 1 and 500');
  }
  if (!Number.isInteger(offset) || offset < 0) {
    throw httpError(400, 'Parameter "offset" must be a non-negative integer');
  }
  res.json(await searchEvents(idParam(req), req.query));
});

uploadsRouter.delete('/:id', async (req, res) => {
  const ok = await deleteUpload(idParam(req));
  if (!ok) throw httpError(404, 'Upload not found');
  res.status(204).end();
});

uploadsRouter.use((err, _req, _res, next) => {
  if (err instanceof multer.MulterError) return next(httpError(413, `Upload limit exceeded: ${err.message}`));
  next(err);
});
