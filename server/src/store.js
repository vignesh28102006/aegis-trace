import { withTransaction, query, isPostgresConfigured } from './db.js';

const CHUNK = 2000;

// Shared annotated files formatter used by both Postgres and Memory backends
export function formatAnnotatedFiles(uploadFiles, eventRows, alertRows, context = 2) {
  const stepCounter = new Map();
  const alerts = {};
  const flagged = new Map(); // seq -> [alert ids]

  for (const a of alertRows) {
    const n = (stepCounter.get(a.incident_ref) || 0) + 1;
    stepCounter.set(a.incident_ref, n);
    const { evidence, ...rest } = a;
    alerts[a.id] = { ...rest, step: n, lines: evidence ? evidence.length : 0 };
    for (const seq of evidence || []) {
      if (!flagged.has(seq)) flagged.set(seq, []);
      flagged.get(seq).push(a.id);
    }
  }
  for (const a of Object.values(alerts)) {
    a.steps = stepCounter.get(a.incident_ref);
  }

  const byFile = new Map();
  for (const e of eventRows) {
    if (!byFile.has(e.file)) byFile.set(e.file, []);
    byFile.get(e.file).push(e);
  }

  const files = uploadFiles.map((f) => {
    const lines = byFile.get(f.name) || [];
    const anyFlagged = lines.some((l) => flagged.has(l.seq));
    // clean, small files are shown in full
    const keep = new Array(lines.length).fill(!anyFlagged && lines.length <= 500);
    lines.forEach((l, i) => {
      if (!flagged.has(l.seq)) return;
      for (let j = Math.max(0, i - context); j <= Math.min(lines.length - 1, i + context); j++) {
        keep[j] = true;
      }
    });
    // avoid folding tiny runs
    for (let i = 0; i < lines.length; ) {
      if (keep[i]) {
        i++;
        continue;
      }
      let j = i;
      while (j < lines.length && !keep[j]) j++;
      if (j - i <= 5) {
        for (let k = i; k < j; k++) keep[k] = true;
      }
      i = j;
    }

    const items = [];
    let gap = null;
    lines.forEach((l) => {
      const lineNo = l.line_no ?? l.lineNo;
      if (keep[l.line_no ? l.line_no - 1 : 0] ?? true) {
        if (gap) items.push(gap);
        gap = null;
        items.push({ type: 'line', seq: l.seq, line: lineNo, raw: l.raw, alerts: flagged.get(l.seq) || [] });
      } else {
        if (!gap) gap = { type: 'gap', count: 0, fromLine: lineNo, toLine: lineNo };
        gap.count++;
        gap.toLine = lineNo;
      }
    });
    if (gap) items.push(gap);

    return {
      name: f.name,
      format: f.format,
      totalLines: lines.length,
      flaggedLines: lines.filter((l) => flagged.has(l.seq)).length,
      items,
    };
  });

  return { files, alerts };
}

// --------------------------------------------------------------------------
// IN-MEMORY STORAGE DRIVER (Fallback when DATABASE_URL is not set)
// --------------------------------------------------------------------------
let memNextId = 1;
const memUploads = new Map();
const memEvents = new Map();
const memIncidents = new Map();
const memAlerts = new Map();

async function memSaveAnalysis({ name, files, events, result }) {
  const uploadId = memNextId++;
  const { stats, histogram, entities, incidents, alerts, evaluation } = result;

  const uploadRecord = {
    id: uploadId,
    name,
    files,
    event_count: events.length,
    first_event: stats.firstEvent,
    last_event: stats.lastEvent,
    summary: { stats, histogram, entities: entities.slice(0, 300), evaluation: evaluation || null },
    created_at: new Date(),
  };
  memUploads.set(uploadId, uploadRecord);

  // Store normalized events with unified field aliases
  memEvents.set(
    uploadId,
    events.map((e) => ({
      seq: e.seq,
      ts: e.ts,
      source: e.source,
      file: e.file,
      line_no: e.lineNo ?? e.line_no,
      ip: e.ip,
      username: e.user ?? e.username,
      action: e.action,
      outcome: e.outcome,
      method: e.method,
      path: e.path,
      status_code: e.status ?? e.status_code,
      bytes: e.bytes,
      detail: e.detail,
      raw: e.raw,
    })),
  );

  const incidentIds = new Map();
  let incCounter = 1;
  const storedIncidents = incidents.map((inc) => {
    const iId = incCounter++;
    incidentIds.set(inc.ref, iId);
    return {
      id: iId,
      upload_id: uploadId,
      ref: inc.ref,
      title: inc.title,
      severity: inc.severity,
      score: inc.score,
      ips: inc.ips,
      users: inc.users,
      stages: inc.stages,
      story: inc.story,
      first_seen: inc.firstSeen,
      last_seen: inc.lastSeen,
    };
  });
  memIncidents.set(uploadId, storedIncidents);

  let alertCounter = 1;
  const storedAlerts = alerts.map((a) => {
    const aId = alertCounter++;
    return {
      id: aId,
      upload_id: uploadId,
      incident_id: incidentIds.get(a.incidentRef) ?? null,
      incident_ref: a.incidentRef,
      rule: a.rule,
      stage: a.stage,
      severity: a.severity,
      entity_type: a.entityType,
      entity: a.entity,
      title: a.title,
      description: a.description,
      first_seen: a.firstSeen,
      last_seen: a.lastSeen,
      evidence: a.evidence,
      meta: { ...a.meta, eventCount: a.eventCount },
    };
  });
  memAlerts.set(uploadId, storedAlerts);

  return uploadId;
}

async function memListUploads() {
  return [...memUploads.values()]
    .sort((a, b) => b.created_at - a.created_at)
    .slice(0, 50)
    .map((u) => ({
      id: u.id,
      name: u.name,
      files: u.files,
      event_count: u.event_count,
      first_event: u.first_event,
      last_event: u.last_event,
      created_at: u.created_at,
      by_severity: u.summary?.stats?.bySeverity,
      incidents: u.summary?.stats?.incidents,
    }));
}

async function memGetUpload(id) {
  const upload = memUploads.get(id);
  if (!upload) return null;
  const alerts = memAlerts.get(id) || [];
  const incidents = (memIncidents.get(id) || []).map((i) => ({
    ...i,
    alert_count: alerts.filter((a) => a.incident_id === i.id).length,
  }));
  return { ...upload, incidents, alerts };
}

async function memGetIncident(uploadId, ref) {
  const incidents = memIncidents.get(uploadId) || [];
  const incident = incidents.find((i) => i.ref === ref);
  if (!incident) return null;
  const alerts = (memAlerts.get(uploadId) || []).filter((a) => a.incident_id === incident.id);
  const seqs = new Set(alerts.flatMap((a) => a.evidence || []));
  const evidence = (memEvents.get(uploadId) || []).filter((e) => seqs.has(e.seq));
  return { ...incident, alerts, evidence };
}

async function memGetAnnotated(uploadId, context = 2) {
  const up = memUploads.get(uploadId);
  if (!up) return null;
  const evs = memEvents.get(uploadId) || [];
  const incidents = memIncidents.get(uploadId) || [];
  const als = (memAlerts.get(uploadId) || []).map((a) => {
    const inc = incidents.find((i) => i.id === a.incident_id);
    return {
      ...a,
      incident_title: inc?.title,
      incident_severity: inc?.severity,
    };
  });
  return formatAnnotatedFiles(up.files, evs, als, context);
}

async function memGetLines(uploadId, file, fromLine, toLine, limit = 500) {
  const evs = memEvents.get(uploadId) || [];
  return evs
    .filter((e) => e.file === file && e.line_no >= fromLine && e.line_no <= toLine)
    .slice(0, limit)
    .map((r) => ({ type: 'line', seq: r.seq, line: r.line_no, raw: r.raw, alerts: [] }));
}

async function memSearchEvents(uploadId, { ip, user, source, outcome, action, q, limit = 100, offset = 0 }) {
  let list = memEvents.get(uploadId) || [];
  if (ip) list = list.filter((e) => e.ip === ip);
  if (user) list = list.filter((e) => e.username === user);
  if (source) list = list.filter((e) => e.source === source);
  if (outcome) list = list.filter((e) => e.outcome === outcome);
  if (action) list = list.filter((e) => e.action === action);
  if (q) {
    const lq = q.toLowerCase();
    list = list.filter((e) => e.raw && e.raw.toLowerCase().includes(lq));
  }
  const total = list.length;
  const lim = Math.min(Math.max(Number(limit) || 100, 1), 500);
  const off = Math.max(Number(offset) || 0, 0);
  return { total, events: list.slice(off, off + lim) };
}

async function memDeleteUpload(id) {
  if (!memUploads.has(id)) return false;
  memUploads.delete(id);
  memEvents.delete(id);
  memIncidents.delete(id);
  memAlerts.delete(id);
  return true;
}

// --------------------------------------------------------------------------
// POSTGRESQL STORAGE DRIVER
// --------------------------------------------------------------------------
async function insertEventsPg(client, uploadId, events) {
  for (let i = 0; i < events.length; i += CHUNK) {
    const part = events.slice(i, i + CHUNK);
    const col = (fn) => part.map(fn);
    await client.query(
      `INSERT INTO events (upload_id, seq, ts, source, file, line_no, ip, username, action, outcome, method, path, status_code, bytes, detail, raw)
       SELECT $1, * FROM unnest($2::int[], $3::timestamptz[], $4::text[], $5::text[], $6::int[], $7::text[], $8::text[],
                                $9::text[], $10::text[], $11::text[], $12::text[], $13::int[], $14::bigint[], $15::text[], $16::text[])`,
      [
        uploadId,
        col((e) => e.seq),
        col((e) => e.ts.toISOString()),
        col((e) => e.source),
        col((e) => e.file),
        col((e) => e.lineNo),
        col((e) => e.ip),
        col((e) => e.user),
        col((e) => e.action),
        col((e) => e.outcome),
        col((e) => e.method),
        col((e) => e.path),
        col((e) => e.status),
        col((e) => e.bytes),
        col((e) => e.detail),
        col((e) => e.raw),
      ],
    );
  }
}

async function pgSaveAnalysis({ name, files, events, result }) {
  return withTransaction(async (client) => {
    const { stats, histogram, entities, incidents, alerts, evaluation } = result;
    const { rows } = await client.query(
      `INSERT INTO uploads (name, files, event_count, first_event, last_event, summary)
       VALUES ($1, $2, $3, $4, $5, $6) RETURNING id`,
      [name, JSON.stringify(files), events.length, stats.firstEvent, stats.lastEvent, JSON.stringify({ stats, histogram, entities: entities.slice(0, 300), evaluation: evaluation || null })],
    );
    const uploadId = rows[0].id;

    await insertEventsPg(client, uploadId, events);

    const incidentIds = new Map();
    for (const inc of incidents) {
      const r = await client.query(
        `INSERT INTO incidents (upload_id, ref, title, severity, score, ips, users, stages, story, first_seen, last_seen)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) RETURNING id`,
        [uploadId, inc.ref, inc.title, inc.severity, inc.score, inc.ips, inc.users, inc.stages, JSON.stringify(inc.story), inc.firstSeen, inc.lastSeen],
      );
      incidentIds.set(inc.ref, r.rows[0].id);
    }

    if (alerts.length) {
      const col = (fn) => alerts.map(fn);
      await client.query(
        `INSERT INTO alerts (upload_id, incident_id, rule, stage, severity, entity_type, entity, title, description, first_seen, last_seen, evidence, meta)
         SELECT $1, a.incident_id, a.rule, a.stage, a.severity, a.entity_type, a.entity, a.title, a.description, a.first_seen, a.last_seen,
                ARRAY(SELECT jsonb_array_elements_text(a.evidence)::int), a.meta
         FROM unnest($2::int[], $3::text[], $4::text[], $5::text[], $6::text[], $7::text[], $8::text[], $9::text[],
                     $10::timestamptz[], $11::timestamptz[], $12::jsonb[], $13::jsonb[])
           AS a(incident_id, rule, stage, severity, entity_type, entity, title, description, first_seen, last_seen, evidence, meta)`,
        [
          uploadId,
          col((a) => incidentIds.get(a.incidentRef) ?? null),
          col((a) => a.rule),
          col((a) => a.stage),
          col((a) => a.severity),
          col((a) => a.entityType),
          col((a) => a.entity),
          col((a) => a.title),
          col((a) => a.description),
          col((a) => a.firstSeen.toISOString()),
          col((a) => a.lastSeen.toISOString()),
          col((a) => JSON.stringify(a.evidence)),
          col((a) => JSON.stringify({ ...a.meta, eventCount: a.eventCount })),
        ],
      );
    }
    return uploadId;
  });
}

async function pgListUploads() {
  const { rows } = await query(
    `SELECT u.id, u.name, u.files, u.event_count, u.first_event, u.last_event, u.created_at,
            u.summary->'stats'->'bySeverity' AS by_severity,
            (u.summary->'stats'->>'incidents')::int AS incidents
     FROM uploads u ORDER BY u.created_at DESC LIMIT 50`,
  );
  return rows;
}

async function pgGetUpload(id) {
  const { rows } = await query('SELECT * FROM uploads WHERE id = $1', [id]);
  if (!rows.length) return null;
  const upload = rows[0];
  const [incidents, alerts] = await Promise.all([
    query(
      `SELECT i.*, (SELECT count(*)::int FROM alerts a WHERE a.incident_id = i.id) AS alert_count
       FROM incidents i WHERE upload_id = $1 ORDER BY score DESC, first_seen`,
      [id],
    ),
    query(
      `SELECT a.id, a.rule, a.stage, a.severity, a.entity_type, a.entity, a.title, a.description, a.first_seen, a.last_seen,
              a.meta, i.ref AS incident_ref
       FROM alerts a LEFT JOIN incidents i ON i.id = a.incident_id
       WHERE a.upload_id = $1 ORDER BY a.first_seen`,
      [id],
    ),
  ]);
  return { ...upload, incidents: incidents.rows, alerts: alerts.rows };
}

async function pgGetIncident(uploadId, ref) {
  const inc = await query('SELECT * FROM incidents WHERE upload_id = $1 AND ref = $2', [uploadId, ref]);
  if (!inc.rows.length) return null;
  const incident = inc.rows[0];
  const alerts = await query('SELECT * FROM alerts WHERE incident_id = $1 ORDER BY first_seen', [incident.id]);
  const seqs = [...new Set(alerts.rows.flatMap((a) => a.evidence))];
  const evidence = await query(
    `SELECT seq, ts, source, file, line_no, ip, username, action, outcome, method, path, status_code, bytes, detail, raw
     FROM events WHERE upload_id = $1 AND seq = ANY($2::int[]) ORDER BY seq`,
    [uploadId, seqs],
  );
  return { ...incident, alerts: alerts.rows, evidence: evidence.rows };
}

async function pgGetAnnotated(uploadId, context = 2) {
  const up = await query('SELECT files FROM uploads WHERE id = $1', [uploadId]);
  if (!up.rows.length) return null;

  const [ev, al] = await Promise.all([
    query('SELECT seq, file, line_no, raw FROM events WHERE upload_id = $1 ORDER BY file, line_no', [uploadId]),
    query(
      `SELECT a.id, a.rule, a.stage, a.severity, a.title, a.description, a.evidence, a.first_seen, a.meta->'mitre' AS mitre,
              i.ref AS incident_ref, i.title AS incident_title, i.severity AS incident_severity
       FROM alerts a LEFT JOIN incidents i ON i.id = a.incident_id
       WHERE a.upload_id = $1 ORDER BY a.first_seen, a.id`,
      [uploadId],
    ),
  ]);

  return formatAnnotatedFiles(up.rows[0].files, ev.rows, al.rows, context);
}

async function pgGetLines(uploadId, file, fromLine, toLine, limit = 500) {
  const { rows } = await query(
    `SELECT seq, line_no, raw FROM events
     WHERE upload_id = $1 AND file = $2 AND line_no BETWEEN $3 AND $4
     ORDER BY line_no LIMIT $5`,
    [uploadId, file, fromLine, toLine, limit],
  );
  return rows.map((r) => ({ type: 'line', seq: r.seq, line: r.line_no, raw: r.raw, alerts: [] }));
}

async function pgSearchEvents(uploadId, { ip, user, source, outcome, action, q, limit = 100, offset = 0 }) {
  const where = ['upload_id = $1'];
  const params = [uploadId];
  const add = (sql, value) => {
    params.push(value);
    where.push(sql.replace('?', `$${params.length}`));
  };
  if (ip) add('ip = ?', ip);
  if (user) add('username = ?', user);
  if (source) add('source = ?', source);
  if (outcome) add('outcome = ?', outcome);
  if (action) add('action = ?', action);
  if (q) add('raw ILIKE ?', `%${q.replace(/[%_\\]/g, (c) => '\\' + c)}%`);

  const lim = Math.min(Math.max(Number(limit) || 100, 1), 500);
  const off = Math.max(Number(offset) || 0, 0);
  const whereSql = where.join(' AND ');
  const [rows, count] = await Promise.all([
    query(
      `SELECT seq, ts, source, file, line_no, ip, username, action, outcome, method, path, status_code, bytes, detail, raw
       FROM events WHERE ${whereSql} ORDER BY seq LIMIT ${lim} OFFSET ${off}`,
      params,
    ),
    query(`SELECT count(*)::int AS n FROM events WHERE ${whereSql}`, params),
  ]);
  return { total: count.rows[0].n, events: rows.rows };
}

async function pgDeleteUpload(id) {
  const { rowCount } = await query('DELETE FROM uploads WHERE id = $1', [id]);
  return rowCount > 0;
}

// --------------------------------------------------------------------------
// UNIFIED STORAGE INTERFACE
// --------------------------------------------------------------------------
export const saveAnalysis = (args) => (isPostgresConfigured ? pgSaveAnalysis(args) : memSaveAnalysis(args));
export const listUploads = () => (isPostgresConfigured ? pgListUploads() : memListUploads());
export const getUpload = (id) => (isPostgresConfigured ? pgGetUpload(id) : memGetUpload(id));
export const getIncident = (id, ref) => (isPostgresConfigured ? pgGetIncident(id, ref) : memGetIncident(id, ref));
export const getAnnotated = (id, ctx) => (isPostgresConfigured ? pgGetAnnotated(id, ctx) : memGetAnnotated(id, ctx));
export const getLines = (id, file, from, to, lim) => (isPostgresConfigured ? pgGetLines(id, file, from, to, lim) : memGetLines(id, file, from, to, lim));
export const searchEvents = (id, params) => (isPostgresConfigured ? pgSearchEvents(id, params) : memSearchEvents(id, params));
export const deleteUpload = (id) => (isPostgresConfigured ? pgDeleteUpload(id) : memDeleteUpload(id));
