import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { createApp } from '../src/app.js';

let server;
let baseUrl;

beforeAll(async () => {
  const app = createApp();
  await new Promise((resolve) => {
    server = app.listen(0, () => {
      const port = server.address().port;
      baseUrl = `http://localhost:${port}`;
      resolve();
    });
  });
});

afterAll(async () => {
  if (server) {
    await new Promise((resolve) => server.close(resolve));
  }
});

describe('AegisTrace REST API Integration Suite', () => {
  let createdUploadId;
  let topIncidentRef;

  it('GET /api/health returns ok status and active storage mode', async () => {
    const res = await fetch(`${baseUrl}/api/health`);
    expect(res.status).toBe(200);
    const data = await res.json();
    expect(data.ok).toBe(true);
    expect(['memory', 'postgres']).toContain(data.storage);
    expect(res.headers.get('x-content-type-options')).toBe('nosniff');
    expect(res.headers.get('x-frame-options')).toBe('DENY');
  });

  it('GET /api/rules returns detection rules with metadata and thresholds', async () => {
    const res = await fetch(`${baseUrl}/api/rules`);
    expect(res.status).toBe(200);
    const data = await res.json();
    expect(Array.isArray(data.rules)).toBe(true);
    expect(data.rules.length).toBeGreaterThanOrEqual(8);
    expect(data.rules[0]).toHaveProperty('id');
    expect(data.rules[0]).toHaveProperty('name');
    expect(data.rules[0]).toHaveProperty('stage');
    expect(data.rules[0]).toHaveProperty('severity');
    expect(data.rules[0]).toHaveProperty('description');
    expect(data).toHaveProperty('config');
  });

  it('GET /api/samples/:name downloads sample log text', async () => {
    const res = await fetch(`${baseUrl}/api/samples/attack.log`);
    expect(res.status).toBe(200);
    const text = await res.text();
    expect(text.length).toBeGreaterThan(100);
    expect(text).toContain('sshd');
  });

  it('GET /api/samples/unknown returns 404', async () => {
    const res = await fetch(`${baseUrl}/api/samples/nonexistent.log`);
    expect(res.status).toBe(404);
  });

  it('POST /api/uploads/sample executes benchmark analysis in-memory', async () => {
    const res = await fetch(`${baseUrl}/api/uploads/sample`, { method: 'POST' });
    expect(res.status).toBe(201);
    const data = await res.json();
    expect(data).toHaveProperty('id');
    expect(data).toHaveProperty('files');
    expect(data).toHaveProperty('stats');
    expect(data.stats.events).toBeGreaterThan(0);
    createdUploadId = data.id;
  });

  it('GET /api/uploads lists past uploads', async () => {
    const res = await fetch(`${baseUrl}/api/uploads`);
    expect(res.status).toBe(200);
    const list = await res.json();
    expect(Array.isArray(list)).toBe(true);
    expect(list.some((u) => u.id === createdUploadId)).toBe(true);
  });

  it('GET /api/uploads/:id retrieves upload details, incidents, and alerts', async () => {
    const res = await fetch(`${baseUrl}/api/uploads/${createdUploadId}`);
    expect(res.status).toBe(200);
    const data = await res.json();
    expect(data.id).toBe(createdUploadId);
    expect(Array.isArray(data.incidents)).toBe(true);
    expect(data.incidents.length).toBeGreaterThan(0);
    expect(Array.isArray(data.alerts)).toBe(true);
    topIncidentRef = data.incidents[0].ref;
  });

  it('GET /api/uploads/:id/incidents/:ref fetches incident story and evidence events', async () => {
    const res = await fetch(`${baseUrl}/api/uploads/${createdUploadId}/incidents/${topIncidentRef}`);
    expect(res.status).toBe(200);
    const incident = await res.json();
    expect(incident.ref).toBe(topIncidentRef);
    expect(incident).toHaveProperty('story');
    expect(Array.isArray(incident.alerts)).toBe(true);
    expect(Array.isArray(incident.evidence)).toBe(true);
  });

  it('GET /api/uploads/:id/incidents/:ref/export supports Markdown export', async () => {
    const res = await fetch(`${baseUrl}/api/uploads/${createdUploadId}/incidents/${topIncidentRef}/export?format=markdown`);
    expect(res.status).toBe(200);
    expect(res.headers.get('content-type')).toContain('text/markdown');
    const md = await res.text();
    expect(md).toContain('# AegisTrace Forensic Report:');
    expect(md).toContain('## Executive Narrative');
    expect(md).toContain('## Forensic Evidence & Attack Breakdown');
    expect(md).toContain('Generated automatically by AegisTrace Forensic Engine');
  });

  it('GET /api/uploads/:id/incidents/:ref/export supports JSON export', async () => {
    const res = await fetch(`${baseUrl}/api/uploads/${createdUploadId}/incidents/${topIncidentRef}/export?format=json`);
    expect(res.status).toBe(200);
    const data = await res.json();
    expect(data).toHaveProperty('incident');
    expect(data).toHaveProperty('reportMarkdown');
    expect(data).toHaveProperty('exportedAt');
  });

  it('GET /api/uploads/:id/annotated retrieves file folding structure', async () => {
    const res = await fetch(`${baseUrl}/api/uploads/${createdUploadId}/annotated`);
    expect(res.status).toBe(200);
    const data = await res.json();
    expect(data).toHaveProperty('files');
    expect(data).toHaveProperty('alerts');
  });

  it('GET /api/uploads/:id/lines validates line range parameters', async () => {
    // Valid request
    const valid = await fetch(`${baseUrl}/api/uploads/${createdUploadId}/lines?file=auth.log&from=1&to=10`);
    expect(valid.status).toBe(200);
    const lines = await valid.json();
    expect(Array.isArray(lines)).toBe(true);

    // Invalid: missing parameters
    const missing = await fetch(`${baseUrl}/api/uploads/${createdUploadId}/lines?file=auth.log`);
    expect(missing.status).toBe(400);

    // Invalid: from > to
    const inverted = await fetch(`${baseUrl}/api/uploads/${createdUploadId}/lines?file=auth.log&from=20&to=10`);
    expect(inverted.status).toBe(400);

    // Invalid: range too large (>2000)
    const tooLarge = await fetch(`${baseUrl}/api/uploads/${createdUploadId}/lines?file=auth.log&from=1&to=3000`);
    expect(tooLarge.status).toBe(400);
  });

  it('GET /api/uploads/:id/events paginates and filters events', async () => {
    const res = await fetch(`${baseUrl}/api/uploads/${createdUploadId}/events?limit=25&offset=0`);
    expect(res.status).toBe(200);
    const data = await res.json();
    expect(data).toHaveProperty('total');
    expect(data.events.length).toBeLessThanOrEqual(25);

    // Invalid pagination: limit > 500
    const invalidLimit = await fetch(`${baseUrl}/api/uploads/${createdUploadId}/events?limit=1000`);
    expect(invalidLimit.status).toBe(400);
  });

  it('DELETE /api/uploads/:id removes the analysis run', async () => {
    const res = await fetch(`${baseUrl}/api/uploads/${createdUploadId}`, { method: 'DELETE' });
    expect(res.status).toBe(204);

    const recheck = await fetch(`${baseUrl}/api/uploads/${createdUploadId}`);
    expect(recheck.status).toBe(404);
  });
});
