import express from 'express';
import cors from 'cors';
import path from 'node:path';
import { existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { query, isPostgresConfigured } from './db.js';
import { uploadsRouter, SAMPLES } from './routes/uploads.js';
import { RULES } from './detectors/index.js';
import { DEFAULT_CONFIG } from './detectors/config.js';

export function createApp() {
  const app = express();

  // 1. Security Headers Middleware
  app.use((_req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    res.setHeader('X-XSS-Protection', '1; mode=block');
    next();
  });

  // 2. Request Timing & Logging Middleware (lightweight, zero dependency)
  app.use((req, res, next) => {
    const start = Date.now();
    res.on('finish', () => {
      const ms = Date.now() - start;
      if (req.path.startsWith('/api') && req.path !== '/api/health') {
        const statusColor = res.statusCode >= 400 ? '!' : '*';
        console.log(`[AegisTrace] ${statusColor} ${req.method} ${req.originalUrl} ${res.statusCode} (${ms}ms)`);
      }
    });
    next();
  });

  const origins = (process.env.CORS_ORIGIN || '*').split(',').map((s) => s.trim());
  app.use(cors({ origin: origins.includes('*') ? true : origins }));
  app.use(express.json({ limit: '10mb' }));

  // Health probe indicating active storage architecture
  app.get('/api/health', async (_req, res) => {
    try {
      if (isPostgresConfigured) {
        await query('SELECT 1');
      }
      res.json({ ok: true, storage: isPostgresConfigured ? 'postgres' : 'memory' });
    } catch (err) {
      res.status(500).json({ ok: false, storage: 'error', error: err.message });
    }
  });

  // Exposes detection rules, descriptive metadata, and active thresholds
  app.get('/api/rules', (_req, res) => {
    res.json({
      rules: RULES.map((r) => ({
        id: r.id,
        name: r.name,
        stage: r.stage,
        severity: r.severity,
        description: r.description,
      })),
      config: DEFAULT_CONFIG,
    });
  });

  // Sample log files for immediate demonstration or manual download
  app.get('/api/samples/:name', (req, res) => {
    const make = SAMPLES[req.params.name];
    if (!make) return res.status(404).json({ error: 'Unknown sample' });
    res.type('text/plain').attachment(req.params.name).send(make());
  });

  app.use('/api/uploads', uploadsRouter);

  app.use('/api', (_req, res) => res.status(404).json({ error: 'Endpoint not found' }));

  // In production, serve the built React frontend from client/dist
  const webDir = fileURLToPath(new URL('../../client/dist/', import.meta.url));
  if (existsSync(webDir)) {
    app.use(express.static(webDir, { index: false, maxAge: '1h' }));
    app.use((req, res, next) => {
      if (req.method !== 'GET') return next();
      res.sendFile(path.join(webDir, 'index.html'));
    });
  }

  // Centralized error handler
  app.use((err, _req, res, _next) => {
    if (!err.expose) {
      console.error('[AegisTrace Error]', err);
    }
    res.status(err.status || 500).json({
      error: err.expose ? err.message : 'Internal server error',
    });
  });

  return app;
}
