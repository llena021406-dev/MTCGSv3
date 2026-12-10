// MTCGS portal server: serves the portal, the GCash QR API and the approval email.
// Start with start.bat or `npm start`. See README.md.

import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { configWarnings, loadConfig, loadEnvFile } from './config.js';
import { HttpError } from './errors.js';
import { createGcashService } from './gcash-service.js';
import { readBody, readJson, sendJson } from './http-utils.js';
import { createPaymongoClient } from './paymongo-client.js';
import { createStaticHandler } from './static-files.js';
import { createStore } from './store.js';
import { createWelcomeMailer } from './welcome-mail.js';

const JSON_LIMIT = 10 * 1024;
const WEBHOOK_LIMIT = 1024 * 1024;
const HOST = '127.0.0.1';  // local only; put a reverse proxy (HTTPS) in front to go public
const APP_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

loadEnvFile(path.join(APP_ROOT, '.env'));

const config = loadConfig();
const serveStatic = createStaticHandler(APP_ROOT);
const gcash = createGcashService({
  config,
  client: createPaymongoClient(config.secretKey),
  store: createStore(),
});
const welcomeMail = createWelcomeMailer(config);

const routes = [
  {
    method: 'POST',
    pattern: /^\/api\/gcash\/qr$/,
    run: async (req) => gcash.createQr(await readJson(req, JSON_LIMIT)),
  },
  {
    method: 'GET',
    pattern: /^\/api\/gcash\/status\/(pi_[A-Za-z0-9]+)$/,
    run: (req, [intentId]) => gcash.getStatus(intentId),
  },
  {
    method: 'POST',
    pattern: /^\/api\/paymongo\/webhook$/,
    run: async (req) => gcash.handleWebhook(await readBody(req, WEBHOOK_LIMIT), signatureOf(req)),
  },
  {
    method: 'POST',
    pattern: /^\/api\/mail\/welcome$/,
    run: async (req) => welcomeMail.send(await readJson(localOnly(req), JSON_LIMIT)),
  },
];

// Mail goes out from the school's account, so only a page opened at this server's local address may ask.
// This refuses a hostile site that points its own domain name at 127.0.0.1 (DNS rebinding).
function localOnly(req) {
  if (!/^(localhost|127\.0\.0\.1)(:\d+)?$/i.test(req.headers.host || '')) {
    throw new HttpError(403, 'Open the portal at http://localhost to send email.');
  }

  return req;
}

function signatureOf(req) {
  return req.headers['paymongo-signature'] ?? req.headers['x-paymongo-signature'];
}

function findRoute(req) {
  const { pathname } = new URL(req.url, 'http://localhost');

  for (const route of routes) {
    const match = pathname.match(route.pattern);

    if (match && route.method === req.method) {
      return { route, params: match.slice(1) };
    }
  }

  return null;
}

async function runApi(req, res, { route, params }) {
  try {
    sendJson(res, 200, await route.run(req, params));
  } catch (error) {
    const status = error.status || 500;

    if (status === 500) {
      console.error(error);
    } else if (status === 502) {
      console.warn(`PayMongo: ${error.message}`);
    }

    sendJson(res, status, { error: status === 500 ? 'Something went wrong on the portal server.' : error.message });
  }
}

const server = http.createServer((req, res) => {
  const found = findRoute(req);

  if (found) {
    return runApi(req, res, found);
  }

  if (req.url.startsWith('/api/')) {
    return sendJson(res, 404, { error: 'Not found.' });
  }

  if (req.method !== 'GET' && req.method !== 'HEAD') {
    return sendJson(res, 405, { error: 'Method not allowed.' });
  }

  return serveStatic(req, res);
});

server.listen(config.port, HOST, () => {
  console.log(`MTCGS portal running at http://localhost:${config.port}`);

  for (const warning of configWarnings(config)) {
    console.warn(`! ${warning}`);
  }
});
