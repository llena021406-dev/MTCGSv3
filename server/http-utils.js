// Small request/response helpers for node:http.

import { HttpError } from './errors.js';

export function readBody(req, limitBytes) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;

    req.on('data', (chunk) => {
      size += chunk.length;

      if (size > limitBytes) {
        reject(new HttpError(413, 'The request is too large.'));
        req.destroy();
        return;
      }

      chunks.push(chunk);
    });

    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

// JSON only: a plain HTML form on another site cannot send this content type without a CORS preflight,
// and this server answers no preflights.
export async function readJson(req, limitBytes) {
  if (!String(req.headers['content-type'] || '').startsWith('application/json')) {
    throw new HttpError(415, 'Send the request as JSON.');
  }

  const raw = await readBody(req, limitBytes);

  try {
    return JSON.parse(raw || '{}');
  } catch {
    throw new HttpError(400, 'The request is not valid JSON.');
  }
}

export function sendJson(res, status, data) {
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
  });

  res.end(JSON.stringify(data));
}
