// Serves the portal's own files (index.html, scripts, styles).
// Never serves server code, dotfiles such as .env, or anything outside the app folder.

import { readFile } from 'node:fs/promises';
import path from 'node:path';

const CONTENT_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.svg': 'image/svg+xml',
  '.webp': 'image/webp',
  '.ico': 'image/x-icon',
};

const BLOCKED_FOLDERS = new Set(['server', 'node_modules']);

export function createStaticHandler(rootDir) {
  const root = path.resolve(rootDir);

  return async function serveStatic(req, res) {
    const filePath = resolveSafePath(root, req.url);

    if (!filePath) {
      return notFound(res);
    }

    try {
      const body = await readFile(filePath);

      res.writeHead(200, {
        'Content-Type': CONTENT_TYPES[path.extname(filePath).toLowerCase()],
        'Cache-Control': 'no-cache',
        'X-Content-Type-Options': 'nosniff',
      });

      res.end(req.method === 'HEAD' ? undefined : body);
    } catch {
      notFound(res);
    }
  };
}

function resolveSafePath(root, url) {
  let urlPath;

  try {
    urlPath = decodeURIComponent(new URL(url, 'http://localhost').pathname);
  } catch {
    return null;
  }

  const relative = urlPath === '/' ? 'index.html' : urlPath.replace(/^\/+/, '');
  const segments = relative.split(/[\\/]/);  // Windows also treats "\" as a folder separator
  const filePath = path.resolve(root, relative);

  const allowed =
    CONTENT_TYPES[path.extname(relative).toLowerCase()] &&
    !segments.some((segment) => segment.startsWith('.')) &&
    !BLOCKED_FOLDERS.has(segments[0].toLowerCase()) &&
    filePath.startsWith(root + path.sep);

  return allowed ? filePath : null;
}

function notFound(res) {
  res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
  res.end('Not found');
}
