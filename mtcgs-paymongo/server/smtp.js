// Sends one plain-text email over SMTP, using only Node's built-in modules.
// The connection is always encrypted: port 465 starts with TLS, any other port (587) must switch to TLS
// with STARTTLS before the password is sent. Server certificates are checked.
// shortcut: password sign-in only (AUTH PLAIN or LOGIN), no OAuth2. Gmail / Google Workspace app passwords
// and most SMTP providers work; switch to a mail library if the provider requires OAuth2.

import { randomUUID } from 'node:crypto';
import net from 'node:net';
import tls from 'node:tls';

const TIMEOUT_MS = 15000;
const IMPLICIT_TLS_PORT = 465;

export async function sendMail(settings, message, connect = openSocket) {
  const { host, port, user, pass, from } = settings;
  const { to } = message;

  if (/[\s<>]/.test(from + to)) {
    throw new Error('An email address contains spaces or angle brackets.');
  }

  let link = attach(await connect(settings, port === IMPLICIT_TLS_PORT));

  try {
    await link.expect(220);
    let features = await link.send('EHLO [127.0.0.1]', 250);

    if (port !== IMPLICIT_TLS_PORT) {
      if (!/\bSTARTTLS\b/i.test(features)) {
        throw new Error('The mail server does not offer STARTTLS, so the password would travel unencrypted.');
      }

      await link.send('STARTTLS', 220);
      link = attach(await startTls(link.release(), host));
      features = await link.send('EHLO [127.0.0.1]', 250);
    }

    await signIn(link, features, user, pass);
    await link.send(`MAIL FROM:<${from}>`, 250);
    await link.send(`RCPT TO:<${to}>`, [250, 251]);
    await link.send('DATA', 354);
    await link.send(`${buildMessage({ ...message, from })}\r\n.`, 250);
    await link.send('QUIT', 221).catch(() => {});
  } finally {
    link.close();
  }
}

async function signIn(link, features, user, pass) {
  if (/AUTH[ =][^\n]*\bPLAIN\b/i.test(features)) {
    return link.send(`AUTH PLAIN ${base64(`\0${user}\0${pass}`)}`, 235);
  }

  await link.send('AUTH LOGIN', 334);
  await link.send(base64(user), 334);
  return link.send(base64(pass), 235);
}

// The body is base64, so no line can start with "." (which would end the message early) and any
// language's letters arrive intact.
export function buildMessage({ fromName, from, to, subject, text }) {
  const domain = from.split('@')[1] || 'localhost';
  const body = base64(text.replace(/\r?\n/g, '\r\n')).replace(/.{76}(?=.)/g, '$&\r\n');

  return [
    `From: ${fromName ? `${encodeHeader(fromName)} ` : ''}<${from}>`,
    `To: <${to}>`,
    `Subject: ${encodeHeader(subject)}`,
    `Date: ${new Date().toUTCString()}`,
    `Message-ID: <${randomUUID()}@${domain}>`,
    'MIME-Version: 1.0',
    'Content-Type: text/plain; charset=utf-8',
    'Content-Transfer-Encoding: base64',
    '',
    body,
  ].join('\r\n');
}

// Anything but plain printable ASCII is encoded, which also keeps line breaks out of the headers.
function encodeHeader(value) {
  return /^[\x20-\x7e]*$/.test(value) ? value : `=?UTF-8?B?${base64(value)}?=`;
}

function base64(value) {
  return Buffer.from(value, 'utf8').toString('base64');
}

function openSocket({ host, port }, secure) {
  return new Promise((resolve, reject) => {
    const socket = secure ? tls.connect({ host, port, servername: host }) : net.connect({ host, port });

    socket.setTimeout(TIMEOUT_MS, () => socket.destroy(new Error(`No answer from ${host}:${port}.`)));
    socket.once('error', reject);
    socket.once(secure ? 'secureConnect' : 'connect', () => {
      socket.off('error', reject);
      resolve(socket);
    });
  });
}

function startTls(socket, host) {
  return new Promise((resolve, reject) => {
    const secure = tls.connect({ socket, servername: host }, () => {
      secure.off('error', reject);
      resolve(secure);
    });

    secure.once('error', reject);
  });
}

// Reads the server's numbered replies. "250-…" lines continue a reply; "250 …" ends it.
function attach(socket) {
  const replies = [];
  const waiting = [];
  let buffer = '';
  let lines = [];
  let broken = null;

  const settle = () => {
    while (waiting.length && (replies.length || broken)) {
      const { resolve, reject } = waiting.shift();

      if (replies.length) {
        resolve(replies.shift());
      } else {
        reject(broken);
      }
    }
  };

  const onData = (chunk) => {
    buffer += chunk.toString('utf8');
    let end;

    while ((end = buffer.indexOf('\n')) !== -1) {
      const line = buffer.slice(0, end).replace(/\r$/, '');
      buffer = buffer.slice(end + 1);
      lines.push(line);

      if (line[3] !== '-') {
        replies.push({ code: Number(line.slice(0, 3)), text: lines.join('\n') });
        lines = [];
      }
    }

    settle();
  };

  const onEnd = (error) => {
    broken ||= error instanceof Error ? error : new Error('The mail server closed the connection.');
    settle();
  };

  socket.setTimeout(TIMEOUT_MS, () => socket.destroy(new Error('The mail server stopped answering.')));
  socket.on('data', onData).on('error', onEnd).on('close', onEnd);

  const next = () => new Promise((resolve, reject) => {
    waiting.push({ resolve, reject });
    settle();
  });

  return {
    async expect(codes) {
      const reply = await next();

      if (![codes].flat().includes(reply.code)) {
        throw new Error(`the mail server answered ${reply.text.replace(/\n\d{3}[ -]/g, ' ').slice(0, 200)}`);
      }

      return reply.text;
    },

    send(line, codes) {
      socket.write(`${line}\r\n`);
      return this.expect(codes);
    },

    // hands the raw connection to TLS after STARTTLS
    release() {
      socket.off('data', onData).off('error', onEnd).off('close', onEnd);
      socket.setTimeout(0);
      return socket;
    },

    close() {
      socket.destroy();
    },
  };
}
