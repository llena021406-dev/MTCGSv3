// The welcome letter emailed when a Branch Head approves a staff registration.
// The browser sends only the account details and the letter is written here, so this endpoint can't be
// used to send other text.

import { isMailConfigured } from './config.js';
import { ValidationError } from './errors.js';
import { sendMail } from './smtp.js';

const SCHOOL = 'Mother Theresa Colegio Group of Schools';
const SUBJECT = 'Your MTCGS portal account is approved';

const NAME = /^\p{L}[\p{L} .'-]{0,79}$/u;

const FIELDS = {
  to: [/^[^\s@<>()"',;:\\]{1,64}@[A-Za-z0-9.-]{1,185}\.[A-Za-z]{2,}$/, 'personal email'],
  name: [NAME, 'name'],
  schoolEmail: [/^[a-z0-9.]{1,64}@mtcgs\.edu\.ph$/, 'school email'],
  role: [/^\p{L}[\p{L} /&-]{0,39}$/u, 'role'],
  branch: [/^\p{L}[\p{L} .-]{0,39}$/u, 'branch'],
  approvedBy: [NAME, 'approver name'],
};

export function parseWelcomeRequest(body) {
  const request = {};

  for (const [key, [pattern, label]] of Object.entries(FIELDS)) {
    const value = String(body?.[key] ?? '').trim();

    if (!pattern.test(value)) {
      throw new ValidationError(`The ${label} is missing or not valid.`);
    }

    request[key] = value;
  }

  return request;
}

export function welcomeLetter({ name, schoolEmail, role, branch, approvedBy }, portalUrl) {
  const lines = [
    `Dear ${name},`,
    '',
    `Welcome to ${SCHOOL}! Your registration (${role}, ${branch} branch) has been approved.`,
    '',
    'Sign in to the MTCGS portal with your school email:',
    '',
    `    ${schoolEmail}`,
    '',
    'Use the password you chose when you registered. Keep it private: no one from the school will ever ask for it.',
    ...(portalUrl ? ['', `Portal: ${portalUrl}`] : []),
    '',
    'If you did not ask for this account, please reply to this email.',
    '',
    'Sincerely,',
    approvedBy,
    `Branch Head, ${branch} Branch`,
    SCHOOL,
  ];

  return { subject: SUBJECT, text: lines.join('\n') };
}

// Every answer that isn't a bad request carries the letter, so the portal can offer it to send by hand.
export function createWelcomeMailer({ mail, appBaseUrl }, send = sendMail) {
  const portalUrl = /\/\/(localhost|127\.0\.0\.1)\b/.test(appBaseUrl) ? '' : appBaseUrl;  // a localhost link is useless to the reader

  return {
    async send(body) {
      const request = parseWelcomeRequest(body);
      const letter = { to: request.to, ...welcomeLetter(request, portalUrl) };

      if (!isMailConfigured(mail)) {
        return { sent: false, error: 'Email sending is not set up on the server yet.', ...letter };
      }

      try {
        await send(mail, { ...letter, fromName: SCHOOL });
        return { sent: true, to: request.to };
      } catch (error) {
        // a refused connection tried over IPv6 and IPv4 is an AggregateError with an empty message
        const reason = error.message || error.errors?.[0]?.message || error.code || 'unknown error';
        console.warn(`Mail: ${reason}`);
        return { sent: false, error: `The email could not be sent: ${reason}.`, ...letter };
      }
    },
  };
}
