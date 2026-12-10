// Server settings, read once from environment variables.
// The PayMongo keys and the mail password live only here: nothing in this file is ever sent to the browser.

const DEFAULT_PORT = 8787;

// .env is optional: without it the portal still runs, with GCash QR payments turned off.
export function loadEnvFile(file) {
  try {
    process.loadEnvFile(file);
  } catch (error) {
    if (error.code !== 'ENOENT') {
      throw error;
    }
  }
}

export function loadConfig(env = process.env) {
  const port = Number(env.PORT) || DEFAULT_PORT;

  return {
    port,
    secretKey: (env.PAYMONGO_SECRET_KEY || '').trim(),
    webhookSecret: (env.PAYMONGO_WEBHOOK_SECRET || '').trim(),
    appBaseUrl: (env.APP_BASE_URL || `http://localhost:${port}`).replace(/\/+$/, ''),
    mail: {
      host: (env.SMTP_HOST || '').trim(),
      port: Number(env.SMTP_PORT) || 465,
      user: (env.SMTP_USER || '').trim(),
      pass: (env.SMTP_PASS || '').trim(),
      from: (env.MAIL_FROM || env.SMTP_USER || '').trim(),
    },
  };
}

export function isMailConfigured(mail) {
  return Boolean(mail?.host && mail.user && mail.pass && mail.from);
}

export function configWarnings(config) {
  const warnings = [];

  if (!config.secretKey) {
    warnings.push('PAYMONGO_SECRET_KEY is not set: GCash QR payments are turned off.');
  } else if (!config.secretKey.startsWith('sk_')) {
    warnings.push('PAYMONGO_SECRET_KEY should be a secret key (sk_test_… or sk_live_…), not a public key.');
  }

  if (!config.webhookSecret) {
    warnings.push('PAYMONGO_WEBHOOK_SECRET is not set: webhooks are refused, status comes from polling only.');
  }

  if (!isMailConfigured(config.mail)) {
    warnings.push('SMTP_HOST, SMTP_USER and SMTP_PASS are not all set: approval letters are not emailed (the portal shows them to send by hand).');
  }

  return warnings;
}
