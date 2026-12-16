import dns from 'node:dns';
import nodemailer from 'nodemailer';

// Prefer IPv4 for local Docker environments whose IPv6 route can fail before SMTP negotiation.
dns.setDefaultResultOrder('ipv4first');

// Mailpit is used locally; production must provide an authenticated TLS SMTP provider.
const transport = nodemailer.createTransport({
  host: process.env.SMTP_HOST ?? 'mailpit',
  port: Number(process.env.SMTP_PORT ?? 1025),
  // SMTP providers use implicit TLS on 465 and STARTTLS on 587; Mailpit remains local plain SMTP.
  secure: Number(process.env.SMTP_PORT ?? 1025) === 465,
  // Respect SMTP_USE_TLS for providers such as Brevo on port 2525 as well as the conventional 587 port.
  requireTLS: process.env.SMTP_USE_TLS === 'true' || Number(process.env.SMTP_PORT ?? 1025) === 587,
  auth: process.env.SMTP_USER ? { user: process.env.SMTP_USER, pass: process.env.SMTP_PASSWORD ?? '' } : undefined
});

function parseSender(value: string) {
  const match = value.match(/^\s*(.*?)\s*<([^<>\s]+@[^<>\s]+)>\s*$/);
  return match ? { name: match[1] || 'SecureFlow', email: match[2] } : { name: 'SecureFlow', email: value.trim() };
}

// Deliver only known outbox email types and keep sensitive values out of logs.
export async function deliverEmail(eventType: string, payload: { email?: string; url?: string }) {
  if (!payload.email || !payload.url) throw new Error('email_payload_incomplete');
  const isReset = eventType === 'PASSWORD_RESET';
  const isInvitation = eventType === 'ADMIN_INVITATION';
  const title = isReset ? 'Reset your SecureFlow password' : isInvitation ? 'You are invited to SecureFlow' : 'Verify your SecureFlow email';
  const verificationUrl = new URL(payload.url);
  if (!['http:', 'https:'].includes(verificationUrl.protocol) || verificationUrl.username || verificationUrl.password) {
    throw new Error('email_url_invalid');
  }
  const safeUrl = verificationUrl.href;
  const from = parseSender(process.env.EMAIL_FROM ?? 'no-reply@secureflow.local');
  const text = isReset ? `Reset your password using this link: ${payload.url}` : isInvitation ? `You were invited to become a SecureFlow administrator. Create or sign in to your account using this link: ${payload.url}` : `Verify your SecureFlow email using this link: ${payload.url}`;
  const html = `<div style="font-family:Arial,sans-serif;max-width:560px;margin:auto;color:#172033"><h1 style="color:#1d5bd7">SecureFlow</h1><h2>${isReset ? 'Reset your password' : isInvitation ? 'Administrator invitation' : 'Welcome to SecureFlow'}</h2><p>${isReset ? 'Use the button below to choose a new password.' : isInvitation ? 'You have been invited to become a SecureFlow administrator. Create or sign in to your account to continue.' : 'Thanks for registering. Verify your email address to activate your SecureFlow account.'}</p><p><a href="${safeUrl}" style="display:inline-block;background:#1d5bd7;color:#fff;padding:13px 20px;border-radius:8px;text-decoration:none;font-weight:700">${isReset ? 'Reset Password' : isInvitation ? 'Accept Invitation' : 'Verify Email Address'}</a></p><p style="color:#64748b;font-size:13px">${isReset ? 'If you did not request this, you can ignore this email.' : isInvitation ? 'This invitation expires after 72 hours.' : 'This verification link expires after 15 minutes and can only be used once.'}</p></div>`;

  if (process.env.BREVO_API_KEY?.trim()) {
    const response = await fetch('https://api.brevo.com/v3/smtp/email', {
      method: 'POST',
      headers: { 'accept': 'application/json', 'api-key': process.env.BREVO_API_KEY, 'content-type': 'application/json' },
      body: JSON.stringify({ sender: from, to: [{ email: payload.email }], subject: title, textContent: text, htmlContent: html })
    });
    if (!response.ok) throw new Error(`BREVO_HTTP_${response.status}`);
    return;
  }

  await transport.sendMail({ from: process.env.EMAIL_FROM ?? 'SecureFlow <no-reply@secureflow.local>', to: payload.email, subject: title, text, html });
}
