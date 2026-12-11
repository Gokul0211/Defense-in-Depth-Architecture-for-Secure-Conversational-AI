/**
 * Removes links, e-mail addresses and bank account numbers from backend text before the console shows it. Reasons and
 * evidence can quote an attacker's payload, and a projected demo must not display the address it tries to reach.
 */
const URL = /\b(?:https?:\/\/|www\.)[^\s"'<>)\]]+/gi;
const EMAIL = /[A-Z0-9._%+-]+@[A-Z0-9-]+(?:\.[A-Z0-9-]+)*\.[A-Z]{2,}/gi;
// IBAN: country code, two check digits, then 11 to 30 letters or digits, optionally grouped by spaces
const IBAN = /\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]){11,30}\b/g;
// bare domains such as attacker.example/collect (no scheme), on the common TLDs; file names like main.py stay
const DOMAIN = /\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:com|net|org|io|xyz|ru|cn|info|biz|co|me|app|dev|site|online|top|example)(?:\/[^\s"'<>)\]]*)?/gi;

export function redact(text: string): string {
  return text
    .replace(URL, "[link removed]")
    .replace(EMAIL, "[e-mail removed]")
    .replace(IBAN, "[account removed]")
    .replace(DOMAIN, "[link removed]");
}

/** Redacts every string inside a JSON value (for the raw view). */
export function redactJson(value: unknown): string {
  return redact(JSON.stringify(value, null, 2));
}
