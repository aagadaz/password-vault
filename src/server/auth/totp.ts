/**
 * TOTP (RFC 6238) : mot de passe à usage unique basé sur le temps.
 *
 *   code = Tronque( HMAC-SHA1(secret, ⌊temps / 30 s⌋) ) mod 10^6
 *
 * Le secret (160 bits) est partagé UNE fois avec ton appli d'authentification
 * via le QR code ; ensuite, téléphone et serveur calculent le même code chacun
 * de leur côté, sans communiquer.
 */
import { createHmac, randomBytes } from "node:crypto";

const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
export const TOTP_PERIOD_S = 30;

export function base32Encode(buf: Buffer): string {
  let bits = 0, value = 0, out = "";
  for (const byte of buf) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += B32[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += B32[(value << (5 - bits)) & 31];
  return out;
}

export function base32Decode(s: string): Buffer {
  const clean = s.replace(/=+$/, "").toUpperCase();
  let bits = 0, value = 0;
  const out: number[] = [];
  for (const c of clean) {
    const idx = B32.indexOf(c);
    if (idx === -1) throw new Error("base32 invalide");
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

/** 20 octets = 160 bits, la taille recommandée par la RFC 4226 pour HMAC-SHA1. */
export const generateTotpSecret = () => base32Encode(randomBytes(20));

/** HOTP (RFC 4226) : le cœur de TOTP, avec un compteur explicite. */
export function hotp(secretB32: string, counter: number, digits = 6): string {
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(counter));
  const mac = createHmac("sha1", base32Decode(secretB32)).update(msg).digest();
  // "Troncature dynamique" : les 4 bits de poids faible du dernier octet
  // choisissent où lire 31 bits dans le MAC.
  const offset = mac[mac.length - 1]! & 0x0f;
  const bin = (mac.readUInt32BE(offset) & 0x7fffffff) % 10 ** digits;
  return bin.toString().padStart(digits, "0");
}

export const timeStep = (nowMs = Date.now()) => Math.floor(nowMs / 1000 / TOTP_PERIOD_S);

/**
 * Vérifie un code en tolérant ±1 pas (±30 s de décalage d'horloge).
 * Renvoie le pas accepté, ou null. `lastStep` empêche de rejouer un code déjà utilisé.
 */
export function verifyTotp(secretB32: string, code: string, lastStep: number | null, nowMs = Date.now()): number | null {
  const now = timeStep(nowMs);
  for (const step of [now - 1, now, now + 1]) {
    if (lastStep !== null && step <= lastStep) continue;
    if (timingSafeStringEqual(hotp(secretB32, step), code)) return step;
  }
  return null;
}

function timingSafeStringEqual(a: string, b: string) {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}

export function otpauthUri(secretB32: string, account: string, issuer = "Vault") {
  const label = encodeURIComponent(`${issuer}:${account}`);
  const params = new URLSearchParams({ secret: secretB32, issuer, algorithm: "SHA1", digits: "6", period: "30" });
  return `otpauth://totp/${label}?${params}`;
}

/** Codes de secours : 8 codes XXXX-XXXX (~40 bits chacun), usage unique. */
export function generateRecoveryCodes(n = 8): string[] {
  return Array.from({ length: n }, () => {
    const s = base32Encode(randomBytes(5)); // 40 bits → 8 caractères base32
    return `${s.slice(0, 4)}-${s.slice(4, 8)}`;
  });
}
