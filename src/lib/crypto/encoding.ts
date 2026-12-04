/** Octets adossés à un ArrayBuffer classique (exigé par WebCrypto en TS strict). */
export type Bytes = Uint8Array<ArrayBuffer>;

/**
 * Conversions binaire <-> texte.
 * Les données chiffrées sont binaires (Uint8Array) ; pour les stocker en JSON
 * ou en colonne TEXT PostgreSQL, on les encode en base64.
 */
const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });

export const utf8ToBytes = (s: string): Bytes => encoder.encode(s);
export const bytesToUtf8 = (b: Uint8Array): string => decoder.decode(b);

export function bytesToBase64(bytes: Bytes): string {
  let bin = "";
  for (const byte of bytes) bin += String.fromCharCode(byte);
  return btoa(bin);
}

export function base64ToBytes(b64: string): Bytes {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/** Octets aléatoires issus du CSPRNG du système (jamais Math.random). */
export function randomBytes(length: number): Bytes {
  return crypto.getRandomValues(new Uint8Array(length));
}

/** Comparaison en temps constant : évite les attaques par mesure de temps. */
export function constantTimeEqual(a: Bytes, b: Bytes): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i]! ^ b[i]!;
  return diff === 0;
}
