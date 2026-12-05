/**
 * Chiffrement côté serveur des secrets que le serveur DOIT pouvoir relire
 * (ici : le secret TOTP, nécessaire pour vérifier les codes).
 * Clé dérivée du pepper par HKDF : une fuite de la base seule ne suffit pas.
 */
import { createCipheriv, createDecipheriv, hkdfSync, randomBytes } from "node:crypto";
import { env } from "../env";

function key(): Buffer {
  return Buffer.from(
    hkdfSync("sha256", Buffer.from(env().AUTH_PEPPER, "base64"), Buffer.alloc(0), "vault/v1/server-secretbox", 32),
  );
}

export function seal(plaintext: string, context: string): string {
  const iv = randomBytes(12);
  const c = createCipheriv("aes-256-gcm", key(), iv);
  c.setAAD(Buffer.from(context));
  const ct = Buffer.concat([c.update(plaintext, "utf8"), c.final(), c.getAuthTag()]);
  return `v1.${iv.toString("base64")}.${ct.toString("base64")}`;
}

export function open(sealed: string, context: string): string {
  const [v, ivB64, ctB64] = sealed.split(".");
  if (v !== "v1" || !ivB64 || !ctB64) throw new Error("format secretbox invalide");
  const ct = Buffer.from(ctB64, "base64");
  const d = createDecipheriv("aes-256-gcm", key(), Buffer.from(ivB64, "base64"));
  d.setAAD(Buffer.from(context));
  d.setAuthTag(ct.subarray(ct.length - 16));
  return Buffer.concat([d.update(ct.subarray(0, ct.length - 16)), d.final()]).toString("utf8");
}
