/**
 * Hachage serveur de l'authKey.
 *
 * L'authKey a 256 bits d'entropie (sortie de HKDF) : inutile de la ralentir
 * avec Argon2 côté serveur, aucune attaque par dictionnaire n'est possible
 * dessus. On utilise donc HMAC-SHA-256 avec un "pepper" : un secret stocké
 * HORS de la base (variable d'environnement). Une fuite de la seule base ne
 * permet alors même pas de vérifier une authKey candidate.
 */
import { createHmac, timingSafeEqual } from "node:crypto";
import { env } from "../env";

const pepper = () => Buffer.from(env().AUTH_PEPPER, "base64");

export function hashAuthKey(authKeyB64: string): string {
  return createHmac("sha256", pepper())
    .update("vault/v1/auth-hash\0")
    .update(Buffer.from(authKeyB64, "base64"))
    .digest("hex");
}

export function verifyAuthKey(authKeyB64: string, storedHex: string): boolean {
  const a = Buffer.from(hashAuthKey(authKeyB64), "hex");
  const b = Buffer.from(storedHex, "hex");
  return a.length === b.length && timingSafeEqual(a, b);
}

/**
 * Sel factice déterministe pour un email inconnu : le prélogin répond
 * pareil que le compte existe ou non (anti-énumération des comptes).
 */
export function fakeSalt(email: string): string {
  return createHmac("sha256", pepper())
    .update("vault/v1/fake-salt\0" + email)
    .digest()
    .subarray(0, 16)
    .toString("base64");
}
