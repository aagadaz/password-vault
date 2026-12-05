/**
 * Double authentification (2FA) TOTP.
 * Rôle : protéger l'accès au BLOB chiffré. Même avec ton mot de passe maître
 * (hameçonnage, keylogger sur un autre appareil), un attaquant sans ton
 * téléphone ne peut pas se connecter, donc ne récupère pas la clé emballée.
 */
import { createHmac } from "node:crypto";
import { eq } from "drizzle-orm";
import type { DB } from "../db";
import { users } from "../db/schema";
import { env } from "../env";
import { HttpError } from "../errors";
import { verifyAuthKey } from "./hash";
import { open, seal } from "./secretbox";
import { generateRecoveryCodes, generateTotpSecret, otpauthUri, verifyTotp } from "./totp";

const TOTP_CTX = (userId: string) => `totp:${userId}`;
const hashRecovery = (code: string) =>
  createHmac("sha256", Buffer.from(env().AUTH_PEPPER, "base64")).update("vault/v1/recovery\0" + code).digest("hex");

async function getUser(db: DB, userId: string) {
  const [u] = await db.select().from(users).where(eq(users.id, userId)).limit(1);
  if (!u) throw new HttpError(401, "unauthenticated");
  return u;
}

export async function twoFactorStatus(db: DB, userId: string) {
  const u = await getUser(db, userId);
  return { enabled: !!u.totpSecret, recoveryCodesLeft: u.recoveryCodes?.length ?? 0 };
}

/** Étape 1 : génère un secret "en attente" et l'URI à scanner. */
export async function startTotpSetup(db: DB, userId: string) {
  const u = await getUser(db, userId);
  if (u.totpSecret) throw new HttpError(409, "totp_already_enabled");
  const secret = generateTotpSecret();
  await db.update(users).set({ totpPendingSecret: seal(secret, TOTP_CTX(userId)) }).where(eq(users.id, userId));
  return { secret, uri: otpauthUri(secret, u.email) };
}

/** Étape 2 : l'utilisateur prouve qu'il a bien scanné en donnant un code. */
export async function confirmTotpSetup(db: DB, userId: string, code: string) {
  const u = await getUser(db, userId);
  if (!u.totpPendingSecret) throw new HttpError(400, "totp_not_started");
  const secret = open(u.totpPendingSecret, TOTP_CTX(userId));
  const step = verifyTotp(secret, code, null);
  if (step === null) throw new HttpError(400, "invalid_totp");
  const codes = generateRecoveryCodes();
  await db
    .update(users)
    .set({
      totpSecret: u.totpPendingSecret,
      totpPendingSecret: null,
      totpLastStep: step,
      recoveryCodes: codes.map(hashRecovery),
    })
    .where(eq(users.id, userId));
  return { recoveryCodes: codes }; // montrés UNE seule fois, jamais relisibles
}

export async function disableTotp(db: DB, userId: string, authKey: string, code: string) {
  const u = await getUser(db, userId);
  if (!verifyAuthKey(authKey, u.authHash)) throw new HttpError(401, "invalid_credentials");
  if (!u.totpSecret) return;
  if (!(await checkSecondFactor(db, u, code))) throw new HttpError(401, "invalid_totp");
  await db
    .update(users)
    .set({ totpSecret: null, totpPendingSecret: null, totpLastStep: null, recoveryCodes: null })
    .where(eq(users.id, userId));
}

/**
 * Vérifie un code TOTP ou un code de secours, et "consomme" ce qu'il faut :
 * pas de temps (anti-rejeu) ou code de secours (usage unique).
 */
export async function checkSecondFactor(
  db: DB,
  u: { id: string; totpSecret: string | null; totpLastStep: number | null; recoveryCodes: string[] | null },
  code: string,
): Promise<boolean> {
  if (!u.totpSecret) return true;
  if (/^\d{6}$/.test(code)) {
    const step = verifyTotp(open(u.totpSecret, TOTP_CTX(u.id)), code, u.totpLastStep);
    if (step === null) return false;
    await db.update(users).set({ totpLastStep: step }).where(eq(users.id, u.id));
    return true;
  }
  const h = hashRecovery(code);
  const remaining = u.recoveryCodes ?? [];
  if (!remaining.includes(h)) return false;
  await db.update(users).set({ recoveryCodes: remaining.filter((c) => c !== h) }).where(eq(users.id, u.id));
  return true;
}
