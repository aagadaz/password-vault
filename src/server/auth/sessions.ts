/**
 * Sessions opaques stockées en base.
 * - Jeton : 32 octets aléatoires (256 bits), dans un cookie HttpOnly.
 * - En base : seulement SHA-256(jeton). Une fuite de la table ne donne
 *   aucune session utilisable.
 */
import { createHash, randomBytes } from "node:crypto";
import { and, eq, gt, lt, ne } from "drizzle-orm";
import type { DB } from "../db";
import { sessions } from "../db/schema";

export const SESSION_COOKIE = "__Host-vault_session";
export const SESSION_TTL_MS = 12 * 60 * 60 * 1000; // 12 h, durée absolue

const sha256 = (s: string) => createHash("sha256").update(s).digest("hex");

export async function createSession(db: DB, userId: string, userAgent: string | null) {
  const token = randomBytes(32).toString("base64url");
  const expiresAt = new Date(Date.now() + SESSION_TTL_MS);
  await db.insert(sessions).values({
    id: sha256(token),
    userId,
    expiresAt,
    userAgent: userAgent?.slice(0, 256) ?? null,
  });
  // Ménage opportuniste des sessions expirées de cet utilisateur.
  await db.delete(sessions).where(and(eq(sessions.userId, userId), lt(sessions.expiresAt, new Date())));
  return { token, expiresAt };
}

export async function validateSession(db: DB, token: string | undefined) {
  if (!token || token.length > 64) return null;
  const [row] = await db
    .select({ id: sessions.id, userId: sessions.userId })
    .from(sessions)
    .where(and(eq(sessions.id, sha256(token)), gt(sessions.expiresAt, new Date())))
    .limit(1);
  return row ?? null;
}

export async function deleteSession(db: DB, token: string) {
  await db.delete(sessions).where(eq(sessions.id, sha256(token)));
}

/** Après un changement de mot de passe : on révoque tous les AUTRES appareils. */
export async function deleteOtherSessions(db: DB, userId: string, keepSessionId: string) {
  await db.delete(sessions).where(and(eq(sessions.userId, userId), ne(sessions.id, keepSessionId)));
}
