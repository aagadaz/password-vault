/**
 * Logique d'authentification, indépendante de HTTP (donc testable seule).
 */
import { count, eq, sql } from "drizzle-orm";
import type { z } from "zod";
import { DEFAULT_KDF_PARAMS } from "@/lib/crypto/kdf";
import type { DB } from "../db";
import { users } from "../db/schema";
import { env } from "../env";
import { HttpError } from "../errors";
import type { ChangePasswordBody, LoginBody, RegisterBody } from "../validation";
import { fakeSalt, hashAuthKey, verifyAuthKey } from "./hash";
import { createSession, deleteOtherSessions } from "./sessions";
import { checkSecondFactor } from "./two-factor";

const byEmail = (email: string) => eq(sql`lower(${users.email})`, email);

/** Étape 1 du login : le client récupère de quoi dériver ses clés. */
export async function prelogin(db: DB, email: string) {
  const [u] = await db
    .select({ kdfSalt: users.kdfSalt, kdfParams: users.kdfParams })
    .from(users)
    .where(byEmail(email))
    .limit(1);
  // Compte inconnu : réponse indiscernable d'un vrai compte.
  return u ?? { kdfSalt: fakeSalt(email), kdfParams: DEFAULT_KDF_PARAMS };
}

export async function register(db: DB, body: z.infer<typeof RegisterBody>, userAgent: string | null) {
  // Vault personnel : seul le PREMIER compte peut s'inscrire, sauf config contraire.
  if (env().ALLOW_REGISTRATION !== "true") {
    const [{ n }] = (await db.select({ n: count() }).from(users)) as [{ n: number }];
    if (n > 0) throw new HttpError(403, "registration_closed");
  }
  const inserted = await db
    .insert(users)
    .values({
      email: body.email,
      authHash: hashAuthKey(body.authKey),
      kdfSalt: body.kdfSalt,
      kdfParams: body.kdfParams,
      wrappedVaultKey: body.wrappedVaultKey,
    })
    .onConflictDoNothing()
    .returning({ id: users.id });
  const user = inserted[0];
  if (!user) throw new HttpError(409, "email_taken");
  return createSession(db, user.id, userAgent);
}

/** Verrouillage progressif : 5 échecs → 1 min, puis 2, 4, 8… plafonné à 60 min. */
export function lockoutDelayMs(failedLogins: number): number {
  if (failedLogins < 5) return 0;
  return Math.min(2 ** (failedLogins - 5), 60) * 60_000;
}

async function registerFailure(db: DB, userId: string, previous: number) {
  const failed = previous + 1;
  const delay = lockoutDelayMs(failed);
  await db
    .update(users)
    .set({ failedLogins: failed, lockedUntil: delay ? new Date(Date.now() + delay) : null })
    .where(eq(users.id, userId));
}

export async function login(db: DB, body: z.infer<typeof LoginBody>, userAgent: string | null) {
  const [u] = await db.select().from(users).where(byEmail(body.email)).limit(1);
  if (!u) {
    hashAuthKey(body.authKey); // même travail que pour un vrai compte (anti-timing)
    throw new HttpError(401, "invalid_credentials");
  }
  if (u.lockedUntil && u.lockedUntil > new Date()) {
    throw new HttpError(429, "account_locked", u.lockedUntil.toISOString());
  }
  if (!verifyAuthKey(body.authKey, u.authHash)) {
    await registerFailure(db, u.id, u.failedLogins);
    throw new HttpError(401, "invalid_credentials");
  }
  // Mot de passe correct : on vérifie le 2e facteur SEULEMENT maintenant, pour ne
  // pas révéler à un inconnu si la 2FA est activée sur ce compte.
  if (u.totpSecret) {
    if (!body.totp) throw new HttpError(401, "totp_required");
    if (!(await checkSecondFactor(db, u, body.totp))) {
      await registerFailure(db, u.id, u.failedLogins);
      throw new HttpError(401, "invalid_totp");
    }
  }
  if (u.failedLogins > 0) {
    await db.update(users).set({ failedLogins: 0, lockedUntil: null }).where(eq(users.id, u.id));
  }
  const session = await createSession(db, u.id, userAgent);
  return { session, wrappedVaultKey: u.wrappedVaultKey };
}

/** Matériel nécessaire pour déverrouiller le vault après un rechargement de page. */
export async function getAccount(db: DB, userId: string) {
  const [u] = await db
    .select({
      email: users.email,
      kdfSalt: users.kdfSalt,
      kdfParams: users.kdfParams,
      wrappedVaultKey: users.wrappedVaultKey,
    })
    .from(users)
    .where(eq(users.id, userId))
    .limit(1);
  if (!u) throw new HttpError(401, "unauthenticated");
  return u;
}

export async function changePassword(
  db: DB,
  userId: string,
  sessionId: string,
  body: z.infer<typeof ChangePasswordBody>,
) {
  const [u] = await db.select({ authHash: users.authHash }).from(users).where(eq(users.id, userId));
  if (!u || !verifyAuthKey(body.currentAuthKey, u.authHash)) {
    throw new HttpError(401, "invalid_credentials");
  }
  await db
    .update(users)
    .set({
      authHash: hashAuthKey(body.newAuthKey),
      kdfSalt: body.kdfSalt,
      kdfParams: body.kdfParams,
      wrappedVaultKey: body.wrappedVaultKey,
      updatedAt: new Date(),
    })
    .where(eq(users.id, userId));
  await deleteOtherSessions(db, userId, sessionId);
}
