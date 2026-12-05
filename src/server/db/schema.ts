/**
 * Schéma PostgreSQL (Drizzle ORM).
 * Règle d'or : AUCUNE colonne ne contient de secret exploitable en clair.
 */
import { sql } from "drizzle-orm";
import {
  index,
  integer,
  jsonb,
  pgTable,
  text,
  timestamp,
  uniqueIndex,
  uuid,
} from "drizzle-orm/pg-core";
import type { EncryptedBlob } from "@/lib/crypto/aead";
import type { KdfParams } from "@/lib/crypto/kdf";

const timestamps = {
  createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  updatedAt: timestamp("updated_at", { withTimezone: true }).notNull().defaultNow(),
};

export const users = pgTable(
  "users",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    email: text("email").notNull(),
    /** HMAC-SHA-256(pepper, authKey), hex. Jamais l'authKey elle-même. */
    authHash: text("auth_hash").notNull(),
    /** Sel Argon2id, public par nature (le client en a besoin pour dériver). */
    kdfSalt: text("kdf_salt").notNull(),
    kdfParams: jsonb("kdf_params").$type<KdfParams>().notNull(),
    /** Clé de vault chiffrée par la clé dérivée du mot de passe maître. */
    wrappedVaultKey: jsonb("wrapped_vault_key").$type<EncryptedBlob>().notNull(),
    /** Anti-bruteforce en ligne. */
    failedLogins: integer("failed_logins").notNull().default(0),
    lockedUntil: timestamp("locked_until", { withTimezone: true }),
    /** 2FA : secret TOTP chiffré par le serveur (secretbox), null si désactivée. */
    totpSecret: text("totp_secret"),
    /** Secret en cours d'activation, pas encore confirmé par un premier code. */
    totpPendingSecret: text("totp_pending_secret"),
    /** Dernier pas de temps accepté : interdit de rejouer un code déjà utilisé. */
    totpLastStep: integer("totp_last_step"),
    /** HMAC des codes de secours restants (usage unique). */
    recoveryCodes: jsonb("recovery_codes").$type<string[]>(),
    ...timestamps,
  },
  (t) => [uniqueIndex("users_email_unique").on(sql`lower(${t.email})`)],
);

export const sessions = pgTable(
  "sessions",
  {
    /** SHA-256 du jeton de session. Le jeton brut ne vit que dans le cookie. */
    id: text("id").primaryKey(),
    userId: uuid("user_id")
      .notNull()
      .references(() => users.id, { onDelete: "cascade" }),
    expiresAt: timestamp("expires_at", { withTimezone: true }).notNull(),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
    userAgent: text("user_agent"),
  },
  (t) => [index("sessions_user_idx").on(t.userId)],
);

export const vaultItems = pgTable(
  "vault_items",
  {
    /** Généré CÔTÉ CLIENT : il sert d'AAD au chiffrement, donc doit exister avant. */
    id: uuid("id").primaryKey(),
    userId: uuid("user_id")
      .notNull()
      .references(() => users.id, { onDelete: "cascade" }),
    blob: jsonb("blob").$type<EncryptedBlob>().notNull(),
    /** Verrou optimiste : incrémenté à chaque écriture. */
    revision: integer("revision").notNull().default(1),
    /** Suppression logique, pour que les autres appareils l'apprennent à la synchro. */
    deletedAt: timestamp("deleted_at", { withTimezone: true }),
    ...timestamps,
  },
  (t) => [index("vault_items_user_updated_idx").on(t.userId, t.updatedAt)],
);

export const schema = { users, sessions, vaultItems };
