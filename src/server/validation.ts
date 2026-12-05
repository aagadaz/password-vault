/**
 * Schémas Zod : le serveur ne fait JAMAIS confiance au client.
 * Tout ce qui entre est validé en forme ET en taille (anti-DoS).
 */
import { z } from "zod";

const b64 = (min: number, max: number) =>
  z.string().min(min).max(max).regex(/^[A-Za-z0-9+/]+={0,2}$/, "base64 invalide");

export const EncryptedBlobSchema = z.strictObject({
  v: z.literal(1),
  iv: b64(16, 16), // 12 octets → 16 caractères base64
  ct: b64(24, 90_000), // ≥ tag 16 o ; ≤ ~64 Kio par entrée
});

/** Le serveur impose un plancher : un client compromis ne peut pas affaiblir la KDF. */
export const KdfParamsSchema = z.strictObject({
  algorithm: z.literal("argon2id"),
  memoryKiB: z.number().int().min(19 * 1024).max(1024 * 1024),
  iterations: z.number().int().min(2).max(20),
  parallelism: z.number().int().min(1).max(8),
});

const Email = z.email().max(254).transform((e) => e.trim().toLowerCase());
/** authKey = 32 octets → 44 caractères base64. */
const AuthKey = b64(44, 44);

export const PreloginBody = z.strictObject({ email: Email });

export const RegisterBody = z.strictObject({
  email: Email,
  authKey: AuthKey,
  kdfSalt: b64(24, 24), // 16 octets
  kdfParams: KdfParamsSchema,
  wrappedVaultKey: EncryptedBlobSchema,
});

/** Code TOTP (6 chiffres) ou code de secours (XXXX-XXXX). */
const SecondFactor = z
  .string()
  .trim()
  .toUpperCase()
  .regex(/^(\d{6}|[A-Z2-7]{4}-[A-Z2-7]{4})$/, "code invalide");

export const LoginBody = z.strictObject({ email: Email, authKey: AuthKey, totp: SecondFactor.optional() });

export const EnableTotpBody = z.strictObject({ code: z.string().regex(/^\d{6}$/) });
export const DisableTotpBody = z.strictObject({ authKey: AuthKey, code: SecondFactor });

export const ChangePasswordBody = z.strictObject({
  currentAuthKey: AuthKey,
  newAuthKey: AuthKey,
  kdfSalt: b64(24, 24),
  kdfParams: KdfParamsSchema,
  wrappedVaultKey: EncryptedBlobSchema,
});

export const CreateItemBody = z.strictObject({
  id: z.uuid(),
  blob: EncryptedBlobSchema,
});

export const UpdateItemBody = z.strictObject({
  blob: EncryptedBlobSchema,
  /** Révision connue du client : si elle a bougé entre-temps → 409 Conflict. */
  revision: z.number().int().min(1),
});
