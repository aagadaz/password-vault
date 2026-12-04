import { z } from "zod";

/**
 * Validation des variables d'environnement au premier accès.
 * Une config invalide doit faire planter tôt et bruyamment, pas en prod à 3 h.
 */
const Env = z.object({
  DATABASE_URL: z.string().url(),
  /** Secret serveur ≥ 32 octets en base64 (openssl rand -base64 32). */
  AUTH_PEPPER: z
    .string()
    .refine((s) => Buffer.from(s, "base64").length >= 32, "AUTH_PEPPER doit faire ≥ 32 octets"),
  /** Origine publique de l'app, pour la vérification CSRF. Ex : https://vault.exemple.fr */
  APP_ORIGIN: z.string().url(),
  /** "true" pour autoriser d'autres inscriptions après le premier compte. */
  ALLOW_REGISTRATION: z.enum(["true", "false"]).default("false"),
});

export type Env = z.infer<typeof Env>;
let cached: Env | undefined;

export function env(): Env {
  if (!cached) {
    const r = Env.safeParse(process.env);
    // Erreur "brute" (pas ZodError) : elle doit finir en 500 générique côté
    // client, jamais révéler le nom de nos variables d'environnement.
    if (!r.success) throw new Error("Configuration invalide : " + r.error.issues.map((i) => i.path.join(".")).join(", "));
    cached = r.data;
  }
  return cached;
}

export function resetEnvForTests() {
  cached = undefined;
}
