/**
 * Tests d'intégration : vraie base PostgreSQL (PGlite, Postgres compilé en
 * WebAssembly, en mémoire), vraies migrations, vrais handlers HTTP, et le
 * vrai noyau crypto côté "client". Seul le réseau est simulé.
 */
import { PGlite } from "@electric-sql/pglite";
import { drizzle } from "drizzle-orm/pglite";
import { migrate } from "drizzle-orm/pglite/migrator";
import { beforeAll, beforeEach, describe, expect, it } from "vitest";
import {
  bytesToBase64,
  createAccount,
  decryptItem,
  encryptItem,
  changeMasterPassword,
  unlock,
  type AccountKeyMaterial,
  type KdfParams,
} from "@/lib/crypto";
import { setDbForTests, type DB } from "./db";
import { schema, users, vaultItems } from "./db/schema";
import { resetEnvForTests } from "./env";
import { lockoutDelayMs } from "./auth/service";
import * as preloginRoute from "@/app/api/auth/prelogin/route";
import * as registerRoute from "@/app/api/auth/register/route";
import * as loginRoute from "@/app/api/auth/login/route";
import * as logoutRoute from "@/app/api/auth/logout/route";
import * as accountRoute from "@/app/api/account/route";
import * as passwordRoute from "@/app/api/account/password/route";
import * as itemsRoute from "@/app/api/items/route";
import * as itemRoute from "@/app/api/items/[id]/route";
import * as tfaSetupRoute from "@/app/api/account/2fa/setup/route";
import * as tfaEnableRoute from "@/app/api/account/2fa/enable/route";
import * as tfaDisableRoute from "@/app/api/account/2fa/disable/route";
import { hotp, timeStep } from "./auth/totp";

const ORIGIN = "https://vault.test";
// Le serveur impose ≥ 19 Mio : on prend le plancher pour des tests rapides.
const KDF: KdfParams = { algorithm: "argon2id", memoryKiB: 19 * 1024, iterations: 2, parallelism: 1 };

let pg: PGlite;
let db: DB;

beforeAll(async () => {
  Object.assign(process.env, {
    DATABASE_URL: "postgres://unused/db",
    AUTH_PEPPER: bytesToBase64(crypto.getRandomValues(new Uint8Array(32))),
    APP_ORIGIN: ORIGIN,
    ALLOW_REGISTRATION: "false",
  });
  resetEnvForTests();
  pg = new PGlite();
  db = drizzle(pg, { schema }) as unknown as DB;
  await migrate(drizzle(pg), { migrationsFolder: "./drizzle" });
  setDbForTests(db);
});

beforeEach(async () => {
  await pg.exec("TRUNCATE users CASCADE");
});

// ---------- mini client HTTP ----------
type Handler = (req: Request, ctx: any) => Promise<Response>;
let cookie = "";
async function call(h: Handler, method: string, path: string, body?: unknown, ctx: unknown = {}, headers: Record<string, string> = {}) {
  const req = new Request(ORIGIN + path, {
    method,
    headers: {
      origin: ORIGIN,
      ...(body !== undefined ? { "content-type": "application/json" } : {}),
      ...(cookie ? { cookie } : {}),
      ...headers,
    },
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  const res = await h(req, ctx);
  const set = res.headers.get("set-cookie");
  if (set) cookie = set.split(";")[0]!.endsWith("=") ? "" : set.split(";")[0]!;
  const text = await res.text();
  return { status: res.status, body: text ? JSON.parse(text) : null, res };
}
const idCtx = (id: string) => ({ params: Promise.resolve({ id }) });

async function signUp(email = "moi@exemple.fr", password = "phrase de passe très longue") {
  cookie = "";
  const { material, session } = await createAccount(password, KDF);
  const r = await call(registerRoute.POST, "POST", "/api/auth/register", {
    email,
    authKey: session.authKey,
    kdfSalt: material.kdfSalt,
    kdfParams: material.kdfParams,
    wrappedVaultKey: material.wrappedVaultKey,
  });
  return { r, material, session };
}

async function signIn(email: string, password: string) {
  cookie = "";
  const pre = await call(preloginRoute.POST, "POST", "/api/auth/prelogin", { email });
  // Le client re-dérive tout à partir du sel renvoyé par le serveur.
  const login = await call(loginRoute.POST, "POST", "/api/auth/login", {
    email,
    authKey: (await deriveAuthKeyOnly(password, pre.body)).authKey,
  });
  return { pre, login };
}

/** Dérive l'authKey sans connaître la clé de vault (comme le vrai client avant login). */
async function deriveAuthKeyOnly(password: string, pre: { kdfSalt: string; kdfParams: KdfParams }) {
  const { deriveMasterKey, deriveSubKeys, base64ToBytes } = await import("@/lib/crypto");
  const mk = await deriveMasterKey(password, base64ToBytes(pre.kdfSalt), pre.kdfParams);
  const { authKey } = await deriveSubKeys(mk);
  return { authKey: bytesToBase64(authKey) };
}

// ---------- tests ----------
describe("Inscription", () => {
  it("crée le compte, pose un cookie sécurisé, ne stocke rien de secret", async () => {
    const { r, session } = await signUp();
    expect(r.status).toBe(201);
    const setCookie = r.res.headers.get("set-cookie")!;
    expect(setCookie).toMatch(/__Host-vault_session=/);
    expect(setCookie).toMatch(/HttpOnly/i);
    expect(setCookie).toMatch(/Secure/i);
    expect(setCookie).toMatch(/SameSite=strict/i);

    const [row] = await db.select().from(users);
    expect(row!.authHash).not.toContain(session.authKey);
    expect(JSON.stringify(row)).not.toContain(session.authKey);
  });

  it("refuse un second compte (vault personnel)", async () => {
    await signUp();
    const { r } = await signUp("intrus@exemple.fr");
    expect(r.status).toBe(403);
    expect(r.body.error).toBe("registration_closed");
  });

  it("refuse des paramètres Argon2 affaiblis", async () => {
    cookie = "";
    const { material, session } = await createAccount("x", { ...KDF, memoryKiB: 1024 });
    const r = await call(registerRoute.POST, "POST", "/api/auth/register", {
      email: "a@b.fr", authKey: session.authKey, kdfSalt: material.kdfSalt,
      kdfParams: material.kdfParams, wrappedVaultKey: material.wrappedVaultKey,
    });
    expect(r.status).toBe(400);
  });
});

describe("Connexion", () => {
  it("bon mot de passe → session + clé de vault emballée", async () => {
    await signUp("moi@exemple.fr", "secret-maitre");
    const { login } = await signIn("MOI@exemple.fr", "secret-maitre"); // email insensible à la casse
    expect(login.status).toBe(200);
    expect(login.body.wrappedVaultKey.v).toBe(1);
  });

  it("mauvais mot de passe → 401, même réponse qu'un compte inexistant", async () => {
    await signUp("moi@exemple.fr", "secret-maitre");
    const bad = await signIn("moi@exemple.fr", "faux");
    const ghost = await signIn("personne@exemple.fr", "faux");
    expect(bad.login.status).toBe(401);
    expect(ghost.login.status).toBe(401);
    expect(bad.login.body).toEqual(ghost.login.body);
  });

  it("le prélogin ne révèle pas si un compte existe", async () => {
    await signUp("moi@exemple.fr");
    const a = await call(preloginRoute.POST, "POST", "/api/auth/prelogin", { email: "inconnu@x.fr" });
    const b = await call(preloginRoute.POST, "POST", "/api/auth/prelogin", { email: "inconnu@x.fr" });
    expect(a.status).toBe(200);
    expect(a.body.kdfSalt).toHaveLength(24);
    expect(a.body).toEqual(b.body); // stable : pas de sel aléatoire qui trahirait l'absence de compte
  });

  it("verrouille le compte après 5 échecs", async () => {
    await signUp("moi@exemple.fr", "secret-maitre");
    for (let i = 0; i < 5; i++) await signIn("moi@exemple.fr", "faux");
    const { login } = await signIn("moi@exemple.fr", "secret-maitre");
    expect(login.status).toBe(429);
    expect(lockoutDelayMs(4)).toBe(0);
    expect(lockoutDelayMs(5)).toBe(60_000);
    expect(lockoutDelayMs(50)).toBe(60 * 60_000);
  });
});

describe("Protections HTTP", () => {
  it("rejette une requête venant d'une autre origine (CSRF)", async () => {
    const r = await call(preloginRoute.POST, "POST", "/api/auth/prelogin", { email: "a@b.fr" }, {}, { origin: "https://evil.example" });
    expect(r.status).toBe(403);
  });

  it("exige du JSON", async () => {
    const req = new Request(ORIGIN + "/api/auth/prelogin", {
      method: "POST", headers: { origin: ORIGIN, "content-type": "text/plain" }, body: "email=a@b.fr",
    });
    expect((await preloginRoute.POST(req, {})).status).toBe(415);
  });

  it("rejette les champs inconnus", async () => {
    const r = await call(preloginRoute.POST, "POST", "/api/auth/prelogin", { email: "a@b.fr", admin: true });
    expect(r.status).toBe(400);
  });

  it("les routes protégées exigent une session", async () => {
    cookie = "";
    expect((await call(itemsRoute.GET, "GET", "/api/items")).status).toBe(401);
    expect((await call(accountRoute.GET, "GET", "/api/account")).status).toBe(401);
  });
});

describe("Parcours complet zero-knowledge", () => {
  it("inscription → ajout → reconnexion → déchiffrement", async () => {
    const password = "cheval correct pile agrafe";
    const { session } = await signUp("moi@exemple.fr", password);

    // Le client chiffre AVANT d'envoyer.
    const id = crypto.randomUUID();
    const blob = await encryptItem(session.vaultKey, id, {
      name: "GitHub", username: "aagadaz", password: "S3cr3t!",
    });
    const created = await call(itemsRoute.POST, "POST", "/api/items", { id, blob });
    expect(created.status).toBe(201);

    // Ce que voit le serveur : rien de lisible.
    const [stored] = await db.select().from(vaultItems);
    expect(JSON.stringify(stored)).not.toMatch(/GitHub|aagadaz|S3cr3t/);

    // Nouvel appareil : on repart de zéro.
    await call(logoutRoute.POST, "POST", "/api/auth/logout", {});
    const { login } = await signIn("moi@exemple.fr", password);
    expect(login.status).toBe(200);
    const account = await call(accountRoute.GET, "GET", "/api/account");
    const unlocked = await unlock(password, account.body as AccountKeyMaterial);
    const list = await call(itemsRoute.GET, "GET", "/api/items");
    expect(list.body.items).toHaveLength(1);
    const item = await decryptItem(unlocked.vaultKey, id, list.body.items[0].blob);
    expect(item.password).toBe("S3cr3t!");
  });

  it("modification avec verrou optimiste et suppression synchronisable", async () => {
    const { session } = await signUp();
    const id = crypto.randomUUID();
    await call(itemsRoute.POST, "POST", "/api/items", { id, blob: await encryptItem(session.vaultKey, id, { name: "A" }) });

    const blob2 = await encryptItem(session.vaultKey, id, { name: "B" });
    const ok = await call(itemRoute.PUT, "PUT", `/api/items/${id}`, { blob: blob2, revision: 1 }, idCtx(id));
    expect(ok.status).toBe(200);
    expect(ok.body.revision).toBe(2);
    // Un autre appareil qui écrit avec une révision périmée est refusé.
    const stale = await call(itemRoute.PUT, "PUT", `/api/items/${id}`, { blob: blob2, revision: 1 }, idCtx(id));
    expect(stale.status).toBe(409);

    const before = new Date(Date.now() - 1000).toISOString();
    expect((await call(itemRoute.DELETE, "DELETE", `/api/items/${id}`, undefined, idCtx(id))).status).toBe(204);
    expect((await call(itemsRoute.GET, "GET", "/api/items")).body.items).toHaveLength(0);
    const sync = await call(itemsRoute.GET, "GET", `/api/items?since=${encodeURIComponent(before)}`);
    expect(sync.body.items[0].deletedAt).not.toBeNull();
  });

  it("un utilisateur ne peut pas toucher aux entrées d'un autre", async () => {
    process.env.ALLOW_REGISTRATION = "true";
    resetEnvForTests();
    try {
      const alice = await signUp("alice@x.fr", "alice-pw");
      const id = crypto.randomUUID();
      await call(itemsRoute.POST, "POST", "/api/items", { id, blob: await encryptItem(alice.session.vaultKey, id, { name: "A" }) });
      const bob = await signUp("bob@x.fr", "bob-pw");
      expect((await call(itemsRoute.GET, "GET", "/api/items")).body.items).toHaveLength(0);
      const blob = await encryptItem(bob.session.vaultKey, id, { name: "pirate" });
      expect((await call(itemRoute.PUT, "PUT", `/api/items/${id}`, { blob, revision: 1 }, idCtx(id))).status).toBe(404);
      expect((await call(itemRoute.DELETE, "DELETE", `/api/items/${id}`, undefined, idCtx(id))).status).toBe(404);
      expect((await call(itemsRoute.POST, "POST", "/api/items", { id, blob })).status).toBe(409);
    } finally {
      process.env.ALLOW_REGISTRATION = "false";
      resetEnvForTests();
    }
  });

  it("changement de mot de passe maître : anciens appareils déconnectés, données intactes", async () => {
    const { material, session } = await signUp("moi@exemple.fr", "ancien");
    const id = crypto.randomUUID();
    await call(itemsRoute.POST, "POST", "/api/items", { id, blob: await encryptItem(session.vaultKey, id, { name: "Banque" }) });
    const deviceA = cookie;

    await signIn("moi@exemple.fr", "ancien"); // appareil B
    const next = await changeMasterPassword("ancien", "nouveau", material, KDF);
    const r = await call(passwordRoute.POST, "POST", "/api/account/password", {
      currentAuthKey: session.authKey,
      newAuthKey: next.newAuthKey,
      kdfSalt: next.material.kdfSalt,
      kdfParams: next.material.kdfParams,
      wrappedVaultKey: next.material.wrappedVaultKey,
    });
    expect(r.status).toBe(200);

    cookie = deviceA;
    expect((await call(itemsRoute.GET, "GET", "/api/items")).status).toBe(401);
    expect((await signIn("moi@exemple.fr", "ancien")).login.status).toBe(401);
    expect((await signIn("moi@exemple.fr", "nouveau")).login.status).toBe(200);
    const acc = await call(accountRoute.GET, "GET", "/api/account");
    const u = await unlock("nouveau", acc.body);
    const items = (await call(itemsRoute.GET, "GET", "/api/items")).body.items;
    expect((await decryptItem(u.vaultKey, id, items[0].blob)).name).toBe("Banque");
  });
});

describe("Double authentification (TOTP)", () => {
  const loginWith = async (email: string, password: string, totp?: string) => {
    cookie = "";
    const pre = await call(preloginRoute.POST, "POST", "/api/auth/prelogin", { email });
    const { authKey } = await deriveAuthKeyOnly(password, pre.body);
    return call(loginRoute.POST, "POST", "/api/auth/login", { email, authKey, ...(totp ? { totp } : {}) });
  };

  it("activation, connexion avec code, anti-rejeu, codes de secours, désactivation", async () => {
    const { session } = await signUp("moi@exemple.fr", "maitre");
    const setup = await call(tfaSetupRoute.POST, "POST", "/api/account/2fa/setup", {});
    expect(setup.body.uri).toMatch(/^otpauth:\/\/totp\//);
    const secret: string = setup.body.secret;

    // Le secret est chiffré en base, pas en clair.
    const [row] = await db.select().from(users);
    expect(row!.totpPendingSecret).not.toContain(secret);

    expect((await call(tfaEnableRoute.POST, "POST", "/api/account/2fa/enable", { code: "000000" })).status).toBe(400);
    const prevStep = hotp(secret, timeStep() - 1); // code de la fenêtre précédente, accepté (±30 s)
    const enabled = await call(tfaEnableRoute.POST, "POST", "/api/account/2fa/enable", { code: prevStep });
    expect(enabled.status).toBe(200);
    const recovery: string[] = enabled.body.recoveryCodes;
    expect(recovery).toHaveLength(8);

    // Sans code : refus explicite, mais seulement APRÈS un mot de passe correct.
    expect((await loginWith("moi@exemple.fr", "maitre")).body.error).toBe("totp_required");
    expect((await loginWith("moi@exemple.fr", "faux")).body.error).toBe("invalid_credentials");
    expect((await loginWith("moi@exemple.fr", "maitre", "123456")).body.error).toBe("invalid_totp");

    const code = hotp(secret, timeStep());
    expect((await loginWith("moi@exemple.fr", "maitre", code)).status).toBe(200);
    expect((await loginWith("moi@exemple.fr", "maitre", code)).body.error).toBe("invalid_totp"); // rejeu

    expect((await loginWith("moi@exemple.fr", "maitre", recovery[0]!.toLowerCase())).status).toBe(200);
    expect((await loginWith("moi@exemple.fr", "maitre", recovery[0])).body.error).toBe("invalid_totp"); // usage unique

    expect((await loginWith("moi@exemple.fr", "maitre", recovery[1])).status).toBe(200);
    const off = await call(tfaDisableRoute.POST, "POST", "/api/account/2fa/disable", { authKey: session.authKey, code: recovery[2] });
    expect(off.status).toBe(200);
    expect((await loginWith("moi@exemple.fr", "maitre")).status).toBe(200);
  });
});
