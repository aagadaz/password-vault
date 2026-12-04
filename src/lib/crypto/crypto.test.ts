import { describe, expect, it } from "vitest";
import {
  DecryptionError,
  base64ToBytes,
  bytesToBase64,
  changeMasterPassword,
  createAccount,
  decrypt,
  decryptItem,
  deriveMasterKey,
  encrypt,
  encryptItem,
  entropyBits,
  generatePassword,
  unlock,
  utf8ToBytes,
  type KdfParams,
} from "./index";

// Paramètres allégés pour que les tests restent rapides (PAS pour la prod).
const FAST: KdfParams = { algorithm: "argon2id", memoryKiB: 1024, iterations: 2, parallelism: 1 };
const toHex = (b: Uint8Array) => Buffer.from(b).toString("hex");

describe("Argon2id", () => {
  it("correspond à l'implémentation de référence (argon2-cffi / libargon2)", async () => {
    const key = await deriveMasterKey("correct horse battery staple", utf8ToBytes("saltsaltsaltsalt"), FAST);
    expect(toHex(key)).toBe("442e4963fd348572a59d767ff8f09570983ce27b824306e3210dc35424e898e4");
  });

  it("normalise l'Unicode (é composé = é décomposé)", async () => {
    const salt = utf8ToBytes("saltsaltsaltsalt");
    const a = await deriveMasterKey("café", salt, FAST);
    const b = await deriveMasterKey("café", salt, FAST);
    expect(toHex(a)).toBe(toHex(b));
  });

  it("refuse un sel trop court", async () => {
    await expect(deriveMasterKey("x", new Uint8Array(8), FAST)).rejects.toThrow();
  });
});

describe("AES-256-GCM", () => {
  const key = () =>
    crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  const aad = utf8ToBytes("ctx");

  it("chiffre puis déchiffre", async () => {
    const k = await key();
    const blob = await encrypt(k, utf8ToBytes("secret"), aad);
    expect(new TextDecoder().decode(await decrypt(k, blob, aad))).toBe("secret");
  });

  it("utilise un IV différent à chaque chiffrement", async () => {
    const k = await key();
    const ivs = new Set<string>();
    for (let i = 0; i < 100; i++) ivs.add((await encrypt(k, utf8ToBytes("x"), aad)).iv);
    expect(ivs.size).toBe(100);
  });

  it("détecte la moindre altération du texte chiffré", async () => {
    const k = await key();
    const blob = await encrypt(k, utf8ToBytes("secret"), aad);
    const ct = base64ToBytes(blob.ct);
    ct[0]! ^= 1; // on inverse un seul bit
    await expect(decrypt(k, { ...blob, ct: bytesToBase64(ct) }, aad)).rejects.toBeInstanceOf(DecryptionError);
  });

  it("refuse une AAD différente", async () => {
    const k = await key();
    const blob = await encrypt(k, utf8ToBytes("secret"), aad);
    await expect(decrypt(k, blob, utf8ToBytes("autre"))).rejects.toBeInstanceOf(DecryptionError);
  });
});

describe("Hiérarchie de clés", () => {
  it("le bon mot de passe déverrouille et redonne la même authKey", async () => {
    const { material, session } = await createAccount("M0t de passe maître!", FAST);
    const unlocked = await unlock("M0t de passe maître!", material);
    expect(unlocked.authKey).toBe(session.authKey);
    const blob = await encryptItem(session.vaultKey, "id-1", { name: "GitHub", password: "abc" });
    expect((await decryptItem(unlocked.vaultKey, "id-1", blob)).password).toBe("abc");
  });

  it("un mauvais mot de passe échoue", async () => {
    const { material } = await createAccount("bon", FAST);
    await expect(unlock("mauvais", material)).rejects.toBeInstanceOf(DecryptionError);
  });

  it("la clé de vault n'est pas extractable", async () => {
    const { session } = await createAccount("pw", FAST);
    expect(session.vaultKey.extractable).toBe(false);
    await expect(crypto.subtle.exportKey("raw", session.vaultKey)).rejects.toThrow();
  });

  it("le matériel stocké ne contient ni le mot de passe ni l'authKey", async () => {
    const { material, session } = await createAccount("TresSecret123", FAST);
    const json = JSON.stringify(material);
    expect(json).not.toContain("TresSecret123");
    expect(json).not.toContain(session.authKey);
  });

  it("changer de mot de passe garde les entrées lisibles", async () => {
    const { material, session } = await createAccount("ancien", FAST);
    const blob = await encryptItem(session.vaultKey, "id-1", { name: "Banque" });
    const { material: next, newAuthKey } = await changeMasterPassword("ancien", "nouveau", material, FAST);
    expect(newAuthKey).not.toBe(session.authKey);
    await expect(unlock("ancien", next)).rejects.toBeInstanceOf(DecryptionError);
    const s2 = await unlock("nouveau", next);
    expect((await decryptItem(s2.vaultKey, "id-1", blob)).name).toBe("Banque");
  });

  it("une entrée déplacée sous un autre id est rejetée", async () => {
    const { session } = await createAccount("pw", FAST);
    const blob = await encryptItem(session.vaultKey, "id-A", { name: "A" });
    await expect(decryptItem(session.vaultKey, "id-B", blob)).rejects.toBeInstanceOf(DecryptionError);
  });

  it("fonctionne avec les paramètres de production (64 Mio)", async () => {
    const { material } = await createAccount("prod");
    expect(material.kdfParams.memoryKiB).toBe(65536);
    await expect(unlock("prod", material)).resolves.toBeDefined();
  }, 30_000);
});

describe("Générateur", () => {
  it("respecte la longueur et contient chaque famille", () => {
    for (let i = 0; i < 200; i++) {
      const p = generatePassword({ length: 12, lowercase: true, uppercase: true, digits: true, symbols: true });
      expect(p).toHaveLength(12);
      expect(p).toMatch(/[a-z]/);
      expect(p).toMatch(/[A-Z]/);
      expect(p).toMatch(/[0-9]/);
      expect(p).toMatch(/[^a-zA-Z0-9]/);
    }
  });

  it("20 caractères tous types ≈ 120 bits d'entropie", () => {
    expect(entropyBits({ length: 20, lowercase: true, uppercase: true, digits: true, symbols: true })).toBeGreaterThanOrEqual(120);
  });
});
