/**
 * Hiérarchie de clés du vault (modèle "key wrapping", comme Bitwarden/1Password).
 *
 * La clé de vault (aléatoire, 256 bits) chiffre toutes les entrées.
 * Elle est elle-même chiffrée ("emballée") par la clé de chiffrement dérivée
 * du mot de passe maître. Changer de mot de passe = ré-emballer 32 octets,
 * sans toucher aux milliers d'entrées.
 */
import { decrypt, encrypt, type EncryptedBlob } from "./aead";
import { base64ToBytes, bytesToBase64, randomBytes, utf8ToBytes, type Bytes } from "./encoding";
import {
  DEFAULT_KDF_PARAMS,
  SALT_LENGTH,
  deriveMasterKey,
  deriveSubKeys,
  type KdfParams,
} from "./kdf";

const VAULT_KEY_AAD = utf8ToBytes("vault/v1/vault-key");

/** Ce que le serveur stocke pour un utilisateur : rien de secret en clair. */
export interface AccountKeyMaterial {
  kdfSalt: string; // base64
  kdfParams: KdfParams;
  wrappedVaultKey: EncryptedBlob;
}

export interface UnlockedSession {
  /** À envoyer au serveur (base64) pour s'authentifier. */
  authKey: string;
  /** Clé AES-GCM non extractable, gardée en mémoire tant que le vault est ouvert. */
  vaultKey: CryptoKey;
}

async function importVaultKey(raw: Bytes): Promise<CryptoKey> {
  return crypto.subtle.importKey("raw", raw, { name: "AES-GCM" }, false, [
    "encrypt",
    "decrypt",
  ]);
}

async function wrap(password: string, rawVaultKey: Bytes, params: KdfParams) {
  const salt = randomBytes(SALT_LENGTH);
  const master = await deriveMasterKey(password, salt, params);
  const { authKey, encKey } = await deriveSubKeys(master);
  master.fill(0); // effacement "au mieux" (le GC JS ne garantit rien)
  const wrappedVaultKey = await encrypt(encKey, rawVaultKey, VAULT_KEY_AAD);
  return {
    material: { kdfSalt: bytesToBase64(salt), kdfParams: params, wrappedVaultKey },
    authKey: bytesToBase64(authKey),
  };
}

/** Inscription : génère la clé de vault et l'emballe avec le mot de passe maître. */
export async function createAccount(
  password: string,
  params: KdfParams = DEFAULT_KDF_PARAMS,
): Promise<{ material: AccountKeyMaterial; session: UnlockedSession }> {
  const raw = randomBytes(32);
  const { material, authKey } = await wrap(password, raw, params);
  const vaultKey = await importVaultKey(raw);
  raw.fill(0);
  return { material, session: { authKey, vaultKey } };
}

/** Déverrouillage : re-dérive les clés et déballe la clé de vault. */
export async function unlock(
  password: string,
  material: AccountKeyMaterial,
): Promise<UnlockedSession> {
  const master = await deriveMasterKey(
    password,
    base64ToBytes(material.kdfSalt),
    material.kdfParams,
  );
  const { authKey, encKey } = await deriveSubKeys(master);
  master.fill(0);
  // Si le mot de passe est faux, encKey est fausse et le tag GCM ne correspond
  // pas : decrypt lève DecryptionError. C'est notre "vérification" du mot de passe.
  const raw = await decrypt(encKey, material.wrappedVaultKey, VAULT_KEY_AAD);
  const vaultKey = await importVaultKey(raw);
  raw.fill(0);
  return { authKey: bytesToBase64(authKey), vaultKey };
}

/**
 * Changement de mot de passe maître : nouveau sel, nouvelles sous-clés,
 * même clé de vault (les entrées restent inchangées).
 */
export async function changeMasterPassword(
  oldPassword: string,
  newPassword: string,
  material: AccountKeyMaterial,
  params: KdfParams = DEFAULT_KDF_PARAMS,
): Promise<{ material: AccountKeyMaterial; newAuthKey: string }> {
  const master = await deriveMasterKey(
    oldPassword,
    base64ToBytes(material.kdfSalt),
    material.kdfParams,
  );
  const { encKey } = await deriveSubKeys(master);
  master.fill(0);
  const raw = await decrypt(encKey, material.wrappedVaultKey, VAULT_KEY_AAD);
  const { material: next, authKey } = await wrap(newPassword, raw, params);
  raw.fill(0);
  return { material: next, newAuthKey: authKey };
}
