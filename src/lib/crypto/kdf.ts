/**
 * Dérivation de clés.
 *
 *  mot de passe maître ──Argon2id(sel)──▶ clé maître (32 o)
 *                                            │
 *                         ┌──HKDF "auth"─────┴─────HKDF "enc"──┐
 *                         ▼                                   ▼
 *              clé d'authentification               clé de chiffrement
 *              (envoyée au serveur,                 (ne quitte JAMAIS
 *               qui la re-hache)                     le navigateur)
 */
import { argon2id } from "hash-wasm";
import { utf8ToBytes, type Bytes } from "./encoding";

export interface KdfParams {
  algorithm: "argon2id";
  /** Mémoire en Kio. 64 Mio = 65536 (recommandation OWASP : ≥ 19 Mio). */
  memoryKiB: number;
  iterations: number;
  parallelism: number;
}

export const DEFAULT_KDF_PARAMS: KdfParams = {
  algorithm: "argon2id",
  memoryKiB: 64 * 1024,
  iterations: 3,
  parallelism: 1,
};

export const SALT_LENGTH = 16;
const KEY_LENGTH = 32; // 256 bits

/** Contexte de domaine : rend chaque sous-clé spécifique à CETTE application. */
const HKDF_INFO_AUTH = utf8ToBytes("vault/v1/auth-key");
const HKDF_INFO_ENC = utf8ToBytes("vault/v1/enc-key");

export async function deriveMasterKey(
  password: string,
  salt: Bytes,
  params: KdfParams = DEFAULT_KDF_PARAMS,
): Promise<Bytes> {
  if (salt.length < SALT_LENGTH) throw new Error("Sel trop court");
  // Normalisation Unicode : "é" peut s'écrire avec 1 ou 2 points de code.
  // Sans NFKC, le même mot de passe tapé sur Mac et sur Android pourrait donner
  // deux clés différentes.
  const normalized = password.normalize("NFKC");
  const out = await argon2id({
    password: normalized,
    salt,
    memorySize: params.memoryKiB,
    iterations: params.iterations,
    parallelism: params.parallelism,
    hashLength: KEY_LENGTH,
    outputType: "binary",
  });
  return new Uint8Array(out); // copie dans un ArrayBuffer standard
}

export interface SubKeys {
  /** 32 octets envoyés au serveur pour prouver qu'on connaît le mot de passe. */
  authKey: Bytes;
  /** Clé AES-GCM non exportable, sert uniquement à (dé)chiffrer la clé de vault. */
  encKey: CryptoKey;
}

export async function deriveSubKeys(masterKey: Bytes): Promise<SubKeys> {
  // La clé maître devient une "matière de clé" HKDF, non exportable.
  const ikm = await crypto.subtle.importKey("raw", masterKey, "HKDF", false, [
    "deriveBits",
    "deriveKey",
  ]);
  // Le sel HKDF peut être vide : la clé maître est déjà uniforme (sortie d'Argon2id).
  const salt = new Uint8Array(0);

  const authBits = await crypto.subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt, info: HKDF_INFO_AUTH },
    ikm,
    KEY_LENGTH * 8,
  );
  const encKey = await crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt, info: HKDF_INFO_ENC },
    ikm,
    { name: "AES-GCM", length: 256 },
    false, // non extractable : impossible de lire ses octets depuis JS
    ["encrypt", "decrypt"],
  );
  return { authKey: new Uint8Array(authBits), encKey };
}
