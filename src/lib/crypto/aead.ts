/**
 * Chiffrement authentifié AES-256-GCM (AEAD).
 * - Confidentialité : sans la clé, le texte chiffré est indiscernable du hasard.
 * - Intégrité : un tag de 128 bits détecte toute modification d'un seul bit.
 * - AAD (données associées) : authentifiées mais non chiffrées ; on y met le
 *   contexte (ex. l'id de l'entrée) pour qu'un blob ne puisse pas être déplacé.
 */
import { base64ToBytes, bytesToBase64, randomBytes, type Bytes } from "./encoding";

/** Format sérialisé, versionné pour pouvoir changer d'algorithme plus tard. */
export interface EncryptedBlob {
  v: 1;
  iv: string; // base64, 12 octets
  ct: string; // base64, texte chiffré + tag GCM (16 derniers octets)
}

const IV_LENGTH = 12; // 96 bits : taille recommandée par le NIST pour GCM

export async function encrypt(
  key: CryptoKey,
  plaintext: Bytes,
  aad: Bytes,
): Promise<EncryptedBlob> {
  // IV aléatoire NEUF à chaque chiffrement. Réutiliser un IV avec la même clé
  // casse GCM : on peut alors retrouver le XOR des clairs et forger des tags.
  const iv = randomBytes(IV_LENGTH);
  const ct = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: aad, tagLength: 128 },
    key,
    plaintext,
  );
  return { v: 1, iv: bytesToBase64(iv), ct: bytesToBase64(new Uint8Array(ct)) };
}

export class DecryptionError extends Error {
  constructor() {
    // Message volontairement vague : ne pas dire à un attaquant POURQUOI ça échoue.
    super("Déchiffrement impossible (clé incorrecte ou données altérées)");
    this.name = "DecryptionError";
  }
}

export async function decrypt(
  key: CryptoKey,
  blob: EncryptedBlob,
  aad: Bytes,
): Promise<Bytes> {
  if (blob.v !== 1) throw new Error(`Version de blob inconnue : ${String(blob.v)}`);
  const iv = base64ToBytes(blob.iv);
  if (iv.length !== IV_LENGTH) throw new DecryptionError();
  try {
    const pt = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv, additionalData: aad, tagLength: 128 },
      key,
      base64ToBytes(blob.ct),
    );
    return new Uint8Array(pt);
  } catch {
    throw new DecryptionError();
  }
}
