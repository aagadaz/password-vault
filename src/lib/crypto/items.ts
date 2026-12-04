/**
 * Chiffrement des entrées du vault.
 * Tout le contenu (y compris le nom du site) est chiffré : le serveur ne voit
 * qu'un id, des dates et un blob opaque.
 */
import { decrypt, encrypt, type EncryptedBlob } from "./aead";
import { bytesToUtf8, utf8ToBytes } from "./encoding";

export interface VaultItem {
  name: string;
  url?: string;
  username?: string;
  password?: string;
  notes?: string;
  totpSecret?: string;
}

/** L'AAD lie le blob à son id : on ne peut pas échanger deux lignes en base. */
const itemAad = (itemId: string) => utf8ToBytes(`vault/v1/item/${itemId}`);

export async function encryptItem(
  vaultKey: CryptoKey,
  itemId: string,
  item: VaultItem,
): Promise<EncryptedBlob> {
  return encrypt(vaultKey, utf8ToBytes(JSON.stringify(item)), itemAad(itemId));
}

export async function decryptItem(
  vaultKey: CryptoKey,
  itemId: string,
  blob: EncryptedBlob,
): Promise<VaultItem> {
  const pt = await decrypt(vaultKey, blob, itemAad(itemId));
  return JSON.parse(bytesToUtf8(pt)) as VaultItem;
}
