/**
 * CRUD des entrées chiffrées. Le serveur manipule des blobs opaques :
 * il ne peut ni lire, ni chercher, ni modifier utilement leur contenu.
 * Chaque requête filtre sur user_id : isolation stricte entre comptes.
 */
import { and, asc, eq, gt, isNull, sql } from "drizzle-orm";
import type { EncryptedBlob } from "@/lib/crypto/aead";
import type { DB } from "../db";
import { vaultItems } from "../db/schema";
import { HttpError } from "../errors";

const MAX_ITEMS = 5_000;

const publicFields = {
  id: vaultItems.id,
  blob: vaultItems.blob,
  revision: vaultItems.revision,
  updatedAt: vaultItems.updatedAt,
  deletedAt: vaultItems.deletedAt,
};

/** Synchro incrémentale : `since` renvoie aussi les suppressions récentes. */
export async function listItems(db: DB, userId: string, since?: Date) {
  const where = since
    ? and(eq(vaultItems.userId, userId), gt(vaultItems.updatedAt, since))
    : and(eq(vaultItems.userId, userId), isNull(vaultItems.deletedAt));
  return db.select(publicFields).from(vaultItems).where(where).orderBy(asc(vaultItems.updatedAt));
}

export async function createItem(db: DB, userId: string, id: string, blob: EncryptedBlob) {
  const [{ n }] = (await db
    .select({ n: sql<number>`count(*)::int` })
    .from(vaultItems)
    .where(eq(vaultItems.userId, userId))) as [{ n: number }];
  if (n >= MAX_ITEMS) throw new HttpError(413, "too_many_items");

  const [row] = await db
    .insert(vaultItems)
    .values({ id, userId, blob })
    .onConflictDoNothing()
    .returning(publicFields);
  if (!row) throw new HttpError(409, "id_conflict");
  return row;
}

export async function updateItem(
  db: DB,
  userId: string,
  id: string,
  blob: EncryptedBlob,
  revision: number,
) {
  // UPDATE … WHERE revision = attendue : atomique, sans verrou explicite.
  const [row] = await db
    .update(vaultItems)
    .set({ blob, revision: sql`${vaultItems.revision} + 1`, updatedAt: new Date() })
    .where(
      and(
        eq(vaultItems.id, id),
        eq(vaultItems.userId, userId),
        eq(vaultItems.revision, revision),
        isNull(vaultItems.deletedAt),
      ),
    )
    .returning(publicFields);
  if (row) return row;
  const [exists] = await db
    .select({ revision: vaultItems.revision })
    .from(vaultItems)
    .where(and(eq(vaultItems.id, id), eq(vaultItems.userId, userId), isNull(vaultItems.deletedAt)));
  throw exists ? new HttpError(409, "revision_conflict") : new HttpError(404, "not_found");
}

export async function deleteItem(db: DB, userId: string, id: string) {
  // Suppression logique + effacement du contenu chiffré (minimisation des données).
  const [row] = await db
    .update(vaultItems)
    .set({
      deletedAt: new Date(),
      updatedAt: new Date(),
      revision: sql`${vaultItems.revision} + 1`,
      blob: { v: 1, iv: "AAAAAAAAAAAAAAAA", ct: "" },
    })
    .where(and(eq(vaultItems.id, id), eq(vaultItems.userId, userId), isNull(vaultItems.deletedAt)))
    .returning({ id: vaultItems.id });
  if (!row) throw new HttpError(404, "not_found");
}
