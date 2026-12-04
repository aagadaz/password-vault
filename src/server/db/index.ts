import type { PgDatabase, PgQueryResultHKT } from "drizzle-orm/pg-core";
import { drizzle } from "drizzle-orm/node-postgres";
import { Pool } from "pg";
import { schema } from "./schema";
import { env } from "../env";

/** Type commun à node-postgres (prod) et PGlite (tests). */
export type DB = PgDatabase<PgQueryResultHKT, typeof schema>;

let db: DB | undefined;

export function getDb(): DB {
  if (!db) {
    // Un seul pool par instance de fonction : réutilisé entre requêtes (Fluid compute).
    const pool = new Pool({ connectionString: env().DATABASE_URL, max: 5 });
    db = drizzle(pool, { schema }) as unknown as DB;
  }
  return db;
}

/** Injection de dépendance pour les tests (base PGlite en mémoire). */
export function setDbForTests(testDb: DB | undefined) {
  db = testDb;
}
