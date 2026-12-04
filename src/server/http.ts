/**
 * Couche HTTP commune à toutes les routes API :
 * - protection CSRF (Origin + Content-Type JSON + cookie SameSite=Strict),
 * - lecture de la session depuis le cookie,
 * - traduction erreurs → réponses JSON homogènes, sans fuite d'information.
 */
import { NextResponse } from "next/server";
import { ZodError, type ZodType } from "zod";
import { getDb } from "./db";
import { env } from "./env";
import { HttpError } from "./errors";
import { SESSION_COOKIE, validateSession } from "./auth/sessions";

const MAX_BODY_BYTES = 128 * 1024;

export function readCookie(req: Request, name: string): string | undefined {
  const header = req.headers.get("cookie");
  if (!header) return undefined;
  for (const part of header.split(";")) {
    const [k, ...v] = part.trim().split("=");
    if (k === name) return v.join("=");
  }
  return undefined;
}

/** Toute requête qui modifie l'état doit venir de NOTRE origine, en JSON. */
function assertSameOrigin(req: Request) {
  if (req.method === "GET" || req.method === "HEAD") return;
  if (req.headers.get("origin") !== env().APP_ORIGIN) throw new HttpError(403, "bad_origin");
}

export async function parseJson<T>(req: Request, schema: ZodType<T>): Promise<T> {
  if (!req.headers.get("content-type")?.startsWith("application/json")) {
    throw new HttpError(415, "json_required");
  }
  const text = await req.text();
  if (text.length > MAX_BODY_BYTES) throw new HttpError(413, "body_too_large");
  let data: unknown;
  try {
    data = JSON.parse(text);
  } catch {
    throw new HttpError(400, "invalid_json");
  }
  return schema.parse(data);
}

export async function requireSession(req: Request) {
  const s = await validateSession(getDb(), readCookie(req, SESSION_COOKIE));
  if (!s) throw new HttpError(401, "unauthenticated");
  return s;
}

export function setSessionCookie(res: NextResponse, token: string, expires: Date) {
  res.cookies.set(SESSION_COOKIE, token, {
    httpOnly: true, // inaccessible à JavaScript : un XSS ne peut pas le voler
    secure: true, // HTTPS uniquement (obligatoire pour le préfixe __Host-)
    sameSite: "strict", // jamais envoyé par une requête venant d'un autre site
    path: "/",
    expires,
  });
}

export function clearSessionCookie(res: NextResponse) {
  res.cookies.set(SESSION_COOKIE, "", { httpOnly: true, secure: true, sameSite: "strict", path: "/", maxAge: 0 });
}

const noStore = { "Cache-Control": "no-store" };

export function json(data: unknown, status = 200) {
  return NextResponse.json(data, { status, headers: noStore });
}

/** Enveloppe chaque handler : CSRF + gestion d'erreurs centralisée. */
export function handler<C>(fn: (req: Request, ctx: C) => Promise<Response>) {
  return async (req: Request, ctx: C): Promise<Response> => {
    try {
      assertSameOrigin(req);
      return await fn(req, ctx);
    } catch (err) {
      if (err instanceof HttpError) {
        return json({ error: err.code, ...(err.status === 429 ? { until: err.message } : {}) }, err.status);
      }
      if (err instanceof ZodError) {
        return json({ error: "validation", issues: err.issues.map((i) => i.path.join(".")) }, 400);
      }
      console.error("[api] erreur inattendue", err);
      return json({ error: "internal" }, 500);
    }
  };
}
