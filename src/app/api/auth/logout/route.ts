import { getDb } from "@/server/db";
import { SESSION_COOKIE, deleteSession } from "@/server/auth/sessions";
import { clearSessionCookie, handler, json, readCookie } from "@/server/http";

export const POST = handler(async (req) => {
  const token = readCookie(req, SESSION_COOKIE);
  if (token) await deleteSession(getDb(), token);
  const res = json({ ok: true });
  clearSessionCookie(res);
  return res;
});
