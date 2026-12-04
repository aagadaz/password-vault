import { getDb } from "@/server/db";
import { register } from "@/server/auth/service";
import { handler, json, parseJson, setSessionCookie } from "@/server/http";
import { RegisterBody } from "@/server/validation";

export const POST = handler(async (req) => {
  const body = await parseJson(req, RegisterBody);
  const { token, expiresAt } = await register(getDb(), body, req.headers.get("user-agent"));
  const res = json({ ok: true }, 201);
  setSessionCookie(res, token, expiresAt);
  return res;
});
