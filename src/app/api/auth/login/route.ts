import { getDb } from "@/server/db";
import { login } from "@/server/auth/service";
import { handler, json, parseJson, setSessionCookie } from "@/server/http";
import { LoginBody } from "@/server/validation";

export const POST = handler(async (req) => {
  const body = await parseJson(req, LoginBody);
  const { session, wrappedVaultKey } = await login(getDb(), body, req.headers.get("user-agent"));
  const res = json({ wrappedVaultKey });
  setSessionCookie(res, session.token, session.expiresAt);
  return res;
});
