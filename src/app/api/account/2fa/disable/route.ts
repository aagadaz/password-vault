import { getDb } from "@/server/db";
import { disableTotp } from "@/server/auth/two-factor";
import { handler, json, parseJson, requireSession } from "@/server/http";
import { DisableTotpBody } from "@/server/validation";

export const POST = handler(async (req) => {
  const { userId } = await requireSession(req);
  const { authKey, code } = await parseJson(req, DisableTotpBody);
  await disableTotp(getDb(), userId, authKey, code);
  return json({ ok: true });
});
