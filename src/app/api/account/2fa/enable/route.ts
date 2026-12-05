import { getDb } from "@/server/db";
import { confirmTotpSetup } from "@/server/auth/two-factor";
import { handler, json, parseJson, requireSession } from "@/server/http";
import { EnableTotpBody } from "@/server/validation";

export const POST = handler(async (req) => {
  const { userId } = await requireSession(req);
  const { code } = await parseJson(req, EnableTotpBody);
  return json(await confirmTotpSetup(getDb(), userId, code));
});
