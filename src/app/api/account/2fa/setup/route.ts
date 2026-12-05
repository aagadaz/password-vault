import { getDb } from "@/server/db";
import { startTotpSetup } from "@/server/auth/two-factor";
import { handler, json, requireSession } from "@/server/http";

export const POST = handler(async (req) => {
  const { userId } = await requireSession(req);
  return json(await startTotpSetup(getDb(), userId));
});
