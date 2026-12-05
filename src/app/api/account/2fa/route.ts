import { getDb } from "@/server/db";
import { twoFactorStatus } from "@/server/auth/two-factor";
import { handler, json, requireSession } from "@/server/http";

export const GET = handler(async (req) => {
  const { userId } = await requireSession(req);
  return json(await twoFactorStatus(getDb(), userId));
});
