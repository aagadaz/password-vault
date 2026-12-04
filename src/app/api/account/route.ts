import { getDb } from "@/server/db";
import { getAccount } from "@/server/auth/service";
import { handler, json, requireSession } from "@/server/http";

export const GET = handler(async (req) => {
  const { userId } = await requireSession(req);
  return json(await getAccount(getDb(), userId));
});
