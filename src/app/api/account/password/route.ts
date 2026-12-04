import { getDb } from "@/server/db";
import { changePassword } from "@/server/auth/service";
import { handler, json, parseJson, requireSession } from "@/server/http";
import { ChangePasswordBody } from "@/server/validation";

export const POST = handler(async (req) => {
  const { userId, id } = await requireSession(req);
  const body = await parseJson(req, ChangePasswordBody);
  await changePassword(getDb(), userId, id, body);
  return json({ ok: true });
});
