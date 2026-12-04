import { getDb } from "@/server/db";
import { prelogin } from "@/server/auth/service";
import { handler, json, parseJson } from "@/server/http";
import { PreloginBody } from "@/server/validation";

export const POST = handler(async (req) => {
  const { email } = await parseJson(req, PreloginBody);
  return json(await prelogin(getDb(), email));
});
