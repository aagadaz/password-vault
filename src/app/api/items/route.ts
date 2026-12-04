import { getDb } from "@/server/db";
import { createItem, listItems } from "@/server/items/service";
import { HttpError } from "@/server/errors";
import { handler, json, parseJson, requireSession } from "@/server/http";
import { CreateItemBody } from "@/server/validation";

export const GET = handler(async (req) => {
  const { userId } = await requireSession(req);
  const sinceParam = new URL(req.url).searchParams.get("since");
  const since = sinceParam ? new Date(sinceParam) : undefined;
  if (since && Number.isNaN(since.getTime())) throw new HttpError(400, "invalid_since");
  return json({ items: await listItems(getDb(), userId, since), serverTime: new Date().toISOString() });
});

export const POST = handler(async (req) => {
  const { userId } = await requireSession(req);
  const { id, blob } = await parseJson(req, CreateItemBody);
  return json(await createItem(getDb(), userId, id, blob), 201);
});
