import { z } from "zod";
import { getDb } from "@/server/db";
import { deleteItem, updateItem } from "@/server/items/service";
import { handler, json, parseJson, requireSession } from "@/server/http";
import { UpdateItemBody } from "@/server/validation";

type Ctx = { params: Promise<{ id: string }> };
const itemId = async (ctx: Ctx) => z.uuid().parse((await ctx.params).id);

export const PUT = handler<Ctx>(async (req, ctx) => {
  const { userId } = await requireSession(req);
  const { blob, revision } = await parseJson(req, UpdateItemBody);
  return json(await updateItem(getDb(), userId, await itemId(ctx), blob, revision));
});

export const DELETE = handler<Ctx>(async (req, ctx) => {
  const { userId } = await requireSession(req);
  await deleteItem(getDb(), userId, await itemId(ctx));
  return new Response(null, { status: 204 });
});
