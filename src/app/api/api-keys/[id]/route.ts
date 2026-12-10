import { NextResponse } from "next/server";
import { and, eq } from "drizzle-orm";
import { getEnv } from "@/lib/cloudflare";
import { getDb } from "@/db";
import { apiKeys } from "@/db/schema";
import { requireSessionUser } from "@/lib/api/auth";
import type { ApiKeyRouteParams } from "./types";

export async function DELETE(request: Request, { params }: ApiKeyRouteParams) {
	const env = getEnv();
	const auth = await requireSessionUser(env, request);
	if (auth.error) return auth.error;
	const { id } = await params;
	const deleted = await getDb(env)
		.delete(apiKeys)
		.where(and(eq(apiKeys.id, id), eq(apiKeys.userId, auth.user.id)))
		.returning({ id: apiKeys.id });
	if (deleted.length === 0) return NextResponse.json({ error: "API key not found" }, { status: 404 });
	return NextResponse.json({ ok: true });
}
