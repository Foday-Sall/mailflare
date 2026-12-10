import { isNodeRuntime } from "@/lib/runtime";

/**
 * The caller's IP, only from a source we can trust: Cloudflare's own header on
 * Workers, or on Node the header named by TRUSTED_PROXY_IP_HEADER (set by the
 * operator's reverse proxy). Returns null rather than guessing.
 */
export function getClientIp(env: CloudflareEnv, request: Request): string | null {
	if (!isNodeRuntime(env)) {
		return request.headers.get("cf-connecting-ip")?.trim() || null;
	}
	const header = env.TRUSTED_PROXY_IP_HEADER?.trim().toLowerCase();
	if (!header) return null;
	const value = request.headers.get(header);
	if (!value) return null;
	if (header === "x-forwarded-for") {
		// The right-most entry is the one our own proxy appended; earlier ones are client-supplied.
		return value.split(",").map((part) => part.trim()).filter(Boolean).at(-1) ?? null;
	}
	return value.trim() || null;
}

/**
 * Every key must be under its limit. extraKeys are per-account keys such as
 * login:<email>, so guessing is limited even when the IP is unknown.
 */
export async function allowLoginAttempt(env: CloudflareEnv, request: Request, extraKeys: string[] = []): Promise<boolean> {
	if (!env.LOGIN_RATE_LIMIT) return true;
	const ip = getClientIp(env, request);
	const keys = [...(ip ? [`ip:${ip}`] : []), ...extraKeys];
	for (const key of keys) {
		try {
			const outcome = await env.LOGIN_RATE_LIMIT.limit({ key });
			if (!outcome.success) return false;
		} catch (error) {
			console.warn("Login rate limiter unavailable", error);
		}
	}
	return true;
}
