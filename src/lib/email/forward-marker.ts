import { getEmailAddress } from "@/lib/email/address";
import { timingSafeEqual } from "@/lib/auth/totp";

function markerSecret(env: CloudflareEnv): string | null {
	return env.FORWARD_MARKER_SECRET?.trim() || env.INBOUND_WEBHOOK_SECRET?.trim() || null;
}

async function hmacHex(secret: string, value: string): Promise<string> {
	const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
	const signature = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(value));
	return Array.from(new Uint8Array(signature), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

function normalise(address: string): string {
	return (getEmailAddress(address) || address).trim().toLowerCase();
}

let warned = false;

/** Header value to put on a message Mailflare forwards to `destination`. */
export async function createForwardMarker(env: CloudflareEnv, destination: string): Promise<string> {
	const secret = markerSecret(env);
	if (!secret) {
		if (!warned) console.warn("FORWARD_MARKER_SECRET is not set; forwarding loop marker can be spoofed by senders");
		warned = true;
		return "1";
	}
	return hmacHex(secret, normalise(destination));
}

/** True only if the marker was made by this server for this recipient. */
export async function isTrustedForwardMarker(env: CloudflareEnv, value: string | null | undefined, recipient: string): Promise<boolean> {
	if (!value) return false;
	const secret = markerSecret(env);
	if (!secret) return value.trim() === "1"; // old behaviour when no secret is configured
	return timingSafeEqual(await hmacHex(secret, normalise(recipient)), value.trim());
}
