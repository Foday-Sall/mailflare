import { isNodeRuntime } from "@/lib/runtime";

export class BlockedUrlError extends Error {}

const BLOCKED_HOST_SUFFIXES = [".localhost", ".local", ".internal", ".home.arpa"];

function parseIpv4(host: string): number[] | null {
	const parts = host.split(".");
	if (parts.length !== 4 || !parts.every((part) => /^\d{1,3}$/.test(part))) return null;
	const numbers = parts.map(Number);
	return numbers.every((n) => n <= 255) ? numbers : null;
}

function isPrivateIpv4([a, b]: number[]): boolean {
	return (
		a === 0 ||
		a === 10 ||
		a === 127 ||
		a >= 224 ||
		(a === 100 && b >= 64 && b <= 127) ||
		(a === 169 && b === 254) ||
		(a === 172 && b >= 16 && b <= 31) ||
		(a === 192 && b === 168) ||
		(a === 198 && (b === 18 || b === 19))
	);
}

function isPrivateIpv6(ip: string): boolean {
	const value = ip.toLowerCase();
	// ::, ::1, IPv4-mapped (::ffff:...) and IPv4-compatible forms all start with "::".
	if (value.startsWith("::") || value.startsWith("64:ff9b:")) return true;
	const first = parseInt(value.split(":")[0] || "0", 16);
	return (first & 0xfe00) === 0xfc00 || (first & 0xffc0) === 0xfe80 || (first & 0xff00) === 0xff00;
}

export function isPrivateAddress(address: string): boolean {
	const host = address.replace(/^\[|\]$/g, "");
	const v4 = parseIpv4(host);
	if (v4) return isPrivateIpv4(v4);
	if (host.includes(":")) return isPrivateIpv6(host);
	return false;
}

/** Throws BlockedUrlError unless the URL is http(s) and points at a public address. */
export async function assertPublicHttpUrl(env: CloudflareEnv, value: string): Promise<URL> {
	let url: URL;
	try {
		url = new URL(value);
	} catch {
		throw new BlockedUrlError("Enter a valid URL");
	}
	if (url.protocol !== "https:" && url.protocol !== "http:") throw new BlockedUrlError("Only http and https URLs are allowed");
	if (url.username || url.password) throw new BlockedUrlError("URLs with a username or password are not allowed");

	// URL() already normalises tricks like 0x7f.1 or 2130706433 into dotted IPv4.
	const host = url.hostname.toLowerCase().replace(/\.$/, "");
	if (host === "localhost" || BLOCKED_HOST_SUFFIXES.some((suffix) => host.endsWith(suffix)) || isPrivateAddress(host)) {
		throw new BlockedUrlError("Webhook URL must point to a public address");
	}

	// Workers already refuse private targets (global_fetch_strictly_public); Node must check DNS itself.
	if (isNodeRuntime(env) && !parseIpv4(host) && !host.includes(":")) {
		const { lookup } = await import("node:dns/promises");
		let addresses: { address: string }[];
		try {
			addresses = await lookup(host, { all: true, verbatim: true });
		} catch {
			throw new BlockedUrlError("Webhook host could not be resolved");
		}
		if (addresses.length === 0 || addresses.some((entry) => isPrivateAddress(entry.address))) {
			throw new BlockedUrlError("Webhook URL must point to a public address");
		}
	}
	return url;
}
