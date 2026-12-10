import assert from "node:assert/strict";
import test from "node:test";

import { assertPublicHttpUrl, BlockedUrlError, isPrivateAddress } from "../src/lib/security/outbound-url.ts";
import { getClientIp } from "../src/lib/auth/rate-limit.ts";
import { createForwardMarker, isTrustedForwardMarker } from "../src/lib/email/forward-marker.ts";

// Workers-style env: isNodeRuntime() is false, so no DNS lookups happen in these tests.
const workersEnv = {};
const nodeEnv = (extra = {}) => ({ MAILFLARE_RUNTIME: "node", ...extra });

test("private and internal addresses are recognised", () => {
	for (const address of ["127.0.0.1", "10.0.0.1", "169.254.169.254", "192.168.1.5", "172.16.0.9", "::1", "[::1]", "fd00::1", "fe80::1"]) {
		assert.equal(isPrivateAddress(address), true, address);
	}
	assert.equal(isPrivateAddress("8.8.8.8"), false);
	assert.equal(isPrivateAddress("2001:4860:4860::8888"), false);
});

test("webhook URLs must be public http(s) URLs", async () => {
	await assertPublicHttpUrl(workersEnv, "https://example.com/hook");

	const blocked = [
		"http://127.0.0.1/",
		"http://10.0.0.1/",
		"http://169.254.169.254/latest/meta-data",
		"http://[::1]/",
		"http://[fd00::1]/",
		"http://2130706433/", // URL() turns this into 127.0.0.1
		"http://localhost:8080/",
		"http://service.internal/",
		"file:///etc/passwd",
		"https://user:pass@example.com/",
		"not a url",
	];
	for (const value of blocked) {
		await assert.rejects(() => assertPublicHttpUrl(workersEnv, value), BlockedUrlError, value);
	}
});

test("client IP comes from the trusted source only", () => {
	const request = (headers) => new Request("https://mail.example.com/api/auth/login", { headers });

	// Workers: Cloudflare's own header.
	assert.equal(getClientIp(workersEnv, request({ "cf-connecting-ip": "203.0.113.7" })), "203.0.113.7");

	// Node without a configured proxy header: no IP, so nothing can be spoofed.
	assert.equal(getClientIp(nodeEnv(), request({ "x-forwarded-for": "1.2.3.4" })), null);

	// Node behind a proxy: the right-most X-Forwarded-For entry is the one the proxy added.
	const proxied = nodeEnv({ TRUSTED_PROXY_IP_HEADER: "x-forwarded-for" });
	assert.equal(getClientIp(proxied, request({ "x-forwarded-for": "9.9.9.9, 8.8.8.8" })), "8.8.8.8");
	assert.equal(getClientIp(proxied, request({})), null);
});

test("forwarding marker must be signed for the recipient", async () => {
	const env = { FORWARD_MARKER_SECRET: "test-secret-value" };
	const marker = await createForwardMarker(env, "owner@example.org");

	assert.equal(await isTrustedForwardMarker(env, marker, "owner@example.org"), true);
	assert.equal(await isTrustedForwardMarker(env, marker, "someone@example.org"), false);
	assert.equal(await isTrustedForwardMarker(env, "1", "owner@example.org"), false, "a constant header must not pass");
	assert.equal(await isTrustedForwardMarker(env, undefined, "owner@example.org"), false);
});
