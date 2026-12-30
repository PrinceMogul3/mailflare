import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { dirname, join } from "node:path";
import test, { after } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";
import { build } from "esbuild";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const outDir = mkdtempSync(join(root, "node_modules", "mailflare-unwanted-mail-test-"));
after(() => rmSync(outDir, { recursive: true, force: true }));

await build({
	stdin: {
		contents: `
			export { SqliteDatabase } from "./server/runtime/sqlite-database.ts";
			export { applyMigrations } from "./server/runtime/migrate.ts";
			export { processInboundMessage } from "./src/lib/email/incoming-service.ts";
		`,
		resolveDir: root,
		sourcefile: "unwanted-mail-entry.ts",
	},
	outfile: join(outDir, "entry.mjs"),
	bundle: true,
	platform: "node",
	format: "esm",
	target: "node24",
	jsx: "automatic",
	tsconfig: join(root, "tsconfig.json"),
	packages: "external",
	alias: { "next/headers": "next/headers.js", "next/server": "next/server.js", "cloudflare:workers": "./server/runtime/cloudflare-workers.ts" },
	logLevel: "silent",
});
const { SqliteDatabase, applyMigrations, processInboundMessage } = await import(pathToFileURL(join(outDir, "entry.mjs")).href);

const KEY = "inbound/pitch.eml";
const PITCH = ["From: Expert <expert@gmail.com>", "To: studio@example.com", "Message-ID: <p@gmail.com>", "Content-Type: text/plain; charset=utf-8", "", "𝟓𝟎 orders for 𝟑% commission?"].join("\r\n");
const answer = (cold_pitch, scam) => async () => ({ answers: { kind: { probabilities: { cold_pitch, scam } } } });

let databases = 0;
async function deliver(t, run, sql) {
	const database = new SqliteDatabase(join(outDir, `mail-${databases++}.sqlite`));
	t.after(() => database.db.close());
	await applyMigrations(database, join(root, "drizzle/migrations"));
	database.db.exec(`
		INSERT INTO users (id, email, name, password_hash, created_at) VALUES ('u1', 'me@example.com', 'Me', 'x', 0);
		INSERT INTO domains (id, user_id, hostname, zone_id, status, created_at) VALUES ('d1', 'u1', 'example.com', 'zone', 'active', 0);
		INSERT INTO mailboxes (id, user_id, domain_id, local_part, created_at) VALUES ('mb1', 'u1', 'd1', 'studio', 0);
		${sql ?? ""}`);
	const raw = new Map([[KEY, PITCH]]);
	const asked = [];
	let notified = 0;
	const env = {
		DB: database,
		AI: { run: (model, input) => { asked.push(input.state); return run(); } },
		BUCKET: {
			get: async (key) => raw.has(key) ? { arrayBuffer: async () => new TextEncoder().encode(raw.get(key)).buffer } : null,
			put: async () => undefined,
			delete: async (key) => raw.delete(key),
		},
		REALTIME: { getByName: () => ({ fetch: async () => { notified++; return new Response(); } }) },
	};
	globalThis.__mailflareNodeEnv = env;
	t.after(() => { delete globalThis.__mailflareNodeEnv; });
	await processInboundMessage(env, { from: "expert@gmail.com", to: "studio@example.com", rawR2Key: KEY, headers: { "authentication-results": "mx.cloudflare.net; dkim=pass; dmarc=pass; spf=pass" } });
	return { asked, stored: database.db.prepare("SELECT status FROM messages").all().map(({ status }) => status), notified, rawKept: raw.has(KEY) };
}

test("an authenticated cold pitch or scam goes to Trash and stays recoverable", async (t) => {
	const { asked, stored, notified, rawKept } = await deliver(t, answer(0.5, 0.45));
	assert.deepEqual(stored, ["trash"]);
	assert.equal(notified, 0);
	assert.equal(rawKept, true);
	assert.match(asked[0], /50 orders for 3% commission\?/);
});

test("mail the model is unsure about is delivered", async (t) => {
	const { stored, notified } = await deliver(t, answer(0.87, 0));
	assert.deepEqual(stored, ["received"]);
	assert.equal(notified, 1);
});

test("mail is delivered when the model fails or answers in another shape", async (t) => {
	for (const run of [async () => { throw new Error("down"); }, async () => ({ response: "yes" })]) {
		const { stored, rawKept } = await deliver(t, run);
		assert.deepEqual(stored, ["received"]);
		assert.equal(rawKept, true);
	}
});

test("mail from a known sender, or with spam protection off, is not checked", async (t) => {
	const exceptions = {
		wroteTo: "INSERT INTO contacts (id, user_id, email, source, created_at) VALUES ('c1', 'u1', 'expert@gmail.com', 'outbound', 0);",
		markedNotSpam: "INSERT INTO spam_reputation (mailbox_id, type, key, messages_seen, spam_count, ham_count, first_seen_at, last_seen_at) VALUES ('mb1', 'email', 'expert@gmail.com', 1, 0, 1, 0, 0);",
		protectionOff: "UPDATE users SET spam_protection_enabled = 0;",
	};
	for (const [name, sql] of Object.entries(exceptions)) {
		const { asked, stored } = await deliver(t, answer(1, 0), sql);
		assert.equal(asked.length, 0, name);
		assert.deepEqual(stored, ["received"], name);
	}
});

test("a rule that files mail under Spam keeps it there", async (t) => {
	const { stored } = await deliver(t, answer(1, 0), "INSERT INTO routing_rules (id, user_id, domain_id, mailbox_id, scope, pattern, match_field, match_operator, match_value, action, priority, enabled, created_at) VALUES ('r1', 'u1', 'd1', 'mb1', 'mailbox', 'x', 'email', 'contains', 'expert', 'spam', 1, 1, 0);");
	assert.deepEqual(stored, ["spam"]);
});
