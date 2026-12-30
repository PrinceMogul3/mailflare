import { and, eq } from "drizzle-orm";
import { z } from "zod";
import { getDb } from "@/db";
import { contacts, messages } from "@/db/schema";
import { containsLike } from "@/db/sql";
import { getEmailAddress } from "@/lib/email/address";
import { inboundMessageId } from "@/lib/email/inbound-id";
import type { ParsedEmail } from "@/lib/email/parse";
import { htmlToReadableText } from "@/lib/email/reply-content-utils";
import { analyzeSenderHistory } from "./sender-history";
import type { SpamAnalysisInput, SpamAnalysisResult } from "./types";

/**
 * Asking what kind of mail this is, rather than "is this spam?", is what spares supplier promotions.
 * The wording and the threshold were measured together: wanted mail peaked at 0.82. Change neither alone.
 */
const UNWANTED_THRESHOLD = 0.9;
const EMAIL_KIND = {
	type: "choice",
	instructions: "What kind of email is this, received by a small online shop?",
	criteria: {
		cold_pitch: "Unsolicited outreach from a stranger selling a service or a deal: promises of sales, orders or traffic for a commission, SEO, ads, store design, partnerships, or a vague opener meant to start such a pitch",
		scam: "Phishing or fraud: impersonates a company, threatens account closure, asks for login, payment or documents under false pretences",
		customer: "A real shopper or person asking about products, an order, shipping or a return",
		service: "Order notice, receipt, invoice, sign-in code, security alert or account notice from a service the shop uses",
		newsletter: "Marketing or news from a company or supplier the shop signed up with or bought from",
		personal: "Personal or business correspondence from someone the owner knows",
	},
};

const answerSchema = z.object({
	answers: z.object({
		kind: z.object({ probabilities: z.object({ cold_pitch: z.number(), scam: z.number() }) }),
	}),
});

const SIGNAL_ID = "unwanted_mail";

/** Marks a cold pitch or scam from a sender the user does not know as spam. Without an answer the analysis stands as it was. */
export async function flagUnwantedMail(env: CloudflareEnv, input: SpamAnalysisInput, analysis: SpamAnalysisResult): Promise<SpamAnalysisResult> {
	try {
		if (!(await isUnwantedMail(env, input))) return analysis;
	} catch (error) {
		console.error("Unwanted mail check failed", error);
		return analysis;
	}
	const signal = { id: SIGNAL_ID, score: 100, reason: "Reads as a cold pitch or a scam from someone you do not know" };
	return { ...analysis, score: 100, verdict: "spam", signals: [...analysis.signals, signal] };
}

/**
 * The Email app files flagged mail under Spam, which already keeps it silent; this moves it on to Trash.
 * Safe to repeat, so a queue retry finishes a move that failed.
 */
export async function trashUnwantedMail(env: CloudflareEnv, rawR2Key: string): Promise<void> {
	await getDb(env).update(messages).set({ status: "trash" }).where(and(
		eq(messages.id, await inboundMessageId(rawR2Key)),
		eq(messages.status, "spam"),
		containsLike(messages.spamSignals, `"id":"${SIGNAL_ID}"`),
	));
}

async function isUnwantedMail(env: CloudflareEnv, input: SpamAnalysisInput): Promise<boolean> {
	// Self-hosted installs have no Workers AI.
	if (!env.AI || await isKnownSender(env, input)) return false;
	const response = await env.AI.run(
		"@cf/cloudflare/clef-2",
		{ model: "clef-2", state: describeMessage(input.message), questions: { kind: EMAIL_KIND } },
		{ signal: AbortSignal.timeout(10_000) },
	);
	const { cold_pitch, scam } = answerSchema.parse(response).answers.kind.probabilities;
	return cold_pitch + scam >= UNWANTED_THRESHOLD;
}

/** The user wrote to the sender, saved them, or marked their mail as not spam. */
async function isKnownSender(env: CloudflareEnv, { mailboxId, userId, message }: SpamAnalysisInput): Promise<boolean> {
	const sender = getEmailAddress(message.fromAddr ?? "").toLowerCase();
	const db = getDb(env);
	const [contact] = await db.select({ source: contacts.source }).from(contacts).where(and(eq(contacts.userId, userId), eq(contacts.email, sender))).limit(1);
	return (await analyzeSenderHistory(db, { mailboxId, sender, contactSource: contact?.source, authenticated: false })).known;
}

/** NFKC folds the styled Unicode letters cold senders use to slip past filters back to plain text. */
function describeMessage(message: ParsedEmail): string {
	const body = message.text?.trim() || htmlToReadableText(message.html).replace(/\s+/g, " ").trim();
	return `From: ${message.fromAddr}\nReply-To: ${message.replyTo ?? "same"}\nSubject: ${message.subject || "(none)"}\n\n${body.slice(0, 6000)}`.normalize("NFKC");
}
