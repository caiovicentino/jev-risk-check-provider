// Live probes for v0.5: per-network prices, facilitator routing by compatibility and cost
// (margins in /status), prepaid credits (buy once via x402, then checks with no payment
// round trip), and (v0.5.1) which facilitator actually settled: each settlement's sender on
// Base is matched against the facilitators' published signers.
//
//   X402CHECK_BASE=https://x402check.xyz PAY_NETWORK=eip155:8453 npx tsx eval/security-v5.ts
//
// Budget: one per-call check on Base ($0.0035) and one $0.10 credit pack, through
// eval/paid-fetch.ts. Without a funded payer the paid probes are SKIP, never PASS. The credit
// token is a secret: the report carries only a SHA-256 prefix of it.
//
// The pack tops up the probe credit token (~/.config/paysol/x402check-credit-token, or
// PROBE_CREDIT_TOKEN_FILE) when there is one, so its checks stay usable by later probes; without
// it a new token is minted and saved there (mode 600; its place is reserved before the pack is
// paid for, eval/token-file.ts). Earlier runs discarded each new token. No pack is bought while
// that file holds something else, and no new token is minted while a `.new` beside it is left from
// a run that did not finish (a top-up of the token in the file takes no place, and goes ahead).
import { createHash } from "node:crypto";
import { NETWORK_PRICES, SIMULATION_PRICE } from "../deploy/pricing.js";
import { CREDIT_CHECK_PRICE } from "../deploy/credits.js";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { bearerToken } from "../scripts/bearer.js";
import { EVAL_EVIDENCE_DIR } from "./harness.js";
import { buildPayFetch, settlementReceipt, type PayFetch, type SettlementReceipt } from "./paid-fetch.js";
import { keepWhatWasBought, reserveTokenFile, type TokenPlace } from "./token-file.js";

const BASE = process.env.X402CHECK_BASE ?? "https://x402check.xyz";
const WALLET = "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045";
const USER = "0x1111111111111111111111111111111111111111";
const SOL = "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp";
/** A credit token's exact shape (deploy/credits.ts): only one that has it is sent in a header. */
const CREDIT_TOKEN = /^x402c_[A-Za-z0-9_-]{43}$/;
/** The published price table (deploy/pricing.ts). */
// Expected prices come from the Worker's own table, so the suite follows a price change.
const EXPECTED: Record<string, string> = Object.fromEntries(Object.entries(NETWORK_PRICES).map(([network, usd]) => [network, String(usd)]));
const sorted = (o: Record<string, string>) => JSON.stringify(Object.entries(o).sort(([a], [b]) => a.localeCompare(b)));

const receipts: Array<SettlementReceipt & { probe: string }> = [];
type Res = { status: number; headers: Headers; json: Record<string, unknown> | null; ms: number };
type Outcome = { id: string; status: "PASS" | "FAIL" | "SKIP"; detail: string };

let payFetch: PayFetch | null | undefined;
async function call(method: string, path: string, body?: unknown, opts: { paid?: boolean; headers?: Record<string, string> } = {}): Promise<Res> {
  if (opts.paid && payFetch === undefined) payFetch = await buildPayFetch().catch(() => null);
  if (opts.paid && !payFetch) return { status: 0, headers: new Headers(), json: { error: "no payer configured (~/.config/paysol)" }, ms: 0 };
  const t = Date.now();
  const res = await ((opts.paid ? payFetch : null) ?? fetch)(`${BASE}${path}`, {
    method,
    headers: { "Content-Type": "application/json", ...(opts.headers ?? {}) },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    signal: AbortSignal.timeout(60_000),
  });
  const text = await res.text();
  const ms = Date.now() - t;
  const receipt = opts.paid ? settlementReceipt(res.headers) : null;
  if (receipt) receipts.push({ probe: `${method} ${path}`, ...receipt });
  let json: Record<string, unknown> | null = null;
  try {
    json = JSON.parse(text) as Record<string, unknown>;
  } catch {
    json = null;
  }
  return { status: res.status, headers: res.headers, json, ms };
}

function challenge(res: Res): Array<{ network: string; amount: string; extra?: Record<string, unknown> }> {
  const h = res.headers.get("payment-required");
  if (!h) return [];
  return (JSON.parse(Buffer.from(h, "base64").toString("utf8")) as { accepts: Array<{ network: string; amount: string; extra?: Record<string, unknown> }> }).accepts;
}

async function main(): Promise<void> {
  const out: Outcome[] = [];
  const add = (id: string, pass: boolean | null, detail: string) => {
    out.push({ id, status: pass === null ? "SKIP" : pass ? "PASS" : "FAIL", detail });
    console.log(`${pass === null ? "SKIP" : pass ? "PASS" : "FAIL"}  ${id} — ${detail}`);
  };
  const micro = (usd: string) => String(Math.round(Number(usd) * 1e6));

  const disc = (await call("GET", "/.well-known/risk-check.json")).json as { version?: string; pricing?: { amount?: string; amounts_by_network?: Record<string, string>; credits?: Record<string, string> } } | null;
  const table = disc?.pricing?.amounts_by_network ?? {};
  add(
    "discovery_prices_and_credits",
    /^(0\.([5-9]|\d{2,})|[1-9]\d*)\./.test(String(disc?.version)) && sorted(table) === sorted(EXPECTED) && disc?.pricing?.amount === String(NETWORK_PRICES["eip155:8453"]) && disc?.pricing?.credits?.check_usd === String(CREDIT_CHECK_PRICE) && disc?.pricing?.credits?.simulated_check_usd === String(SIMULATION_PRICE),
    `version=${disc?.version} amount=${disc?.pricing?.amount} by_network=${JSON.stringify(table)} credits=${JSON.stringify(disc?.pricing?.credits)}`,
  );

  const unpaid = await call("POST", "/v1/risk-check", { wallet: WALLET, chain: "base" });
  const accepts = challenge(unpaid);
  const wrong = accepts.filter((a) => a.amount !== micro(EXPECTED[a.network] ?? "NaN")).map((a) => `${a.network}=${a.amount}`);
  const base = accepts.find((a) => a.network === "eip155:8453");
  const sol = accepts.find((a) => a.network === SOL);
  add(
    "challenge_per_network_prices",
    // Networks whose facilitator is down leave the challenge (v0.6), so not every network need be offered.
    unpaid.status === 402 && accepts.length >= 1 && accepts.some((a) => a.network === "eip155:8453") && wrong.length === 0 && base?.extra?.assetTransferMethod !== "permit2" && String(sol?.extra?.feePayer ?? "").startsWith("DeXter"),
    `${accepts.length} options; mismatches=${JSON.stringify(wrong)}; Base transfer=${String(base?.extra?.assetTransferMethod ?? "eip3009")} (any wallet can pay); Solana fee payer=${String(sol?.extra?.feePayer ?? "").slice(0, 10)}…`,
  );

  const st = (await call("GET", "/status")).json as {
    payments?: Array<{ network: string; facilitator: string | null; transfer_method: string | null; fee_usd: number | null; margin_usd: number | null; margin_pct: number | null; below_floor: boolean; offered?: boolean; reason?: string }>;
    facilitators?: Array<{ name: string; ok: boolean; networks: string[]; error?: string }>;
  } | null;
  const routes = Array.isArray(st?.payments) ? st.payments : [];
  const r = Object.fromEntries(routes.map((x) => [x.network, x]));
  const baseRoute = r["eip155:8453"]?.facilitator ?? null;
  add(
    "status_routes_and_margins",
    // v0.6.5: a route that would lose money is not offered (and leaves the challenge); every offered one clears its cost.
    routes.length === 7 && (baseRoute === "payai" || baseRoute === "cdp") && r["eip155:8453"]?.transfer_method === "eip3009" && r[SOL]?.facilitator === "dexter" && routes.filter((x) => x.offered !== false).every((x) => !x.below_floor && (x.margin_usd === null || x.margin_usd > 0)) && routes.filter((x) => x.offered === false).every((x) => !accepts.some((a) => a.network === x.network)),
    routes.map((x) => `${x.network.replace("eip155:", "")}:${x.facilitator}/${x.transfer_method} fee=${x.fee_usd} margin=${x.margin_pct}%${x.offered === false ? ` not offered (${x.reason})` : ""}`).join(" · "),
  );
  const facs = Array.isArray(st?.facilitators) ? st.facilitators : [];
  const cdp = facs.find((f) => f.name === "cdp");
  add(
    "status_facilitators",
    facs.length >= 2 && facs.every((f) => f.ok) && (!cdp || (cdp.networks.includes("eip155:8453") && baseRoute === "cdp")) && !JSON.stringify(st).includes("-----BEGIN"),
    facs.map((f) => `${f.name}: ${f.ok ? `ok [${f.networks.map((n) => n.replace("eip155:", "")).join(",")}]` : f.error}`).join(" · ") + (cdp ? "" : " (CDP not configured)"),
  );

  const paid = await call("POST", "/v1/risk-check", { wallet: WALLET, chain: "base" }, { paid: true });
  if (paid.status === 0 || paid.status === 402) add("per_call_base", null, `not paid (status ${paid.status}): fund the payer`);
  else add("per_call_base", paid.status === 200 && typeof paid.json?.jws === "string" && !!settlementReceipt(paid.headers)?.transaction, `HTTP ${paid.status} score=${String(paid.json?.score)} ${paid.ms} ms end to end (402, payment, evaluation, settlement)`);

  // Top up the probe token when there is one (its checks stay usable); otherwise mint and keep a new one.
  const tokenFile = process.env.PROBE_CREDIT_TOKEN_FILE || `${homedir()}/.config/paysol/x402check-credit-token`;
  // Before the pack is paid for (with a payer, the call above built it): a new token's place is reserved
  // (eval/token-file.ts), so the purchase is not made when the token could not then be saved. Nothing is bought
  // either while the file holds something that is not a credit token: a token whose shape changed was saved and
  // not recognised, and each run then bought another pack (2026-12-10 review). What cannot be read or reserved
  // fails this probe and the run goes on to its report.
  let existing = "";
  let place: TokenPlace | null = null;
  let blocked = "";
  try {
    existing = existsSync(tokenFile) ? readFileSync(tokenFile, "utf8").trim() : "";
    if (payFetch && existing && !CREDIT_TOKEN.test(existing)) blocked = `${tokenFile} holds something that is not a credit token: nothing bought; move it away to mint a new token`;
    else if (payFetch && !existing) place = reserveTokenFile(tokenFile);
  } catch (err) {
    blocked = `no pack bought: ${String(err instanceof Error ? err.message : err).slice(0, 300)}`;
  }
  const probeToken = CREDIT_TOKEN.test(existing) ? existing : "";
  const usd = (v: unknown) => (typeof v === "string" && /^\$\d+(\.\d+)?$/.test(v) ? Math.round(Number(v.slice(1)) * 1e6) : Number.NaN);
  const fmt = (micro: number) => `$${(micro / 1e6).toFixed(3).replace(/0$/, "")}`;
  const before = probeToken ? usd((await call("GET", "/v1/credits", undefined, { headers: { Authorization: `Bearer ${probeToken}` } })).json?.balance_usd) : 0;
  let bought: Res = { status: 0, headers: new Headers(), json: null, ms: 0 };
  // What the purchase minted, when it is one token (scripts/bearer.ts): it was paid for, so it is saved whatever
  // its shape (2026-12-09 review).
  const paidFor = blocked
    ? ""
    : await keepWhatWasBought(place, async () => {
        bought = await call("POST", "/v1/credits", { amount_usd: 0.1 }, { paid: true, ...(probeToken ? { headers: { Authorization: `Bearer ${probeToken}` } } : {}) });
        return (typeof bought.json?.token === "string" ? bearerToken(bought.json.token, "the minted token", () => undefined) : undefined) ?? "";
      });
  // Only a token of the expected shape is sent in a header below.
  const minted = CREDIT_TOKEN.test(paidFor) ? paidFor : "";
  const token = probeToken || minted;
  const hashed = token || paidFor ? `sha256:${createHash("sha256").update(token || paidFor).digest("hex").slice(0, 12)}` : "none";
  const kept = probeToken ? "topped up" : minted ? "new, saved" : paidFor ? "new, saved, not a credit token's shape: not used" : "none minted";
  const credited = usd(bought.json?.balance_usd);
  if (blocked) add("credits_buy", false, blocked);
  else if (bought.status === 0 || (bought.status === 402 && !paidFor && !probeToken)) add("credits_buy", null, `not paid (status ${bought.status})`);
  else add("credits_buy", bought.status === 200 && CREDIT_TOKEN.test(token) && credited === before + 100_000 && !!settlementReceipt(bought.headers)?.transaction, `HTTP ${bought.status} token ${hashed} (${kept}) balance ${fmt(before)} → ${String(bought.json?.balance_usd)} (one settlement for 100 checks)`);

  if (token && bought.status === 200) {
    const auth = { Authorization: `Bearer ${token}` };
    const first = await call("POST", "/v1/risk-check", { wallet: WALLET, chain: "base" }, { headers: auth });
    const second = await call("POST", "/v1/risk-check", { wallet: USER, chain: "base" }, { headers: auth });
    const spent = credited - 2_000;
    add(
      "credits_spend",
      first.status === 200 && second.status === 200 && first.headers.get("x-credits-charged") === "$0.001" && usd(second.headers.get("x-credits-balance")) === spent && !first.headers.get("payment-response") && typeof second.json?.jws === "string",
      `HTTP ${first.status}/${second.status} charged ${first.headers.get("x-credits-charged")} each; balance ${first.headers.get("x-credits-balance")} → ${second.headers.get("x-credits-balance")}; ${first.ms} ms and ${second.ms} ms, no payment round trip, no settlement (per call: ${paid.ms} ms)`,
    );
    const balance = await call("GET", "/v1/credits", undefined, { headers: auth });
    add("credits_balance", balance.status === 200 && usd(balance.json?.balance_usd) === spent, `HTTP ${balance.status} balance=${String(balance.json?.balance_usd)}`);
    // The largest batch (25 simulated items) costs $0.125: refused only while the balance is below it.
    const big = { requests: new Array(25).fill({ wallet: USER, chain: "base", transaction: { from: USER, to: USER, value: "1" } }) };
    if (spent >= 125_000) add("credits_insufficient", null, `balance ${fmt(spent)} covers the largest batch: not testable with this token`);
    else {
      const refused = await call("POST", "/v1/risk-check/batch", big, { headers: auth });
      const after = await call("GET", "/v1/credits", undefined, { headers: auth });
      add("credits_insufficient", refused.status === 402 && refused.json?.error === "insufficient_credits" && refused.json?.cost_usd === "$0.125" && usd(after.json?.balance_usd) === spent, `HTTP ${refused.status} ${String(refused.json?.error)} cost=${String(refused.json?.cost_usd)}; balance still ${String(after.json?.balance_usd)}`);
    }
  } else {
    for (const id of ["credits_spend", "credits_balance", "credits_insufficient"]) add(id, null, "no token (the purchase did not complete)");
  }
  const malformed = await call("POST", "/v1/risk-check", { wallet: WALLET }, { headers: { Authorization: "Bearer x402c_nope" } });
  const unknown = await call("POST", "/v1/risk-check", { wallet: WALLET }, { headers: { Authorization: `Bearer x402c_${"Z".repeat(43)}` } });
  add("credits_bad_tokens", malformed.status === 401 && unknown.status === 402 && unknown.json?.error === "insufficient_credits", `malformed → ${malformed.status}; unknown token → ${unknown.status} ${String(unknown.json?.error)} (never an unpaid evaluation)`);

  // Who settled: each receipt's transaction sender on Base against the signers each
  // facilitator publishes (listed in /status: CDP's /supported needs our key).
  const owners = new Map<string, string>();
  for (const f of facs) for (const a of (f as { signers?: string[] }).signers ?? []) owners.set(a.toLowerCase(), f.name);
  const settledBy: Array<{ probe: string; transaction: string; from: string | null; facilitator: string }> = [];
  for (const rc of receipts.filter((x) => x.network === "eip155:8453" && x.transaction)) {
    let from: string | null = null;
    try {
      const res = await fetch("https://mainnet.base.org", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "eth_getTransactionByHash", params: [rc.transaction] }), signal: AbortSignal.timeout(10_000) });
      from = ((await res.json()) as { result?: { from?: string } }).result?.from?.toLowerCase() ?? null;
    } catch {
      from = null;
    }
    const facilitator = !from ? "unknown" : (owners.get(from) ?? "unlisted signer");
    settledBy.push({ probe: rc.probe, transaction: rc.transaction as string, from, facilitator });
  }
  if (settledBy.length === 0) add("settled_by_routed_facilitator", null, "no Base settlement in this run");
  else {
    add("settled_by_routed_facilitator", settledBy.every((x) => x.facilitator === baseRoute), settledBy.map((x) => `${x.probe}: ${x.from?.slice(0, 10)}… → ${x.facilitator}`).join(" · ") + ` (Base route: ${baseRoute})`);
  }

  const report = {
    timestamp: new Date().toISOString(),
    base: BASE,
    paid_via: process.env.PAY_NETWORK ?? "solana:*",
    summary: { pass: out.filter((o) => o.status === "PASS").length, fail: out.filter((o) => o.status === "FAIL").length, skip: out.filter((o) => o.status === "SKIP").length },
    outcomes: out,
    settlements: receipts,
    settled_by: settledBy,
  };
  mkdirSync(EVAL_EVIDENCE_DIR, { recursive: true });
  writeFileSync(`${EVAL_EVIDENCE_DIR}/security-v5-report.json`, JSON.stringify(report, null, 2));
  console.log(JSON.stringify(report.summary));
  if (report.summary.fail > 0) process.exit(1);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
