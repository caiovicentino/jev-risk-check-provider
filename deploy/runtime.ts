// Minimal Workers runtime surface used by the deploy modules (kept local so the
// code type-checks alongside the Node sources without @cloudflare/workers-types).
export interface KVNamespace {
  get(key: string): Promise<string | null>;
  get(key: string, opts: { type: "text"; cacheTtl?: number }): Promise<string | null>;
  get(key: string, opts: { type: "arrayBuffer"; cacheTtl?: number }): Promise<ArrayBuffer | null>;
  /** A bulk read of up to 100 keys: one KV operation; a missing key maps to null. */
  get(keys: string[], opts: { type: "text"; cacheTtl?: number }): Promise<Map<string, string | null>>;
  put(key: string, value: string | ArrayBuffer | ArrayBufferView, opts?: { expirationTtl?: number }): Promise<void>;
  delete?(key: string): Promise<void>;
  list?(opts: { prefix: string; limit?: number; cursor?: string }): Promise<{ keys: Array<{ name: string }>; list_complete: boolean; cursor?: string }>;
}
export interface ExecutionContext {
  waitUntil(promise: Promise<unknown>): void;
}
export interface ScheduledController {
  scheduledTime: number;
  cron: string;
}
/** Durable Object storage (transactional key-value API; also available on SQLite-backed objects). */
export interface DurableObjectState {
  storage: {
    get<T = unknown>(key: string): Promise<T | undefined>;
    put(key: string, value: unknown): Promise<void>;
    put(entries: Record<string, unknown>): Promise<void>;
    delete(key: string): Promise<boolean>;
    deleteAll(): Promise<void>;
    setAlarm(scheduledTime: number): Promise<void>;
  };
}
/** Workers Rate Limiting binding ([[ratelimits]] in wrangler.toml). */
export interface RateLimit {
  limit(options: { key: string }): Promise<{ success: boolean }>;
}
export interface DurableObjectId {
  toString(): string;
}
export interface DurableObjectNamespace {
  idFromName(name: string): DurableObjectId;
  get(id: DurableObjectId): { fetch(input: string | Request, init?: RequestInit): Promise<Response> };
}

export type WorkerEnv = {
  PROVIDER_HOST?: string;
  /** The deployed commit (scripts/deploy.sh passes --var GIT_COMMIT:<sha>), shown by /healthz. */
  GIT_COMMIT?: string;
  /** A second public key published ahead of a rotation (JWK JSON, its own kid). */
  JEV_ATTEST_NEXT_PUBLIC_JWK?: string;
  /** One Durable Object per payment: single use (deploy/payment-claims.ts). */
  PAYMENT_CLAIMS?: DurableObjectNamespace;
  /** Per-IP limit on unpaid requests to paid routes and on /status. */
  UNPAID_LIMITER?: RateLimit;
  /** Per-IP limit on requests to paid routes that carry a well-formed credential (an x402 v2 payment or a credit token). */
  PAID_LIMITER?: RateLimit;
  TYPESAFE_API_KEY?: string;
  AI_GATEWAY_API_KEY?: string;
  JEV_ATTEST_PRIVATE_KEY?: string;
  JEV_ATTEST_PUBLIC_JWK?: string;
  PAY_TO_EVM?: string;
  PAY_TO_SOL?: string;
  X402_FACILITATOR_URL?: string;
  SOL_RPC_URL?: string;
  SOL_RPC_URL_MAINNET?: string;
  X402_FACILITATOR_URL_MAINNET?: string;
  X402_FACILITATOR_URL_PAYAI?: string;
  X402_FACILITATOR_URL_CDP?: string;
  /** Coinbase CDP Secret API Key (Worker secrets): enables the CDP facilitator. */
  CDP_API_KEY_ID?: string;
  CDP_API_KEY_SECRET?: string;
  /** "true" also accepts testnet payments. Never set in production: testnet USDC is free. */
  ENABLE_TESTNETS?: string;
  /** "off" disables provider-side on-chain lookups. */
  ONCHAIN?: string;
  /** JSON map {caip2: rpcUrl} overriding the public default RPCs. */
  RPC_URLS?: string;
  /** "off" disables transaction simulation (eth_simulateV1). */
  SIMULATION?: string;
  /** JSON map {caip2: rpcUrl} overriding the simulation RPCs (must serve eth_simulateV1). */
  SIMULATION_RPC_URLS?: string;
  /** "off" disables contract verification lookups (Blockscout, Sourcify). */
  CONTRACT_INTEL?: string;
  /** Base URL of the published feeds (MetaMask, OFAC) for runtime refresh; "off" keeps the embedded snapshot. */
  FEEDS_URL?: string;
  /** "off" disables the kit watch (the block-scanning cron and its evaluation-time lookups). */
  KIT_WATCH?: string;
  RATE?: KVNamespace;
  /** Prepaid credit ledgers (deploy/credits.ts), one Durable Object per token. */
  CREDITS?: DurableObjectNamespace;
};

