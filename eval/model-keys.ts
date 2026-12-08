// The model's keys, read from the environment once and checked (scripts/bearer.ts) before anything sends them.
// JevClient puts TYPESAFE_API_KEY in an Authorization header and the AI SDK reads AI_GATEWAY_API_KEY on its own:
// under Node a key with a line break or a NUL inside it came back whole in the error, which the evaluations print
// and write to their logs (2026-12-07 review). Every script that calls the model imports this module, and imports
// it first: a module evaluated before it could read a key as it was (2026-12-08 review).
import { envToken } from "../scripts/bearer.js";

export const typesafeKey = envToken("TYPESAFE_API_KEY");
export const gatewayKey = envToken("AI_GATEWAY_API_KEY");
// Without a gateway key the AI SDK sends this one, when it is set.
envToken("VERCEL_OIDC_TOKEN");
