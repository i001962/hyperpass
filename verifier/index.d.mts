export type Policy = Readonly<{
  app: string;
  item: string;
  fid: string | number;
  can: string;
  digest: string;
}>;
export type Lookup = Readonly<{
  app: string;
  item: string;
  fid: string;
  signerId: string;
}>;
export type Authority =
  | { state: "active"; revision: string; grant: Record<string, unknown> & { seed?: never } }
  | { state: "revoked" | "unavailable" }
  | null;
export type Receipt = Readonly<Lookup & {
  signerDid: string;
  can: string;
  digest: string;
  resource: string;
  until: number;
  actionAt: number;
  revision: string;
  replayKey: string;
}>;
export type Decision = "accepted" | "replay" | "revoked" | "unavailable";
export class AuthorizationError extends Error {
  readonly code: "invalid_policy" | "invalid_action" | "unsupported_grant" |
    "expired" | "revoked" | "replay" | "unavailable";
  constructor(code: AuthorizationError["code"]);
}
export function createVerifier(options: {
  resolve: (lookup: Lookup) => Promise<Authority>;
  consume: (receipt: Receipt) => Promise<Decision>;
}): (input: { signerId: string; action: unknown; expected: Policy }) => Promise<Receipt>;
