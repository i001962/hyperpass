/** Browser integration surface for the script-tag client.
 * Use a type-only import. Nothing in this file loads the SDK.
 * See docs/connect.md for wallet and advanced grant flows.
 */
export type Fid = string | number;
export type Permission = "cast.publish" | "cast.remove" | "cast.recast" |
  "reaction.like" | "reaction.remove" | "link.follow" | "link.unfollow" |
  "profile.update";

export interface Identity {
  fid: Fid;
  custody?: string;
  app?: string;
  displayName?: string | null;
  pfp?: string | null;
  handle?: string | null;
  verified?: boolean;
  appSigner?: { pub: string; scopes: string[]; exp: number } | null;
}
export interface App {
  app: string;
  appName?: string;
  icon?: string;
  scopes?: readonly Permission[];
  durationDays?: number;
}
export type Placement = "modal" | "drawer" | "popup" | "popup-centered";
export interface PublicProfile {
  fid: Fid;
  displayName: string | null;
  pfp: string | null;
  bio: string | null;
  url: string | null;
  missing: ("displayName" | "pfp")[];
  complete: boolean;
}
export interface Configuration {
  uploadAvatar?: ((jpeg: Blob) => Promise<string>) | null;
  origin?: string;
  hypersnapNodes?: readonly string[];
  network?: 1 | 2;
  relayFallback?: boolean;
  authHash?: string;
  manifestKey?: string;
  walletConnect?: { projectId: string };
  ui?: {
    placement?: Placement;
    label?: string;
    theme?: Record<string, string>;
    onConnect?: (identity: Identity) => void;
    onDisconnect?: () => void;
    onError?: (error: Error) => void;
  };
}

type Target = { targetFid: Fid; targetHash: string };
type Parent = { parentUrl: string; parentFid?: never; parentHash?: never } |
  { parentFid: Fid; parentHash: string; parentUrl?: never };
type Cast = { type: "cast.publish"; text: string } &
  (Parent | { parentUrl?: never; parentFid?: never; parentHash?: never }) &
  ({ quoteFid: Fid; quoteHash: string } | { quoteFid?: never; quoteHash?: never });
export type Write = { app: string } & (Cast |
  { type: "cast.remove"; targetHash: string } |
  ({ type: "reaction.like" | "reaction.remove" | "cast.recast" } & Target) |
  { type: "link.follow" | "link.unfollow"; targetFid: Fid } |
  { type: "profile.update"; displayName?: string; pfp?: string; bio?: string;
    url?: string; location?: string; banner?: string });
export interface ConnectClient {
  configure(options: Configuration): void;
  button(options: App & { el: HTMLElement; label?: string }): HTMLElement | void;
  identityChip(el: HTMLElement, options?: { prefix?: string;
    format?: "name" | "fid" | "name-fid" | "handle" }): () => void;
  /** Cached display state only. Never authorize a server request from this object. */
  session(app?: string): Identity | null;
  onChange(handler: (identity: Identity | null) => void): () => void;
  connect(options: App & { prompt?: "select_account" | "switch_account" | "create_account" }): Promise<Identity>;
  profile(options?: { app?: string; fid?: Fid }): Promise<PublicProfile>;
  editProfile(options?: { app?: string; placement?: Placement; walletConnect?: { projectId: string } }): Promise<unknown>;
  settings(options?: { app?: string; placement?: Placement }): Promise<unknown>;
  disconnect(app?: string): Promise<unknown>;
  request(request: { type: "profile.read"; fid: Fid }): Promise<{ fid: Fid; profile: Record<string, string | null | undefined> }>;
  request(request: Write): Promise<{ fid: Fid; hash: string; text?: string }>;
  casts(parent: Parent): Promise<Array<{ fid: Fid; hash: string; text: string; timestamp: number }>>;
}
