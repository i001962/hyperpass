// Compose convenience services only in the hosted distribution.
import { createRelay } from "./index.js";
import { avatars } from "./services/avatars.js";
import { socialProof } from "./services/social-proof.js";
import { publishing } from "./services/publishing.js";
export { BundleStore, PairingRoom } from "./index.js";
export default createRelay([avatars, socialProof, publishing]);
