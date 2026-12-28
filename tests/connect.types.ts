import type { ConnectClient } from "../sdk/connect.js";

declare const client: ConnectClient;
const app = "sample";
client.button({ el: document.createElement("span"), app, scopes: [] });
const unsubscribe = client.onChange(identity => identity?.fid);
unsubscribe();
client.request({ app, type: "cast.publish", text: "Hello" });
client.request({ app, type: "cast.recast", targetFid: 42, targetHash: "example" });
client.casts({ parentUrl: "https://example.org/" });
// @ts-expect-error A reply needs both parts of its parent reference.
client.request({ app, type: "cast.publish", text: "Reply", parentFid: 42 });
// @ts-expect-error The protocol uses cast.recast.
client.connect({ app, scopes: ["reaction.recast"] });
// @ts-expect-error A write needs the application identifier.
client.request({ type: "link.follow", targetFid: 42 });
