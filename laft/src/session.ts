// One connection to the network for the whole page (the console and the desk share it).
//
// Which node it reads through: the one its address names (?node=…), else the public one. Doorway opens
// its own copy of Laft that way, handing over this computer's node. A node on this computer is
// remembered for the visit, so the pages reached from that one read through it too; no other is, so a
// link can't leave a visit reading through somebody else's node.
import { open } from "./net.ts";
export const params = new URLSearchParams(location.search);
let node = params.get("node");
try {
  if (node && /^http:\/\/(127\.0\.0\.1|localhost)(:\d+)?\/?$/.test(node)) sessionStorage.setItem("laft.node", node);
  else if (!node) node = sessionStorage.getItem("laft.node");
} catch {}
export const net = await open(node);
