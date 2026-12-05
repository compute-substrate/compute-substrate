// Who wrote a record, for the lists Doorway reads from its own node or from a door: letters,
// kept pages, what's said about them. The rule is the kit's (kit/src/authors.ts): the node says
// who wrote each record, and the signature is checked against that author. Until the network's
// rules change that is the same answer as before, and nothing more is read.
import { node as nodeApi } from "../../../kit/src/core";
import { authorsOn } from "../../../kit/src/authors";

const apis = new Map<string, ReturnType<typeof nodeApi>>();
// The rule for the node at this address, with its key records read to the node's tip. Ask for it
// after reading the tip a list goes up to: records above `readTo` can't be judged yet.
export function authorsAt(node: string) {
  let api = apis.get(node);
  if (!api) apis.set(node, api = nodeApi(node));
  return authorsOn(api);
}
