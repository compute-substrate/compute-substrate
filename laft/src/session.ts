// One connection to the network for the whole page (the console and the desk share it).
import { open } from "./net.ts";
export const params = new URLSearchParams(location.search);
export const net = await open(params.get("node"));
