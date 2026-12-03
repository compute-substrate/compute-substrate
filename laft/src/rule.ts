// The machine, whole: everything that decides what a cartridge means. Which records count, in what
// order, what each line of code does, how the dice fall, when a call is stopped, what a score needs to
// hold. build.mjs --machine makes one file of it, with nothing else in it and nothing behind it, and
// that file's fingerprint (its SHA-256) is the machine's name.
//
// A machine never changes. Its file is written into the network's memory, cartridges are kept under a
// topic named after its fingerprint, and a page runs a cartridge only on the machine whose fingerprint
// it has checked (engine.ts). A better machine is a new machine, for new cartridges, beside this one.
export { boot, replay, dice, sinT, cosT, atan2T, W, H, FPS, PALETTE, BUTTONS, STEPS_INIT, STEPS_FRAME, SAY_MOST, SAY_LONG, ROW_MOST } from "./machine.ts";
export { Fault, fmt, KEYWORDS, USE_DEPTH, USE_MOST, SEE_MOST } from "./lang.ts";
export { openWorld, freeze, thaw, whoNum, isShared, STEPS_MSG, STEPS_BLOCK, WORLD_HOLD } from "./world.ts";
export { SCORES, MAX, MAX_PAGES, MAX_FRAMES, FRESH, MSG_VALUES, MSG_STRING, USE_LETTERS, inOrder, cartsOf, usesOf, messagesOf, scoreClaim, scoreHolds, cartPages, readCartHead, readMore, scorePages, readScoreHead, encodeInputs, decodeInputs, cleanTitle, byteLen, msgTopic, msgText, msgValues, readMsg } from "./records.ts";
export { sha256hex } from "./sha256.ts";
// (what the page needs to know the shape of)
export type { Said, Machine, Sound, At } from "./machine.ts";
export type { Val, Resolve, Used, Built, Seen } from "./lang.ts";
export type { World, Kept, Frozen, Msgs } from "./world.ts";
export type { Row, Msg, CartRecord, Claim, CartHead } from "./records.ts";
