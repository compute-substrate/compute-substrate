// The character: one sprite for both places, so you're the same person at the water and in the deep.
// Drawn a pixel at a time from small maps, with a dark outline so it reads against grass, sand and
// stone, two tones for the coat and the hat, hair under the hat, an eye that blinks, and boots. Your
// colours come from your key; what you wear is drawn over (or, for a cape, behind).
import type { Look } from "./look";

type RGB = [number, number, number];
// o outline, H/h hat (light, shade), a hair, S/s skin, e eye, C/c coat, b belt, L/l legs, B boots
const STAND = [
  "...oooo...",
  "..oHHHho..",
  ".oooooooo.",
  "..oaSSSo..",
  "..oaSeSo..",
  "..oasSSo..",
  "..oCCCCo..",
  ".oCcCCCCo.",
  ".oCcCCCCo.",
  ".oSbbbbSo.",
  "..oLLLlo..",
  "..oLooLo..",
  "..oBooBo..",
  "..oo..oo..",
];
const SIT = [
  "...oooo...",
  "..oHHHho..",
  ".oooooooo.",
  "..oaSSSo..",
  "..oaSeSo..",
  "..oasSSo..",
  "..oCCCCo..",
  ".oCcCCCCo.",
  ".oCcCCCCo.",
  ".oSbbbbSoo",
  "..oLLLLLLBo",
  "...oooooooo",
];
// walking: the last rows (legs and boots) in two steps, feet apart then passing
const STRIDE = [
  ["..oLooLo..", ".oBo..oBo.", ".oo....oo."],
  ["...oLLo...", "...oBBo...", "...oooo..."],
];
export const SPRITE_W = 10, SPRITE_H = STAND.length;
const hexRGB = (h: string): RGB => [parseInt(h.slice(1, 3), 16), parseInt(h.slice(3, 5), 16), parseInt(h.slice(5, 7), 16)];
const k = (c: RGB, f: number): RGB => [Math.min(255, Math.round(c[0] * f)), Math.min(255, Math.round(c[1] * f)), Math.min(255, Math.round(c[2] * f))];
const css = (c: RGB) => `rgb(${c[0]},${c[1]},${c[2]})`;
const HAIRS: RGB[] = [[58, 40, 30], [110, 70, 40], [190, 150, 90], [30, 28, 32], [150, 60, 40], [200, 200, 205]];
const SKINS: RGB[] = [[233, 181, 139], [210, 150, 110], [160, 105, 72], [120, 80, 55], [245, 205, 170]];
const pickOf = (key: string, salt: number, n: number) => { let h = salt; for (const c of key.toLowerCase()) h = (h * 33 + c.charCodeAt(0)) >>> 0; return h % n; };

// with a crown on, no hat: the hair shows, and the crown sits in it
const HAIR_TOP = ["..........", "...oooo...", "..oaaaao.."];
export type Pose = "stand" | "sit";
export type Points = { front: { x: number; y: number }; back: { x: number; y: number }; top: { x: number; y: number } };
// draws someone with their top-left at (x, y), facing right unless `left`. `put` draws one pixel.
export function drawCharacter(put: (x: number, y: number, c: string, a?: number) => void, x: number, y: number, o: { key: string; look?: Look; pose?: Pose; left?: boolean; now?: number; ghost?: boolean; step?: 0 | 1 }): Points {
  const crowned = !!o.look?.wear.head && !/mask|helm|hood|feather|winter hat/.test(o.look.wear.head.name);
  const base = o.pose === "sit" ? SIT : STAND, n = base.length;
  const map = base.map((r, i) => crowned && i < 3 ? HAIR_TOP[i] : o.step !== undefined && o.pose !== "sit" && i >= n - 3 ? STRIDE[o.step][i - (n - 3)] : r), W = 11;
  const f = (cx: number) => o.left ? x + W - 1 - cx : x + cx;
  const coat: RGB = o.look?.coat ?? [216, 72, 58], hat: RGB = o.look?.hat ?? [59, 74, 92];
  const skin = SKINS[pickOf(o.key, 3, SKINS.length)], hair = HAIRS[pickOf(o.key, 5, HAIRS.length)];
  const blink = o.now !== undefined && ((o.now + pickOf(o.key, 9, 4000)) % 4200) < 140;
  const pal: Record<string, RGB> = {
    o: [24, 22, 28], H: k(hat, 1.15), h: k(hat, 0.8), a: hair, S: skin, s: k(skin, 0.85), e: blink ? skin : [28, 24, 30],
    C: coat, c: k(coat, 0.72), b: k(coat, 0.45), L: [58, 63, 74], l: [44, 48, 58], B: [52, 38, 30],
  };
  const ghostly = (c: RGB): RGB => o.ghost ? k([c[0] * 0.3 + 160 * 0.7, c[1] * 0.3 + 190 * 0.7, c[2] * 0.3 + 235 * 0.7] as RGB, 1) : c;
  const P = (cx: number, cy: number, c: RGB | string, a = 1) => put(f(cx), y + cy, typeof c === "string" ? c : css(ghostly(c)), a);
  const w = o.look?.wear ?? {};
  // a cape, behind
  if (w.back) {
    const c = hexRGB(w.back.cape ?? w.back.color), last = map.length - (o.pose === "sit" ? 2 : 3);
    for (let cy = 6; cy <= last; cy++) { P(0, cy, cy === last ? k(c, 0.6) : c); P(1, cy, k(c, 0.85)); }
    // the Fathom cape: every skill's colour along the hem, glinting now and then
    if (w.back.trim) { const t = o.now ? Math.floor(o.now / 500) : 0; w.back.trim.forEach((h, i) => { const tc = hexRGB(h), cy = last - i; P(0, cy, (t + i) % 6 === 0 ? k(tc, 1.35) : tc); P(1, cy, k(tc, 0.85)); }); }
  }
  map.forEach((row, cy) => [...row].forEach((ch, cx) => { if (ch !== ".") P(cx, cy, pal[ch]); }));
  if (w.back) for (let cx = 2; cx < 8; cx++) P(cx, 6, hexRGB(w.back.trim ? w.back.trim[0] : w.back.cape ?? w.back.color));
  if (w.head) {
    const c = hexRGB(w.head.color), n = w.head.name;
    // winter's hat: red, a white brim, the tip flopped over to one side with a white bobble
    if (/winter hat/.test(n)) { for (let cx = 3; cx < 7; cx++) P(cx, 0, c); for (let cx = 2; cx < 8; cx++) P(cx, 1, c); P(4, -1, c); P(5, -1, c); P(6, -1, k(c, 0.8)); P(7, 0, k(c, 0.8)); P(8, 1, [244, 241, 234]); for (let cx = 1; cx < 9; cx++) P(cx, 2, [244, 241, 234]); }
    else if (/mask/.test(n)) { for (let cx = 3; cx < 7; cx++) P(cx, 4, c); P(5, 4, pal.o); }
    else if (/helm|hood/.test(n)) { for (let cx = 3; cx < 7; cx++) P(cx, 1, c); for (let cx = 1; cx < 9; cx++) P(cx, 2, k(c, 0.75)); P(2, 3, k(c, 0.75)); }
    else if (/feather/.test(n)) { P(7, 1, c); P(7, 0, c); P(8, -1, c); P(8, -2, c); }
    else { for (let cx = 3; cx < 7; cx++) P(cx, 1, c); P(3, 0, c); P(6, 0, c); if (/crown|diadem|coronet/.test(n)) { P(4, -1, c); P(5, 0, k(c, 1.2)); } P(4, 1, k(c, 1.25)); }
  }
  if (w.neck) { const c = hexRGB(w.neck.color); P(4, 7, c); P(5, 7, c); P(5, 8, k(c, 0.75)); }
  if (w.hand) {
    const c = hexRGB(w.hand.color);
    P(1, 9, k(c, 0.6)); P(0, 10, c); P(1, 10, c); P(0, 11, k(c, 0.8)); P(1, 11, k(c, 0.8));
  }
  return { front: { x: f(8), y: y + 9 }, back: { x: f(1), y: y + 10 }, top: { x: f(5), y: y + (crowned ? 0 : 0) } };
}
