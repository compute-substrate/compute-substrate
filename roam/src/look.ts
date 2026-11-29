// How a traveller looks: their build, their hair and its colour, their skin, a beard or none. It's theirs
// to choose (on arriving, and again at any fire), and it rides in their saves as one small number, so
// everyone sees them as they chose to be seen. None of it touches the rules: a save counts or doesn't
// whatever it says here, and a look that makes no sense is simply not worn.
//
// Before there was a choice, everyone had the one build and the one way of wearing their hair, with
// colours drawn from who they are. Whoever hasn't chosen still looks exactly like that.
export type Look = { build: number; hair: number; tone: number; skin: number; beard: number };
export const BUILDS = ["Slight", "Sturdy"], HAIRS = ["Tied back", "Short", "Long", "Braid", "None"], BEARDS = ["None", "Short", "Full"];
// hair colours and skins: the first six and the first four are the ones everyone was drawn from before; the rest came with the choosing
export const TONES = ["#8c7259", "#b8986f", "#ecd7a2", "#595959", "#cd856d", "#e5e5e5", "#2e2219", "#a23b1e"];
export const SKINS = ["#f0dccd", "#e6c9b3", "#d2ab8f", "#b4907d", "#8a5a40", "#5c3a2a"];

const hue = (key: string, salt: number) => { let h = salt; for (const c of key.toLowerCase()) h = (h * 31 + c.charCodeAt(0)) >>> 0; return h; };
// as they're drawn with nothing chosen
export const lookOfKey = (key: string): Look => ({ build: 0, hair: 0, tone: hue(key, 5) % 6, skin: hue(key, 3) % 4, beard: 0 });

// the number a save carries: build in 2 bits, hair in 3, its colour in 3, skin in 3, beard in 2 (room in each for more to choose from, later)
export const packLook = (l: Look) => l.build | l.hair << 2 | l.tone << 5 | l.skin << 8 | l.beard << 11;
export function unpackLook(n: number): Look | null {
  if (!Number.isInteger(n) || n < 0 || n >= 1 << 13) return null;
  const l = { build: n & 3, hair: n >> 2 & 7, tone: n >> 5 & 7, skin: n >> 8 & 7, beard: n >> 11 & 3 };
  return l.build < BUILDS.length && l.hair < HAIRS.length && l.tone < TONES.length && l.skin < SKINS.length && l.beard < BEARDS.length ? l : null;
}
// how someone is to be drawn: as they chose, if they have (and it reads); otherwise as they always were
export const lookOf = (key: string, chosen?: number | null): Look => (chosen !== undefined && chosen !== null ? unpackLook(chosen) : null) ?? lookOfKey(key);
// what goes in a save for a look: nothing at all, if it's the one they'd have anyway
export const lookToKeep = (key: string, l: Look): number | undefined => packLook(l) === packLook(lookOfKey(key)) ? undefined : packLook(l);
