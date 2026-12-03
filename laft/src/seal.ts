// A seal as a picture: five by five, mirrored, in one of the machine's colours; and as four letters.
// The same seal, the same world. (A seal is the SHA-256 of what a shared program holds: world.ts.)
export function sealMark(seal: string): { cells: boolean[]; colour: number; word: string } {
  const b = (i: number) => parseInt(seal.slice(i * 2, i * 2 + 2) || "0", 16);
  const cells: boolean[] = [];
  for (let y = 0; y < 5; y++) for (let x = 0; x < 5; x++) { const k = y * 3 + Math.min(x, 4 - x); cells.push(((b(k >> 3) >> (k & 7)) & 1) === 1); }
  const ABC = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  return { cells, colour: 8 + (b(4) % 8), word: [5, 6, 7, 8].map(i => ABC[b(i) % 32]).join("") };
}
