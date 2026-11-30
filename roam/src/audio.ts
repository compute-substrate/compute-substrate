// Sound, all of it made here (no files): the air of the place, which changes with where you are and the
// time of day (wind always, surf near the shore, birds in the day, crickets and an owl at night, a fire's
// crackle near a camp); a little music that never repeats quite the same way; and a sound for
// everything you do. Browsers only allow sound after a first tap, so nothing plays until then.
let ctx: AudioContext | null = null;
let master: GainNode, fxBus: GainNode, airBus: GainNode, musicBus: GainNode, wet: GainNode;
const stored = (k: string) => { try { return localStorage.getItem(k) !== "off"; } catch { return true; } };
let soundOn = stored("roam.sound"), musicOn = stored("roam.music");
const now = () => ctx!.currentTime;
let white: AudioBuffer;

function boot() {
  if (ctx) return;
  try { ctx = new AudioContext(); } catch { return; }
  const comp = ctx.createDynamicsCompressor(); comp.threshold.value = -16; comp.ratio.value = 3.5; comp.connect(ctx.destination);
  master = ctx.createGain(); master.gain.value = soundOn ? 0.9 : 0; master.connect(comp);
  fxBus = ctx.createGain(); fxBus.gain.value = 0.9; fxBus.connect(master);
  airBus = ctx.createGain(); airBus.gain.value = 1; airBus.connect(master);
  musicBus = ctx.createGain(); musicBus.gain.value = musicOn ? 0.5 : 0; musicBus.connect(master);
  // a hall to send things into: noise dying away
  const len = Math.floor(ctx.sampleRate * 2.6), imp = ctx.createBuffer(2, len, ctx.sampleRate);
  for (let ch = 0; ch < 2; ch++) { const d = imp.getChannelData(ch); for (let i = 0; i < len; i++) d[i] = (Math.random() * 2 - 1) * (1 - i / len) ** 2.6; }
  const hall = ctx.createConvolver(); hall.buffer = imp; wet = ctx.createGain(); wet.gain.value = 0.5; wet.connect(hall); hall.connect(master);
  white = ctx.createBuffer(1, ctx.sampleRate * 2, ctx.sampleRate); const d = white.getChannelData(0); for (let i = 0; i < d.length; i++) d[i] = Math.random() * 2 - 1;
  startAir(); setInterval(conduct, 180);
}
for (const ev of ["pointerdown", "keydown", "touchend"]) addEventListener(ev, () => { boot(); if (ctx?.state === "suspended") ctx.resume(); }, { capture: true });

type Opt = { at?: number; wet?: number; pan?: number; attack?: number; bus?: GainNode };
const out = (g: AudioNode, o: Opt) => {
  let n: AudioNode = g;
  if (o.pan && "createStereoPanner" in ctx!) { const p = ctx!.createStereoPanner(); p.pan.value = o.pan; n.connect(p); n = p; }
  n.connect(o.bus ?? fxBus); if (o.wet) { const s = ctx!.createGain(); s.gain.value = o.wet; n.connect(s); s.connect(wet); }
};
function tone(type: OscillatorType, f0: number, f1: number, dur: number, vol: number, o: Opt = {}) {
  if (!ctx) return;
  const t = now() + (o.at ?? 0), osc = ctx.createOscillator(), g = ctx.createGain(), a = o.attack ?? 0.006;
  osc.type = type; osc.frequency.setValueAtTime(f0, t); osc.frequency.exponentialRampToValueAtTime(Math.max(20, f1), t + dur);
  g.gain.value = 0.0001; g.gain.setValueAtTime(0.0001, t); g.gain.exponentialRampToValueAtTime(vol, t + a); g.gain.exponentialRampToValueAtTime(0.0001, t + a + dur);
  osc.connect(g); out(g, o); osc.start(t); osc.stop(t + a + dur + 0.05);
}
function hiss(kind: BiquadFilterType, f0: number, f1: number, q: number, dur: number, vol: number, o: Opt = {}) {
  if (!ctx) return;
  const t = now() + (o.at ?? 0), src = ctx.createBufferSource(), f = ctx.createBiquadFilter(), g = ctx.createGain(), a = o.attack ?? 0.004;
  src.buffer = white; src.loop = true; src.loopStart = Math.random(); f.type = kind; f.Q.value = q; f.frequency.setValueAtTime(f0, t); f.frequency.exponentialRampToValueAtTime(Math.max(30, f1), t + dur);
  // (silent until its time: a gain is 1 before its first scheduled value, and a sample of noise let through at that is a click)
  g.gain.value = 0.0001; g.gain.setValueAtTime(0.0001, t); g.gain.exponentialRampToValueAtTime(vol, t + a); g.gain.exponentialRampToValueAtTime(0.0001, t + a + dur);
  src.connect(f); f.connect(g); out(g, o); src.start(t, Math.random() * 1.5); src.stop(t + a + dur + 0.05);
}
// a rough voice: a saw through a low filter, trembling
function growl(f0: number, f1: number, dur: number, vol: number, cut: number, rate: number, o: Opt = {}) {
  if (!ctx) return;
  const t = now() + (o.at ?? 0), osc = ctx.createOscillator(), f = ctx.createBiquadFilter(), g = ctx.createGain(), trem = ctx.createOscillator(), depth = ctx.createGain();
  osc.type = "sawtooth"; osc.frequency.setValueAtTime(f0, t); osc.frequency.exponentialRampToValueAtTime(f1, t + dur);
  f.type = "lowpass"; f.frequency.value = cut; f.Q.value = 2;
  g.gain.value = 0.0001; g.gain.setValueAtTime(0.0001, t); g.gain.exponentialRampToValueAtTime(vol, t + 0.04); g.gain.exponentialRampToValueAtTime(0.0001, t + dur);
  trem.frequency.value = rate; depth.gain.value = vol * 0.5; trem.connect(depth); depth.connect(g.gain);
  osc.connect(f); f.connect(g); out(g, { ...o, wet: o.wet ?? 0.15 }); osc.start(t); trem.start(t); osc.stop(t + dur + 0.05); trem.stop(t + dur + 0.05);
}

// ── the air of the place ──
const air = { shore: 0, woods: 0, fire: 0, night: 0, fight: 0, winter: 0 };
let seaG: GainNode, windG: GainNode, fireG: GainNode, cricketG: GainNode;
function startAir() {
  const loop = (kind: BiquadFilterType, freq: number, q: number, lfoRate: number, lfoDepth: number) => {
    const src = ctx!.createBufferSource(), f = ctx!.createBiquadFilter(), g = ctx!.createGain(), swell = ctx!.createGain(), lfo = ctx!.createOscillator(), d = ctx!.createGain();
    src.buffer = white; src.loop = true; f.type = kind; f.frequency.value = freq; f.Q.value = q; g.gain.value = 0;
    swell.gain.value = 1 - lfoDepth / 2; lfo.frequency.value = lfoRate; d.gain.value = lfoDepth / 2; lfo.connect(d); d.connect(swell.gain);
    src.connect(f); f.connect(swell); swell.connect(g); g.connect(airBus); src.start(0, Math.random()); lfo.start();
    return { g, f };
  };
  const wind = loop("bandpass", 420, 0.5, 0.09, 0.45); windG = wind.g; windG.gain.value = 0.05;
  const drift = ctx!.createOscillator(), dd = ctx!.createGain(); drift.frequency.value = 0.05; dd.gain.value = 160; drift.connect(dd); dd.connect(wind.f.frequency); drift.start();
  seaG = loop("lowpass", 520, 0.3, 0.13, 0.6).g;
  fireG = loop("lowpass", 190, 0.4, 2.1, 0.25).g;
  // crickets: two high notes, each chopped fast, the pair coming and going
  cricketG = ctx!.createGain(); cricketG.gain.value = 0; cricketG.connect(airBus);
  for (const [f, r] of [[4150, 17], [4480, 21]]) { const o = ctx!.createOscillator(), g = ctx!.createGain(), chop = ctx!.createOscillator(), cg = ctx!.createGain(); o.frequency.value = f; g.gain.value = 0.5; chop.type = "square"; chop.frequency.value = r; cg.gain.value = 0.5; chop.connect(cg); cg.connect(g.gain); o.connect(g); g.connect(cricketG); o.start(); chop.start(); }
}
let nextBird = 0, nextPop = 0, nextOwl = 0;
function birdsong() {
  const pan = Math.random() * 1.6 - 0.8, vol = 0.018 + Math.random() * 0.022, kind = Math.floor(Math.random() * 4), base = 2200 + Math.random() * 1600;
  if (kind === 0) for (let i = 0, n = 3 + Math.floor(Math.random() * 4); i < n; i++) tone("sine", base, base * 1.35, 0.055, vol, { at: i * 0.095, pan, wet: 0.5, bus: airBus });
  else if (kind === 1) for (let i = 0; i < 2; i++) { tone("sine", base * 0.9, base * 0.62, 0.16, vol, { at: i * 0.5, pan, wet: 0.5, bus: airBus }); tone("sine", base * 0.62, base * 0.6, 0.2, vol * 0.8, { at: i * 0.5 + 0.2, pan, wet: 0.5, bus: airBus }); }
  else if (kind === 2) for (let i = 0; i < 7; i++) tone("sine", base * (1 + (i % 2) * 0.18), base * (1.12 - (i % 2) * 0.1), 0.045, vol * 0.8, { at: i * 0.06, pan, wet: 0.5, bus: airBus });
  else { tone("sine", base * 0.7, base * 1.2, 0.22, vol, { pan, wet: 0.6, bus: airBus }); tone("sine", base * 1.2, base * 0.9, 0.18, vol, { at: 0.26, pan, wet: 0.6, bus: airBus }); }
}

// ── music: slow chords under a few plucked notes, different every time ──
const hz = (semi: number) => 220 * 2 ** (semi / 12);
// chords as semitones above A3: by day a bright round, by night a darker one
const DAYS = [[5, 9, 12, 16], [0, 4, 7, 12], [2, 5, 9, 14], [-2, 5, 10, 14]], NIGHTS = [[0, 3, 7, 10], [-4, 3, 8, 12], [-2, 2, 5, 10], [-5, 2, 7, 10]];
const SCALE = [0, 2, 5, 7, 9, 12, 14, 17, 19, 21];
let nextChord = 0, chordIx = 0, nextNote = 0, noteIx = 4, restUntil = 0, nextDrum = 0;
function pad(notes: number[], dur: number, at = 0) {
  const t = now() + at;
  for (const n of notes) for (const det of [-5, 6]) {
    const o = ctx!.createOscillator(), f = ctx!.createBiquadFilter(), g = ctx!.createGain();
    o.type = "triangle"; o.frequency.value = hz(n - 12); o.detune.value = det; f.type = "lowpass"; f.frequency.value = 900;
    g.gain.value = 0.0001; g.gain.setValueAtTime(0.0001, t); g.gain.linearRampToValueAtTime(0.028, t + 3); g.gain.setValueAtTime(0.028, t + dur - 2.5); g.gain.linearRampToValueAtTime(0.0001, t + dur + 1.5);
    o.connect(f); f.connect(g); g.connect(musicBus); const s = ctx!.createGain(); s.gain.value = 0.7; g.connect(s); s.connect(wet); o.start(t); o.stop(t + dur + 1.6);
  }
}
function pluck(semi: number, vol: number) {
  tone("triangle", hz(semi), hz(semi), 1.5, vol, { wet: 0.9, bus: musicBus, attack: 0.008 });
  tone("sine", hz(semi + 12), hz(semi + 12), 0.9, vol * 0.4, { wet: 0.9, bus: musicBus, attack: 0.008 });
}

// ── winter's music: the same round of chords, as a slow waltz for bells. It has a tune of its own,
// sixteen bars over the four chords, that comes round again after a round or two of freer bars; a soft
// low note on the one of each bar, the chord's middle on the two and three, sleigh bells in the tune's
// second half. By night it's slower and barer. It plays whenever it's winter on the island, every year. ──
// the tune: three beats to a bar, four bars to a chord (semitones above A3; 0: the note before rings on)
const TUNE = [[21, 0, 24], [24, 23, 21], [17, 0, 21], [19, 0, 0], [19, 0, 16], [17, 16, 14], [16, 0, 19], [12, 0, 0], [14, 0, 17], [21, 0, 19], [17, 16, 14], [17, 0, 0], [17, 0, 22], [21, 19, 17], [14, 0, 17], [19, 0, 0]];
// a struck bell: the note, and above it the quick bright partials of something small and metal
function bell(semi: number, vol: number, at: number, ring = 2.2) {
  const f = hz(semi), o = { at, wet: 1, bus: musicBus, attack: 0.004 };
  tone("sine", f, f, ring, vol, o); tone("sine", f * 2, f * 2, ring * 0.5, vol * 0.4, o); tone("sine", f * 3, f * 3, ring * 0.25, vol * 0.12, o); tone("sine", f * 4.2, f * 4.2, 0.28, vol * 0.06, o);
}
// sleigh bells: small round bells on a strap, shaken. Each is a clear high ring of its own (its note, and
// over it the few thin partials of something small and metal) that takes a moment to die away. One
// shake sets a few of them going, never quite together, and some ring again as the strap comes back.
// There's no rattle in it: a burst of hiss on every beat is a washboard, and it's the ringing that makes
// these bells. (Their notes are from the tune's own scale, far up, so the shimmer sits in the chord.)
const SLEIGH = [2349, 2637, 2960, 3520, 3951, 4699];
function jingle(vol: number, at: number) {
  const n = 3 + Math.floor(Math.random() * 2), first = Math.floor(Math.random() * SLEIGH.length);
  for (let i = 0; i < n; i++) {
    const f = SLEIGH[(first + i * 2 + (i > 2 ? 1 : 0)) % SLEIGH.length] * (1 + (Math.random() - 0.5) * 0.012), pan = Math.random() * 0.9 - 0.45, lag = i * (0.012 + Math.random() * 0.02);
    for (const [late, k] of Math.random() < 0.5 ? [[0, 1]] : [[0, 1], [0.07 + Math.random() * 0.03, 0.5]]) {
      const v = vol * k * (0.55 + Math.random() * 0.45), o = { at: at + lag + late, wet: 0.5, bus: musicBus, pan, attack: 0.0015 };
      tone("sine", f, f, 0.42, v, o); tone("sine", f * 1.48, f * 1.48, 0.26, v * 0.5, o); tone("sine", f * 2.07, f * 2.07, 0.16, v * 0.28, o); tone("sine", f * 2.76, f * 2.76, 0.08, v * 0.14, o);
    }
  }
}
// a high, faint, trembling note over a chord: frost on it
function glass(semi: number, dur: number, at: number) {
  const t = now() + at, o = ctx!.createOscillator(), g = ctx!.createGain(), l = ctx!.createOscillator(), d = ctx!.createGain(), s = ctx!.createGain();
  o.frequency.value = hz(semi); g.gain.value = 0.0001; g.gain.setValueAtTime(0.0001, t); g.gain.linearRampToValueAtTime(0.011, t + 2.4); g.gain.linearRampToValueAtTime(0.0001, t + dur + 1.2);
  l.frequency.value = 5.2; d.gain.value = 0.004; l.connect(d); d.connect(g.gain);
  o.connect(g); g.connect(musicBus); s.gain.value = 1; g.connect(s); s.connect(wet); o.start(t); l.start(t); o.stop(t + dur + 1.3); l.stop(t + dur + 1.3);
}
// Kept in time by the sound's own clock: each beat is set down a little before it's due (this is looked
// at a few times a second, which alone would be far too loose for a waltz).
let wNext = 0, wBeat = 0, wTune = false, wFree = 0;
function winterMusic(t: number, night: boolean) {
  const beat = night ? 0.74 : 0.62;
  // just begun, or fallen behind (the page was in the background): pick up at the start of a chord
  if (wNext < t - 0.05) { wNext = t + 0.2; wBeat = Math.ceil(wBeat / 12) * 12; }
  while (wNext < t + 0.6) {
    const at = wNext - t, inRound = wBeat % 48, bar = Math.floor(inRound / 3), b = inRound % 3, chord = DAYS[bar >> 2];
    // a new round: the tune, then a round or two without it
    if (inRound === 0) { if (wFree > 0) { wFree--; wTune = false; } else { wTune = true; wFree = 1 + Math.floor(Math.random() * 2); } }
    if (b === 0 && bar % 4 === 0) { pad(chord, 12 * beat, at); if (!night) glass(chord[3] + 12, 12 * beat, at); }
    // the waltz under it
    if (b === 0) tone("triangle", hz(chord[0] - 12), hz(chord[0] - 12), 1.7, 0.05, { at, wet: 0.6, bus: musicBus, attack: 0.02 });
    else if (!night && (wTune || Math.random() < 0.6)) for (const c of [chord[1], chord[2]]) tone("triangle", hz(c), hz(c), 0.9, 0.013, { at, wet: 0.8, bus: musicBus, attack: 0.012 });
    if (wTune) {
      const n = TUNE[bar][b], held = b < 2 && !TUNE[bar][b + 1];
      if (n) bell(n, b === 0 ? 0.056 : 0.046, at, held ? 3 : 2);
      if (!night && bar >= 8) jingle(b === 0 ? 0.022 : 0.011, at);
    } else if (Math.random() < (b === 0 ? 0.5 : 0.24) * (night ? 0.7 : 1)) {
      // freer bars: a bell now and then, from the chord or near it
      const near = SCALE.map(x => x + 12).filter(x => x >= 12 && x <= 26), inChord = near.filter(x => chord.some(c => (x - c) % 12 === 0));
      bell(Math.random() < 0.7 && inChord.length ? inChord[Math.floor(Math.random() * inChord.length)] : near[Math.floor(Math.random() * near.length)], 0.04 + Math.random() * 0.014, at, 2.6);
      if (!night && b === 0 && Math.random() < 0.2) jingle(0.012, at);
    }
    wNext += beat; wBeat++;
  }
}
function conduct() {
  if (!ctx || ctx.state !== "running") return;
  const t = now(), night = air.night > 0.5, winter = air.winter > 0.5;
  // the air
  const set = (g: GainNode, v: number) => g.gain.setTargetAtTime(v, t, 0.8);
  // (in winter: no crickets, few birds, a little more wind)
  set(seaG, air.shore * 0.11); set(fireG, air.fire * 0.07); set(cricketG, winter ? 0 : air.night * (1 - air.fire * 0.5) * 0.009); set(windG, 0.04 + (1 - air.woods) * 0.025 + (winter ? 0.012 : 0));
  if (t > nextBird) { nextBird = t + (night ? 9 + Math.random() * 14 : 1.2 + Math.random() * (5 - air.woods * 3)) * (winter ? 4 : 1); if (!night || Math.random() < 0.15) birdsong(); }
  if (air.fire > 0.05 && t > nextPop) { nextPop = t + 0.05 + Math.random() * 0.45; hiss("highpass", 1800 + Math.random() * 2500, 900, 1, 0.02 + Math.random() * 0.03, air.fire * (0.03 + Math.random() * 0.07), { bus: airBus }); }
  if (night && t > nextOwl) { nextOwl = t + 22 + Math.random() * 30; if (Math.random() < 0.6) { tone("sine", 340, 330, 0.28, 0.03, { wet: 0.8, bus: airBus, attack: 0.05, pan: 0.5 }); tone("sine", 315, 300, 0.5, 0.035, { at: 0.42, wet: 0.8, bus: airBus, attack: 0.06, pan: 0.5 }); } else growlFar(); }
  // the music
  if (!musicOn) return;
  if (winter) winterMusic(t, night);
  else if (t > nextChord) { const set = night ? NIGHTS : DAYS; chordIx = (chordIx + (Math.random() < 0.8 ? 1 : 2)) % set.length; pad(set[chordIx], 10); nextChord = t + 10; }
  if (!winter && t > nextNote && t > restUntil) {
    const chord = (night ? NIGHTS : DAYS)[chordIx], inChord = SCALE.filter(s => chord.some(c => (c - s) % 12 === 0 || (s - c) % 12 === 0));
    noteIx = Math.max(0, Math.min(SCALE.length - 1, noteIx + Math.round((Math.random() - 0.5) * 4)));
    const pick = Math.random() < 0.6 && inChord.length ? inChord[Math.floor(Math.random() * inChord.length)] : SCALE[noteIx];
    pluck(pick + (night ? 0 : 12), 0.05 + Math.random() * 0.03);
    nextNote = t + [0.45, 0.9, 0.9, 1.35, 1.8][Math.floor(Math.random() * 5)] * (night ? 1.4 : 1);
    if (Math.random() < 0.16) restUntil = t + 4 + Math.random() * 7;
  }
  // a fight: a drum under it all
  if (air.fight > 0.5 && t > nextDrum) { nextDrum = t + 0.6; tone("sine", 82, 46, 0.22, 0.2, { bus: musicBus }); if (Math.random() < 0.5) tone("sine", 82, 46, 0.14, 0.11, { at: 0.3, bus: musicBus }); }
}
// a wolf, a long way off
function growlFar() { tone("sine", 300, 520, 0.7, 0.03, { wet: 1, bus: airBus, attack: 0.2, pan: -0.6 }); tone("sine", 520, 430, 1.4, 0.03, { at: 0.7, wet: 1, bus: airBus, attack: 0.05, pan: -0.6 }); }

let stepAlt = false;
export const audio = {
  get on() { return soundOn; }, get music() { return musicOn; },
  setOn(v: boolean) { soundOn = v; try { localStorage.setItem("roam.sound", v ? "on" : "off"); } catch {} if (ctx) master.gain.setTargetAtTime(v ? 0.9 : 0, now(), 0.05); },
  setMusic(v: boolean) { musicOn = v; try { localStorage.setItem("roam.music", v ? "on" : "off"); } catch {} if (ctx) musicBus.gain.setTargetAtTime(v ? 0.5 : 0, now(), 0.3); },
  // where you are and what's going on, each 0 to 1: the air follows
  place(p: Partial<typeof air>) { Object.assign(air, p); },
  // hush everything but the music while a loading screen is up
  hush(v: boolean) { if (ctx) { airBus.gain.setTargetAtTime(v ? 0.25 : 1, now(), 0.4); fxBus.gain.setTargetAtTime(v ? 0 : 0.9, now(), 0.1); } },

  tap() { tone("sine", 900, 640, 0.035, 0.035); },
  step(sand: boolean) { stepAlt = !stepAlt; hiss(sand ? "lowpass" : "bandpass", sand ? 700 : (stepAlt ? 1100 : 900), sand ? 300 : 500, 0.7, 0.07, sand ? 0.05 : 0.04); tone("sine", stepAlt ? 78 : 70, 45, 0.05, 0.05); },
  swing() { hiss("bandpass", 500, 2400, 1.6, 0.09, 0.1); hiss("bandpass", 2400, 700, 1.6, 0.1, 0.08, { at: 0.08 }); },
  hit() { tone("triangle", 170, 62, 0.09, 0.3); hiss("bandpass", 2100, 900, 1, 0.045, 0.2); tone("sine", 1750, 1350, 0.07, 0.035, { wet: 0.3 }); },
  hurt() { tone("sine", 120, 48, 0.16, 0.38); hiss("lowpass", 700, 200, 0.6, 0.12, 0.22); },
  dodge() { hiss("bandpass", 1500, 600, 2, 0.1, 0.05); },
  chop() { tone("triangle", 190, 72, 0.1, 0.28, { wet: 0.2 }); hiss("bandpass", 1300, 500, 1.2, 0.055, 0.22, { wet: 0.2 }); hiss("highpass", 3200, 2000, 0.8, 0.02, 0.1); },
  treeFall() { growl(95, 58, 0.55, 0.1, 500, 9); hiss("lowpass", 1000, 180, 0.5, 0.7, 0.34, { at: 0.75, wet: 0.35 }); tone("sine", 64, 34, 0.45, 0.42, { at: 0.75 }); hiss("highpass", 2600, 1800, 0.7, 0.6, 0.07, { at: 0.5 }); },
  log() { tone("triangle", 330, 210, 0.05, 0.13); tone("triangle", 520, 400, 0.045, 0.1, { at: 0.07 }); },
  pick() { tone("triangle", 660, 890, 0.09, 0.09, { wet: 0.5 }); tone("sine", 1320, 1340, 0.14, 0.05, { at: 0.06, wet: 0.6 }); hiss("highpass", 3000, 2200, 1, 0.07, 0.035); },
  loot() { tone("triangle", 587, 587, 0.09, 0.09, { wet: 0.4 }); tone("triangle", 880, 880, 0.14, 0.09, { at: 0.09, wet: 0.4 }); },
  foe(kind: string, what: "attack" | "die") {
    if (kind === "slime") { if (what === "attack") { tone("sine", 240, 92, 0.13, 0.16); hiss("lowpass", 600, 200, 1.5, 0.1, 0.1); } else { tone("sine", 280, 900, 0.07, 0.14); hiss("bandpass", 900, 300, 1.2, 0.2, 0.14, { at: 0.03 }); tone("sine", 160, 60, 0.18, 0.1, { at: 0.05 }); } }
    else if (kind === "wolf") { if (what === "attack") { growl(150, 95, 0.2, 0.16, 800, 34); hiss("highpass", 2500, 1500, 1, 0.03, 0.08, { at: 0.12 }); } else { tone("sine", 720, 300, 0.36, 0.07, { wet: 0.4 }); growl(120, 70, 0.3, 0.08, 500, 20); } }
    else { if (what === "attack") { growl(86, 56, 0.55, 0.26, 520, 23); hiss("lowpass", 450, 200, 0.5, 0.5, 0.14); } else { growl(92, 40, 0.8, 0.22, 420, 14); tone("sine", 60, 32, 0.4, 0.3, { at: 0.5 }); } }
  },
  // Old Mossback: a snore (heard from near the hill), a swat, the breath he takes as his fists go up, his fists
  // coming down, a shrug, and the two ways he changes: sitting back down, and getting up (`near`: 1 right there)
  moss(what: "snore" | "swat" | "wind" | "slam" | "shrug" | "sit" | "rise", near = 1) {
    if (near <= 0.02) return;
    if (what === "snore") { hiss("lowpass", 240, 420, 0.8, 1.5, 0.075 * near, { attack: 0.7, wet: 0.3 }); growl(47, 43, 1.5, 0.05 * near, 170, 13, { at: 0.25 }); hiss("bandpass", 520, 300, 1.1, 1.5, 0.04 * near, { at: 2.2, attack: 0.5, wet: 0.4 }); }
    else if (what === "swat") { hiss("lowpass", 260, 900, 0.7, 0.22, 0.16 * near, { attack: 0.05 }); growl(72, 50, 0.4, 0.17 * near, 400, 15, { at: 0.04 }); tone("sine", 74, 40, 0.2, 0.26 * near, { at: 0.18 }); }
    else if (what === "wind") { hiss("bandpass", 260, 1150, 0.8, 1.6, 0.13 * near, { attack: 0.7, wet: 0.4 }); growl(44, 76, 1.7, 0.15 * near, 340, 9); }
    else if (what === "slam") { tone("sine", 62, 24, 1.0, 0.7 * near); tone("triangle", 118, 38, 0.3, 0.34 * near); hiss("lowpass", 1100, 110, 0.5, 1.0, 0.45 * near, { wet: 0.5 }); hiss("highpass", 2400, 1500, 0.7, 0.6, 0.05 * near, { at: 0.18 }); growl(60, 40, 0.7, 0.14 * near, 300, 11, { at: 0.12 }); }
    else if (what === "shrug") { growl(84, 58, 0.45, 0.13 * near, 380, 12); hiss("lowpass", 500, 220, 0.6, 0.5, 0.07 * near, { at: 0.1, attack: 0.1 }); }
    else if (what === "sit") { tone("sine", 58, 26, 0.9, 0.5 * near); hiss("lowpass", 800, 120, 0.5, 0.9, 0.3 * near, { wet: 0.5 }); hiss("bandpass", 560, 210, 0.9, 2.4, 0.09 * near, { at: 0.5, attack: 0.5, wet: 0.6 }); growl(64, 40, 1.8, 0.08 * near, 240, 7, { at: 0.5 }); }
    else { growl(40, 66, 2.2, 0.16 * near, 300, 8); hiss("lowpass", 300, 900, 0.6, 2.2, 0.16 * near, { attack: 0.9, wet: 0.4 }); tone("sine", 52, 34, 0.7, 0.3 * near, { at: 0.5 }); tone("sine", 58, 30, 0.8, 0.36 * near, { at: 2.3 }); }
  },
  kill() { hiss("bandpass", 900, 260, 0.9, 0.26, 0.14, { wet: 0.3 }); tone("sine", 990, 1320, 0.1, 0.05, { at: 0.05, wet: 0.6 }); tone("sine", 1480, 1760, 0.16, 0.04, { at: 0.13, wet: 0.6 }); },
  level() { [523, 659, 784, 1047, 1319].forEach((f, i) => { tone("triangle", f, f, i === 4 ? 0.9 : 0.2, 0.11, { at: i * 0.095, wet: 0.7 }); tone("sine", f * 2, f * 2.01, i === 4 ? 1.1 : 0.2, 0.04, { at: i * 0.095, wet: 0.8 }); }); tone("sine", 261, 261, 1.2, 0.09, { attack: 0.1, wet: 0.5 }); hiss("highpass", 5000, 8000, 0.5, 0.9, 0.025, { at: 0.35, wet: 0.5 }); },
  rested() { tone("sine", 523, 523, 0.3, 0.06, { wet: 0.7, attack: 0.05 }); tone("sine", 784, 784, 0.5, 0.06, { at: 0.16, wet: 0.7, attack: 0.05 }); },
  // the pick on rock; ore coming loose; a vein worked out
  mine() { tone("triangle", 1500, 880, 0.05, 0.17, { wet: 0.35 }); tone("sine", 2640, 2560, 0.13, 0.045, { wet: 0.55 }); tone("triangle", 150, 78, 0.08, 0.2, { wet: 0.15 }); hiss("highpass", 4200, 2600, 0.9, 0.03, 0.12); },
  ore() { tone("triangle", 880, 880, 0.06, 0.1, { wet: 0.5 }); tone("triangle", 1175, 1175, 0.11, 0.1, { at: 0.07, wet: 0.5 }); },
  spent() { hiss("lowpass", 700, 180, 0.7, 0.3, 0.16, { wet: 0.2 }); tone("triangle", 120, 60, 0.18, 0.14); },
  // something made at the fire: two taps of a hammer, and it rings
  made() { for (const at of [0, 0.17]) { tone("triangle", 1245, 1190, 0.16, 0.12, { at, wet: 0.5 }); tone("triangle", 180, 90, 0.06, 0.16, { at }); } tone("sine", 784, 784, 0.45, 0.07, { at: 0.36, wet: 0.75, attack: 0.03 }); tone("sine", 1175, 1175, 0.6, 0.06, { at: 0.46, wet: 0.75, attack: 0.03 }); },
  // a tonic brewed
  brewed() { hiss("bandpass", 500, 1400, 2, 0.35, 0.07, { wet: 0.3, attack: 0.08 }); tone("sine", 660, 990, 0.18, 0.06, { at: 0.22, wet: 0.6 }); },
  // given to the fire: it takes it and flares
  gave() { hiss("lowpass", 260, 1100, 0.6, 0.45, 0.16, { attack: 0.06, wet: 0.3 }); tone("sine", 196, 294, 0.5, 0.08, { attack: 0.08, wet: 0.6 }); hiss("highpass", 5200, 7000, 0.8, 0.3, 0.035, { at: 0.12 }); tone("sine", 587, 587, 0.5, 0.045, { at: 0.2, wet: 0.8, attack: 0.05 }); },
  // a cast settling; a fish out of the water; the catch over the fire; a bite to eat
  cast() { hiss("bandpass", 900, 500, 1.5, 0.12, 0.05, { wet: 0.3 }); tone("sine", 520, 380, 0.07, 0.04, { at: 0.03, wet: 0.4 }); },
  fish() { hiss("bandpass", 1400, 500, 0.9, 0.3, 0.2, { wet: 0.35 }); hiss("highpass", 3000, 1800, 0.8, 0.14, 0.09, { at: 0.04 }); tone("triangle", 660, 990, 0.12, 0.09, { at: 0.16, wet: 0.5 }); tone("triangle", 990, 1320, 0.16, 0.08, { at: 0.26, wet: 0.5 }); },
  cooked() { hiss("highpass", 2600, 4200, 0.7, 0.9, 0.11, { attack: 0.05, wet: 0.2 }); hiss("bandpass", 1200, 900, 2, 0.6, 0.06, { at: 0.1 }); tone("sine", 587, 587, 0.4, 0.05, { at: 0.5, wet: 0.7, attack: 0.04 }); tone("sine", 880, 880, 0.5, 0.05, { at: 0.62, wet: 0.7, attack: 0.04 }); },
  eat() { tone("triangle", 240, 170, 0.05, 0.13); tone("triangle", 220, 160, 0.05, 0.11, { at: 0.13 }); tone("sine", 440, 554, 0.3, 0.05, { at: 0.24, wet: 0.6, attack: 0.04 }); },
  // a tonic, drunk in a hurry
  drink() { tone("sine", 320, 190, 0.07, 0.14); tone("sine", 300, 180, 0.07, 0.12, { at: 0.11 }); tone("sine", 523, 784, 0.35, 0.06, { at: 0.2, wet: 0.7, attack: 0.04 }); },
  saved() { [392, 523, 659, 784].forEach((f, i) => tone("sine", f, f, 2.2, 0.07, { at: i * 0.07, wet: 0.9, attack: 0.25, bus: musicBus })); tone("triangle", 1568, 1568, 1.4, 0.045, { at: 0.5, wet: 1, bus: musicBus }); },
  fell() { tone("sine", 420, 96, 0.8, 0.2, { wet: 0.6 }); tone("sine", 70, 36, 0.5, 0.4, { at: 0.2 }); hiss("lowpass", 500, 120, 0.5, 0.6, 0.16, { at: 0.15 }); },
  woke() { [330, 440, 554].forEach((f, i) => tone("sine", f, f, 1.4, 0.05, { at: i * 0.18, wet: 0.9, attack: 0.3 })); },
  // things seen (sights.ts), heard from wherever you are (`near`: 1 right there, 0 too far off to hear): a whale's blow, its song under the water, the crash of it coming down
  blow(near: number) { if (near > 0.02) hiss("bandpass", 900, 2800, 0.7, 1.0, 0.2 * near, { attack: 0.06, wet: 0.5 }); },
  whale(near: number) { if (near > 0.02) { tone("sine", 196, 131, 2.6, 0.085 * near, { attack: 0.6, wet: 0.9 }); tone("sine", 262, 175, 2.0, 0.05 * near, { at: 1.1, attack: 0.5, wet: 0.9 }); } },
  splash(near: number, big: boolean) { if (near > 0.02) { hiss("lowpass", 2200, 260, 0.5, big ? 1.8 : 0.9, (big ? 0.42 : 0.2) * near, { attack: 0.02, wet: 0.45 }); if (big) tone("sine", 82, 38, 0.7, 0.32 * near); } },
  // a sign that something's about: three soft notes
  // someone near has said something: a small soft knock, twice
  said() { tone("sine", 700, 620, 0.07, 0.03, { wet: 0.5, attack: 0.01 }); tone("sine", 880, 800, 0.08, 0.026, { at: 0.085, wet: 0.5, attack: 0.01 }); },
  begin() { [294, 440, 587, 740].forEach((f, i) => tone("sine", f, f, 2.6, 0.06, { at: i * 0.12, wet: 1, attack: 0.4, bus: musicBus })); hiss("bandpass", 300, 1400, 0.6, 1.6, 0.05, { wet: 0.5, attack: 0.6 }); },
};
