// Sound for the games, made in the page (no audio files): a little ambience under everything, and
// short sounds for what happens. Browsers only allow sound after the first tap or key, so nothing
// plays until then. On by default; a button turns it off, and the choice is remembered.

let ctx: AudioContext | null = null, master: GainNode | null = null, ambience: (() => void) | null = null;
let on = (() => { try { return localStorage.getItem("games.sound") !== "off"; } catch { return true; } })();
const ready: (() => void)[] = [];

function start() {
  if (ctx) return;
  try { ctx = new AudioContext(); } catch { return; }
  master = ctx.createGain(); master.gain.value = on ? 0.9 : 0; master.connect(ctx.destination);
  ambience?.();
  ready.splice(0).forEach(f => f());
}
for (const ev of ["pointerdown", "keydown"]) addEventListener(ev, () => { start(); if (ctx?.state === "suspended") ctx.resume(); }, { capture: true });

const now = () => ctx!.currentTime;
function noiseBuffer(seconds: number) {
  const b = ctx!.createBuffer(1, Math.floor(ctx!.sampleRate * seconds), ctx!.sampleRate), d = b.getChannelData(0);
  for (let i = 0; i < d.length; i++) d[i] = Math.random() * 2 - 1;
  return b;
}
// one note: a shape, a pitch (optionally sliding), a length, a loudness
function tone(type: OscillatorType, f0: number, f1: number, len: number, vol: number, at = 0) {
  if (!ctx || !master) return;
  const t = now() + at, o = ctx.createOscillator(), g = ctx.createGain();
  o.type = type; o.frequency.setValueAtTime(f0, t); o.frequency.exponentialRampToValueAtTime(Math.max(20, f1), t + len);
  g.gain.setValueAtTime(0.0001, t); g.gain.exponentialRampToValueAtTime(vol, t + 0.01); g.gain.exponentialRampToValueAtTime(0.0001, t + len);
  o.connect(g).connect(master); o.start(t); o.stop(t + len + 0.02);
}
// a burst of noise through a filter: splashes, steps, hits
function burst(freq: number, q: number, len: number, vol: number, at = 0, type: BiquadFilterType = "bandpass") {
  if (!ctx || !master) return;
  const t = now() + at, src = ctx.createBufferSource(), f = ctx.createBiquadFilter(), g = ctx.createGain();
  src.buffer = noiseBuffer(len + 0.05); f.type = type; f.frequency.value = freq; f.Q.value = q;
  g.gain.setValueAtTime(vol, t); g.gain.exponentialRampToValueAtTime(0.0001, t + len);
  src.connect(f).connect(g).connect(master); src.start(t); src.stop(t + len + 0.05);
}

export const sound = {
  get on() { return on; },
  set(v: boolean) { on = v; try { localStorage.setItem("games.sound", v ? "on" : "off"); } catch {} if (master && ctx) master.gain.setTargetAtTime(v ? 0.9 : 0, now(), 0.05); },
  // a button that turns sound on and off
  button(el: HTMLButtonElement) {
    const draw = () => { el.textContent = on ? "Sound on" : "Sound off"; el.setAttribute("aria-pressed", String(on)); };
    el.onclick = () => { sound.set(!on); draw(); };
    draw();
  },

  // ── Stillwater ──
  sea() {
    ambience = () => {
      // the water: soft noise, swelling and falling slowly like small waves on a shore
      const src = ctx!.createBufferSource(), f = ctx!.createBiquadFilter(), g = ctx!.createGain(), lfo = ctx!.createOscillator(), depth = ctx!.createGain();
      src.buffer = noiseBuffer(4); src.loop = true; f.type = "lowpass"; f.frequency.value = 520;
      g.gain.value = 0.05; lfo.frequency.value = 0.13; depth.gain.value = 0.035;
      lfo.connect(depth).connect(g.gain); src.connect(f).connect(g).connect(master!); src.start(); lfo.start();
      // now and then a gull, far off
      const gull = () => { if (Math.random() < 0.5) { tone("sine", 1400, 900, 0.22, 0.012); tone("sine", 1500, 950, 0.2, 0.01, 0.28); } setTimeout(gull, 14000 + Math.random() * 30000); };
      setTimeout(gull, 8000);
    };
    if (ctx) ambience();
  },
  bite() { tone("sine", 700, 180, 0.16, 0.18); burst(1800, 0.8, 0.18, 0.12, 0.03); },
  card(i: number) { tone("square", 520 + i * 24, 560 + i * 24, 0.05, 0.035); },
  best() { [784, 988, 1175, 1568].forEach((f, i) => tone("triangle", f, f, 0.22, 0.08, i * 0.07)); },
  level() { [523, 659, 784, 1047, 1319].forEach((f, i) => tone("square", f, f, i === 4 ? 0.5 : 0.13, 0.06, i * 0.09)); },
  kept() { tone("triangle", 1047, 1047, 0.08, 0.08); tone("triangle", 1568, 1568, 0.25, 0.08, 0.07); },
  said() { tone("sine", 880, 1100, 0.08, 0.05); },
  // an axe biting into wood: a dull knock, and the crack of a log coming free
  chop() { tone("triangle", 190, 90, 0.09, 0.2); burst(900, 1.2, 0.09, 0.18); burst(2400, 2, 0.06, 0.1, 0.12); tone("square", 140, 70, 0.12, 0.05, 0.12); },
  // fish on the fire
  sizzle() { burst(5200, 0.7, 1.1, 0.05); burst(3400, 0.9, 0.8, 0.04, 0.25); tone("sine", 220, 180, 0.3, 0.02); },
  // a torch catching
  torch() { burst(600, 0.6, 0.5, 0.14, 0, "lowpass"); burst(3000, 0.8, 0.25, 0.05, 0.05); },

  // ── Lamplight ──
  cave() {
    ambience = () => {
      // a low hum in the stone, and water dripping somewhere
      const o = ctx!.createOscillator(), g = ctx!.createGain(); o.type = "sine"; o.frequency.value = 55; g.gain.value = 0.025; o.connect(g).connect(master!); o.start();
      const src = ctx!.createBufferSource(), f = ctx!.createBiquadFilter(), g2 = ctx!.createGain();
      src.buffer = noiseBuffer(3); src.loop = true; f.type = "lowpass"; f.frequency.value = 180; g2.gain.value = 0.03; src.connect(f).connect(g2).connect(master!); src.start();
      const drip = () => { const p = 900 + Math.random() * 900; tone("sine", p, p * 0.6, 0.12, 0.03); setTimeout(drip, 2500 + Math.random() * 6000); };
      setTimeout(drip, 2000);
    };
    if (ctx) ambience();
  },
  step() { burst(500 + Math.random() * 200, 1.2, 0.05, 0.05, 0, "lowpass"); },
  swing(hit: boolean) { burst(2500, 0.7, 0.07, 0.06); if (hit) { tone("square", 160, 70, 0.1, 0.09, 0.03); burst(300, 1, 0.08, 0.1, 0.03); } },
  hurt() { tone("sawtooth", 220, 90, 0.18, 0.08); },
  chest() { [659, 880, 1319].forEach((f, i) => tone("triangle", f, f, 0.16, 0.07, i * 0.06)); },
  drink() { tone("sine", 300, 600, 0.25, 0.06); },
  down() { [392, 330, 262, 196].forEach((f, i) => tone("triangle", f, f * 0.98, 0.2, 0.05, i * 0.08)); },
  out() { [262, 330, 392, 523, 659].forEach((f, i) => tone("triangle", f, f, 0.2, 0.06, i * 0.08)); },
  death() { [220, 196, 165, 131].forEach((f, i) => tone("sawtooth", f, f * 0.94, 0.38, 0.06, i * 0.22)); },
};
