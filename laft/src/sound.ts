// The beeper: square, triangle, saw and noise.
import { M } from "./engine.ts";
const { FPS } = M;
let ac: AudioContext | null = null;
// (a browser only lets sound start from a press)
export const wake = () => { if (!ac) try { ac = new AudioContext(); } catch {} if (ac?.state === "suspended") ac.resume(); };
export function beep(note: number, frames: number, wave: number) {
  if (!ac) return;
  const t = ac.currentTime, len = frames / FPS, g = ac.createGain();
  g.gain.setValueAtTime(0.0001, t); g.gain.exponentialRampToValueAtTime(0.12, t + 0.005); g.gain.exponentialRampToValueAtTime(0.0001, t + len + 0.02);
  g.connect(ac.destination);
  const f = 65.4 * Math.pow(2, Math.max(0, Math.min(96, note)) / 12);
  if (wave === 3) { const b = ac.createBuffer(1, Math.ceil(ac.sampleRate * (len + 0.05)), ac.sampleRate), d = b.getChannelData(0); for (let i = 0; i < d.length; i++) d[i] = Math.random() * 2 - 1; const s = ac.createBufferSource(); s.buffer = b; const bp = ac.createBiquadFilter(); bp.frequency.value = f * 4; s.connect(bp).connect(g); s.start(t); return; }
  const o = ac.createOscillator(); o.type = (["square", "triangle", "sawtooth"] as OscillatorType[])[wave] ?? "square"; o.frequency.value = f; o.connect(g); o.start(t); o.stop(t + len + 0.05);
}
