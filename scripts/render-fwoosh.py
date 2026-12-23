"""Rebuild the two original UI sounds with Python, NumPy and SciPy."""
from pathlib import Path
import wave

import numpy as np
from scipy.signal import butter, sosfilt

rate = 44100
rng = np.random.default_rng(9203)
out = Path(__file__).resolve().parents[1] / "static" / "sounds"
out.mkdir(parents=True, exist_ok=True)


def render(arrival):
    t = np.arange(int(rate * (0.63 if arrival else 0.51))) / rate
    # The air follows the same curved path in opposite directions.
    u = (0.39 - t if arrival else t) / 0.39
    bell = lambda x, w: np.exp(-0.5 * (x / w) ** 2)
    pan = 0.63 * np.tanh((u - 0.57) * 3.7) * (-1 if arrival else 1)
    def air(lo, hi):
        noise = rng.normal(size=t.size)
        band = sosfilt(butter(2, (lo, hi), 'bandpass', fs=rate, output='sos'), noise)
        return band / band.std()

    wind = (0.32 * air(120, 470) * bell(u - 0.49, 0.21)
            + 0.24 * air(450, 1350) * bell(u - 0.60, 0.16)
            + 0.12 * air(1350, 3900) * bell(u - 0.72, 0.13)
            + 0.056 * air(4300, 10500) * bell(u - 0.78, 0.14))
    phase = lambda hz: np.cumsum(hz) * 2 * np.pi / rate
    body = phase(160 + 280 / (1 + np.exp(-9 * (u - 0.6))))
    wind += (0.33 * np.sin(body) + 0.082 * np.sin(2.01 * body)) * bell(u - 0.59, 0.18)
    stereo = np.stack([wind * np.sqrt(1 - pan), wind * np.sqrt(1 + pan)])
    # A short, soft glass harmonic resolves the rising fifth on landing.
    for i, hz in enumerate([659.255, 987.767] if arrival else [440, 659.255]):
        x = np.maximum(0, t - (0.166 if arrival else 0.207) - i * 0.052)
        a = 2 * np.pi * hz * (x - 0.0015 * (1 - np.exp(-x * 38)))
        tone = (1 - np.exp(-125 * x)) ** 2 * np.exp(-x * (12 if arrival else 19))
        stereo += (0.42 if arrival else 0.20) * tone * (np.sin(a) + 0.1 * np.sin(2.005 * a))
    for delay, gain in [(0.017, 0.11), (0.037, 0.07), (0.062, 0.045)]:
        n = round(rate * delay)
        stereo[:, n:] += gain * stereo[::-1, :-n].copy()
    stereo *= np.clip(t / 0.022, 0, 1) * np.clip((t[-1] - t) / 0.049, 0, 1)
    pcm = (np.tanh(stereo) * 17500).T.astype('<i2')
    with wave.open(str(out / ('arrival.wav' if arrival else 'departure.wav')), 'wb') as f:
        f.setparams((2, 2, rate, 0, 'NONE', ''))
        f.writeframes(pcm.tobytes())


render(False)
render(True)
