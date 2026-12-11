"""The shared top of the score scale for human and machine accounts (added after Review-2)."""
import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))  # run without installing
import numpy as np

from ifbaseline.model.experiment import Bundle


def _bundle(n, seed):
    rng = np.random.default_rng(seed)
    return Bundle(cols=[], scaler=None, model=None, train_scores=np.sort(rng.normal(0.5, 0.05, n)))


def test_both_types_stop_at_the_same_value():
    big, small = _bundle(20000, 1), _bundle(5000, 2)
    top = min(np.log10(len(b.train_scores) + 1) for b in (big, small))
    big.ceiling = small.ceiling = top
    far = np.array([5.0])                       # far above every training score of either type
    assert abs(big.calibrate(far)[0] - small.calibrate(far)[0]) < 1e-2
    for b in (big, small):
        z = b.calibrate(np.linspace(0.2, 2.0, 500))
        assert z.max() < top + 1e-2             # nothing climbs past the shared top


def test_order_follows_the_raw_score():
    b = _bundle(5000, 3)
    b.ceiling = np.log10(5001)
    raw = np.sort(np.random.default_rng(4).uniform(0.3, 1.5, 2000))
    z = b.calibrate(raw)
    assert np.all(np.diff(z) >= -1e-12)          # a higher raw score never gets a lower calibrated score


def test_single_bundle_keeps_the_old_scale():
    b = _bundle(3000, 5)
    raw = np.array([0.4, 0.5, 0.6, 0.9])
    n = len(b.train_scores)
    exceed = 1.0 - np.searchsorted(b.train_scores, raw, side="left") / n
    old = -np.log10(np.maximum(exceed, 1.0 / (n + 1))) + 1e-3 * np.maximum(raw - b.train_scores[-1], 0.0)
    assert np.allclose(b.calibrate(raw), old)
