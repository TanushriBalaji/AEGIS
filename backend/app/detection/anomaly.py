"""Pure statistical methods and robust baseline construction."""

from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
import math
import statistics


WindowRef = tuple[datetime, datetime] | None


@dataclass(frozen=True)
class AnomalyResult:
    observed: float
    expected: float
    deviation: float
    method: str
    confidence: float
    evidence: tuple[str, ...]
    window: WindowRef = None
    score: float = 0.0
    triggered: bool = False
    positive_cusum: float = 0.0
    negative_cusum: float = 0.0


@dataclass(frozen=True)
class BaselineWindow:
    start: datetime
    end: datetime
    value: float
    traffic: int


@dataclass(frozen=True)
class BaselineResult:
    eligible: bool
    expected: float | None
    mad: float | None
    values: tuple[float, ...]
    windows: tuple[BaselineWindow, ...]
    excluded_incident_windows: int
    rejected_low_traffic_windows: int
    reason: str | None = None


def _finite_values(values: Iterable[float]) -> tuple[float, ...]:
    normalized: list[float] = []
    for value in values:
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValueError("series values must be finite numbers")
        numeric = float(value)
        if not math.isfinite(numeric):
            raise ValueError("series values must be finite numbers")
        normalized.append(numeric)
    if not normalized:
        raise ValueError("series must contain at least one value")
    return tuple(normalized)


def _confidence(score: float) -> float:
    return 1.0 - math.exp(-abs(score) / 3.0)


def _window(start: datetime, end: datetime) -> tuple[datetime, datetime]:
    def utc(value: datetime) -> datetime:
        return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)

    return utc(start), utc(end)


def _quantile(values: Sequence[float], q: float) -> float:
    if not values or not 0 <= q <= 1:
        raise ValueError("quantile requires values and q in [0, 1]")
    ordered = sorted(values)
    position = (len(ordered) - 1) * q
    lower = math.floor(position)
    upper = math.ceil(position)
    if lower == upper:
        return ordered[lower]
    fraction = position - lower
    return ordered[lower] * (1 - fraction) + ordered[upper] * fraction


def _result(
    observed: float,
    expected: float,
    *,
    method: str,
    score: float,
    evidence: Sequence[str],
    window: WindowRef = None,
    triggered: bool = False,
    positive_cusum: float = 0.0,
    negative_cusum: float = 0.0,
) -> AnomalyResult:
    return AnomalyResult(
        observed=observed,
        expected=expected,
        deviation=observed - expected,
        method=method,
        confidence=min(1.0, max(0.0, _confidence(score))),
        evidence=tuple(evidence),
        window=window,
        score=score,
        triggered=triggered,
        positive_cusum=positive_cusum,
        negative_cusum=negative_cusum,
    )


def moving_average(
    values: Sequence[float],
    *,
    window_size: int = 5,
    window: WindowRef = None,
) -> AnomalyResult:
    """Compare the newest point with the mean of the preceding N points."""
    series = _finite_values(values)
    if window_size <= 0 or len(series) <= window_size:
        raise ValueError("moving average requires window_size prior points and one observation")
    baseline = series[-window_size - 1 : -1]
    expected = statistics.fmean(baseline)
    observed = series[-1]
    scale = max(statistics.pstdev(baseline), 1e-9)
    score = (observed - expected) / scale
    return _result(
        observed,
        expected,
        method="moving_average",
        score=score,
        evidence=(f"baseline_points={len(baseline)}", f"baseline_mean={expected:.6g}"),
        window=window,
    )


def z_score(
    values: Sequence[float],
    *,
    robust: bool = True,
    variance_floor: float = 1e-6,
    window: WindowRef = None,
) -> AnomalyResult:
    """Return a robust median/MAD z-score, with a scale floor for flat histories."""
    series = _finite_values(values)
    if len(series) < 2 or variance_floor <= 0 or not math.isfinite(variance_floor):
        raise ValueError("z-score requires baseline history and a positive finite variance floor")
    baseline, observed = series[:-1], series[-1]
    if robust:
        expected = statistics.median(baseline)
        raw_scale = statistics.median(abs(value - expected) for value in baseline) * 1.4826
        scale = max(raw_scale, variance_floor)
        method = "robust_z_score"
    else:
        expected = statistics.fmean(baseline)
        scale = max(statistics.pstdev(baseline), variance_floor)
        method = "z_score"
    score = (observed - expected) / scale
    evidence = (
        f"baseline_points={len(baseline)}",
        f"scale={scale:.6g}",
        f"robust={str(robust).lower()}",
    )
    return _result(observed, expected, method=method, score=score, evidence=evidence, window=window)


def ewma(
    values: Sequence[float],
    *,
    alpha: float = 0.3,
    window: WindowRef = None,
) -> AnomalyResult:
    """Compute a stateless EWMA expectation from the supplied trailing series."""
    series = _finite_values(values)
    if not 0 < alpha <= 1 or not math.isfinite(alpha) or len(series) < 2:
        raise ValueError("EWMA requires at least two values and alpha in (0, 1]")
    baseline, observed = series[:-1], series[-1]
    expected = baseline[0]
    for value in baseline[1:]:
        expected = alpha * value + (1 - alpha) * expected
    scale = max(statistics.pstdev(baseline), 1e-9)
    score = (observed - expected) / scale
    return _result(
        observed,
        expected,
        method="ewma",
        score=score,
        evidence=(f"alpha={alpha:.6g}", f"baseline_points={len(baseline)}"),
        window=window,
    )


def cusum(
    values: Sequence[float],
    *,
    target: float | None = None,
    allowance: float = 0.5,
    threshold: float = 5.0,
    window: WindowRef = None,
) -> AnomalyResult:
    """Compute positive and negative CUSUMs over a bounded supplied series."""
    series = _finite_values(values)
    if len(series) < 2 or allowance < 0 or threshold <= 0:
        raise ValueError("CUSUM requires baseline history, nonnegative allowance, and positive threshold")
    baseline, observed = series[:-1], series[-1]
    center = statistics.median(baseline) if target is None else float(target)
    if not math.isfinite(center):
        raise ValueError("CUSUM target must be finite")
    positive = 0.0
    negative = 0.0
    for value in series:
        delta = value - center
        positive = max(0.0, positive + delta - allowance)
        negative = min(0.0, negative + delta + allowance)
    score = max(positive, abs(negative))
    triggered = positive >= threshold or abs(negative) >= threshold
    return _result(
        observed,
        center,
        method="cusum",
        score=score,
        evidence=(
            f"target={center:.6g}",
            f"allowance={allowance:.6g}",
            f"threshold={threshold:.6g}",
        ),
        window=window,
        triggered=triggered,
        positive_cusum=positive,
        negative_cusum=negative,
    )


def build_dynamic_baseline(
    windows: Sequence[BaselineWindow],
    *,
    min_history_windows: int,
    min_traffic_per_window: int,
    incident_intervals: Sequence[tuple[datetime, datetime]] = (),
    winsorize_quantile: float = 0.05,
) -> BaselineResult:
    """Build a median/MAD baseline excluding incident windows and low traffic.

    Winsorization clips the accepted values to empirical quantiles; it does not
    discard otherwise eligible history points.
    """
    if min_history_windows <= 0 or min_traffic_per_window < 0:
        raise ValueError("baseline history must be positive and traffic guard nonnegative")
    if not 0 <= winsorize_quantile < 0.5:
        raise ValueError("winsorize_quantile must be in [0, 0.5)")

    normalized_incidents = tuple(_window(start, end) for start, end in incident_intervals)
    eligible: list[BaselineWindow] = []
    excluded_incidents = 0
    rejected_traffic = 0
    for item in sorted(windows, key=lambda value: _window(value.start, value.end)):
        if isinstance(item.traffic, bool) or not isinstance(item.traffic, int) or item.traffic < 0:
            raise ValueError("baseline traffic must be a nonnegative integer")
        value = float(item.value)
        if not math.isfinite(value):
            raise ValueError("baseline values must be finite")
        start, end = _window(item.start, item.end)
        overlaps_incident = any(start < incident_end and end > incident_start for incident_start, incident_end in normalized_incidents)
        if overlaps_incident:
            excluded_incidents += 1
        elif item.traffic < min_traffic_per_window:
            rejected_traffic += 1
        else:
            eligible.append(BaselineWindow(start, end, value, item.traffic))

    if len(eligible) < min_history_windows:
        return BaselineResult(
            eligible=False,
            expected=None,
            mad=None,
            values=(),
            windows=tuple(eligible),
            excluded_incident_windows=excluded_incidents,
            rejected_low_traffic_windows=rejected_traffic,
            reason="insufficient_eligible_history",
        )

    raw = tuple(item.value for item in eligible)
    low = _quantile(raw, winsorize_quantile)
    high = _quantile(raw, 1 - winsorize_quantile)
    clipped = tuple(min(high, max(low, value)) for value in raw)
    center = statistics.median(clipped)
    mad = statistics.median(abs(value - center) for value in clipped)
    return BaselineResult(
        eligible=True,
        expected=center,
        mad=mad,
        values=clipped,
        windows=tuple(eligible),
        excluded_incident_windows=excluded_incidents,
        rejected_low_traffic_windows=rejected_traffic,
    )


def consecutive_trigger(flags: Sequence[bool], required: int) -> bool:
    """Require N adjacent true windows; a single spike cannot pass a larger N."""
    if required <= 0:
        raise ValueError("required must be positive")
    return len(flags) >= required and all(flags[-required:])


def classify_shift(
    values: Sequence[float],
    *,
    expected: float,
    threshold: float,
    required_consecutive: int = 2,
) -> str | None:
    """Distinguish a one-window spike from a sustained shift above a baseline."""
    series = _finite_values(values)
    if not math.isfinite(expected) or threshold <= 0:
        raise ValueError("expected must be finite and threshold positive")
    high = tuple(value >= expected + threshold for value in series)
    if consecutive_trigger(high, required_consecutive):
        return "sustained_shift"
    if high[-1]:
        return "short_spike"
    return None
