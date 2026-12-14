from datetime import datetime, timedelta, timezone

import pytest

from app.detection.anomaly import (
    BaselineWindow,
    build_dynamic_baseline,
    classify_shift,
    cusum,
    ewma,
    moving_average,
    z_score,
)


def test_moving_average_and_short_history_guard() -> None:
    result = moving_average([10, 10, 10, 14], window_size=3)
    assert result.expected == 10
    assert result.observed == 14
    assert result.method == "moving_average"
    assert result.confidence > 0
    with pytest.raises(ValueError):
        moving_average([10, 14], window_size=2)


def test_robust_z_score_handles_zero_variance_and_constant_series() -> None:
    spike = z_score([4, 4, 4, 9], variance_floor=0.1)
    assert spike.expected == 4
    assert spike.deviation == 5
    assert spike.score == 50
    constant = z_score([4, 4, 4, 4])
    assert constant.score == 0
    assert constant.deviation == 0


def test_ewma_and_positive_negative_cusum() -> None:
    smoothed = ewma([10, 10, 20], alpha=0.5)
    assert smoothed.expected == 10
    assert smoothed.observed == 20
    rising = cusum([0, 0, 0, 4], target=0, allowance=0.5, threshold=3)
    falling = cusum([0, 0, 0, -4], target=0, allowance=0.5, threshold=3)
    assert rising.triggered and rising.positive_cusum > 0
    assert falling.triggered and falling.negative_cusum < 0


def test_dynamic_baseline_requires_enough_history_and_traffic() -> None:
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    windows = [BaselineWindow(start + timedelta(minutes=i), start + timedelta(minutes=i + 1), 10.0, 1) for i in range(3)]
    result = build_dynamic_baseline(windows, min_history_windows=3, min_traffic_per_window=2)
    assert not result.eligible
    assert result.reason == "insufficient_eligible_history"
    assert result.rejected_low_traffic_windows == 3


def test_dynamic_baseline_excludes_incident_windows_and_winsorizes_outliers() -> None:
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    values = [10, 11, 9, 10, 1000]
    windows = [
        BaselineWindow(start + timedelta(minutes=i), start + timedelta(minutes=i + 1), float(value), 20)
        for i, value in enumerate(values)
    ]
    incident_intervals = ((start + timedelta(minutes=4), start + timedelta(minutes=5)),)
    result = build_dynamic_baseline(
        windows,
        min_history_windows=4,
        min_traffic_per_window=10,
        incident_intervals=incident_intervals,
        winsorize_quantile=0.1,
    )
    assert result.eligible
    assert result.excluded_incident_windows == 1
    assert result.expected == 10
    assert max(result.values) < 1000


def test_baseline_without_incident_exclusion_is_resistant_to_single_abnormal_window() -> None:
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    values = [10, 10, 10, 10, 1000]
    windows = [
        BaselineWindow(start + timedelta(minutes=i), start + timedelta(minutes=i + 1), float(value), 50)
        for i, value in enumerate(values)
    ]
    result = build_dynamic_baseline(windows, min_history_windows=5, min_traffic_per_window=10)
    assert result.eligible
    assert result.expected == 10
    assert result.values[-1] < 1000


def test_spike_and_sustained_shift_are_distinguished() -> None:
    assert classify_shift([10, 10, 20], expected=10, threshold=5, required_consecutive=2) == "short_spike"
    assert classify_shift([10, 20, 21], expected=10, threshold=5, required_consecutive=2) == "sustained_shift"
    assert classify_shift([10, 10, 11], expected=10, threshold=5, required_consecutive=2) is None
