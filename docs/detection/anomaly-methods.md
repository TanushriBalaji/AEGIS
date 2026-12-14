# Anomaly Detection Methods & Histogram Percentile Bounds

All statistical methods live in [backend/app/detection/anomaly.py](../../backend/app/detection/anomaly.py) as pure, deterministic functions over finite numeric series (no I/O, no `datetime.now()`, no text inputs).

## Statistical Primitives

| Method | Function | Behavior & Guards |
| --- | --- | --- |
| Moving Average | `moving_average(values, window_size=5)` | Compares the latest observation against the arithmetic mean of the preceding `window_size` points, scaled by population standard deviation (floored at `1e-9`). |
| Robust Z-Score | `z_score(values, robust=True, variance_floor=1e-6)` | Computes `(observed - median(baseline)) / max(1.4826 * MAD, variance_floor)` so flat histories never divide by zero and isolated outliers do not inflate variance. |
| EWMA | `ewma(values, alpha=0.3)` | Stateless trailing exponentially weighted moving average (`alpha in (0, 1]`) over the supplied baseline series. |
| CUSUM | `cusum(values, target=None, allowance=0.5, threshold=5.0)` | Tracks cumulative positive and negative shifts around `target` (default `median(baseline)`) to detect sustained drifts. |
| Dynamic Baseline | `build_dynamic_baseline(...)` | Builds a median/MAD baseline from historical windows after excluding windows overlapping prior incidents and windows below `min_traffic_per_window`. Applies symmetric quantile winsorization (`winsorize_quantile=0.05`) to dampen outliers without discarding eligible windows. Requires at least `min_history_windows` eligible windows. |
| Shift Classification | `consecutive_trigger`, `classify_shift` | Distinguishes a single-window `short_spike` from a `sustained_shift` (`required_consecutive >= 2`). |

## Fixed-Bucket Latency Histogram & Percentile Error Bound

Minute buckets in `metric_buckets.latency_histogram` ([backend/app/detection/metrics.py](../../backend/app/detection/metrics.py)) aggregate request durations into **12 fixed upper-bound buckets** plus `max_ms`:

| Bucket Key | Interval (ms) | Upper Bound Returned (ms) | Worst-Case Quantization Error (ms) |
| --- | --- | ---: | ---: |
| `le_5` | `[0, 5]` | `5` | `<= 5` |
| `le_10` | `(5, 10]` | `10` | `<= 5` |
| `le_25` | `(10, 25]` | `25` | `<= 15` |
| `le_50` | `(25, 50]` | `50` | `<= 25` |
| `le_100` | `(50, 100]` | `100` | `<= 50` |
| `le_250` | `(100, 250]` | `250` | `<= 150` |
| `le_500` | `(250, 500]` | `500` | `<= 250` |
| `le_1000` | `(500, 1000]` | `1000` | `<= 500` |
| `le_2500` | `(1000, 2500]` | `2500` | `<= 1500` |
| `le_5000` | `(2500, 5000]` | `5000` | `<= 2500` |
| `le_10000` | `(5000, 10000]` | `10000` | `<= 5000` |
| `gt_10000` | `(10000, max_ms]` | `max(10000, max_ms)` | `<= max(0, max_ms - 10000)` |

### Error Bound Semantics

- Quantiles (`median`, `p95`, `p99`) are computed by summing bucket counts across the query window and returning the **upper bound** of the first bucket whose cumulative count reaches `ceil(q * latency_count)` (or `max(10000, max_ms)` for `gt_10000`).
- Therefore, for any true quantile `x` falling in bucket `(lower_i, upper_i]`, the approximate quantile `x_hat = upper_i` is **conservative (never underestimates)** and satisfies:
  $$0 \le \hat{x} - x < \text{upper}_i - \text{lower}_i$$
- Because buckets are mergeable by integer addition across arbitrary minute ranges, `get_window()` computes approximate P95/P99 in $O(1)$ space per bucket without scanning raw `telemetry_events`.
- To avoid false positives from coarse quantization at low latencies, `latency_degradation` enforces both a relative ratio (`P95 >= 3x baseline`) and an absolute floor (`P95 >= 500 ms`), plus `min_requests >= 20`, `min_history_windows >= 10`, and `2` consecutive windows.
