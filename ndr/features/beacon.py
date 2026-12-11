"""D5 beaconing features for host-pair windows."""

from __future__ import annotations

import math
from collections import Counter
from datetime import datetime, timezone
from statistics import fmean, median, pstdev, quantiles
from typing import Iterable, Sequence

import numpy as np

from ndr.contracts import Entity, FeatureSnapshot, Window
from ndr.features.baseline import BaselineProfile
from ndr.features.heuristics import beacon_heuristic_score
from ndr.features.layer0 import (
    LAYER0_ALL_FEATURES,
    Layer0Index,
    zero_layer0_features,
)
from ndr.features.long_window import (
    LONG_WINDOW_CONN_FEATURES,
    LONG_WINDOW_PAIR_FEATURES,
    LongWindowIndex,
    LongWindowPairIndex,
)
from ndr.features.windows import (
    BEACON_MIN_EVENTS,
    BEACON_WINDOW_HOP_SECONDS,
    BEACON_WINDOW_SECONDS,
    group_host_pair_windows,
    select_window_pairs,
    window_type,
)
from ndr.zeek import ConnRecord

BEACON_FEATURE_SET_VERSION = "v0.7.0"
BEACON_BIN_SECONDS = 5
BEACON_SIZE_MAD_SCALE = 32.0
BEACON_SIZE_SMALLNESS_SCALE = 65535.0
BEACON_ACF_MIN = 0.3
BEACON_ACF_MAX_LAG = 64
BEACON_ACF_MIN_BINS = 8
BEACON_MIN_PERIODS = 2.0

# Spec §5.3 allowlist hard negative: NTP, NetBIOS name service, DNS, mDNS,
# SSDP and LLMNR are periodic by design and dominate the benign tail of the
# heuristic score (see the D5 audit). Ports alone cannot allowlist update or
# monitoring traffic over 443; that is the destination-fanout rule's job.
BEACON_PERIODIC_SERVICES: frozenset[tuple[str, int]] = frozenset(
    {
        ("udp", 123),
        ("udp", 137),
        ("udp", 138),
        ("tcp", 139),
        ("udp", 53),
        ("tcp", 53),
        ("udp", 5353),
        ("udp", 1900),
        ("udp", 5355),
    }
)

# D5 scores two window levels of the same host pair (spec §5.1): a short
# ``suspicion`` window and a long ``confirmed`` window, both sliding.
BEACON_LEVELS: dict[str, int] = {"suspicion": 900, "confirmed": 3600}
BEACON_LEVEL_HOP_SECONDS = 300

# D5's Isolation Forest scores the beacon shape (timing and payload
# regularity) plus environment rarity. Raw volume/level features (conn_count,
# byte means, interval means) encode host activity scale instead of beacon
# shape, and let sparse benign windows dominate the anomaly ranking, so they
# are left to the heuristic terms and the guard.
BEACON_IFOREST_FEATURES: tuple[str, ...] = (
    "interval_cv",
    "acf_peak",
    "acf_multi",
    "same_size_ratio",
    "bytes_cv",
    "orig_share",
    "dst_rarity",
    "host_pair_novelty_ratio",
    "ts_madm",
    "ds_madm",
    "ds_smallness",
)

BEACON_FEATURE_NAMES: tuple[str, ...] = (
    "conn_count",
    "conn_rate",
    "interval_mean",
    "interval_std",
    "interval_cv",
    "interval_median",
    "interval_mad",
    "interval_min",
    "interval_max",
    "autocorr_lag1",
    "fft_peak_ratio",
    "fft_entropy",
    "same_size_ratio",
    "bytes_out_mean",
    "bytes_in_mean",
    "bytes_cv",
    "duration_mean",
    "duration_cv",
    "failed_ratio",
    "dst_rarity",
    "host_pair_novelty_ratio",
    "periodicity_score",
    "ts_skew",
    "ts_madm",
    "ts_conn",
    "ds_skew",
    "ds_madm",
    "ds_smallness",
    "orig_share",
    "acf_peak",
    "acf_multi",
    "n_periods",
    "coverage",
    "periodic_service",
    "dst_source_fanout",
) + LONG_WINDOW_CONN_FEATURES + LONG_WINDOW_PAIR_FEATURES + LAYER0_ALL_FEATURES


def autocorr_lag1(values: Sequence[float]) -> float:
    if len(values) < 2:
        return 0.0
    mean = fmean(values)
    denominator = sum((value - mean) ** 2 for value in values)
    if denominator <= 0.0:
        return 0.0
    numerator = sum(
        (values[index] - mean) * (values[index - 1] - mean)
        for index in range(1, len(values))
    )
    return float(numerator / denominator)


def bowley_skew(values: Sequence[float]) -> float:
    """Bowley quartile skewness, 0 when the interquartile range is zero."""
    if len(values) < 2:
        return 0.0
    q1, q2, q3 = quantiles(values, n=4, method="inclusive")
    spread = q3 - q1
    if spread <= 0.0:
        return 0.0
    return float((q3 + q1 - 2.0 * q2) / spread)


def median_absolute_deviation(values: Sequence[float]) -> float:
    center = float(median(values))
    return float(median(abs(value - center) for value in values))


def fft_features(
    timestamps: Sequence[float],
    start_ts: float,
    window_sec: int = BEACON_WINDOW_SECONDS,
) -> tuple[float, float]:
    n_bins = window_sec // BEACON_BIN_SECONDS
    counts = np.zeros(n_bins, dtype=float)
    for timestamp in timestamps:
        index = int((timestamp - start_ts) // BEACON_BIN_SECONDS)
        if 0 <= index < n_bins:
            counts[index] += 1.0

    centered = counts - counts.mean()
    power = np.abs(np.fft.rfft(centered)) ** 2
    power = power[1:]
    total = float(power.sum())
    if total <= 0.0:
        return 0.0, 0.0

    peak_ratio = float(power.max() / total)
    probabilities = power[power > 0] / total
    entropy = 0.0
    if len(power) > 1:
        entropy = float(
            -np.sum(probabilities * np.log2(probabilities)) / math.log2(len(power))
        )
    return peak_ratio, max(0.0, min(1.0, entropy))


def acf_features(
    timestamps: Sequence[float],
    sizes: Sequence[float],
    start_ts: float,
    window_sec: int,
    interval_median: float,
) -> tuple[float, float, float, float, int]:
    """Adaptive-bin autocorrelation of the byte-volume series.

    A fixed 5 s grid is mostly empty for a 900 s or 3600 s beacon window, so
    the spectrum is noise. Apruzzese et al. build an evenly spaced
    byte-volume series with a sampling period proportional to the observed
    inter-arrival and declare periodicity from local maxima of its ACF, which
    tolerates jitter and missing periods. Returns ``(acf_peak, acf_multi,
    n_periods, coverage, n_bins)``.
    """
    count = len(timestamps)
    if count < 2 or interval_median <= 0.0:
        return 0.0, 0.0, 0.0, 0.0, 0
    span = float(timestamps[-1] - timestamps[0])
    if span <= 0.0:
        return 0.0, 0.0, 0.0, 0.0, 0
    n_periods = span / interval_median
    coverage = min(1.0, span / max(1.0, window_sec - interval_median))
    bin_sec = min(300.0, max(5.0, interval_median / 4.0))
    n_bins = int(window_sec // bin_sec)
    if n_bins < BEACON_ACF_MIN_BINS:
        return 0.0, 0.0, n_periods, coverage, n_bins

    counts = np.zeros(n_bins, dtype=float)
    for timestamp, size in zip(timestamps, sizes):
        index = int((timestamp - start_ts) // bin_sec)
        if 0 <= index < n_bins:
            counts[index] += size
    centered = counts - counts.mean()
    denominator = float(np.dot(centered, centered))
    if denominator <= 0.0 or n_periods < BEACON_MIN_PERIODS:
        return 0.0, 0.0, n_periods, coverage, n_bins

    lag_max = min(n_bins // 2, BEACON_ACF_MAX_LAG)
    if lag_max < 2:
        return 0.0, 0.0, n_periods, coverage, n_bins
    size = 1 << (2 * n_bins - 1).bit_length()
    spectrum = np.fft.rfft(centered, size)
    acf = np.fft.irfft(spectrum * np.conjugate(spectrum), size)[:n_bins]
    rho = acf / denominator
    candidates = rho[2 : lag_max + 1]
    if candidates.size == 0:
        return 0.0, 0.0, n_periods, coverage, n_bins
    acf_peak = max(0.0, min(1.0, float(candidates.max())))
    local_maxima = 0
    for index in range(1, candidates.size - 1):
        value = candidates[index]
        if (
            value >= BEACON_ACF_MIN
            and value >= candidates[index - 1]
            and value >= candidates[index + 1]
        ):
            local_maxima += 1
    return acf_peak, float(local_maxima), n_periods, coverage, n_bins


def compute_beacon_features(
    records: Sequence[ConnRecord],
    baseline: BaselineProfile,
    start_ts: float,
    window_sec: int = BEACON_WINDOW_SECONDS,
    popularity_baseline: BaselineProfile | None = None,
) -> dict[str, float]:
    """Compute one beacon window.

    ``baseline`` provides rarity/novelty terms. ``popularity_baseline``, when
    set, provides the destination source-fanout used by the periodic-service
    allowlist; recalibration passes the target benign baseline there while
    keeping the public rarity baseline unchanged.
    """

    if not records:
        raise ValueError("cannot compute beacon features for an empty window")

    count = float(len(records))
    timestamps = sorted(record.ts for record in records)
    intervals = [
        later - earlier for earlier, later in zip(timestamps, timestamps[1:])
    ]
    if intervals:
        interval_mean = float(fmean(intervals))
        interval_std = float(pstdev(intervals))
        interval_median = float(median(intervals))
        interval_mad = float(
            median(abs(interval - interval_median) for interval in intervals)
        )
        interval_min = float(min(intervals))
        interval_max = float(max(intervals))
    else:
        interval_mean = interval_std = interval_median = 0.0
        interval_mad = interval_min = interval_max = 0.0
    interval_cv = interval_std / interval_mean if interval_mean > 0.0 else 0.0

    autocorr = autocorr_lag1(intervals)
    fft_peak, fft_entropy = fft_features(timestamps, start_ts, window_sec)

    size_counts = Counter(
        (record.orig_bytes, record.resp_bytes) for record in records
    )
    same_size_ratio = size_counts.most_common(1)[0][1] / count

    bytes_out_mean = float(fmean(record.orig_bytes for record in records))
    bytes_in_mean = float(fmean(record.resp_bytes for record in records))
    sizes = [
        float(record.orig_bytes + record.resp_bytes) for record in records
    ]
    total_bytes_mean = float(fmean(sizes))
    if total_bytes_mean > 0.0 and len(sizes) > 1:
        bytes_cv = float(pstdev(sizes) / total_bytes_mean)
    else:
        bytes_cv = 0.0

    durations = [record.duration for record in records if record.duration is not None]
    if durations:
        duration_mean = float(fmean(durations))
        if len(durations) > 1 and duration_mean > 0.0:
            duration_cv = float(pstdev(durations) / duration_mean)
        else:
            duration_cv = 0.0
    else:
        duration_mean = duration_cv = 0.0

    failed_ratio = sum(
        1 for record in records if record.conn_state in {"S0", "REJ", "RSTO", "RSTR"}
    ) / count
    dst_rarity = -math.log2(baseline.dst_host_freq(records[0].resp_h))
    novelty_ratio = sum(
        1
        for record in records
        if f"{record.orig_h}|{record.resp_h}" not in baseline.host_pairs
    ) / count
    periodic_service = sum(
        1
        for record in records
        if (record.proto, record.resp_p) in BEACON_PERIODIC_SERVICES
    ) / count
    popularity = popularity_baseline or baseline
    dst_source_fanout = float(
        popularity.dst_source_fanout(records[0].resp_h)
    )

    acf_peak, acf_multi, n_periods, coverage, n_bins = acf_features(
        timestamps, sizes, start_ts, window_sec, interval_median
    )
    if n_bins < 4.0 * n_periods:
        fft_peak = fft_entropy = 0.0

    periodicity_score = (
        0.5 * acf_peak
        + 0.3 * max(0.0, autocorr)
        + 0.2 * max(0.0, 1.0 - min(interval_cv, 1.0))
    )

    # RITA-style timing regularity: a beacon fires on a clock, so intervals are
    # symmetric (low skew), tight (low MAD/median) and cover the whole window.
    if len(intervals) >= 2 and interval_median > 0.0:
        ts_skew = 1.0 - abs(bowley_skew(intervals))
        ts_madm = 1.0 - min(1.0, interval_mad / interval_median)
    else:
        ts_skew = ts_madm = 0.0
    # A beacon must cover the window, not just burst early in it. The old
    # count x median / W form credited a dense burst of a few seconds.
    ts_conn = min(1.0, n_periods) * coverage

    # RITA's data-size score is the per-connection size in both directions:
    # orig_bytes alone hides replies (polling) and exfiltration volume.
    size_median = float(median(sizes))
    ds_skew = 1.0 - abs(bowley_skew(sizes)) if len(sizes) >= 2 else 0.0
    ds_madm = 1.0 - min(
        1.0, median_absolute_deviation(sizes) / BEACON_SIZE_MAD_SCALE
    )
    ds_smallness = 1.0 - min(
        1.0, size_median / BEACON_SIZE_SMALLNESS_SCALE
    )
    originals = [
        record.orig_bytes / (record.orig_bytes + record.resp_bytes)
        for record in records
        if record.orig_bytes + record.resp_bytes > 0
    ]
    orig_share = float(fmean(originals)) if originals else 0.0

    return {
        "conn_count": count,
        "conn_rate": count / window_sec,
        "interval_mean": interval_mean,
        "interval_std": interval_std,
        "interval_cv": interval_cv,
        "interval_median": interval_median,
        "interval_mad": interval_mad,
        "interval_min": interval_min,
        "interval_max": interval_max,
        "autocorr_lag1": autocorr,
        "fft_peak_ratio": fft_peak,
        "fft_entropy": fft_entropy,
        "same_size_ratio": same_size_ratio,
        "bytes_out_mean": bytes_out_mean,
        "bytes_in_mean": bytes_in_mean,
        "bytes_cv": bytes_cv,
        "duration_mean": duration_mean,
        "duration_cv": duration_cv,
        "failed_ratio": failed_ratio,
        "dst_rarity": float(dst_rarity),
        "host_pair_novelty_ratio": novelty_ratio,
        "periodicity_score": periodicity_score,
        "ts_skew": ts_skew,
        "ts_madm": ts_madm,
        "ts_conn": ts_conn,
        "ds_skew": ds_skew,
        "ds_madm": ds_madm,
        "ds_smallness": ds_smallness,
        "orig_share": orig_share,
        "acf_peak": acf_peak,
        "acf_multi": acf_multi,
        "n_periods": n_periods,
        "coverage": coverage,
        "periodic_service": periodic_service,
        "dst_source_fanout": dst_source_fanout,
    }


def _utc(timestamp: float) -> datetime:
    return datetime.fromtimestamp(timestamp, tz=timezone.utc)


def build_beacon_snapshots(
    records: Iterable[ConnRecord],
    baseline: BaselineProfile,
    min_events: int = BEACON_MIN_EVENTS,
    window_sec: int = BEACON_WINDOW_SECONDS,
    hop_sec: int = BEACON_WINDOW_HOP_SECONDS,
    level: str | None = None,
    limit: int | None = None,
    seed: int = 0,
    stats: dict | None = None,
    popularity_baseline: BaselineProfile | None = None,
    layer0: Layer0Index | None = None,
) -> list[FeatureSnapshot]:
    snapshots: list[FeatureSnapshot] = []
    all_records = list(records)
    long_window = LongWindowIndex(all_records)
    pair_long_window = LongWindowPairIndex(all_records)
    long_window_cache: dict[tuple[str, float], dict[str, float]] = {}
    pair_long_window_cache: dict[
        tuple[str, str, int, str, float], dict[str, float]
    ] = {}
    pairs, total = select_window_pairs(
        group_host_pair_windows(
            all_records,
            window_sec=window_sec,
            hop_sec=hop_sec,
            min_events=min_events,
            entity_min_events=min_events,
        ),
        limit,
        seed,
    )
    if stats is not None:
        stats["total_windows"] = total
    for key, window_records in pairs:
        context: dict = {
            "conn_count": len(window_records),
            "uids": sorted({record.uid for record in window_records})[:100],
            "service": next(
                (
                    record.service
                    for record in window_records
                    if record.service
                ),
                None,
            ),
        }
        if level is not None:
            context["level"] = level
        end_ts = key.start_ts + window_sec
        features = compute_beacon_features(
            window_records,
            baseline,
            key.start_ts,
            window_sec,
            popularity_baseline=popularity_baseline,
        )
        cached = long_window_cache.get((key.src_ip, end_ts))
        if cached is None:
            cached = long_window.features(key.src_ip, end_ts=end_ts)
            long_window_cache[(key.src_ip, end_ts)] = cached
        features.update(cached)
        pair_key = (
            key.src_ip,
            key.dst_ip,
            key.dst_port,
            key.proto,
            end_ts,
        )
        pair_cached = pair_long_window_cache.get(pair_key)
        if pair_cached is None:
            pair_cached = pair_long_window.features(
                key.src_ip,
                key.dst_ip,
                key.dst_port,
                key.proto,
                end_ts=end_ts,
            )
            pair_long_window_cache[pair_key] = pair_cached
        features.update(pair_cached)
        heuristic = beacon_heuristic_score(features)
        features.update(
            layer0.features(key.src_ip, start=key.start_ts, end=end_ts)
            if layer0 is not None
            else zero_layer0_features()
        )
        features["l0_heuristic"] = heuristic
        snapshots.append(
            FeatureSnapshot(
                snapshot_id=(
                    f"fs-beacon-{int(key.start_ts)}-{window_sec}-{key.src_ip}-"
                    f"{key.dst_ip}-{key.dst_port}-{key.proto}"
                ),
                feature_set_version=BEACON_FEATURE_SET_VERSION,
                window=Window(
                    start=_utc(key.start_ts),
                    end=_utc(key.start_ts + window_sec),
                    size_sec=window_sec,
                    type=window_type(window_sec, hop_sec),
                ),
                entity=Entity(
                    type="host_pair",
                    src_ip=key.src_ip,
                    dst_ip=key.dst_ip,
                    dst_port=key.dst_port,
                    proto=key.proto,
                ),
                features=features,
                context=context,
            )
        )
    return snapshots
