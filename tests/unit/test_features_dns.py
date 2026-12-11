import math

import pytest

from ndr.features.dns import (
    build_dns_snapshots,
    char_entropy,
    clear_dns_feature_cache,
    compute_dns_features,
    lexical_text,
    parent_domain,
    subdomain,
)
from ndr.features.dns_baseline import DnsBaselineProfile
from ndr.zeek import DnsRecord


def _baseline() -> DnsBaselineProfile:
    return DnsBaselineProfile(
        feature_set_version="v0.3.0",
        parent_counts={"example.com": 100},
        subdomain_counts={"abcdefghij": 100},
        total_queries=100,
    )


def _records(count: int = 10) -> list[DnsRecord]:
    return [
        DnsRecord(
            ts=float(index * 10),
            uid=f"C{index}",
            orig_h="10.0.0.1",
            orig_p=1234,
            resp_h="10.0.0.2",
            resp_p=53,
            proto="udp",
            query="abcdefghij.example.com",
            qtype_name="TXT",
            rcode_name="NXDOMAIN",
            answers=(),
            ttls=(),
        )
        for index in range(count)
    ]


def test_golden_window_features() -> None:
    features = compute_dns_features(_records(), _baseline(), 0.0)

    assert features["query_count"] == 10
    assert features["query_rate"] == pytest.approx(10 / 300)
    assert features["unique_subdomains"] == 1
    assert features["unique_subdomain_ratio"] == pytest.approx(0.1)
    assert features["query_len_mean"] == 22
    assert features["query_len_max"] == 22
    assert features["label_count_mean"] == 3
    assert features["label_count_max"] == 3
    assert features["first_label_len_mean"] == 10
    assert features["first_label_len_max"] == 10
    assert features["entropy_mean"] == pytest.approx(math.log2(10))
    assert features["entropy_max"] == pytest.approx(math.log2(10))
    assert features["unique_char_ratio_mean"] == pytest.approx(1.0)
    assert features["digit_ratio_mean"] == pytest.approx(0.0)
    assert features["vowel_ratio_mean"] == pytest.approx(0.3)
    assert features["consonant_ratio_mean"] == pytest.approx(0.7)
    assert features["txt_ratio"] == pytest.approx(1.0)
    assert features["null_ratio"] == pytest.approx(0.0)
    assert features["nxdomain_ratio"] == pytest.approx(1.0)
    assert features["answer_count_mean"] == pytest.approx(0.0)
    assert features["ttl_mean"] == pytest.approx(0.0)
    assert features["interval_cv"] == pytest.approx(0.0)
    assert features["parent_rarity"] == pytest.approx(0.0)
    assert features["subdomain_rarity_mean"] == pytest.approx(0.0)
    assert features["dga_like_score_mean"] == pytest.approx(0.472193, abs=1e-5)
    assert features["non_ip_type_ratio"] == pytest.approx(1.0)
    assert features["resolved_ratio"] == pytest.approx(0.0)
    assert features["empty_answer_ratio"] == pytest.approx(0.0)
    assert features["answer_ip_entropy"] == pytest.approx(0.0)
    assert features["tunnel_score"] == pytest.approx(0.36265, abs=1e-5)


def test_query_normalization_helpers() -> None:
    assert parent_domain("a.b.Example.COM.") == "example.com"
    assert parent_domain("x.evil.co.uk") == "evil.co.uk"
    assert parent_domain("a.b.example.com.au") == "example.com.au"
    assert parent_domain("foo.bar.s3.amazonaws.com") == "bar.s3.amazonaws.com"
    assert parent_domain("t.music.163.com") == "163.com"
    assert parent_domain("localhost") == "localhost"
    # Unknown/private suffixes and IP literals must not collapse to the bare
    # final label: fall back to the last two labels instead.
    assert parent_domain("pc1.dept.lan") == "dept.lan"
    assert parent_domain("x.y.corp") == "y.corp"
    assert parent_domain("1.2.3.4") == "3.4"
    assert subdomain("a.b.example.com") == "a.b"
    assert subdomain("a.b.example.co.uk") == "a.b"
    assert subdomain("example.com") == ""
    assert lexical_text("www.google.com") == "www"
    assert char_entropy("") == 0.0


def test_build_dns_snapshots_drops_small_windows() -> None:
    assert build_dns_snapshots(_records(9), _baseline()) == []
    snapshots = build_dns_snapshots(_records(10), _baseline())
    # The (source, domain) entity reaches ten queries in the 6 h ending at the
    # later window ends, so the entity gate emits the 60 s-hop window that
    # holds only four of them too.
    assert len(snapshots) == 5
    assert {snapshot.window.type for snapshot in snapshots} == {"sliding"}
    assert len({snapshot.snapshot_id for snapshot in snapshots}) == 5
    snapshot = snapshots[0]
    assert snapshot.feature_set_version == "v0.6.0"
    assert snapshot.entity.type == "host_domain"
    assert snapshot.entity.domain == "example.com"
    assert snapshot.entity.src_ip == "10.0.0.1"
    assert snapshot.context["query_count"] == 10
    assert snapshot.snapshot_id == "fs-dns--180-300-10.0.0.1-example.com"


def test_cached_query_metrics_preserve_features() -> None:
    records = _records()
    baseline = _baseline()
    first = compute_dns_features(records, baseline, 0.0)
    clear_dns_feature_cache()
    second = compute_dns_features(records, baseline, 0.0)

    assert first == second
    # A second window over the same queries must hit the cache, not change
    # values.
    again = compute_dns_features(records, baseline, 0.0)
    assert again == first


def _record(**overrides) -> DnsRecord:
    values = dict(
        ts=0.0,
        uid="C0",
        orig_h="10.0.0.1",
        orig_p=1234,
        resp_h="10.0.0.2",
        resp_p=53,
        proto="udp",
        query="abcdefghij.example.com",
        qtype_name="A",
        rcode_name="NOERROR",
        answers=("192.0.2.1",),
        ttls=(300.0,),
    )
    values.update(overrides)
    return DnsRecord(**values)


def test_registered_domain_groups_multi_label_suffixes() -> None:
    a = [_record(uid=f"a{index}", query=f"x{index}.a.example.co.uk") for index in range(5)]
    b = [_record(uid=f"b{index}", query=f"y{index}.example.co.uk") for index in range(5)]
    other = [_record(uid=f"o{index}", query=f"z{index}.other.co.uk") for index in range(5)]

    snapshots = build_dns_snapshots(a + b + other, _baseline(), min_events=5)
    domains = {snapshot.entity.domain for snapshot in snapshots}
    assert domains == {"example.co.uk", "other.co.uk"}
    example = max(
        (item for item in snapshots if item.entity.domain == "example.co.uk"),
        key=lambda item: item.context["query_count"],
    )
    assert example.context["query_count"] >= 5


def test_local_and_reverse_dns_are_not_tunnel_candidates() -> None:
    records = [
        _record(uid="m0", resp_p=5355, query="mitacs-pc6"),
        _record(uid="m1", query="host.local"),
        _record(uid="m2", query="1.0.0.10.in-addr.arpa"),
        _record(uid="m3", query="localhost"),
    ]
    assert build_dns_snapshots(records, _baseline(), min_events=1) == []


def test_answer_ip_entropy_and_resolution_features() -> None:
    records = [
        _record(uid="a0", answers=("192.0.2.1",)),
        _record(uid="a1", answers=("192.0.2.2",)),
        _record(uid="a2", answers=("192.0.2.3",)),
        _record(uid="a3", answers=(), rcode_name="NXDOMAIN", qtype_name="TXT"),
    ]

    features = compute_dns_features(records, _baseline(), 0.0)
    assert features["resolved_ratio"] == pytest.approx(0.75)
    assert features["empty_answer_ratio"] == pytest.approx(0.0)
    assert features["non_ip_type_ratio"] == pytest.approx(0.25)
    assert features["answer_ip_entropy"] == pytest.approx(1.0)


def test_empty_answer_ratio_counts_noerror_without_answers() -> None:
    records = [
        _record(uid="e0", answers=(), qtype_name="TXT"),
        _record(uid="e1", answers=("192.0.2.1",)),
    ]
    features = compute_dns_features(records, _baseline(), 0.0)
    assert features["empty_answer_ratio"] == pytest.approx(0.5)
    assert features["resolved_ratio"] == pytest.approx(0.5)
