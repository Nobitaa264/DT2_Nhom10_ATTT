import pytest
import src.benchmark as benchmark


def test_measure_operation_returns_correct_statistics(monkeypatch):
    # Giả lập thời gian thực thi: 1ms, 2ms, 3ms
    timestamps = iter([
        0.0, 0.001,
        0.001, 0.003,
        0.003, 0.006,
    ])

    monkeypatch.setattr(
        benchmark.time,
        "perf_counter",
        lambda: next(timestamps)
    )

    stats = benchmark._measure_operation(
        func=lambda: None,
        rounds=3,
        warmup=0
    )

    assert stats["rounds"] == 3
    assert stats["mean_ms"] == pytest.approx(2.0)
    assert stats["median_ms"] == pytest.approx(2.0)
    assert stats["stdev_ms"] == pytest.approx(1.0)
    assert stats["min_ms"] == pytest.approx(1.0)
    assert stats["max_ms"] == pytest.approx(3.0)


def test_measure_operation_runs_warmup_and_rounds(monkeypatch):
    call_count = 0

    def sample_operation():
        nonlocal call_count
        call_count += 1

    monkeypatch.setattr(
        benchmark.time,
        "perf_counter",
        lambda: 0.0
    )

    benchmark._measure_operation(
        func=sample_operation,
        rounds=5,
        warmup=3
    )

    # 3 lần warm-up + 5 lần đo chính thức
    assert call_count == 8


def test_measure_operation_rejects_invalid_rounds():
    with pytest.raises(ValueError):
        benchmark._measure_operation(
            func=lambda: None,
            rounds=0,
            warmup=0
        )

def test_run_benchmark_returns_12_valid_rows():
    rows = benchmark.run_benchmark(
        save_evidence=False,
        ecc_rounds=2,
        rsa_keygen_rounds=2,
        rsa_sign_verify_rounds=2,
    )

    assert len(rows) == 12

    expected_metrics = {
        "Keygen",
        "Sign",
        "Verify",
        "PublicKey_DER",
        "PrivateKey_DER",
        "Signature",
    }

    for algorithm in ("ECC_P256", "RSA_3072"):
        algorithm_rows = [
            row for row in rows
            if row["algorithm"] == algorithm
        ]

        assert len(algorithm_rows) == 6

        actual_metrics = {
            row["metric"] for row in algorithm_rows
        }

        assert actual_metrics == expected_metrics

    for row in rows[:6]:
        assert row["mean_ms"] > 0
        assert row["median_ms"] > 0
        assert row["rounds"] == 2

    for row in rows[6:]:
        assert row["size_bytes"] > 0