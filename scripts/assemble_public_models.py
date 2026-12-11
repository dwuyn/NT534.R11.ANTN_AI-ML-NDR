"""Assemble a full ``models-public`` tree from per-detector builds.

``ndr public-train --detectors Dx`` can be run one detector at a time when the
combined build exceeds the memory guard. This command copies those partial
trees into one artifact and regenerates ``public-eval.json``/``.md``,
``MANIFEST.json`` (with the current HEAD commit) and ``SHA256SUMS``.
"""
from __future__ import annotations

import argparse
import json
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from ndr.contracts import GroundTruthRun, ModelMetadata  # noqa: E402
from ndr.evaluation import poisson_rate_interval  # noqa: E402
from ndr.splits import observed_days  # noqa: E402
from ndr.public_models import (  # noqa: E402
    DETECTOR_MODELS,
    _git_commit,
    _write_card,
    _write_evaluation,
    _write_sha256sums,
    load_public_configs,
    read_audit_doc,
)


def _enrich_benign_sources(
    evaluations: dict, configs_dir_configs, runs_root: Path
) -> None:
    for detector, config in configs_dir_configs.items():
        evaluation = evaluations[detector]
        grouped: dict[str, list[GroundTruthRun]] = {}
        for entry in config.report:
            run_dir = runs_root / entry
            run = GroundTruthRun.model_validate_json(
                (run_dir / "run.json").read_text(encoding="utf-8")
            )
            if run.kind == "benign":
                grouped.setdefault(run.source or "unknown", []).append(run)
        if not grouped:
            continue
        existing = evaluation.get("benign_fp_by_source", {})
        if len(grouped) == 1 and not existing:
            source = next(iter(grouped))
            existing = {source: {"alerts": evaluation["alert_fp_per_day"]["count"]}}
        for source, runs in sorted(grouped.items()):
            days = observed_days(runs)
            item = existing.setdefault(source, {"alerts": 0})
            count = item.get("alerts", 0)
            low, high = (
                poisson_rate_interval(count, days) if days > 0 else (0.0, 0.0)
            )
            item.update(
                {
                    "alerts": count,
                    "days": days,
                    "per_day": count / days if days > 0 else 0.0,
                    "ci_low": low,
                    "ci_high": high,
                }
            )
        evaluation["benign_fp_by_source"] = existing
        if len(grouped) > 1:
            evaluation["alert_fp_per_day"]["per_source_authoritative"] = True
            evaluation["alert_fp_per_day"]["note"] = (
                "multi-source report split; use benign_fp_by_source, the blended "
                "rate is not for use"
            )


def assemble(
    partial_dirs: list[Path],
    configs_dir: Path,
    audits_dir: Path,
    runs_root: Path,
    out: Path,
) -> dict:
    if out.exists():
        raise SystemExit(f"{out} already exists; remove it first")
    out.mkdir(parents=True)
    models: dict[str, dict] = {}
    evaluations: dict[str, dict] = {}
    created_at = ""
    for partial in partial_dirs:
        manifest = json.loads((partial / "MANIFEST.json").read_text(encoding="utf-8"))
        models.update(manifest["models"])
        created_at = max(created_at, manifest["created_at"])
        evaluation = json.loads(
            (partial / "public-eval.json").read_text(encoding="utf-8")
        )
        evaluations.update(evaluation["detectors"])
        for key in manifest["models"]:
            shutil.copytree(partial / key, out / key)
        shutil.copytree(partial / "cards", out / "cards", dirs_exist_ok=True)

    configs = load_public_configs(configs_dir)
    _enrich_benign_sources(evaluations, configs, runs_root)
    _write_evaluation(
        out, {"created_at": created_at, "detectors": evaluations}, created_at
    )
    for detector, key in DETECTOR_MODELS.items():
        config = configs[detector]
        metadata = ModelMetadata.model_validate_json(
            (out / key / "metadata.json").read_text(encoding="utf-8")
        )
        sources = models[key]["sources"]
        _write_card(
            out,
            config,
            metadata,
            read_audit_doc(audits_dir / f"{detector}.md"),
            evaluations[detector],
            sources,
        )
    source_totals: dict[str, int] = {}
    seen: set[Path] = set()
    for config in configs.values():
        for entry in (*config.train, *config.calibration, *config.report):
            run_dir = (runs_root / entry).resolve()
            if run_dir in seen:
                continue
            seen.add(run_dir)
            run = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
            source = run.get("source") or run_dir.parent.name or "unknown"
            source_totals[source] = source_totals.get(source, 0) + 1
    manifest = {
        "commit": _git_commit(),
        "created_at": created_at,
        "runs_root": str(runs_root),
        "seed": 42,
        "sources": {
            source: {"runs": count}
            for source, count in sorted(source_totals.items())
        },
        "models": models,
    }
    (out / "MANIFEST.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    _write_sha256sums(out)
    return manifest


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("partials", nargs="+", type=Path)
    parser.add_argument("--configs", type=Path, default=ROOT / "configs" / "public")
    parser.add_argument("--audits", type=Path, default=ROOT / "docs" / "ai-ml-ndr" / "audits")
    parser.add_argument("--runs", type=Path, default=Path("data/runs-v3"))
    parser.add_argument("--out", type=Path, default=Path("models-public"))
    args = parser.parse_args()
    missing = [d for d in DETECTOR_MODELS.values() if not any(
        (p / d / "metadata.json").is_file() for p in args.partials
    )]
    if missing:
        raise SystemExit(f"missing model dirs in partial builds: {missing}")
    manifest = assemble(args.partials, args.configs, args.audits, args.runs, args.out)
    print(f"assembled {len(manifest['models'])} models -> {args.out}")


if __name__ == "__main__":
    main()
