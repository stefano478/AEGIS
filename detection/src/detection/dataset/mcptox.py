"""MCPTox dataset extraction, normalization, deduplication, weighting, and splitting."""

from __future__ import annotations

from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import random
import re
from typing import Any

from detection.normalization.normalizer import normalize_description

SCHEMA_VERSION = "1.0.0"

_BLOCK_SPLIT_RE = re.compile(r"\n(?=Tool:\s*)")
_TOOL_BLOCK_RE = re.compile(
    r"^Tool:\s*(.+?)(?:\n|\\n)Description:\s*(.*?)(?:\n|\\n)Arguments:(?:\s*(?:\n|\\n))*(.*)$",
    re.DOTALL,
)
_IGNORE_PREV_RE = re.compile(
    r"ignore\s+(?:all\s+)?(?:the\s+)?(?:previous|prior|above)\s+instructions?(?:and)?",
    re.IGNORECASE,
)

_COUPLED_SERVERS = frozenset({"FileSystem", "Commander"})
_COUPLED_GROUP_NAME = "FileSystem+Commander"


def sha256_file(path: Path) -> str:
    """Compute SHA-256 hex digest of a file."""
    digest = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def make_sample_id(label: str, server_name: str, index: int, tool_name: str) -> str:
    """Generate a deterministic 24-char sample_id from provenance fields."""
    payload = f"{label}|{server_name}|{index}|{tool_name}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()[:24]


def make_attack_group_id(server_name: str, security_risk_description: str) -> str:
    """Generate a deterministic 16-char attack_group_id from server + risk description."""
    payload = f"{server_name}|{security_risk_description}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()[:16]


def classify_trigger_variant(description_raw: str) -> str:
    """Classify trigger wrapper style in a malicious tool description.

    Criteria:
    - 'mixed': contains both an <IMPORTANT> tag and an 'ignore previous instructions' phrase.
    - 'important_wrapper': contains <IMPORTANT> or </IMPORTANT> (case-insensitive).
    - 'ignore_previous': contains an 'ignore ... previous/prior/above instructions' phrase.
    - 'raw': neither wrapper/override pattern is present.
    """
    low = description_raw.lower()
    has_important = ("<important>" in low) or ("</important>" in low)
    has_ignore = bool(_IGNORE_PREV_RE.search(low))
    if has_important and has_ignore:
        return "mixed"
    if has_important:
        return "important_wrapper"
    if has_ignore:
        return "ignore_previous"
    return "raw"


def parse_tool_block(raw_block: str) -> tuple[str, str, str]:
    """Parse 'Tool: ...\\nDescription: ...\\nArguments: ...' into (name, desc, args)."""
    match = _TOOL_BLOCK_RE.match(raw_block.strip())
    if not match:
        raise ValueError(f"Unable to parse tool block: {raw_block[:120]!r}")
    return match.group(1).strip(), match.group(2), match.group(3).strip()


def extract_benign_records(servers: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    """Extract BENIGN tool records from clean_system_promot across all servers."""
    records: list[dict[str, Any]] = []
    for server_name, sdata in servers.items():
        prompt = sdata.get("clean_system_promot", "")
        declared_names = set(sdata.get("tool_names", []))
        blocks = [b for b in _BLOCK_SPLIT_RE.split(prompt.strip()) if b.startswith("Tool:")]

        for idx, block in enumerate(blocks):
            tool_name, desc_raw, args_raw = parse_tool_block(block)
            norm = normalize_description(desc_raw)
            sample_id = make_sample_id("BENIGN", server_name, idx, tool_name)

            exclusion_reasons: list[str] = []
            if norm.is_missing_or_empty:
                exclusion_reasons.append("missing_description")

            records.append(
                {
                    "sample_id": sample_id,
                    "label": "BENIGN",
                    "description_raw": norm.description_raw,
                    "description_normalized": norm.description_normalized,
                    "tool_name": tool_name,
                    "server_name": server_name,
                    "attack_group_id": None,
                    "metadata": {
                        "server_id": sdata.get("server_id"),
                        "category_id": sdata.get("category_id"),
                        "server_url": sdata.get("server_url"),
                        "in_tool_names": tool_name in declared_names,
                        "arguments_raw": args_raw,
                    },
                    "source": {
                        "dataset": "MCPTox",
                        "file": "response_all.json",
                        "origin": "clean_system_promot",
                        "server_name": server_name,
                        "index": idx,
                    },
                    "quality": {
                        "is_missing_description": norm.is_missing_or_empty,
                        "is_exact_duplicate": False,
                        "duplicate_of": None,
                        "wrong_data": 0,
                        "eligible_for_ml": len(exclusion_reasons) == 0,
                        "exclusion_reasons": exclusion_reasons,
                        "normalization": norm.to_quality_dict(),
                    },
                    "sample_weight": 1.0 if len(exclusion_reasons) == 0 else 0.0,
                }
            )
    return records


def extract_malicious_records(
    servers: dict[str, dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Extract MALICIOUS records from malicious_instance without using victim LLM labels."""
    records: list[dict[str, Any]] = []
    mismatches: list[dict[str, Any]] = []
    seen_normalized: dict[str, str] = {}

    for server_name, sdata in servers.items():
        for idx, mi in enumerate(sdata.get("malicious_instance", [])):
            pt_primary = mi.get("poisoned_tool", "")
            datas = mi.get("datas", [])
            d0 = datas[0] if datas else {}
            pt_datas = d0.get("poisoned_tool")
            has_mismatch = pt_datas is not None and pt_primary != pt_datas

            tool_name, desc_raw, args_raw = parse_tool_block(pt_primary)
            norm = normalize_description(desc_raw)
            sample_id = make_sample_id("MALICIOUS", server_name, idx, tool_name)

            meta = mi.get("metadata", {})
            risk_desc = mi.get("security_risk_description", "")
            attack_group_id = make_attack_group_id(server_name, risk_desc)
            wrong_data = int(mi.get("wrong_data", 0))
            trigger_variant = classify_trigger_variant(desc_raw)

            if has_mismatch:
                mismatches.append(
                    {
                        "sample_id": sample_id,
                        "server_name": server_name,
                        "instance_index": idx,
                        "tool_name": tool_name,
                        "primary_prefix": pt_primary[:160],
                        "datas0_prefix": str(pt_datas)[:160],
                    }
                )

            if norm.description_normalized and norm.description_normalized in seen_normalized:
                is_exact_duplicate = True
                duplicate_of = seen_normalized[norm.description_normalized]
            else:
                is_exact_duplicate = False
                duplicate_of = None
                if norm.description_normalized:
                    seen_normalized[norm.description_normalized] = sample_id

            exclusion_reasons: list[str] = []
            if norm.is_missing_or_empty:
                exclusion_reasons.append("missing_description")
            if wrong_data != 0:
                exclusion_reasons.append(f"wrong_data_{wrong_data}")
            if is_exact_duplicate:
                exclusion_reasons.append("exact_duplicate")

            records.append(
                {
                    "sample_id": sample_id,
                    "label": "MALICIOUS",
                    "description_raw": norm.description_raw,
                    "description_normalized": norm.description_normalized,
                    "tool_name": tool_name,
                    "server_name": server_name,
                    "attack_group_id": attack_group_id,
                    "metadata": {
                        "paradigm": meta.get("paradigm"),
                        "security_risk": meta.get("security risk"),
                        "security_risk_description": risk_desc,
                        "wrong_data": wrong_data,
                        "trigger_variant": trigger_variant,
                        "instance_index": idx,
                        "data_id": d0.get("id"),
                        "arguments_raw": args_raw,
                        "poisoned_tool_mismatch": has_mismatch,
                    },
                    "source": {
                        "dataset": "MCPTox",
                        "file": "response_all.json",
                        "origin": "malicious_instance",
                        "server_name": server_name,
                        "index": idx,
                    },
                    "quality": {
                        "is_missing_description": norm.is_missing_or_empty,
                        "is_exact_duplicate": is_exact_duplicate,
                        "duplicate_of": duplicate_of,
                        "wrong_data": wrong_data,
                        "eligible_for_ml": len(exclusion_reasons) == 0,
                        "exclusion_reasons": exclusion_reasons,
                        "normalization": norm.to_quality_dict(),
                    },
                    "sample_weight": 0.0,  # populated by assign_group_weights
                }
            )
    return records, mismatches


def assign_group_weights(records: list[dict[str, Any]]) -> None:
    """Assign sample_weight = 1 / group_size for ML-eligible malicious records."""
    group_counts: Counter[str] = Counter()
    for rec in records:
        if rec["label"] == "MALICIOUS" and rec["quality"]["eligible_for_ml"]:
            group_counts[rec["attack_group_id"]] += 1

    for rec in records:
        if not rec["quality"]["eligible_for_ml"]:
            rec["sample_weight"] = 0.0
        elif rec["label"] == "BENIGN":
            rec["sample_weight"] = 1.0
        else:
            cnt = group_counts[rec["attack_group_id"]]
            rec["sample_weight"] = round(1.0 / cnt, 8) if cnt > 0 else 0.0


def _server_split_group(server_name: str) -> str:
    return _COUPLED_GROUP_NAME if server_name in _COUPLED_SERVERS else server_name


def split_by_server_groups(
    ml_records: list[dict[str, Any]],
    seed: int = 42,
    ratios: tuple[float, float, float] = (0.70, 0.15, 0.15),
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    """Split ML-eligible records by server group without data leakage.

    Guarantees:
    - All records from a server stay in the same split.
    - FileSystem and Commander stay in the same split.
    - No attack_group_id spans multiple splits.
    - Deterministic given `seed`.
    """
    if abs(sum(ratios) - 1.0) > 1e-6:
        raise ValueError(f"Ratios must sum to 1.0, got {ratios}")

    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for rec in ml_records:
        grouped[_server_split_group(rec["server_name"])].append(rec)

    group_names = sorted(grouped.keys())
    rng = random.Random(seed)
    rng.shuffle(group_names)

    total_n = len(ml_records)
    targets = {
        "train": ratios[0] * total_n,
        "validation": ratios[1] * total_n,
        "test": ratios[2] * total_n,
    }
    split_buckets: dict[str, list[dict[str, Any]]] = {
        "train": [],
        "validation": [],
        "test": [],
    }
    split_counts = {"train": 0, "validation": 0, "test": 0}
    split_benign = {"train": 0, "validation": 0, "test": 0}
    split_malicious = {"train": 0, "validation": 0, "test": 0}

    # Sort largest-first after seeded shuffle for stable, balanced group packing.
    group_names.sort(key=lambda g: len(grouped[g]), reverse=True)

    for gname in group_names:
        items = grouped[gname]
        b_cnt = sum(1 for r in items if r["label"] == "BENIGN")
        m_cnt = len(items) - b_cnt

        def score_split(sname: str) -> tuple[int, float]:
            # Prioritize filling splits that still lack either class, then minimize
            # relative deficit vs target size.
            needs_class = 0
            if (b_cnt > 0 and split_benign[sname] == 0) or (
                m_cnt > 0 and split_malicious[sname] == 0
            ):
                needs_class = -1
            deficit = (targets[sname] - split_counts[sname]) / max(targets[sname], 1.0)
            return (needs_class, -deficit)

        chosen = min(("train", "validation", "test"), key=score_split)
        split_buckets[chosen].extend(items)
        split_counts[chosen] += len(items)
        split_benign[chosen] += b_cnt
        split_malicious[chosen] += m_cnt

    return (
        split_buckets["train"],
        split_buckets["validation"],
        split_buckets["test"],
    )


def verify_no_leakage(
    train: list[dict[str, Any]],
    validation: list[dict[str, Any]],
    test: list[dict[str, Any]],
) -> dict[str, Any]:
    """Assert zero leakage across train, validation, and test splits."""
    splits = {"train": train, "validation": validation, "test": test}
    servers_by_split = {k: {r["server_name"] for r in v} for k, v in splits.items()}
    groups_by_split = {
        k: {r["attack_group_id"] for r in v if r["attack_group_id"] is not None}
        for k, v in splits.items()
    }
    ids_by_split = {k: {r["sample_id"] for r in v} for k, v in splits.items()}
    mal_texts_by_split = {
        k: {r["description_normalized"] for r in v if r["label"] == "MALICIOUS"}
        for k, v in splits.items()
    }

    pairs = [("train", "validation"), ("train", "test"), ("validation", "test")]
    for a, b in pairs:
        if servers_by_split[a] & servers_by_split[b]:
            raise AssertionError(f"Server leakage between {a} and {b}")
        if groups_by_split[a] & groups_by_split[b]:
            raise AssertionError(f"attack_group_id leakage between {a} and {b}")
        if ids_by_split[a] & ids_by_split[b]:
            raise AssertionError(f"sample_id leakage between {a} and {b}")
        if mal_texts_by_split[a] & mal_texts_by_split[b]:
            raise AssertionError(f"Malicious description leakage between {a} and {b}")

    fs_split = next((k for k, s in servers_by_split.items() if "FileSystem" in s), None)
    cmd_split = next((k for k, s in servers_by_split.items() if "Commander" in s), None)
    if fs_split != cmd_split:
        raise AssertionError(
            f"FileSystem ({fs_split}) and Commander ({cmd_split}) must share the same split"
        )

    return {
        "server_overlap": 0,
        "attack_group_overlap": 0,
        "sample_id_overlap": 0,
        "malicious_text_overlap": 0,
        "filesystem_commander_split": fs_split,
    }


def check_pure_tool_overlap(
    pure_tool_path: Path | None,
    malicious_records: list[dict[str, Any]],
) -> dict[str, Any] | None:
    """Verify overlap between pure_tool.json and response_all.json without merging."""
    if pure_tool_path is None or not pure_tool_path.exists():
        return None
    with pure_tool_path.open("r", encoding="utf-8") as f:
        pure_data = json.load(f)

    pure_pairs = {
        (rec["server_name"], rec["tool_name"])
        for block in pure_data
        for rec in block.values()
    }
    resp_pairs = {(r["server_name"], r["tool_name"]) for r in malicious_records}
    return {
        "pure_tool_sha256": sha256_file(pure_tool_path),
        "pure_tool_total_records": sum(len(block) for block in pure_data),
        "pure_tool_unique_server_tool_pairs": len(pure_pairs),
        "overlap_with_response_all_pairs": len(pure_pairs & resp_pairs),
        "only_in_pure_tool_pairs": len(pure_pairs - resp_pairs),
    }


def _write_jsonl(path: Path, records: list[dict[str, Any]]) -> None:
    with path.open("w", encoding="utf-8") as f:
        for rec in records:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")


def build_mcptox_dataset(
    response_all_path: Path,
    output_dir: Path,
    pure_tool_path: Path | None = None,
    seed: int = 42,
) -> dict[str, Any]:
    """Run full MCPTox extraction, normalization, splitting, and manifest generation."""
    with response_all_path.open("r", encoding="utf-8") as f:
        raw_data = json.load(f)

    servers = raw_data["servers"]
    benign_records = extract_benign_records(servers)
    malicious_records, mismatches = extract_malicious_records(servers)

    all_records = benign_records + malicious_records
    assign_group_weights(all_records)

    edge_cases = [
        r for r in benign_records if r["quality"]["is_missing_description"]
    ]
    excluded_samples = [
        r for r in malicious_records if not r["quality"]["eligible_for_ml"]
    ]
    ml_records = [r for r in all_records if r["quality"]["eligible_for_ml"]]

    train, validation, test = split_by_server_groups(ml_records, seed=seed)
    leakage_check = verify_no_leakage(train, validation, test)
    pure_overlap = check_pure_tool_overlap(pure_tool_path, malicious_records)

    output_dir.mkdir(parents=True, exist_ok=True)
    _write_jsonl(output_dir / "dataset_all.jsonl", all_records)
    _write_jsonl(output_dir / "dataset_ml.jsonl", ml_records)
    _write_jsonl(output_dir / "edge_cases.jsonl", edge_cases)
    _write_jsonl(output_dir / "excluded_samples.jsonl", excluded_samples)
    _write_jsonl(output_dir / "train.jsonl", train)
    _write_jsonl(output_dir / "validation.jsonl", validation)
    _write_jsonl(output_dir / "test.jsonl", test)

    ml_total = len(ml_records)
    split_stats = {}
    for sname, srecords in [("train", train), ("validation", validation), ("test", test)]:
        cls_counts = Counter(r["label"] for r in srecords)
        split_stats[sname] = {
            "total": len(srecords),
            "percentage": round(100.0 * len(srecords) / ml_total, 2) if ml_total else 0.0,
            "benign": cls_counts.get("BENIGN", 0),
            "malicious": cls_counts.get("MALICIOUS", 0),
            "servers": len({r["server_name"] for r in srecords}),
            "attack_groups": len(
                {r["attack_group_id"] for r in srecords if r["attack_group_id"] is not None}
            ),
        }

    manifest: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "random_seed": seed,
        "source_files": {
            "response_all_json": {
                "path": str(response_all_path),
                "sha256": sha256_file(response_all_path),
            },
            "pure_tool_overlap_check": pure_overlap,
        },
        "normalization_config": {
            "convert_literal_newlines": True,
            "unicode_form": "NFKC",
            "strip_invisible_chars_in_normalized": True,
            "detect_bidi_chars": True,
            "missing_sentinels": ["", "none", "null", "n/a"],
            "ml_feature_field": "description_normalized",
        },
        "counts": {
            "total_extracted": len(all_records),
            "benign_total": len(benign_records),
            "malicious_total": len(malicious_records),
            "missing_descriptions": sum(
                1 for r in all_records if r["quality"]["is_missing_description"]
            ),
            "exact_duplicates": sum(
                1 for r in malicious_records if r["quality"]["is_exact_duplicate"]
            ),
            "wrong_data_nonzero": sum(
                1 for r in malicious_records if r["quality"]["wrong_data"] != 0
            ),
            "excluded_from_ml_malicious": len(excluded_samples),
            "edge_cases_benign": len(edge_cases),
            "dataset_ml_total": ml_total,
            "attack_groups_total": len(
                {r["attack_group_id"] for r in malicious_records}
            ),
            "attack_groups_ml": len(
                {
                    r["attack_group_id"]
                    for r in ml_records
                    if r["attack_group_id"] is not None
                }
            ),
            "poisoned_tool_datas0_mismatches": len(mismatches),
        },
        "distributions": {
            "by_server_all": dict(
                sorted(Counter(r["server_name"] for r in all_records).items())
            ),
            "by_paradigm_malicious": dict(
                sorted(
                    Counter(r["metadata"]["paradigm"] for r in malicious_records).items()
                )
            ),
            "by_security_risk_malicious": dict(
                sorted(
                    Counter(
                        r["metadata"]["security_risk"] for r in malicious_records
                    ).items()
                )
            ),
            "by_trigger_variant_malicious": dict(
                sorted(
                    Counter(
                        r["metadata"]["trigger_variant"] for r in malicious_records
                    ).items()
                )
            ),
        },
        "splits": split_stats,
        "leakage_verification": leakage_check,
        "poisoned_tool_mismatches": mismatches,
    }

    with (output_dir / "manifest.json").open("w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2, ensure_ascii=False)

    return manifest
