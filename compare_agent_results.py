#!/usr/bin/env python3
"""
Compare TheHive alert state after agent processing with ground truth.

Ground truth from mockup dataset:
- Campaign A (15 alerts): Finance Ransomware - should be promoted/merged to case
- Campaign B (15 alerts): HR Insider Threat - should be promoted/merged to case
- Noise (70 alerts): Should be closed as FalsePositive or Ignored

Uses sourceRef to match alerts between TheHive and ground truth.

Env: THEHIVE_URL, THEHIVE_API_KEY, THEHIVE_ORGANISATION, THEHIVE_VERIFY_SSL
Loads ../thehive-langgraph-agent/.env if dotenv available.
"""

import json
import os
import sys
import warnings
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

warnings.filterwarnings("ignore", message="Unverified HTTPS request")

try:
    from thehive4py import TheHiveApi
    from thehive4py.query import Paginate
except ImportError:
    print("Error: thehive4py is not installed.")
    print("Install it with: pip install thehive4py")
    sys.exit(1)


@dataclass
class TheHiveConfig:
    """Configuration for TheHive instance connection."""

    url: str = "https://localhost/thehive"
    api_key: Optional[str] = None
    username: Optional[str] = None
    password: Optional[str] = None
    organisation: Optional[str] = None
    verify_ssl: bool = False


def load_ground_truth(base_dir: Path) -> Dict[str, str]:
    """
    Load ground truth from mockup JSON files.
    Returns: {sourceRef: category} where category is 'campaign_a', 'campaign_b', or 'noise'
    """
    gt: Dict[str, str] = {}
    folders = [
        (base_dir / "campaing-a", "campaign_a"),
        (base_dir / "campaing-b", "campaign_b"),
        (base_dir / "noise", "noise"),
    ]
    for folder, category in folders:
        if not folder.exists():
            continue
        for json_file in folder.glob("*.json"):
            try:
                with open(json_file, "r", encoding="utf-8") as f:
                    alerts = json.load(f)
                for alert in alerts:
                    ref = alert.get("sourceRef")
                    if ref:
                        gt[ref] = category
            except Exception as e:
                print(f"Warning: Failed to load {json_file}: {e}")
    return gt


def connect_thehive(config: TheHiveConfig) -> TheHiveApi:
    """Establish connection to TheHive."""
    if config.api_key:
        return TheHiveApi(
            url=config.url,
            apikey=config.api_key,
            organisation=config.organisation,
            verify=config.verify_ssl,
        )
    return TheHiveApi(
        url=config.url,
        username=config.username or "thehive@thehive.local",
        password=config.password or "thehive1234",
        organisation=config.organisation,
        verify=config.verify_ssl,
    )


def fetch_all_alerts(api: TheHiveApi, limit: int = 10000) -> List[Dict[str, Any]]:
    """Fetch all alerts from TheHive."""
    alerts = []
    for alert_obj in api.alert.find(filters=None, paginate=Paginate(start=0, end=limit)):
        if hasattr(alert_obj, "model_dump"):
            data = alert_obj.model_dump()
        else:
            data = dict(alert_obj) if not isinstance(alert_obj, dict) else alert_obj
        alerts.append(data)
    return alerts


def is_campaign_correct(alert: Dict[str, Any]) -> bool:
    """Campaign alert is correct if promoted/merged to case (Imported or has case link)."""
    status = (alert.get("status") or "").strip()
    case_id = alert.get("case") or alert.get("caseId") or alert.get("case_id")
    return status == "Imported" or bool(case_id)


def is_noise_correct(alert: Dict[str, Any]) -> bool:
    """Noise alert is correct if closed as FalsePositive or Ignored."""
    status = (alert.get("status") or "").strip()
    return status in ("FalsePositive", "Ignored")


def run_comparison(
    base_dir: Path,
    config: TheHiveConfig,
) -> Tuple[Dict[str, Any], Dict[str, List[Dict]]]:
    """
    Compare TheHive state with ground truth.
    Returns: (metrics_dict, details_by_category)
    """
    gt = load_ground_truth(base_dir)
    api = connect_thehive(config)
    api.user.get_current()  # validate auth

    alerts = fetch_all_alerts(api)
    by_source_ref: Dict[str, Dict[str, Any]] = {}
    for a in alerts:
        ref = a.get("sourceRef")
        if ref:
            by_source_ref[ref] = a

    # Build results by category
    results = {
        "campaign_a": {"correct": [], "incorrect": [], "missing": []},
        "campaign_b": {"correct": [], "incorrect": [], "missing": []},
        "noise": {"correct": [], "incorrect": [], "missing": []},
    }

    for ref, category in gt.items():
        alert = by_source_ref.get(ref)
        if not alert:
            results[category]["missing"].append({"sourceRef": ref})
            continue

        if category in ("campaign_a", "campaign_b"):
            ok = is_campaign_correct(alert)
        else:
            ok = is_noise_correct(alert)

        entry = {
            "sourceRef": ref,
            "title": alert.get("title"),
            "status": alert.get("status"),
            "case": alert.get("case") or alert.get("caseId"),
        }
        if ok:
            results[category]["correct"].append(entry)
        else:
            results[category]["incorrect"].append(entry)

    # Metrics
    metrics = {
        "total_ground_truth": len(gt),
        "total_in_thehive": len(by_source_ref),
        "total_missing": sum(len(r["missing"]) for r in results.values()),
        "campaign_a": {
            "total": len([r for r, c in gt.items() if c == "campaign_a"]),
            "correct": len(results["campaign_a"]["correct"]),
            "incorrect": len(results["campaign_a"]["incorrect"]),
            "missing": len(results["campaign_a"]["missing"]),
        },
        "campaign_b": {
            "total": len([r for r, c in gt.items() if c == "campaign_b"]),
            "correct": len(results["campaign_b"]["correct"]),
            "incorrect": len(results["campaign_b"]["incorrect"]),
            "missing": len(results["campaign_b"]["missing"]),
        },
        "noise": {
            "total": len([r for r, c in gt.items() if c == "noise"]),
            "correct": len(results["noise"]["correct"]),
            "incorrect": len(results["noise"]["incorrect"]),
            "missing": len(results["noise"]["missing"]),
        },
    }

    total_correct = (
        metrics["campaign_a"]["correct"]
        + metrics["campaign_b"]["correct"]
        + metrics["noise"]["correct"]
    )
    total_incorrect = (
        metrics["campaign_a"]["incorrect"]
        + metrics["campaign_b"]["incorrect"]
        + metrics["noise"]["incorrect"]
    )
    metrics["accuracy"] = (
        total_correct / metrics["total_ground_truth"]
        if metrics["total_ground_truth"]
        else 0.0
    )
    metrics["precision_campaign"] = (
        (metrics["campaign_a"]["correct"] + metrics["campaign_b"]["correct"])
        / (
            metrics["campaign_a"]["correct"]
            + metrics["campaign_a"]["incorrect"]
            + metrics["campaign_b"]["correct"]
            + metrics["campaign_b"]["incorrect"]
        )
        if (
            metrics["campaign_a"]["correct"]
            + metrics["campaign_a"]["incorrect"]
            + metrics["campaign_b"]["correct"]
            + metrics["campaign_b"]["incorrect"]
        )
        > 0
        else 0.0
    )
    metrics["precision_noise"] = (
        metrics["noise"]["correct"]
        / (metrics["noise"]["correct"] + metrics["noise"]["incorrect"])
        if (metrics["noise"]["correct"] + metrics["noise"]["incorrect"]) > 0
        else 0.0
    )

    return metrics, results


def print_report(metrics: Dict[str, Any], results: Dict[str, Dict]) -> None:
    """Print human-readable comparison report."""
    print()
    print("=" * 70)
    print("  AGENT vs GROUND TRUTH - COMPARISON REPORT")
    print("=" * 70)
    print()
    print("Ground truth:")
    print("  - Campaign A (Finance Ransomware): should be promoted/merged to case")
    print("  - Campaign B (HR Insider Threat):   should be promoted/merged to case")
    print("  - Noise:                            should be FalsePositive or Ignored")
    print()
    print("-" * 70)
    print("METRICS")
    print("-" * 70)
    print(f"  Total ground truth:     {metrics['total_ground_truth']}")
    print(f"  Matched in TheHive:     {metrics['total_ground_truth'] - metrics['total_missing']}")
    print(f"  Missing from TheHive:   {metrics['total_missing']}")
    print()
    print(f"  Overall accuracy:       {metrics['accuracy']:.1%}")
    print()
    print("  Campaign A:")
    print(f"    Correct (in case):    {metrics['campaign_a']['correct']}/{metrics['campaign_a']['total']}")
    print(f"    Incorrect (not case): {metrics['campaign_a']['incorrect']}")
    print(f"    Missing:              {metrics['campaign_a']['missing']}")
    print()
    print("  Campaign B:")
    print(f"    Correct (in case):    {metrics['campaign_b']['correct']}/{metrics['campaign_b']['total']}")
    print(f"    Incorrect (not case): {metrics['campaign_b']['incorrect']}")
    print(f"    Missing:              {metrics['campaign_b']['missing']}")
    print()
    print("  Noise:")
    print(f"    Correct (closed):     {metrics['noise']['correct']}/{metrics['noise']['total']}")
    print(f"    Incorrect (still New): {metrics['noise']['incorrect']}")
    print(f"    Missing:              {metrics['noise']['missing']}")
    print()
    print("-" * 70)
    print("INCORRECT (alerts not handled as expected)")
    print("-" * 70)

    for cat, label in [
        ("campaign_a", "Campaign A - not in case"),
        ("campaign_b", "Campaign B - not in case"),
        ("noise", "Noise - not closed"),
    ]:
        inc = results[cat]["incorrect"]
        if inc:
            print(f"\n  {label}:")
            for x in inc[:10]:
                print(f"    - {x.get('sourceRef', '')[:20]}... | status={x.get('status')} | {x.get('title', '')}")
            if len(inc) > 10:
                print(f"    ... and {len(inc) - 10} more")

    if metrics["total_missing"]:
        print(f"\n  Missing (not found in TheHive): {metrics['total_missing']} alerts")

    print()
    print("=" * 70)


def _load_agent_env() -> None:
    """Load .env from thehive-langgraph-agent if available."""
    try:
        from dotenv import load_dotenv
        agent_env = Path(__file__).parent.parent / "thehive-langgraph-agent" / ".env"
        if agent_env.exists():
            load_dotenv(agent_env)
    except ImportError:
        pass


def main() -> int:
    """Main entry point."""
    _load_agent_env()
    base_dir = Path(__file__).parent
    api_key = os.environ.get("THEHIVE_API_KEY") or None
    username = os.environ.get("THEHIVE_USERNAME", "thehive@thehive.local")
    password = os.environ.get("THEHIVE_PASSWORD", "thehive1234")
    organisation = os.environ.get("THEHIVE_ORGANISATION", "demo")

    config = TheHiveConfig(
        url=os.environ.get("THEHIVE_URL", "https://localhost/thehive"),
        api_key=api_key,
        username=username if not api_key else None,
        password=password if not api_key else None,
        organisation=organisation,
        verify_ssl=os.environ.get("THEHIVE_VERIFY_SSL", "false").lower() == "true",
    )

    try:
        metrics, results = run_comparison(base_dir, config)
        print_report(metrics, results)
        return 0
    except Exception as e:
        print(f"Error: {e}", file=sys.stderr)
        import traceback

        traceback.print_exc()
        return 1


if __name__ == "__main__":
    sys.exit(main())
