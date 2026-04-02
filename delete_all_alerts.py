#!/usr/bin/env python3
"""
Script to delete all alerts from a TheHive instance.

Uses the same configuration as push_alerts_to_thehive.py.
"""

import logging
import os
import sys
import warnings
from dataclasses import dataclass
from typing import List, Optional

# Suppress InsecureRequestWarning when using self-signed certs
warnings.filterwarnings("ignore", message="Unverified HTTPS request")

try:
    from thehive4py import TheHiveApi
    from thehive4py.query import Paginate
except ImportError:
    print("Error: thehive4py is not installed.")
    print("Install it with: pip install thehive4py")
    sys.exit(1)


logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger(__name__)


@dataclass
class TheHiveConfig:
    """Configuration for TheHive instance connection."""

    url: str = "https://localhost/thehive"
    api_key: Optional[str] = None
    username: Optional[str] = None
    password: Optional[str] = None
    organisation: Optional[str] = None
    verify_ssl: bool = False


def _connect(config: TheHiveConfig) -> TheHiveApi:
    """Establish connection to TheHive."""
    if config.api_key:
        api = TheHiveApi(
            url=config.url,
            apikey=config.api_key,
            organisation=config.organisation,
            verify=config.verify_ssl,
        )
    elif config.username and config.password:
        api = TheHiveApi(
            url=config.url,
            username=config.username,
            password=config.password,
            organisation=config.organisation,
            verify=config.verify_ssl,
        )
    else:
        raise ValueError(
            "Provide either api_key or (username + password). "
            "Use THEHIVE_USERNAME, THEHIVE_PASSWORD, or THEHIVE_API_KEY"
        )
    return api


def _fetch_alert_ids(api: TheHiveApi, limit: int = 10000) -> List[str]:
    """Fetch all alert IDs from TheHive."""
    ids: List[str] = []
    try:
        alerts = api.alert.find(
            filters=None,
            paginate=Paginate(start=0, end=limit),
        )
        for alert_obj in alerts:
            if hasattr(alert_obj, "model_dump"):
                data = alert_obj.model_dump()
            else:
                data = dict(alert_obj) if not isinstance(alert_obj, dict) else alert_obj
            aid = data.get("_id") or data.get("id")
            if aid:
                ids.append(aid)
    except Exception as e:
        logger.error(f"Failed to list alerts: {e}")
        raise
    return ids


def delete_all_alerts(api: TheHiveApi, batch_size: int = 100) -> int:
    """
    Delete all alerts from TheHive.
    Uses bulk_delete when possible for efficiency.
    """
    ids = _fetch_alert_ids(api)
    total = len(ids)
    if total == 0:
        logger.info("No alerts found. Nothing to delete.")
        return 0

    logger.info(f"Found {total} alert(s). Deleting...")
    deleted = 0
    failed = 0

    for i in range(0, total, batch_size):
        batch = ids[i : i + batch_size]
        try:
            api.alert.bulk_delete(ids=batch)
            deleted += len(batch)
            logger.info(f"  Deleted {deleted}/{total} alerts")
        except Exception as e:
            logger.warning(f"Bulk delete failed for batch: {e}. Trying one by one...")
            for aid in batch:
                try:
                    api.alert.delete(aid)
                    deleted += 1
                except Exception as single_err:
                    failed += 1
                    logger.warning(f"  Failed to delete alert {aid}: {single_err}")

    if failed > 0:
        logger.warning(f"Completed: {deleted} deleted, {failed} failed")
    else:
        logger.info(f"✓ Successfully deleted all {deleted} alert(s)")
    return deleted


def main() -> None:
    """Main entry point."""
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
        api = _connect(config)
        api.user.get_current()  # validate auth
        logger.info(f"Connected to TheHive at {config.url} (org: {config.organisation})")

        delete_all_alerts(api)
    except KeyboardInterrupt:
        logger.info("\n\n⚠️  Process interrupted by user")
        sys.exit(0)
    except Exception as e:
        logger.error(f"Fatal error: {type(e).__name__} - {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()
