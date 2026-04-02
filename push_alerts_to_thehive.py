#!/usr/bin/env python3
"""
Script to push synthetic security alerts to TheHive instance.

This script reads alert JSON files from campaign and noise folders,
then pushes them to a local TheHive instance using the TheHive4py API.
"""

import json
import logging
import os
import sys
import warnings
from pathlib import Path
from typing import Dict, List, Any, Optional
from dataclasses import dataclass

# Suppress InsecureRequestWarning when using self-signed certs
warnings.filterwarnings("ignore", message="Unverified HTTPS request")

try:
    from thehive4py import TheHiveApi
except ImportError:
    print("Error: thehive4py is not installed.")
    print("Install it with: pip install thehive4py")
    sys.exit(1)


# Configure logging with detailed formatting
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    datefmt='%Y-%m-%d %H:%M:%S'
)
logger = logging.getLogger(__name__)


@dataclass
class TheHiveConfig:
    """Configuration for TheHive instance connection."""
    url: str = "https://localhost/thehive"
    api_key: Optional[str] = None
    username: Optional[str] = None
    password: Optional[str] = None
    organisation: Optional[str] = None  # Required for creating alerts (e.g. "demo")
    verify_ssl: bool = False  # False for self-signed certs (Docker setup)


class AlertPusher:
    """
    Handles pushing alerts to TheHive instance.
    
    This class manages the connection to TheHive and provides methods
    to read alert files and push them to the instance.
    """
    
    def __init__(self, config: TheHiveConfig):
        """
        Initialize the AlertPusher with TheHive configuration.
        
        Args:
            config: TheHiveConfig object containing connection details
        """
        self.config = config
        self.api: Optional[TheHiveApi] = None
        self._connect()
        self._validate_auth()
    
    def _connect(self) -> None:
        """
        Establish connection to TheHive instance.
        Uses API key or username/password (Basic auth).
        """
        try:
            if self.config.api_key:
                self.api = TheHiveApi(
                    url=self.config.url,
                    apikey=self.config.api_key,
                    organisation=self.config.organisation,
                    verify=self.config.verify_ssl
                )
            elif self.config.username and self.config.password:
                self.api = TheHiveApi(
                    url=self.config.url,
                    username=self.config.username,
                    password=self.config.password,
                    organisation=self.config.organisation,
                    verify=self.config.verify_ssl
                )
            else:
                raise ValueError(
                    "Provide either api_key or (username + password). "
                    "For default TheHive Docker: username=admin@thehive.local, password=secret"
                )
            logger.info(f"Connected to TheHive instance at {self.config.url}")
        except Exception as e:
            logger.error(f"Failed to connect to TheHive: {e}")
            raise
    
    def _validate_auth(self) -> None:
        """
        Validate API key by fetching current user.
        Fails fast with clear message if authentication fails.
        """
        try:
            user = self.api.user.get_current()
            logger.info(f"Authenticated as: {user.get('name', user.get('login', 'unknown'))}")
        except Exception as e:
            error_msg = str(e).lower()
            if "auth" in error_msg or "401" in error_msg or "authentication" in error_msg:
                logger.error("Authentication failed - check credentials.")
                if self.config.api_key:
                    logger.info(
                        "API key invalid. Try username/password instead:\n"
                        "  THEHIVE_USERNAME=admin@thehive.local THEHIVE_PASSWORD=secret "
                        "THEHIVE_API_KEY= python push_alerts_to_thehive.py"
                    )
                else:
                    logger.info(
                        "Check THEHIVE_USERNAME and THEHIVE_PASSWORD. "
                        "Default: admin@thehive.local / secret"
                    )
            raise
    
    def read_alert_file(self, file_path: Path) -> List[Dict[str, Any]]:
        """
        Read and parse a JSON alert file.
        
        Args:
            file_path: Path to the JSON file containing alerts
            
        Returns:
            List of alert dictionaries
            
        Raises:
            FileNotFoundError: If the file doesn't exist
            json.JSONDecodeError: If the file contains invalid JSON
        """
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                alerts = json.load(f)
            logger.info(f"Read {len(alerts)} alerts from {file_path.name}")
            return alerts
        except FileNotFoundError as e:
            logger.error(f"File not found: {file_path} - {e}")
            raise
        except json.JSONDecodeError as e:
            logger.error(f"Invalid JSON in file {file_path}: {e}")
            raise
        except Exception as e:
            logger.error(f"Error reading file {file_path}: {e}")
            raise
    
    def convert_observable_to_observable(
        self,
        observable: Dict[str, Any]
    ) -> Dict[str, Any]:
        """
        Convert an observable dictionary to TheHive observable format.
        
        Args:
            observable: Dictionary containing observable data
            
        Returns:
            Dictionary formatted as TheHive observable
        """
        # Extract the first value from the data array
        data_value = observable['data'][0] if observable.get('data') else ''
        
        # TheHive 5 uses 'observables' with specific structure
        return {
            'dataType': observable.get('dataType', 'other'),
            'data': data_value,
            'message': observable.get('message', ''),
            'tlp': observable.get('tlp', 2),
            'ioc': observable.get('ioc', False),
            'sighted': observable.get('sighted', False),
            'tags': observable.get('tags', [])
        }
    
    def push_alert(self, alert_data: Dict[str, Any]) -> bool:
        """
        Push a single alert to TheHive instance with observables.
        
        Args:
            alert_data: Dictionary containing alert information
            
        Returns:
            True if successful, False otherwise
        """
        try:
            # Convert observables to TheHive format
            observables = []
            if 'observables' in alert_data:
                for observable in alert_data['observables']:
                    obs = self.convert_observable_to_observable(observable)
                    observables.append(obs)
            
            # Create alert dictionary in TheHive format
            alert = {
                'title': alert_data.get('title', 'Unknown Alert'),
                'tlp': alert_data.get('tlp', 2),
                'pap': alert_data.get('pap', 2),
                'severity': alert_data.get('severity', 2),
                'tags': alert_data.get('tags', []),
                'description': alert_data.get('description', ''),
                'type': alert_data.get('type', 'external'),
                'source': alert_data.get('source', 'Agent_Simulation'),
                'sourceRef': alert_data.get('sourceRef', ''),
                'status': alert_data.get('status', 'New'),
                'flag': alert_data.get('flag', False)
            }
            
            # Add date if present
            if alert_data.get('date'):
                alert['date'] = alert_data['date']
            
            # Push to TheHive using modern API
            response = self.api.alert.create(alert)
            
            if not response:
                logger.error(
                    f"✗ Failed to create alert: {alert_data.get('title')}"
                )
                return False
            
            alert_id = response.get('_id')
            
            # Add observables to the created alert
            successful_observables = 0
            failed_observables = 0
            
            if observables and alert_id:
                for obs in observables:
                    try:
                        obs_response = self.api.alert.create_observable(alert_id, obs)
                        if obs_response:
                            successful_observables += 1
                            logger.debug(
                                f"  ✓ Added {obs.get('dataType')}: {obs.get('data')}"
                            )
                        else:
                            failed_observables += 1
                            logger.warning(
                                f"⚠ Failed to add observable {obs.get('dataType')}={obs.get('data')} "
                                f"to alert {alert_data.get('sourceRef')}"
                            )
                    except Exception as obs_error:
                        failed_observables += 1
                        logger.warning(
                            f"⚠ Error adding observable {obs.get('dataType')}={obs.get('data')}: "
                            f"{type(obs_error).__name__} - {str(obs_error)}"
                        )
            
            status_msg = f"✓ Successfully pushed alert: {alert_data.get('title')} (sourceRef: {alert_data.get('sourceRef')})"
            if successful_observables > 0:
                status_msg += f" with {successful_observables} observable(s)"
            if failed_observables > 0:
                status_msg += f" ({failed_observables} failed)"
            
            logger.info(status_msg)
            return True
                
        except Exception as e:
            logger.error(
                f"✗ Error pushing alert {alert_data.get('sourceRef', 'unknown')}: "
                f"{type(e).__name__} - {str(e)}"
            )
            if "AuthorizationError" in type(e).__name__ or "manageAlert" in str(e):
                if not getattr(self, "_auth_hint_shown", False):
                    self._auth_hint_shown = True
                    logger.info(
                        "💡 Dica: Crie a org 'demo' e o usuário org-admin primeiro:\n"
                        "  cd ~/dev/Pessoal/thehive_deploy/docker/testing\n"
                        "  bash ./scripts/init_thehive_org.sh\n"
                        "  Depois use: THEHIVE_USERNAME=thehive@thehive.local "
                        "THEHIVE_PASSWORD=thehive1234 THEHIVE_ORGANISATION=demo"
                    )
            return False
    
    def push_alerts_from_file(self, file_path: Path) -> Dict[str, int]:
        """
        Read alerts from a file and push them to TheHive.
        
        Args:
            file_path: Path to the JSON file containing alerts
            
        Returns:
            Dictionary with 'success' and 'failed' counts
        """
        stats = {'success': 0, 'failed': 0}
        
        try:
            alerts = self.read_alert_file(file_path)
            
            logger.info(f"\nProcessing {len(alerts)} alerts from {file_path.name}...")
            
            for alert_data in alerts:
                if self.push_alert(alert_data):
                    stats['success'] += 1
                else:
                    stats['failed'] += 1
            
            logger.info(
                f"Completed {file_path.name}: "
                f"{stats['success']} succeeded, {stats['failed']} failed\n"
            )
            
        except Exception as e:
            logger.error(f"Failed to process file {file_path}: {e}")
        
        return stats
    
    def push_all_alerts(self, base_dir: Path) -> None:
        """
        Push all alerts from campaign and noise folders.
        
        Args:
            base_dir: Base directory containing alert folders
        """
        # Define folder structure
        folders = [
            base_dir / "campaing-a",
            base_dir / "campaing-b",
            base_dir / "noise"
        ]
        
        total_stats = {'success': 0, 'failed': 0, 'files': 0}
        
        logger.info("=" * 70)
        logger.info("Starting alert push to TheHive")
        logger.info("=" * 70)
        
        # Process each folder
        for folder in folders:
            if not folder.exists():
                logger.warning(f"Folder not found: {folder}")
                continue
            
            # Find all JSON files in the folder
            json_files = list(folder.glob("*.json"))
            
            if not json_files:
                logger.warning(f"No JSON files found in {folder.name}")
                continue
            
            logger.info(f"\n📁 Processing folder: {folder.name}")
            logger.info("-" * 70)
            
            for json_file in json_files:
                stats = self.push_alerts_from_file(json_file)
                total_stats['success'] += stats['success']
                total_stats['failed'] += stats['failed']
                total_stats['files'] += 1
        
        # Print final summary
        logger.info("=" * 70)
        logger.info("SUMMARY")
        logger.info("=" * 70)
        logger.info(f"Files processed: {total_stats['files']}")
        logger.info(f"✓ Alerts pushed successfully: {total_stats['success']}")
        logger.info(f"✗ Alerts failed: {total_stats['failed']}")
        logger.info(f"Total alerts: {total_stats['success'] + total_stats['failed']}")
        logger.info("=" * 70)


def main() -> None:
    """
    Main entry point for the alert pusher script.
    
    This function initializes the configuration, creates an AlertPusher instance,
    and pushes all alerts to TheHive.
    """
    # Configuration - API key OR username/password (Basic auth)
    # Org-admin (thehive@thehive.local) has manageAlert/create permission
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
        verify_ssl=os.environ.get("THEHIVE_VERIFY_SSL", "false").lower() == "true"
    )
    
    # Get the script's directory (base directory for alerts)
    base_dir = Path(__file__).parent
    
    try:
        # Create pusher and push all alerts
        pusher = AlertPusher(config)
        pusher.push_all_alerts(base_dir)
        
    except KeyboardInterrupt:
        logger.info("\n\n⚠️  Process interrupted by user")
        sys.exit(0)
    except Exception as e:
        logger.error(f"Fatal error: {type(e).__name__} - {str(e)}")
        sys.exit(1)


if __name__ == "__main__":
    main()

