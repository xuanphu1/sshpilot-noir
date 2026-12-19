"""
Update Checker for sshPilot
Checks GitHub releases for newer versions
"""

import logging
import json
import ssl
from typing import Optional, Tuple
from urllib.request import urlopen, Request
from urllib.error import URLError, HTTPError
import threading

from . import __version__
from .platform_utils import is_macos, is_flatpak

logger = logging.getLogger(__name__)

UPSTREAM_UPDATES_DISABLED = True
GITHUB_API_URL = ""
GITHUB_RELEASES_URL = "https://github.com/xuanphu1/sshpilot-noir/releases"
FLATHUB_URL = "https://github.com/xuanphu1/sshpilot-noir/releases"


def _ssl_context() -> ssl.SSLContext:
    """Build an SSL context for HTTPS requests.

    Prefers certifi's CA bundle when available so that frozen/relocated
    builds (notably the macOS PyInstaller bundle, which ships no system CA
    store) can verify TLS certificates. Falls back to the stdlib default
    context, which is correct on Linux/system-Python installs.
    """
    try:
        import certifi
        return ssl.create_default_context(cafile=certifi.where())
    except Exception:
        return ssl.create_default_context()


def parse_version(version_str: str) -> Tuple[int, ...]:
    """Parse version string into tuple of integers for comparison.
    
    Args:
        version_str: Version string like "4.4.1" or "v4.4.1"
    
    Returns:
        Tuple of version numbers like (4, 4, 1)
    """
    # Remove 'v' prefix if present
    version_str = version_str.lstrip('v')
    
    try:
        parts = version_str.split('.')
        return tuple(int(part) for part in parts)
    except (ValueError, AttributeError):
        logger.warning(f"Failed to parse version string: {version_str}")
        return (0, 0, 0)


def compare_versions(current: str, latest: str) -> bool:
    """Compare two version strings.
    
    Args:
        current: Current version string
        latest: Latest version string from GitHub
    
    Returns:
        True if latest > current, False otherwise
    """
    current_tuple = parse_version(current)
    latest_tuple = parse_version(latest)
    
    return latest_tuple > current_tuple


def get_latest_version() -> Optional[str]:
    """Upstream update checks are disabled in this custom build."""
    if UPSTREAM_UPDATES_DISABLED or not GITHUB_API_URL:
        logger.debug("Upstream GitHub update check is disabled")
        return None
    try:
        # Add User-Agent header to avoid GitHub API rate limiting
        headers = {
            'User-Agent': f'sshPilot/{__version__}',
            'Accept': 'application/vnd.github.v3+json'
        }
        
        request = Request(GITHUB_API_URL, headers=headers)
        
        with urlopen(request, timeout=5, context=_ssl_context()) as response:
            data = json.loads(response.read().decode('utf-8'))
            
            # Get tag_name (e.g., "v4.4.1")
            tag_name = data.get('tag_name', '')
            
            # Remove 'v' prefix if present
            version = tag_name.lstrip('v')
            
            logger.info(f"Latest version from GitHub: {version}")
            return version
            
    except (URLError, HTTPError, json.JSONDecodeError, KeyError) as e:
        # Include the exception type: some errors (e.g. a URLError wrapping an
        # SSL failure with no reason text) render as a blank string otherwise.
        logger.warning(f"Failed to check for updates: {type(e).__name__}: {e}")
        return None
    except Exception as e:
        logger.error(f"Unexpected error checking for updates: {type(e).__name__}: {e}")
        return None


def check_for_updates() -> Optional[str]:
    """Check if a newer version is available (disabled for upstream)."""
    if UPSTREAM_UPDATES_DISABLED:
        return None
    current_version = __version__
    latest_version = get_latest_version()
    
    if latest_version is None:
        return None
    
    if compare_versions(current_version, latest_version):
        logger.info(f"Update available: {current_version} -> {latest_version}")
        return latest_version
    else:
        logger.info(f"Current version {current_version} is up to date")
        return None


def check_for_updates_async(callback):
    """Check for updates in background thread (disabled for upstream)."""
    if UPSTREAM_UPDATES_DISABLED:
        try:
            callback(None)
        except Exception as e:
            logger.debug(f"Error in disabled update check callback: {e}")
        return

    def _check():
        try:
            result = check_for_updates()
            callback(result)
        except Exception as e:
            logger.error(f"Error in async update check: {e}")
            callback(None)
    
    thread = threading.Thread(target=_check, daemon=True)
    thread.start()


def get_update_url() -> str:
    """Get platform-appropriate update URL.
    
    Returns:
        URL string for downloading updates
    """
    if is_flatpak():
        return FLATHUB_URL
    else:
        # For both macOS and native Linux installs
        return GITHUB_RELEASES_URL


def get_platform_install_method() -> str:
    """Get human-readable install method string.
    
    Returns:
        String describing the installation method
    """
    if is_flatpak():
        return "Flatpak"
    elif is_macos():
        return "macOS"
    else:
        return "Native Linux"

