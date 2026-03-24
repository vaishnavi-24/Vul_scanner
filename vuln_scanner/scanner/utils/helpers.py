"""
scanner/utils/helpers.py - Shared utilities
"""

import logging
import sys


def banner():
    print(r"""
  __   __      _       ___                             
  \ \ / /_ _  | |_ _  / __| __ __ _ _ _  _ _  ___ _ _ 
   \ V / || | | | ' \ \__ \/ _/ _` | ' \| ' \/ -_) '_|
    \_/ \_,_| |_|_||_| |___/\__\__,_|_||_|_||_\___|_|  
                                                        
  Automated Web Vulnerability Scanner  v1.0
  For educational and authorized use only.
""")


def setup_logging(verbose=False):
    level = logging.DEBUG if verbose else logging.INFO
    logger = logging.getLogger("VulnScanner")
    logger.setLevel(level)

    handler = logging.StreamHandler(sys.stdout)
    handler.setLevel(level)
    formatter = logging.Formatter("%(message)s")
    handler.setFormatter(formatter)

    if not logger.handlers:
        logger.addHandler(handler)

    return logger


def normalize_url(target):
    """Ensure target has a scheme"""
    if not target.startswith(("http://", "https://")):
        return f"http://{target}"
    return target
