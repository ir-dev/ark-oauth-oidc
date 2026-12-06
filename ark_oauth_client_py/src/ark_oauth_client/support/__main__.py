"""``python -m ark_oauth_client.support``: the same command as ``ark-doctor``."""

import sys

from .cli import main

sys.exit(main())
