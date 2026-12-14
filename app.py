"""Vercel Flask entrypoint.

The application factory and route setup live in ``server.py``. Export its
fully configured Flask instance from this conventional entrypoint so Vercel's
Flask detector can load it directly.
"""

from server import app as app
