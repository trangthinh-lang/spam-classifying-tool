"""Vercel Python Function ASGI entrypoint."""

from service.app import app

__all__ = ["app"]
