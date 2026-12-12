"""Composable pure-Python ASGI router with prefixes, middlewares, and Vercel aliases."""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from typing import Any

from service.context import RequestContext

RouteHandler = Callable[[RequestContext], Awaitable[None]]
Middleware = Callable[[RequestContext, RouteHandler], Awaitable[None]]


def _join_paths(prefix: str, path: str) -> str:
    if not prefix:
        return path or "/"
    clean_prefix = "/" + prefix.strip("/")
    if not path:
        return clean_prefix
    if path == "/":
        return clean_prefix + "/"
    return clean_prefix + "/" + path.lstrip("/")


@dataclass(frozen=True)
class Route:
    """Single HTTP method + path binding."""

    method: str
    path: str
    handler: RouteHandler
    alias: str | None = None
    middlewares: tuple[Middleware, ...] = ()


class Router:
    """Groups domain endpoints under an optional URL prefix and middleware chain."""

    def __init__(
        self,
        prefix: str = "",
        *,
        middlewares: Sequence[Middleware] = (),
    ) -> None:
        self.prefix = prefix
        self._middlewares: list[Middleware] = list(middlewares)
        self._routes: list[Route] = []

    def add_middleware(self, middleware: Middleware) -> None:
        self._middlewares.append(middleware)

    def add_route(
        self,
        method: str,
        path: str,
        handler: RouteHandler,
        *,
        alias: str | None = None,
    ) -> None:
        self._routes.append(
            Route(
                method=method.upper(),
                path=path,
                handler=handler,
                alias=alias,
            )
        )

    def route(
        self,
        method: str,
        path: str,
        *,
        alias: str | None = None,
    ) -> Callable[[RouteHandler], RouteHandler]:
        def decorator(handler: RouteHandler) -> RouteHandler:
            self.add_route(method, path, handler, alias=alias)
            return handler

        return decorator

    def get(
        self, path: str, *, alias: str | None = None
    ) -> Callable[[RouteHandler], RouteHandler]:
        return self.route("GET", path, alias=alias)

    def post(
        self, path: str, *, alias: str | None = None
    ) -> Callable[[RouteHandler], RouteHandler]:
        return self.route("POST", path, alias=alias)

    def delete(
        self, path: str, *, alias: str | None = None
    ) -> Callable[[RouteHandler], RouteHandler]:
        return self.route("DELETE", path, alias=alias)

    def include_router(self, router: Router, *, prefix: str = "") -> None:
        for route in router.routes:
            self._routes.append(
                Route(
                    method=route.method,
                    path=_join_paths(prefix, route.path),
                    handler=route.handler,
                    alias=route.alias,
                    middlewares=route.middlewares,
                )
            )

    @property
    def routes(self) -> tuple[Route, ...]:
        own_middlewares = tuple(self._middlewares)
        return tuple(
            Route(
                method=route.method,
                path=_join_paths(self.prefix, route.path),
                handler=route.handler,
                alias=route.alias,
                middlewares=own_middlewares + route.middlewares,
            )
            for route in self._routes
        )


class ASGIApplication(Router):
    """Top-level ASGI application that dispatches requests to mounted routers."""

    def __init__(self, *, middlewares: Sequence[Middleware] = ()) -> None:
        super().__init__(prefix="", middlewares=middlewares)
        self._routes_by_path: dict[str, dict[str, Route]] = {}
        self._routes_by_alias: dict[str, dict[str, Route]] = {}

    def add_middleware(self, middleware: Middleware) -> None:
        super().add_middleware(middleware)
        self._rebuild_index()

    def add_route(
        self,
        method: str,
        path: str,
        handler: RouteHandler,
        *,
        alias: str | None = None,
    ) -> None:
        super().add_route(method, path, handler, alias=alias)
        self._rebuild_index()

    def include_router(self, router: Router, *, prefix: str = "") -> None:
        super().include_router(router, prefix=prefix)
        self._rebuild_index()

    def _rebuild_index(self) -> None:
        by_path: dict[str, dict[str, Route]] = {}
        by_alias: dict[str, dict[str, Route]] = {}
        for route in self.routes:
            by_path.setdefault(route.path, {})[route.method] = route
            if route.alias:
                by_alias.setdefault(route.alias, {})[route.method] = route
        self._routes_by_path = by_path
        self._routes_by_alias = by_alias

    def _resolve_candidates(self, ctx: RequestContext) -> dict[str, Route] | None:
        requested_alias = ctx.query_param("route")
        if requested_alias and requested_alias in self._routes_by_alias:
            return self._routes_by_alias[requested_alias]
        direct = self._routes_by_path.get(ctx.path)
        if direct is not None:
            return direct
        if ctx.path != "/" and ctx.path.endswith("/"):
            return self._routes_by_path.get(ctx.path.rstrip("/"))
        return None

    async def dispatch(self, ctx: RequestContext) -> None:
        candidates = self._resolve_candidates(ctx)
        if not candidates:
            await ctx.send_json(
                404, {"status": "error", "message": "Endpoint not found."}
            )
            return

        matched = candidates.get(ctx.method)
        if matched is None:
            allowed = ", ".join(sorted(candidates)).encode("ascii")
            await ctx.send_json(
                405,
                {"status": "error", "message": "HTTP method not allowed."},
                extra_headers=((b"allow", allowed),),
            )
            return

        endpoint: RouteHandler = matched.handler
        for middleware in reversed(matched.middlewares):
            next_handler = endpoint

            async def wrapped(
                request_ctx: RequestContext,
                mw: Middleware = middleware,
                nxt: RouteHandler = next_handler,
            ) -> None:
                await mw(request_ctx, nxt)

            endpoint = wrapped

        await endpoint(ctx)

    async def __call__(
        self, scope: dict[str, Any], receive: Any, send: Any
    ) -> None:
        if scope.get("type") != "http":
            return
        ctx = RequestContext.from_scope(scope, receive, send)
        await self.dispatch(ctx)
