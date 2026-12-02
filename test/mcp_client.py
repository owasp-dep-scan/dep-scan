"""A client session over the SDK's in-memory transport, for the tests that
drive the MCP tools the way a client does.

The server is built with :func:`depscan.mcp_server.server.build_server`, the
session initializes over the in-memory transport, and a tool result is read
from the call result's text and validated against the tool's published output
schema, so every document a test reads has passed the schema a client can
read.
"""

import asyncio
import contextlib
import json
from pathlib import Path
from typing import Any, Awaitable, Callable, Dict, Optional, Sequence

from analysis_lib.findings.schemas import validate
from mcp import ClientSession
from mcp import types as mcp_types
from mcp.client._memory import InMemoryTransport

from depscan.mcp_server import server as server_mod


@contextlib.asynccontextmanager
async def open_session(
    startup_roots: Sequence[Any],
    *,
    allow_scans: bool = False,
    allow_propose: bool = False,
    client_roots: Sequence[Any] = (),
):
    """One initialized client session against a fresh server."""
    sdk = server_mod.load_mcp_sdk()
    server = server_mod.build_server(
        sdk,
        tuple(str(root) for root in startup_roots),
        allow_scans=allow_scans,
        allow_propose=allow_propose,
    )

    async def announce_roots(context):
        return mcp_types.ListRootsResult(
            roots=[mcp_types.Root(uri=Path(root).resolve().as_uri()) for root in client_roots]
        )

    async with InMemoryTransport(server) as (read_stream, write_stream):
        async with ClientSession(
            read_stream, write_stream, list_roots_callback=announce_roots
        ) as session:
            await session.initialize()
            yield session


def drive(
    scenario: Callable[[ClientSession], Awaitable[Any]],
    startup_roots: Sequence[Any],
    **kwargs: Any,
) -> Any:
    """Run one scenario against a fresh session and return what it returns."""

    async def runner():
        async with open_session(startup_roots, **kwargs) as session:
            return await scenario(session)

    return asyncio.run(runner())


def texts(result: Any) -> list:
    """The text of every content item of a call result; a result of this
    server carries text and nothing else."""
    out = []
    for content in result.content:
        assert isinstance(content, mcp_types.TextContent), type(content)
        out.append(content.text)
    return out


async def call(
    session: ClientSession,
    name: str,
    arguments: Optional[Dict[str, Any]] = None,
    *,
    schema: Optional[str] = None,
) -> Dict[str, Any]:
    """One tool call whose result is the tool's document, validated against
    its published output schema; a failed call fails the test here."""
    result = await session.call_tool(name, arguments or {})
    assert result.is_error is False, (name, arguments, texts(result))
    document = json.loads(texts(result)[0])
    validate(schema or f"depscan-mcp-{name}-output", document)
    return document


async def call_error(
    session: ClientSession, name: str, arguments: Optional[Dict[str, Any]] = None
) -> str:
    """One tool call that is refused; the error text the client sees."""
    result = await session.call_tool(name, arguments or {})
    assert result.is_error is True, texts(result)
    return texts(result)[0]
