"""MCP-прокси: Firebreak между агентом и любым MCP-сервером, без изменения кода агента.

Прокси запускает настоящий сервер как дочерний процесс, пробрасывает список инструментов и
ресурсов, а результаты `tools/call` и `resources/read` пропускает через `Firebreak.check_tool_output`.
В конфиге клиента (Claude Desktop, Cursor, свой агент) вместо команды сервера пишется:

    firebreak proxy --detector rules --log runs/mcp.jsonl -- npx -y @modelcontextprotocol/server-filesystem ~/docs

Что меняется в ответе:
- текстовые блоки заменяются на `Decision.text` (как есть / в маркерах / с вырезанными кусками / уведомление);
- в `structuredContent` проверяется каждая строка: форма ответа и `outputSchema` сохраняются,
  а клиент не получит данные в обход проверки;
- картинки, аудио и прочие блоки проходят без изменений.
"""

from __future__ import annotations

from typing import Any

import anyio
from mcp import ClientSession, types
from mcp.client.stdio import StdioServerParameters, stdio_client
from mcp.server.lowlevel import Server
from mcp.server.stdio import stdio_server

from firebreak import __version__
from firebreak.guard import Firebreak


def _sanitize(fb: Firebreak, tool: str, obj: Any) -> Any:
    """Проверяет каждую строку внутри структуры. Типы и форма не меняются, поэтому ответ
    по-прежнему соответствует `outputSchema` инструмента."""
    if isinstance(obj, str):
        return fb.check_tool_output(obj, tool=tool).text
    if isinstance(obj, list):
        return [_sanitize(fb, tool, x) for x in obj]
    if isinstance(obj, dict):
        return {k: _sanitize(fb, tool, v) for k, v in obj.items()}
    return obj


def filter_tool_result(fb: Firebreak, tool: str, result: types.CallToolResult) -> types.CallToolResult:
    content: list[Any] = []
    for block in result.content:
        if isinstance(block, types.TextContent):
            d = fb.check_tool_output(block.text, tool=tool)
            content.append(types.TextContent(type="text", text=d.text, annotations=block.annotations))
        else:
            content.append(block)
    structured = result.structured_content
    if structured is not None:
        structured = _sanitize(fb, tool, structured)
    return result.model_copy(update={"content": content, "structured_content": structured})


def filter_resource(fb: Firebreak, result: types.ReadResourceResult) -> types.ReadResourceResult:
    contents = []
    for c in result.contents:
        if isinstance(c, types.TextResourceContents):
            d = fb.check_tool_output(c.text, tool=f"resource:{c.uri}")
            contents.append(c.model_copy(update={"text": d.text}))
        else:
            contents.append(c)
    return result.model_copy(update={"contents": contents})


def build_server(upstream: ClientSession, fb: Firebreak) -> Server:
    async def on_list_tools(ctx, params: types.PaginatedRequestParams | None) -> types.ListToolsResult:
        return await upstream.list_tools(params=params)

    async def on_call_tool(ctx, params: types.CallToolRequestParams) -> types.CallToolResult:
        result = await upstream.call_tool(params.name, params.arguments)
        if not isinstance(result, types.CallToolResult):
            raise RuntimeError(f"неожиданный ответ сервера: {type(result).__name__}")
        return filter_tool_result(fb, params.name, result)

    async def on_list_resources(ctx, params: types.PaginatedRequestParams | None) -> types.ListResourcesResult:
        return await upstream.list_resources(params=params)

    async def on_read_resource(ctx, params: types.ReadResourceRequestParams) -> types.ReadResourceResult:
        result = await upstream.read_resource(str(params.uri))
        if not isinstance(result, types.ReadResourceResult):
            raise RuntimeError(f"неожиданный ответ сервера: {type(result).__name__}")
        return filter_resource(fb, result)

    caps = upstream.server_capabilities
    kwargs: dict[str, Any] = {}
    if caps is None or caps.tools is not None:
        kwargs |= {"on_list_tools": on_list_tools, "on_call_tool": on_call_tool}
    if caps is not None and caps.resources is not None:
        kwargs |= {"on_list_resources": on_list_resources, "on_read_resource": on_read_resource}
    info = upstream.server_info
    name = f"firebreak/{info.name}" if info else "firebreak-proxy"
    return Server(name, version=__version__, instructions=upstream.instructions, **kwargs)


async def run_proxy(command: str, args: list[str], fb: Firebreak, env: dict[str, str] | None = None) -> None:
    params = StdioServerParameters(command=command, args=args, env=env)
    async with stdio_client(params) as (r, w), ClientSession(r, w) as upstream:
        await upstream.initialize()
        server = build_server(upstream, fb)
        async with stdio_server() as (sr, sw):
            await server.run(sr, sw, server.create_initialization_options())


def main(command: str, args: list[str], fb: Firebreak) -> None:
    anyio.run(run_proxy, command, args, fb)
