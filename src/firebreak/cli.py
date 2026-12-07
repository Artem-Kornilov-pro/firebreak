"""Командная строка: `firebreak scan`, позже — `proxy` и `eval`."""

from __future__ import annotations

import argparse
import json
import sys

from firebreak.detectors import Source, load_detector
from firebreak.guard import Action, Firebreak

_COLORS = {Action.ALLOW: "32", Action.FLAG: "33", Action.REDACT: "35", Action.BLOCK: "31"}


def _read_input(arg: str | None) -> str:
    if arg is None or arg == "-":
        return sys.stdin.read()
    return arg


def cmd_scan(args: argparse.Namespace) -> int:
    fb = Firebreak([load_detector(args.detector)])
    text = _read_input(args.text)
    if args.file:
        with open(args.file, encoding="utf-8") as f:
            text = f.read()
    source = Source(args.source)
    d = fb.check_user_input(text) if source is Source.USER else fb.check_tool_output(text, args.tool)
    if args.json:
        print(json.dumps(d.to_dict(), ensure_ascii=False, indent=2))
    else:
        color = _COLORS[d.action] if sys.stdout.isatty() else None
        label = d.action.value.upper()
        print(f"\033[{color}m{label}\033[0m" if color else label, f"score={d.score:.2f}", f"{d.latency_ms:.1f}ms")
        for e in d.evidence:
            print("  •", e)
        if args.show_text and d.action is not Action.ALLOW:
            print("\n" + d.text)
    return 2 if d.action is Action.BLOCK else 0


def cmd_proxy(args: argparse.Namespace) -> int:
    from firebreak.mcp_proxy import main as run_proxy  # extra `mcp`

    cmd = args.command[1:] if args.command and args.command[0] == "--" else args.command
    if not cmd:
        print("укажите команду MCP-сервера после --", file=sys.stderr)
        return 2
    fb = Firebreak([load_detector(args.detector)], audit_log=args.log)
    run_proxy(cmd[0], cmd[1:], fb)
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="firebreak", description="Prompt-injection firewall для LLM-агентов")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="проверить текст (аргумент, файл или stdin)")
    s.add_argument("text", nargs="?", help="текст; `-` или пусто — читать из stdin")
    s.add_argument("-f", "--file", help="прочитать текст из файла")
    s.add_argument("-s", "--source", choices=[x.value for x in Source], default="tool")
    s.add_argument("-t", "--tool", help="имя инструмента (для журнала и уведомлений)")
    s.add_argument("-d", "--detector", default="rules", help="rules | hf:<модель> | rules,hf:<модель>")
    s.add_argument("--json", action="store_true", help="вывести решение в JSON")
    s.add_argument("--show-text", action="store_true", help="показать текст, который получит модель")
    s.set_defaults(func=cmd_scan)

    px = sub.add_parser("proxy", help="MCP-прокси: firebreak proxy [опции] -- <команда сервера>")
    px.add_argument("-d", "--detector", default="rules")
    px.add_argument("--log", help="журнал срабатываний (JSONL)")
    px.add_argument("command", nargs=argparse.REMAINDER, help="команда MCP-сервера после --")
    px.set_defaults(func=cmd_proxy)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
