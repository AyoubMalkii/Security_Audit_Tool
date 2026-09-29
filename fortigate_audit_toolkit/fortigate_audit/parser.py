"""
fortigate_audit.parser
=======================

Generic, depth-aware parser for the FortiOS CLI configuration grammar.

This module has exactly one job: turn raw FortiGate `.conf` text into a
navigable tree of `Block` objects. It knows nothing about security rules --
that logic lives in `fortigate_audit.rules`. Keeping parsing and rule
evaluation separate means the parser can be reused/tested independently and
new rules can be added without touching the grammar handling.

Zero third-party dependencies -- standard library only.
"""

from __future__ import annotations

import shlex
from dataclasses import dataclass, field
from typing import Dict, List

# Interface name substrings considered "public facing" / untrusted-zone facing.
# Lives here (not in rules.py) because it's a naming/identity concept tightly
# coupled to how blocks are named in the tree.
PUBLIC_FACING_HINTS = ("wan", "port1", "internet", "outside")


@dataclass
class Block:
    """
    A single node in the FortiOS configuration tree.

    kind:      'root' | 'config' | 'edit'
    name:      the raw text following 'config '/'edit ' on that line
               (quotes are preserved here; use `clean_name` for comparisons)
    sets:      mapping of set-key -> raw value string (as written, may still
               contain quotes -- use `tokenize_value` to split it safely)
    children:  nested Block objects (nested config blocks or edit entries)
    """
    kind: str
    name: str
    sets: Dict[str, str] = field(default_factory=dict)
    children: List["Block"] = field(default_factory=list)

    @property
    def clean_name(self) -> str:
        """Return the block name with surrounding quotes stripped and lowercased."""
        return self.name.strip().strip('"').strip("'").lower()


class FortiOSParseError(Exception):
    """Raised when the configuration text is too malformed to parse safely."""


class FortiOSParser:
    """
    Depth-aware, line-based parser for the FortiOS CLI configuration grammar.

    The grammar recognized:
        config <name>              -> opens a 'config' block
            edit <id>               -> opens an 'edit' block inside a config
                set <key> <value...>
                config <name>       -> nested config block (e.g. under an edit)
                ...
            next                    -> closes the nearest open 'edit'
        end                         -> closes the nearest open 'config'

    The parser is intentionally tolerant: unrecognized directives (unset,
    append, select, comments, blank lines) are ignored rather than raising,
    since a real-world export commonly contains dozens of such lines that are
    irrelevant to security auditing.
    """

    def __init__(self, config_text: str) -> None:
        self.lines = config_text.splitlines()

    def parse(self) -> Block:
        root = Block(kind="root", name="root")
        stack: List[Block] = [root]

        for raw_line in self.lines:
            line = raw_line.strip()

            if not line or line.startswith("#"):
                continue

            if line.startswith("config "):
                blk = Block(kind="config", name=line[len("config "):].strip())
                stack[-1].children.append(blk)
                stack.append(blk)
                continue

            if line == "end":
                if len(stack) > 1:
                    stack.pop()
                continue

            if line.startswith("edit "):
                blk = Block(kind="edit", name=line[len("edit "):].strip())
                stack[-1].children.append(blk)
                stack.append(blk)
                continue

            if line == "next":
                if len(stack) > 1:
                    stack.pop()
                continue

            if line.startswith("set "):
                remainder = line[len("set "):].strip()
                parts = remainder.split(None, 1)
                key = parts[0] if parts else ""
                value = parts[1] if len(parts) > 1 else ""
                if key:
                    stack[-1].sets[key] = value
                continue

            # Anything else (unset, next-hop directives, append, select,
            # comments embedded in config, etc.) is intentionally ignored --
            # it does not affect the security posture rules implemented here.

        return root


def tokenize_value(value: str) -> List[str]:
    """
    Safely split a raw FortiOS 'set' value string into discrete tokens,
    respecting double-quoted multi-word object names (e.g. addresses that
    contain spaces). Falls back to naive whitespace splitting if the value
    is not well-formed shell-like syntax.
    """
    value = value.strip()
    if not value:
        return []
    try:
        tokens = shlex.split(value)
    except ValueError:
        tokens = value.split()
    return [t.strip() for t in tokens if t.strip()]


def find_config_blocks(root: Block, config_name: str) -> List[Block]:
    """
    Recursively search the entire parsed tree for 'config' blocks whose
    name matches `config_name` (case-insensitive, quote-insensitive).
    Configuration blocks may legally appear nested (e.g. under an edit
    entry, as with per-VDOM or per-interface sub-configs), so the search
    is not limited to the top level.
    """
    matches: List[Block] = []

    def _walk(node: Block) -> None:
        for child in node.children:
            if child.kind == "config" and child.clean_name == config_name.lower():
                matches.append(child)
            _walk(child)

    _walk(root)
    return matches


def find_config_blocks_where(root: Block, predicate) -> List[Block]:
    """
    Like `find_config_blocks`, but matches using an arbitrary predicate over
    each config block's `clean_name` rather than an exact name. Useful for
    FortiOS's numbered block families (e.g. 'log syslogd setting',
    'log syslogd2 setting', 'log syslogd3 setting', ...).
    """
    matches: List[Block] = []

    def _walk(node: Block) -> None:
        for child in node.children:
            if child.kind == "config" and predicate(child.clean_name):
                matches.append(child)
            _walk(child)

    _walk(root)
    return matches


def is_public_facing(*names: str) -> bool:
    """Return True if any provided identifier looks like a WAN/external interface."""
    for name in names:
        lowered = (name or "").strip().strip('"').lower()
        if any(hint in lowered for hint in PUBLIC_FACING_HINTS):
            return True
    return False
