#!/usr/bin/env python3
"""Trusted-side admission of model output.

A workflow that runs a model must not hold a write token in the same job:
the model controls the work tree, `.git` and any process it leaves behind.
The model job therefore uploads its output as an artifact, and a second job
that never runs model code calls this module to admit that output into a
fresh checkout. Nothing in the artifact is trusted: every value is
re-validated here and only the paths named below are ever written.

  author   admit a drafted detection: one new rule and two new fixtures;
           the shadow binding is written here, never by the model
  intake   admit mapped intel drops against the items the fetch job found
  tune     build the tune report from counted clusters and drafted proposals

Exit 0 = admitted. Exit 1 = refused (reason on stdout). Exit 2 = usage.
"""
from __future__ import annotations

import argparse
import base64
import bisect
import contextlib
import errno
import json
import math
import os
import re
import stat
import subprocess
import sys
import uuid
from fractions import Fraction
from pathlib import Path
from typing import IO, Any, cast

import yaml

MAX_JSON_BYTES = 256 * 1024
MAX_RULE_BYTES = 64 * 1024
MAX_CORPUS_RULE_BYTES = 1024 * 1024
MAX_BINDINGS_BYTES = 8 * 1024 * 1024
MAX_DIRECT_SCAN_BYTES = 64 * MAX_CORPUS_RULE_BYTES
MAX_SUMMARY_CHARS = 1000
MAX_LIST_ITEMS = 100
MAX_ITEM_CHARS = 300
# Expanded YAML node budget, charged per distinct node: PyYAML caches the
# constructed object per node, so a legitimately shared alias DAG costs
# distinct-node time, not encounter time. A separate, much larger encounter
# ceiling (computed analytically with memoisation, never by traversal)
# still refuses exponential blow-ups, and a node re-encountered on its own
# DFS path is a recursive alias, refused outright.
MAX_EXPANDED_NODES = 10_000
MAX_ALIAS_ENCOUNTERS = 1_000_000
MAX_CORPUS_EXPANDED_NODES = 200_000
BINDINGS = "deploy/bindings.json"
PLATFORMS = ("github", "linux", "stack")
DRAFT_AUTHOR = "Spectrum Web Co (Detection Author)"
STEM_RE = re.compile(r"[a-z0-9][a-z0-9_]{0,63}")
# Shapes of live credentials. A draft is pushed to a branch, so a fixture or
# rule that carries one publishes it; the prompt's "documentation examples
# only" rule is enforced here.
SECRET_SHAPES = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----"
    r"|\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}"
    r"|\bgithub_pat_[A-Za-z0-9_]{60,}"
    r"|\bAKIA[0-9A-Z]{16}\b"
    r"|\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{32,}"
    r"|\bxox[abprs]-[A-Za-z0-9-]{20,}"
    r"|\beyJ[A-Za-z0-9_-]{20,}\.eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}"
)
# Summary/free text also refuses credential *assignments* shapes the binary
# SECRET_SHAPES set does not cover: URL userinfo passwords and `password:` lines.
# Both are prose-only contexts (never applied to rule/fixture bytes, where the
# word "password" is legitimate detection content).
CREDENTIAL_TEXT_RE = re.compile(r"://[^/\s:@]+:[^/\s@]+@|\bpassword\s*[:=]\s*\S+", re.I)


def refuse_credential_text(text: str, what: str) -> None:
    if SECRET_SHAPES.search(text) or CREDENTIAL_TEXT_RE.search(text):
        raise Refused(f"{what} carries a credential-shaped value; use a documentation example")


TECHNIQUE_TAG_RE = re.compile(r"attack\.t\d{4}(\.\d{3})?")
TECHNIQUE_ID_RE = re.compile(r"T\d{4}(\.\d{3})?")
REQUIRED_RULE_FIELDS = (
    "title", "id", "status", "description", "author",
    "date", "tags", "logsource", "detection", "level",
)
PROPOSAL_FIELDS = ("rule_id", "mechanism", "change", "risk")
TUNE_MARKER = "<!-- muse-detection-tune -->"


class Refused(Exception):
    """The hand-off is not admitted; the message is the reason shown to the operator."""


class _ParentMissing(Refused):
    """Parent directory genuinely absent (typed, so callers never match on message text)."""


class _ExpansionRefused(Refused):
    """YAML alias expansion exceeded its budget (typed, so callers never match on message text)."""


class _AnchorCapRefused(Refused):
    """Corpus anchor cap exceeded; carries direct ids found before the cap."""


def clean(value: object, limit: int = 600) -> str:
    """Model text made inert for an issue or PR body.

    One line and bounded; no mention, HTML, heading or issue reference
    (`Closes #12` would close an issue on merge), link, image or autolink.
    """
    # Strip C0 controls except whitespace (collapsed next), DEL, zero-width and
    # bidi controls, which would otherwise survive into the rendered body.
    text = re.sub(r"[\x00-\x08\x0e-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]",
                  "", str(value or ""))
    text = re.sub(r"\s+", " ", text).strip()[:limit]
    # `&` first: the entities introduced below must not be escaped themselves, and
    # a model-supplied `&#64;` must not decode back into an `@` mention.
    for raw, inert in (("&", "&amp;"), ("@", "@\u200b"), ("<", "&lt;"), ("#", "#\u200b"),
                       ("[", "&#91;"), ("://", ":\u200b//")):
        text = text.replace(raw, inert)
    return text


def plain_file(path: Path, root: Path, limit: int) -> Path:
    """`path` if it is a regular file inside `root`, reached through no symlink, within `limit` bytes."""
    if path.is_symlink() or not path.is_file():
        raise Refused(f"{path.name}: missing or not a plain file")
    if root.resolve() not in path.resolve().parents:
        raise Refused(f"{path.name}: resolves outside the hand-off directory")
    if path.stat().st_size > limit:
        raise Refused(f"{path.name}: larger than {limit} bytes")
    return path


def untrusted_json(path: Path, root: Path) -> Any:
    try:
        return json.loads(plain_file(path, root, MAX_JSON_BYTES).read_bytes())
    except ValueError as exc:  # JSONDecodeError and UnicodeDecodeError
        raise Refused(f"{path.name}: not valid JSON ({exc})") from exc


def _run_git(repo: Path, args: tuple[str, ...], text: bool):
    # F-117: every git failure (non-zero exit, timeout, missing binary) is
    # a Refused (exit 1), never a raw traceback (exit 2), for all callers.
    try:
        return subprocess.run(
            ["git", "-C", str(repo), *args], text=text, capture_output=True, check=True, timeout=60
        ).stdout
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError) as exc:
        detail = ""
        _err = getattr(exc, "stderr", None) or getattr(exc, "output", None)
        if _err:
            detail = f": {str(_err).strip()[:200]}"
        raise Refused(f"git {' '.join(args)} failed ({exc}){detail}") from exc


def git(repo: Path, *args: str) -> str:
    return _run_git(repo, args, True)


def git_bytes(repo: Path, *args: str) -> bytes:
    """git output as raw bytes: no text decoding or newline translation."""
    return _run_git(repo, args, False)


# --- author -----------------------------------------------------------------


# Tags whose SafeLoader constructor is a generator that later calls
# construct_mapping/construct_sequence.
_TWO_PHASE_TAGS = frozenset(f"tag:yaml.org,2002:{kind}" for kind in ("map", "seq", "set"))


class _BoundedLoader(yaml.SafeLoader):
    """SafeLoader bounding alias expansion of the composed node graph.

    `_check_tree` on the draft loader walks distinct nodes (visited set),
    so nested aliases (`&b [*a, *a]`, `&c [*b, *b]`, ...) look small there
    while construction expands them level by level. Counting every alias
    encounter on the composed document -- before any construction -- caps
    the expanded size; a recursive alias hits the cap instead of looping.
    """

    _max_expanded_nodes = MAX_EXPANDED_NODES

    def __init__(self, stream):
        super().__init__(stream)
        self._expanded_checked = False
        # Cumulative expanded nodes charged by disjoint roots on this loader
        # (F-68): direct construct_mapping entry must not get a fresh MAX
        # budget per subtree.
        self._expanded_budget_used = 0
        # Roots already expanded-size-checked, separate from _UniqueKeyLoader's
        # tree-visited set (F-87/F-100): a nested subtree check must not mark
        # the document root checked, and a root check must make nested
        # construct_mapping-time checks no-ops. Strong refs keep id()s valid.
        self._expanded_checked_roots: dict[int, Any] = {}
        self._construct_depth = 0
        self._construction_pending: set[int] = set()
        # Cumulative flattened merge pairs charged by disjoint roots (F-95).
        self._flat_pairs_used = 0

    def _expanded_walk(self, root_node, budget: int):
        # Distinct-node DFS (F-116): PyYAML caches constructed objects per
        # node, so charge distinct nodes, not alias encounters -- a shared
        # DAG ([*a, *a] levels) costs linear distinct time. Encounters are
        # totalled analytically per distinct node (saturated at the
        # ceiling) so exponential blow-ups still refuse without traversing
        # them. A node re-encountered on its own DFS path is a recursive
        # alias: refuse. Stages locally; callers commit only on success.
        distinct = 0
        pending: list[Any] = []
        done: set[int] = set()
        active: set[int] = set()
        encounters: dict[int, int] = {}
        flat_counts: dict[int, int] = {}
        _flat_before = getattr(self, "_flat_pairs_used", 0)
        _flat_ceiling = max(self._max_expanded_nodes * 20, MAX_ALIAS_ENCOUNTERS)
        # F-95/F-124: cumulative across disjoint roots against the
        # absolute ceiling, NOT scaled to the remaining distinct
        # budget: as _expanded_budget_used nears the cap, budget
        # shrinks toward 0 and before+budget*20 saturates merges of a
        # legitimately shared subtree whose distinct walk is within
        # budget (flat pairs per distinct node can exceed 20 via
        # repeated merges). The cumulative total still bounds copy
        # work per document.
        _flat_limit = _flat_ceiling
        _flat_total = [_flat_before]
        stack: list[tuple[Any, bool]] = [(root_node, False)]

        def _children(node) -> list[Any]:
            if isinstance(node, yaml.MappingNode):
                out: list[Any] = []
                for key_node, value_node in node.value:
                    out.append(key_node)
                    out.append(value_node)
                return out
            if isinstance(node, yaml.SequenceNode):
                return list(node.value)
            return []

        def _merge_targets(_v):
            if isinstance(_v, yaml.MappingNode):
                return [_v]
            if isinstance(_v, yaml.SequenceNode):
                return list(_v.value)
            return []

        def _ensure_flat(root_m) -> int:
            # F-114: compute a mapping's flattened pair count analytically
            # (memoised, saturated) on demand, so a merge target reached
            # via a sequence before its DFS exit is never undercounted
            # with a flat 1/len fallback.
            if id(root_m) in flat_counts:
                return flat_counts[id(root_m)]
            _stk: list[tuple[Any, bool]] = [(root_m, False)]
            _inprog: set[int] = set()
            while _stk:
                _n, _exiting = _stk.pop()
                _nid = id(_n)
                if not _exiting:
                    if _nid in flat_counts:
                        continue
                    if _nid in _inprog:
                        flat_counts[_nid] = _flat_limit + 1
                        continue
                    _inprog.add(_nid)
                    _stk.append((_n, True))
                    for _k, _v in _n.value:
                        if getattr(_k, "tag", None) == "tag:yaml.org,2002:merge":
                            for _t in _merge_targets(_v):
                                if isinstance(_t, yaml.MappingNode) and id(_t) not in flat_counts:
                                    _stk.append((_t, False))
                else:
                    _inprog.discard(_nid)
                    _fc = 0
                    for _k, _v in _n.value:
                        if getattr(_k, "tag", None) == "tag:yaml.org,2002:merge":
                            for _t in _merge_targets(_v):
                                _fc += flat_counts.get(id(_t), len(_t.value)) \
                                    if isinstance(_t, yaml.MappingNode) else 1
                                if _fc > _flat_limit:
                                    break
                        else:
                            _fc += 1
                        if _fc > _flat_limit:
                            _fc = _flat_limit + 1
                            break
                    flat_counts[_nid] = _fc
            return flat_counts.get(id(root_m), _flat_limit + 1)

        while stack:
            node, exiting = stack.pop()
            nid = id(node)
            if exiting:
                active.discard(nid)
                done.add(nid)
                total = 1
                for child in _children(node):
                    total += encounters.get(id(child), 1)
                    if total > MAX_ALIAS_ENCOUNTERS:
                        total = MAX_ALIAS_ENCOUNTERS + 1
                        # No early break (F-113): saturate over every child
                        # so the encounter total is faithful for siblings;
                        # breaking left the count dependent on child order.
                encounters[nid] = total
                if isinstance(node, yaml.MappingNode):
                    # F-90: PyYAML flatten_mapping copies merged pair lists
                    # into the parent (twice for two merges of one source),
                    # so flattened size is exponential in distinct nodes.
                    # Charge each distinct mapping's flattened pair count
                    # (memoised per source, per-occurrence for merges)
                    # against a cumulative cap bounding total copy work.
                    _flat_cap = max(_flat_limit - _flat_total[0], 0)
                    _fcount = 0
                    for _k, _v in node.value:
                        if getattr(_k, "tag", None) == "tag:yaml.org,2002:merge":
                            # F-114: analytic flattened count per target,
                            # never a flat 1/len fallback for sequence merges.
                            for _t in _merge_targets(_v):
                                _fcount += _ensure_flat(_t) if isinstance(_t, yaml.MappingNode) else 1
                                if _fcount > _flat_cap:
                                    break
                            if not isinstance(_v, (yaml.MappingNode, yaml.SequenceNode)):
                                _fcount += 1
                        else:
                            _fcount += 1
                        if _fcount > _flat_cap:
                            _fcount = _flat_cap + 1
                            break
                    flat_counts[nid] = _fcount
                    _flat_total[0] += _fcount
                    if _flat_total[0] > _flat_limit:
                        raise _ExpansionRefused(
                            f"YAML merge flattening exceeds {_flat_limit} pairs "
                            "(alias expansion); refusing to construct it")
                continue
            if nid in active:
                raise _ExpansionRefused(
                    f"YAML alias encounters exceed {MAX_ALIAS_ENCOUNTERS} "
                    "(recursive alias); refusing to construct it")
            if nid in done:
                # F-103: no re-charge here. The exiting parent sums
                # encounters[child] once per child occurrence, which
                # already charges every re-encounter; doubling here made
                # ~20 aliases to one node grow exponentially and refuse.
                continue
            distinct += 1
            if distinct > budget:
                raise _ExpansionRefused(
                    f"YAML expands to more than {self._max_expanded_nodes} nodes "
                    "(alias expansion); refusing to construct it")
            if isinstance(node, (yaml.MappingNode, yaml.SequenceNode)):
                pending.append(node)
            active.add(nid)
            stack.append((node, True))
            for child in _children(node):
                stack.append((child, False))
        # F-105: enforce the encounter ceiling analytically. PyYAML's
        # per-node cache does not bound flattening/deep construction by
        # callers, so an exponential-encounter DAG must refuse here even
        # when its distinct-node count is tiny.
        if encounters.get(id(root_node), 1) > MAX_ALIAS_ENCOUNTERS:
            raise _ExpansionRefused(
                f"YAML alias encounters exceed {MAX_ALIAS_ENCOUNTERS} "
                "(alias expansion); refusing to construct it")
        self._flat_pairs_used = _flat_total[0]
        return distinct, pending

    def _check_expanded_size(self, root_node) -> None:
        if id(root_node) in self._expanded_checked_roots:
            return
        budget = self._max_expanded_nodes - self._expanded_budget_used
        # F-88: stage collection nodes locally and commit them (and the
        # budget charge) only after the whole walk is within budget. A
        # walk that raises must leave no node marked checked and no
        # budget charged, or a retry/disjoint root sharing a node would
        # skip the count that was never actually charged.
        count, pending = self._expanded_walk(root_node, budget)
        # F-124/F-135/F-68: record only collection nodes (the only
        # possible _check_tree roots) so nested calls skip recounting;
        # scalar leaves need no strong ref / root entry. The cap stays
        # per-document: disjoint roots charged cumulatively above.
        for node in pending:
            self._expanded_checked_roots[id(node)] = node
        self._expanded_budget_used += count
        self._expanded_checked = True
        # F-114: record the root for both entry points (collection or
        # scalar) so a direct re-check is idempotent on either path;
        # _charge_expanded_again now records identically (below).
        self._expanded_checked_roots[id(root_node)] = root_node
        _pend = getattr(self, "_construction_pending", None)
        if _pend is not None:
            # Every collection charged by this walk is pending its first
            # construction: nested collections are built later by PyYAML's
            # deferred generators at depth 0, and must not be re-charged.
            # Scalars are never pending (their entries could never be
            # consumed, since only collections dispatch construct_*).
            _pend.update(id(node) for node in pending)

    def _charge_expanded_again(self, root_node) -> None:
        # F-100: a disjoint re-construction of an already-checked subtree
        # expands it again, so charge its distinct count again against the
        # cumulative budget (direct _check_expanded_size stays idempotent
        # for the same pending construction).
        budget = self._max_expanded_nodes - self._expanded_budget_used
        count, pending = self._expanded_walk(root_node, budget)
        self._expanded_budget_used += count
        # F-114: record checked roots exactly as _check_expanded_size
        # does, so the next direct check on either path is a no-op and
        # only a genuine disjoint re-construction (pending consumed)
        # re-charges via _check_tree's depth-0 branch.
        for node in pending:
            self._expanded_checked_roots[id(node)] = node
        self._expanded_checked_roots[id(root_node)] = root_node
        _pend = getattr(self, "_construction_pending", None)
        if _pend is not None:
            _pend.update(id(node) for node in pending)

    def get_single_node(self):
        node = super().get_single_node()
        if node is not None:
            self._check_expanded_size(node)
        return node


class _CorpusLoader(_BoundedLoader):
    """Bounded loader for legacy corpus rules (larger files, same cap idea)."""

    _max_expanded_nodes = MAX_CORPUS_EXPANDED_NODES


class _UniqueKeyLoader(_BoundedLoader):
    """SafeLoader that refuses duplicate mapping keys.

    The detection pipeline's lint stage rejects duplicate keys, so a draft
    that handoff read last-key-wins could mean a different rule downstream
    than the one that was admitted (review finding, PR #82 round 3).
    """

    def __init__(self, stream):
        super().__init__(stream)
        # Nodes already checked by _check_tree, keyed by id() but holding
        # a strong reference to each node (see _check_tree).
        self._checked_nodes: dict[int, Any] = {}

    def _check_tree(self, root_node) -> None:
        """Refuse merge keys, duplicate keys and complex keys anywhere in the tree.

        Walks the composed node graph (not constructed objects) with a
        visited set shared across calls for the loader's lifetime, so the
        first (root) call checks the whole tree and nested construct_mapping
        calls are no-ops instead of re-walking their subtrees (O(n^2) on
        deeply nested drafts). Merges nested in values/sequences are still
        caught even when construction is deferred (deep=False), and
        recursive/aliased anchors terminate instead of recursing through
        construct_object. Only scalar keys are constructed (always
        deep=True: a scalar cannot reference itself), preserving
        constructed-key duplicate semantics. Visited nodes are kept alive
        in the dict values: a bare id() set would let a later distinct
        node reuse a garbage-collected node's id and be wrongly skipped.
        """
        visited = self._checked_nodes
        if id(root_node) in visited:
            # Nested construction (depth>0) was counted in the root walk.
            # A top-level disjoint re-construction (F-100) is not: charge
            # it again unless a charge is already pending for it.
            if getattr(self, "_construct_depth", 0) == 0 and \
                    id(root_node) not in getattr(self, "_construction_pending", set()):
                self._charge_expanded_again(root_node)
            return
        if id(root_node) not in self._expanded_checked_roots:
            # Entry via construct_mapping without get_single_node: bound this
            # subtree. Tracked by root identity, not the boolean flag, so a
            # nested first call does not suppress the root's own check later.
            self._check_expanded_size(root_node)
        stack = [root_node]
        while stack:
            node = stack.pop()
            if id(node) in visited:
                continue
            visited[id(node)] = node
            if isinstance(node, yaml.MappingNode):
                seen: set[Any] = set()
                for key_node, value_node in node.value:
                    if getattr(key_node, "tag", None) == "tag:yaml.org,2002:merge":
                        # A merge key can smuggle a second definition of
                        # id/status; drafted rules simply do not use merges.
                        raise Refused("merge keys (<<) are not allowed in drafted rules")
                    if not isinstance(key_node, yaml.ScalarNode):
                        # Sequence/mapping keys are unhashable and, via an
                        # anchor, may be recursive; never construct them here.
                        raise Refused(
                            "unhashable YAML key in drafted rule: "
                            f"{str(getattr(key_node, 'value', type(key_node).__name__))[:80]!r}")
                    try:
                        # F-90/F-113: construct scalar keys by calling the
                        # SafeLoader scalar constructor for the tag
                        # directly, truly bypassing this class's
                        # construct_object override (SafeLoader.construct_object(self,...)
                        # still dispatches through self for collections).
                        # Scalars cannot reference themselves; _expanded_walk
                        # has already bounded/refused recursive aliases.
                        # Round2 F-99: construct through construct_object
                        # (scalar path) so multi-constructors dispatch
                        # correctly and constructed_objects is populated
                        # only by construct_object itself; never cache a
                        # directly-constructed key here.
                        key = self.construct_object(key_node, deep=True)
                    except Exception as exc:
                        # F-129: scalar construction can raise these too (bad
                        # binary/int, unhashable-ish results); all are a
                        # refused draft, never a raw traceback.
                        raise Refused(f"draft rule is not valid YAML ({exc})") from exc
                    # F-90: tag the constructed key so 1, True and 1.0 (equal
                    # and hash-equal in Python, distinct YAML scalars) are
                    # not false duplicates; '1' vs 1 differ by tag too.
                    seen_key = (getattr(key_node, "tag", None), key)
                    try:
                        if seen_key in seen:
                            raise Refused(f"duplicate YAML key {str(key)[:80]!r}")
                        seen.add(seen_key)
                    except TypeError:
                        raise Refused(f"unhashable YAML key in drafted rule: {str(key)[:80]!r}") from None
                    stack.append(value_node)  # scalar keys have no subtree to walk
            elif isinstance(node, yaml.SequenceNode):
                stack.extend(node.value)

    def _budget_snapshot(self):
        # F-96/F-106: snapshot constructed_objects by *content copy* too;
        # PyYAML caches partially-built containers and mutates them in
        # place, so restoring the dict alone would leave a mutated shared
        # object a retry could return for free.
        _objs: dict[Any, tuple[Any, Any]] = {}
        for _k, _v in getattr(self, "constructed_objects", {}).items():
            _copy: Any
            if isinstance(_v, dict):
                _copy = dict(_v)
            elif isinstance(_v, list):
                _copy = list(_v)
            elif isinstance(_v, (set, frozenset)):
                _copy = set(_v)
            else:
                _copy = _v
            _objs[_k] = (_v, _copy)
        return (getattr(self, "_expanded_budget_used", 0),
                set(getattr(self, "_construction_pending", set())),
                set(getattr(self, "_expanded_checked_roots", {})),
                set(getattr(self, "_checked_nodes", {})),
                getattr(self, "_flat_pairs_used", 0),
                _objs)

    def _restore_after_failure(self, root_node, snapshot) -> None:
        # F-117: roll back only this call's budget charge and discard only
        # pending credits this call added. Pre-existing pending from an
        # earlier disjoint walk must survive a failed check here, or the
        # next construction of that subtree is re-charged and one logical
        # construction is double-counted against the cumulative budget.
        # F-96: also roll back checked-roots/visited entries this call
        # added -- budget restored but roots still marked would make a
        # retry of the subtree free, bypassing MAX_EXPANDED_NODES.
        used, pending_before, roots_before, checked_before, flat_before, constructed_before = snapshot
        self._expanded_budget_used = used
        self._flat_pairs_used = flat_before
        _constructed = getattr(self, "constructed_objects", None)
        if _constructed is not None:
            for _k in [k for k in _constructed if k not in constructed_before]:
                del _constructed[_k]
            for _k, (_obj, _copy) in constructed_before.items():
                # Undo in-place mutations to previously cached containers
                # (F-106): restore content on the very same object, and
                # re-cache it if the failed call evicted it.
                if isinstance(_obj, dict):
                    _obj.clear()
                    _obj.update(_copy)
                elif isinstance(_obj, list):
                    _obj[:] = _copy
                elif isinstance(_obj, set):
                    _obj.clear()
                    _obj.update(_copy)
                _constructed[_k] = _obj
        _roots = getattr(self, "_expanded_checked_roots", None)
        if _roots is not None:
            for _nid in [n for n in _roots if n not in roots_before]:
                del _roots[_nid]
        _checked = getattr(self, "_checked_nodes", None)
        if _checked is not None:
            for _nid in [n for n in _checked if n not in checked_before]:
                del _checked[_nid]
        self._discard_pending_subtree(root_node, keep=pending_before)

    def _discard_pending_subtree(self, root_node, keep=frozenset()) -> None:
        pending = getattr(self, "_construction_pending", None)
        if pending is None:
            return
        seen: set[int] = set()
        stack = [root_node]
        while stack:
            node = stack.pop()
            if id(node) in seen:
                continue
            seen.add(id(node))
            if id(node) not in keep:
                pending.discard(id(node))
            if isinstance(node, yaml.MappingNode):
                for key_node, value_node in node.value:
                    stack.append(key_node)
                    stack.append(value_node)
            elif isinstance(node, yaml.SequenceNode):
                stack.extend(node.value)

    def construct_object(self, node, deep=False):
        # F-109: every collection entry point is checked here, not only
        # direct construct_mapping/construct_sequence calls. A subtree
        # first reached as a value (deep=False construction can build it
        # before any construct_mapping entry) is walked by _check_tree
        # before construction, and a disjoint top-level construct_object
        # on an already-visited subtree re-charges via _check_tree's
        # depth-0 early return (pending is consumed/discarded by the
        # construct_mapping/construct_sequence entry that follows, so a
        # single dispatch is charged once). Scalars skip: they cannot
        # reference themselves, and _check_tree itself constructs keys.
        if isinstance(node, (yaml.MappingNode, yaml.SequenceNode)):
            _was_cached = node in getattr(self, "constructed_objects", {})
            _top_level = getattr(self, "_construct_depth", 0) == 0
            _budget_before = getattr(self, "_expanded_budget_used", 0)
            _snapshot = self._budget_snapshot()
            try:
                self._check_tree(node)
                _cache_delivery = _was_cached and _top_level
                if _cache_delivery and getattr(self, "_expanded_budget_used", 0) == _budget_before:
                    # F-91/F-115: charge the cached delivery inside the
                    # same try, so a refusal here rolls back the whole
                    # check (budget/pending/roots/visited) instead of
                    # leaving _check_tree's charge counted for a graph
                    # that was never handed out (double-charge on retry).
                    self._charge_expanded_again(node)
            except Exception:
                self._restore_after_failure(node, _snapshot)
                raise
            # F-115: commit the check/charge; a failure in super() rolls
            # back only construction-time charges, keeping budget ==
            # what the successful check actually counted.
            _post_check = self._budget_snapshot()
            _constructed_ok = False
            try:
                _result = super().construct_object(node, deep=deep)
                _constructed_ok = True
                return _result
            except Exception:
                self._restore_after_failure(node, _post_check)
                # F-15: discard this subtree's pending credit at any depth,
                # not only top-level: a nested failure caught by an
                # intermediate caller must not leave credit that the
                # deferred depth-0 construction spends without charging
                # the failed descendants. Credit for nodes already cached
                # before this call (successfully built earlier) is kept.
                self._discard_pending_subtree(
                    node, keep={id(_n) for _n in _post_check[5]})
                raise
            finally:
                if _constructed_ok:
                    # F-109: consume this node's pending credit on any
                    # successful construction entry (not only top-level
                    # cache delivery); a nested node built without a
                    # construct_mapping/sequence entry must not leak its
                    # credit into a later disjoint re-construction. Maps,
                    # seqs and sets keep theirs: PyYAML builds them in two
                    # phases, and the deferred construct_mapping/sequence
                    # call (depth 0) consumes it. Spending it here charged
                    # every nested node's subtree a second time.
                    # F-3: retain two-phase credit only when PyYAML
                    # actually cached the node (first phase completed);
                    # an evicted/never-cached node must be re-charged on
                    # any later disjoint construction.
                    _cached_now = node in getattr(self, "constructed_objects", {})
                    if node.tag not in _TWO_PHASE_TAGS or not _cached_now:
                        getattr(self, "_construction_pending", set()).discard(id(node))
                    if _was_cached:
                        self._discard_pending_subtree(node)
        return super().construct_object(node, deep=deep)

    def construct_mapping(self, node, deep=False):
        _snapshot = self._budget_snapshot()
        try:
            self._check_tree(node)
        except Exception:
            self._restore_after_failure(node, _snapshot)
            raise
        # Consume pending at any depth: a nested collection first built
        # deep inside its parent (depth>0) leaked its pending entry, so a
        # later disjoint top-level construction skipped its re-charge.
        getattr(self, "_construction_pending", set()).discard(id(node))
        self._construct_depth = getattr(self, "_construct_depth", 0) + 1
        try:
            return super().construct_mapping(cast(yaml.MappingNode, node), deep=deep)
        except yaml.YAMLError as exc:
            self._restore_after_failure(node, _snapshot)
            raise Refused(f"draft rule is not valid YAML ({exc})") from exc
        except Exception:
            self._restore_after_failure(node, _snapshot)
            raise
        finally:
            self._construct_depth -= 1

    def construct_sequence(self, node, deep=False):
        # A sequence-rooted document never passes through construct_mapping
        # first; check its subtree (merges/duplicates/expansion) up front.
        _snapshot = self._budget_snapshot()
        try:
            self._check_tree(node)
        except Exception:
            self._restore_after_failure(node, _snapshot)
            raise
        getattr(self, "_construction_pending", set()).discard(id(node))
        self._construct_depth = getattr(self, "_construct_depth", 0) + 1
        try:
            return super().construct_sequence(cast(yaml.SequenceNode, node), deep=deep)
        except yaml.YAMLError as exc:
            self._restore_after_failure(node, _snapshot)
            raise Refused(f"draft rule is not valid YAML ({exc})") from exc
        except Exception:
            self._restore_after_failure(node, _snapshot)
            raise
        finally:
            self._construct_depth -= 1


def _load_yaml(source: str | bytes, loader_cls: type[yaml.SafeLoader], what: str,
               limit: int | None = None) -> Any:
    """Parse YAML through `loader_cls`, always disposing the loader.

    One error contract for every call site: Refused raised by the loader
    passes through, and any other failure from malformed/binary input --
    yaml.YAMLError, UnicodeDecodeError/ValueError from decoding, TypeError
    or RecursionError from pathological nesting -- becomes a Refused
    naming `what`, so callers only ever see the exit-1 refusal.
    `limit` bounds the source size before parsing (OOM guard).
    """
    loader = None
    loader_ready = False
    try:
        # `limit` is in bytes; a str source would count characters, so measure
        # its UTF-8 encoding (production callers pass bytes, tests may pass str).
        # Inside the try (F-112): lone surrogates raise UnicodeEncodeError,
        # which must become Refused like every other load failure.
        # F-91: encode a str source once and hand the loader those exact
        # bytes, so the size measured is the size parsed (lone surrogates
        # raise here and become Refused below).
        encoded = source.encode("utf-8") if isinstance(source, str) else source
        if limit is not None and len(encoded) > limit:
            raise Refused(f"{what}: larger than {limit} bytes")
        # F-137/F-69: allocate first, then __init__ inside the try. Only a
        # fully-initialised loader is disposed below: dispose() on a loader
        # whose __init__ failed before super().__init__ may itself fail, so
        # it must not be relied on to reclaim a partially-built stream.
        loader = object.__new__(loader_cls)
        loader_cls.__init__(loader, encoded)
        loader_ready = True
        return loader.get_single_data()
    except Refused:
        raise
    except MemoryError as exc:
        # F-102: OOM during parsing is a refused input; OOM (or any
        # programming error) during loader *construction* propagates
        # instead of masking a loader bug as a silent refusal/skip.
        if not loader_ready:
            raise
        raise Refused(f"{what} is not valid YAML (out of memory)") from exc
    except (yaml.YAMLError, UnicodeError, ValueError, RecursionError) as exc:
        # F-102: only expected input errors become Refused. TypeError and
        # other programming errors from loader code propagate loudly.
        raise Refused(f"{what} is not valid YAML ({exc})") from exc
    finally:
        if loader is not None:
            # F-116: always attempt dispose, even when __init__ raised
            # before super().__init__ set stream/constructed_objects --
            # a partially allocated stream must not leak. suppress()
            # already guards a dispose that itself fails on an
            # uninitialised loader, so gating on hasattr only leaks.
            with contextlib.suppress(Exception):
                loader.dispose()


# Deliberately loose (fail-closed): any UUID-shaped `id:` value anywhere --
# block or flow style, quoted or bare key/value, indented or after padding,
# and after YAML filler between ':' and the value (a tag `!!str`, an anchor,
# a block/folded scalar header, comments, or a long whitespace run) -- so an
# oversized/malformed legacy rule cannot hide its id from the scan. An
# aliased `id: *anchor` resolves to the UUID at the anchor's definition.
_UUID = rb"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}"
_FILLER = rb"(?:\s++|#[^\n]*+|!{1,2}[^\s,\[\]{}!]++|%[^\s,\[\]{}]++|&[^\s,\[\]{}]++|[>|][+-]?\d*+[+-]?)"
# F-110: valid YAML id forms beyond a literal ASCII key/value. A
# double-quoted key may spell i/d with \x/\u/\U (or generic) escapes, and a
# double-quoted UUID value may escape any hex digit or hyphen; the captured
# payload is escape-decoded and re-validated before use (see _uuid_text).
_ID_KEY_I = rb"(?:i|\\x69|\\X69|\\u0069|\\U00000069|\\x49|\\X49|\\u0049|\\U00000049|\\i|\\I)"
_ID_KEY_D = rb"(?:d|\\x64|\\X64|\\u0064|\\U00000064|\\x44|\\X44|\\u0044|\\U00000044|\\d|\\D)"
_ID_KEY = rb"(?:['\"]?id['\"]?|\"" + _ID_KEY_I + _ID_KEY_D + rb"\"|'i''d'|''id''|'id''|''id|\"i\"\"d\")"
_HEXCH = rb"(?:[0-9a-f]|\\x[0-9a-f]{2}|\\u[0-9a-f]{4}|\\U[0-9a-f]{8}|\\[0-9a-f])"
_HYPH = rb"(?:-|\\x2d|\\u002d|\\U0000002d|\\-)"
_UUID_PAYLOAD = (_HEXCH + rb"{8}" + _HYPH + _HEXCH + rb"{4}" + _HYPH +
                 _HEXCH + rb"{4}" + _HYPH + _HEXCH + rb"{4}" + _HYPH + _HEXCH + rb"{12}")
# F-110: YAML anchor/alias names are ns-anchor-chars (any non-white,
# non-flow-indicator byte, including non-ASCII and leading punctuation),
# not just [A-Za-z0-9_-].
_ANCHOR_NAME = rb"[^\s,\[\]{}]+"
_ANCHOR_RE = re.compile(rb"&(" + _ANCHOR_NAME + rb")")
_ALIAS_TOKEN_RE = re.compile(rb"\*(" + _ANCHOR_NAME + rb")")
# Filler runs are possessive (`*+`): whitespace and `#` comments can be split
# many ways, so a backtracking run is quadratic or worse on a crafted file.
_CORPUS_ID_RE = re.compile(
    rb"(?i)(?<![0-9A-Za-z_-])" + _ID_KEY +
    rb"(?![0-9A-Za-z_-])\s*:" + _FILLER +
    rb"*+['\"]?(" + _UUID_PAYLOAD + rb")['\"]?")
_CORPUS_ID_PREFIX_RE = re.compile(
    rb"(?i)(?<![0-9A-Za-z_-])" + _ID_KEY + rb"(?![0-9A-Za-z_-])\s*:")
_CORPUS_ALIAS_RE = re.compile(
    rb"(?i)(?<![0-9A-Za-z_-])" + _ID_KEY +
    rb"(?![0-9A-Za-z_-])\s*:"
    rb"(?:\s++|#[^\n]*+|!{1,2}[^\s,\[\]{}!]++|&[^\s,\[\]{}]++)*+\*(%s)" % _ANCHOR_NAME)
_UUID_RE = re.compile(rb"(" + _UUID + rb")", re.I)
_UUID_ESC_RE = re.compile(rb"(" + _UUID_PAYLOAD + rb")", re.I)
_FILLER_ONLY_RE = re.compile(_FILLER + rb"*+")
# A UUID cut by a chunk boundary: a prefix of _UUID (segment-wise), so filler
# followed by its first bytes still retains the unmatched `id:` prefix.
_PARTIAL_UUID = (
    rb"[0-9a-f]{1,8}(?:-[0-9a-f]{0,4}(?:-[0-9a-f]{0,4}"
    rb"(?:-[0-9a-f]{0,4}(?:-[0-9a-f]{0,12})?)?)?)?"
)
# F-134: a partial escaped payload (the \x/\u/\U forms _HEXCH/_HYPH accept,
# possibly cut inside an escape) straddling a chunk boundary, segment-wise
# like _PARTIAL_UUID, so _next_overlap retains the unmatched `id:` prefix.
_HEX_ESC_TAIL = rb"\\(?:x[0-9a-f]?|u[0-9a-f]{0,3}|U[0-9a-f]{0,7}|[0-9a-f])?"
_HYPH_PREFIX = (rb"(?:-|\\(?:x(?:2d?)?|u(?:0(?:0(?:2d?)?)?)?"
                rb"|U(?:0(?:0(?:0(?:0(?:0(?:0(?:2d?)?)?)?)?)?)?)?|-)?)")
_P1 = _HEXCH + rb"{0,7}(?:" + _HEXCH + rb"|" + _HEX_ESC_TAIL + rb")"
_P2 = _HEXCH + rb"{0,3}(?:" + _HEXCH + rb"|" + _HEX_ESC_TAIL + rb")"
_P4 = _HEXCH + rb"{0,11}(?:" + _HEXCH + rb"|" + _HEX_ESC_TAIL + rb")"
# Each level is "a hyphen (possibly cut inside its escape), then the next
# group": 8-4-4-4-12, built from the last group back to the first.
_L5 = rb"(?:(?:" + _HYPH + rb"(?:" + _P4 + rb")?|" + _HYPH_PREFIX + rb"))?"
_L4 = rb"(?:(?:" + _HYPH + rb"(?:" + _HEXCH + rb"{4}" + _L5 + rb"|" + _P2 + rb")?|" + _HYPH_PREFIX + rb"))?"
_L3 = rb"(?:(?:" + _HYPH + rb"(?:" + _HEXCH + rb"{4}" + _L4 + rb"|" + _P2 + rb")?|" + _HYPH_PREFIX + rb"))?"
_L2 = rb"(?:(?:" + _HYPH + rb"(?:" + _HEXCH + rb"{4}" + _L3 + rb"|" + _P2 + rb")?|" + _HYPH_PREFIX + rb"))?"
_PARTIAL_UUID_PAYLOAD = rb"(?:" + _P1 + rb"|" + _HEXCH + rb"{8}" + _L2 + rb")"
_PARTIAL_ANY_UUID = rb"(?:" + _PARTIAL_UUID + rb"|" + _PARTIAL_UUID_PAYLOAD + rb")"
_FILLER_OR_PARTIAL_UUID_RE = re.compile(_FILLER + rb"*['\"]?" + _PARTIAL_ANY_UUID + rb"\s*", re.I)
_PARTIAL_END_RE = re.compile(rb"['\"]?" + _PARTIAL_ANY_UUID + rb"\s*\Z", re.I)
_SCAN_OVERLAP = 256
# Single-entry cache of nonblank-line starts per buffer object (F-88/F-89):
# blank runs are jumped via bisect instead of rescanned line-by-line in
# Python for every id:/anchor. Identity-keyed with a strong reference, so
# a recycled id() can never hit a stale entry; only the last buffer is kept.
_NB_CACHE: list = [None, None]


def _nonblank_starts(text: bytes) -> list[int]:
    if _NB_CACHE[0] is text:
        return _NB_CACHE[1]
    starts = [m.start() for m in re.finditer(rb"(?m)^[^\S\n]*\S", text)]
    _NB_CACHE[0] = text
    _NB_CACHE[1] = starts
    return starts


def _effective_block_indent(header: bytes, bindent_len: int) -> int:
    # F-117: explicit indentation indicator (|1, >2-) makes content
    # legal at bindent_len+digit-1; a block scalar in a sequence
    # ('- |1') likewise sits at the sequence indent. Return the
    # _block_span_end threshold (break at indent <= threshold).
    _m = re.search(rb"[>|][+-]?(\d)[+-]?|[>|][+-]?(\d)", header)
    if _m:
        _digit = int(_m.group(1) or _m.group(2))
        # Explicit indent is relative to the parent (mapping-key or
        # sequence-dash column, which is bindent_len when they lead the
        # line); a bare header's parent sits one below its own indent.
        _prefix = header[:_m.start()]
        _rest = _prefix[bindent_len:] if len(_prefix) >= bindent_len else _prefix
        _parent = bindent_len - 1
        _seq = re.match(rb"[ \t]*-[ \t]+", _rest)
        if _seq:
            _keyed = re.search(rb":(?:[ \t]|$)", _rest[_seq.end():])
            _parent = bindent_len + _seq.end() if _keyed else bindent_len
        elif re.search(rb":(?:[ \t]|$)", _rest):
            _parent = bindent_len
        return _parent + _digit - 1
    if re.search(rb"(?:^|[ \t])-[ \t]+[>|]", header):
        # F-129: break at a sibling sequence entry sitting at bindent
        # indent (indent <= threshold), not run past it as content.
        return bindent_len
    return bindent_len


def _line_indent(line: bytes) -> int:
    # Tabs count as indent bytes too (F-105): YAML forbids tab indentation,
    # but this is a fail-closed scan of malformed files, where a tab-indented
    # continuation must not truncate the span at the first line.
    return len(line) - len(line.lstrip(b" \t"))


def _block_span_end(text: bytes, start: int, indent: int) -> int:
    pos = start
    while pos < len(text):
        line_end = text.find(b"\n", pos)
        if line_end < 0:
            line_end = len(text)
        line = text[pos:line_end]
        if line.strip() and _line_indent(line) <= indent:
            break
        pos = line_end + 1
    return pos


def _following_value_span_end(text: bytes, start: int, indent: int) -> int:
    # Like _block_span_end, but comment-only separator lines do not end
    # the span (F-120): a value on following indented lines may sit after
    # a comment at (or below) the anchor indent.
    pos = start
    while pos < len(text):
        line_end = text.find(b"\n", pos)
        if line_end < 0:
            line_end = len(text)
        line = text[pos:line_end]
        stripped = line.strip()
        if stripped and not stripped.startswith(b"#") and _line_indent(line) <= indent:
            break
        pos = line_end + 1
    return pos


def _quote_is_scalar_start(text: bytes, pos: int) -> bool:
    # F-118: a quote only opens a quoted scalar at a scalar-start
    # position (start of text, or after whitespace/a flow separator),
    # as the other quote scans require; an apostrophe inside a plain
    # scalar (`don't ... can't`) does not.
    return pos == 0 or text[pos - 1:pos] in b" \t\r\n,[]{}:-?"


def _in_flow_prefix(prefix: bytes) -> bool:
    """True if `prefix` (bytes before an anchor on its line) opens a flow
    collection that is still unclosed, ignoring quoted scalars."""
    depth = 0
    i = 0
    while i < len(prefix):
        ch = prefix[i:i + 1]
        if ch in (b"'", b'"'):
            quote = ch
            i += 1
            while i < len(prefix):
                c = prefix[i:i + 1]
                if quote == b'"' and c == b"\\" and i + 1 < len(prefix):
                    i += 2
                    continue
                if c == quote:
                    if quote == b"'" and prefix[i + 1:i + 2] == b"'":
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            continue
        if ch in (b"[", b"{"):
            depth += 1
        elif ch in (b"]", b"}"):
            depth = max(0, depth - 1)  # F-101: stray closers never cancel openers
        i += 1
    return depth > 0


def _flow_depth_before(text: bytes, pos: int) -> int:
    """Unclosed `[`/`{` depth before `pos` across lines (F-139).

    `_in_flow_prefix` sees only the anchor's own line; a flow collection
    opened on a previous line (`x: [\\n  &a >`) makes a lone `>` a plain
    scalar, not a block header. Only consulted for that block-header
    candidate, so the prefix scan is not paid for every anchor. Delegates
    to _flow_depths_at so block scalars and plain scalars are skipped
    identically on both paths.
    """
    return _flow_depths_at(text, [pos]).get(pos, 0)


def _is_flow_opener_value_start(text: bytes, pos: int) -> bool:
    """True if the `[`/`{` at `pos` starts a flow value, not plain text.

    At block level a bracket inside a plain scalar (`foo [bar`) is
    literal; it opens a collection only at value start -- after `:`,
    `-`, `?`, `,`, `[`, `{`, at the start of the text, or after
    (transparent) anchor/tag tokens in those positions.
    """
    i = pos
    while True:
        while i > 0 and text[i - 1] in (32, 9, 13, 10):  # space/tab/CR/LF
            i -= 1
        if i == 0:
            return True
        j = i
        while j > 0 and text[j - 1] not in (32, 9, 13, 10, 91, 93, 123, 125, 44):
            j -= 1
        if j < i and text[j:j + 1] in (b"&", b"!") and i - j > 1:
            i = j
            continue
        return text[i - 1] in b":,-?[{"


# Tokens that change flow depth, matched in one C scan (F-121): quoted
# scalars (closed, else unterminated to EOF) and comments are single
# tokens so brackets inside them never count, exactly as the per-byte
# _flow_depth_before walk treats them.
_FLOW_TOKEN_RE = re.compile(
    rb"(?m)^(?P<bindent>[ \t]*)"
    rb"(?:[^\s:\[\]{}#,][^:\n\[\]{}]*?:[ \t]+|[ \t]*-[ \t]+|[ \t]*\?[ \t]+)?"
    rb"(?:(?:&[^\s\[\]{}#,]+|!{1,2}[^\s\[\]{}#,!]+)[ \t]+)*"
    rb"[>|][+-]?\d*[+-]?"
    rb"[ \t]*(?:#[^\n]*)?(?=(?:\r?\n)|\Z)"
    rb'|(?<![A-Za-z0-9_])"(?:\\.|[^"\\])*"'
    rb'|(?<![A-Za-z0-9_])"(?:\\.|[^"\\]*)'
    rb"|(?<![A-Za-z0-9_])'(?:[^']|'')*'"
    rb"|(?<![A-Za-z0-9_])'(?:[^']|'')*"
    rb"|(?<![^\s\[\]{},])#[^\n]*"
    rb"|[\[\]{}]",
    re.S,
)


def _decode_dq(content: bytes) -> bytes:
    """Decode YAML double-quoted escapes in `content` (fail-closed scan)."""
    _map = {b"0": b"\x00", b"a": b"\x07", b"b": b"\x08", b"t": b"\t", b"\t": b"\t",
            b"n": b"\n", b"v": b"\x0b", b"f": b"\x0c", b"r": b"\r", b"e": b"\x1b",
            b" ": b" ", b'"': b'"', b"/": b"/", b"\\": b"\\", b"N": b"\xc2\x85",
            b"_": b"\xc2\xa0", b"L": b"\xe2\x80\xa8", b"P": b"\xe2\x80\xa9"}
    out = bytearray()
    i = 0
    while i < len(content):
        ch = content[i:i + 1]
        if ch != b"\\" or i + 1 >= len(content):
            out += ch
            i += 1
            continue
        nxt = content[i + 1:i + 2]
        if nxt in (b"x", b"X", b"u", b"U"):
            width = 2 if nxt in (b"x", b"X") else 4 if nxt == b"u" else 8
            hexpart = content[i + 2:i + 2 + width]
            try:
                out += chr(int(hexpart, 16)).encode("utf-8")
            except (ValueError, UnicodeEncodeError):
                out += nxt + hexpart
            i += 2 + width
            continue
        if nxt == b"\n":
            i += 2
            continue
        out += _map.get(nxt, nxt)
        i += 2
    return bytes(out)


def _uuid_text(raw: bytes) -> str | None:
    """A captured (possibly escaped) UUID payload as canonical text, or None."""
    decoded = (_decode_dq(raw) if b"\\" in raw else raw).strip()
    if re.fullmatch(_UUID, decoded, re.I):
        return decoded.decode("ascii").lower()
    return None


def _is_id_key_token(token: bytes) -> bool:
    """True for a quoted token that decodes to the key `id` (any case)."""
    if len(token) < 2 or token[:1] not in (b"'", b'"') or token[-1:] != token[:1]:
        return False
    inner = token[1:-1]
    inner = inner.replace(b"''", b"'") if token[:1] == b"'" else _decode_dq(inner)
    return inner.lower() == b"id"


def _quoted_token_closed(token: bytes) -> bool:
    """True only if `token` really ends at its closing quote (F-111).

    An unterminated quoted token running to EOF can end in an escaped
    `\"` or a doubled `''`, whose last byte equals the opening quote;
    scanning with YAML escape rules distinguishes those from a close.
    """
    if len(token) < 2:
        return False
    quote = token[:1]
    i = 1
    while i < len(token):
        ch = token[i:i + 1]
        if quote == b'"' and ch == b"\\" and i + 1 < len(token):
            i += 2
            continue
        if ch == quote:
            if quote == b"'" and token[i + 1:i + 2] == b"'":
                i += 2
                continue
            return i == len(token) - 1
        i += 1
    return False


def _binary_uuids(data: bytes, lit=None, lit_starts=None) -> set[str]:
    """UUIDs carried by `!!binary` values in `data` (F-110).

    The base64 payload (inline token, or the indented lines of a block
    scalar) decodes to the UUID text; anything that does not decode to
    exactly a UUID is ignored.
    """
    found: set[str] = set()
    # F-122: also the verbatim spelling and named (%TAG) handles, which
    # resolve to the same binary tag; candidates are still only kept
    # when their payload decodes to exactly a UUID.
    # F-123: also the primary-handle spelling `!binary` (`%TAG ! ...`),
    # excluding the `!binary` suffix of `!!binary`.
    _cand: dict[int, re.Match] = {}
    for _pat in (rb"!!binary(?![A-Za-z0-9+/=])",
                 rb"(?<![A-Za-z0-9_!])!binary(?![^\s,\[\]{}#\"'])",
                 rb"!<tag:yaml\.org,2002:binary>",
                 rb"![A-Za-z0-9_-]+![^\s,\[\]{}#\"']*"):
        for _m in re.finditer(_pat, data):
            _cand.setdefault(_m.start(), _m)
    # F-130: shared work budget across every candidate. Without it, many
    # tags sharing one long base64 tail rescan/join/decode that tail per
    # candidate (quadratic); charging every scanned line bounds total
    # work per call (and, via the chunked caller, per chunk).
    _work = 0
    _budget = max(len(data) * 20, 1024 * 1024)

    def _charge(n: int) -> None:
        nonlocal _work
        _work += n
        if _work > _budget:
            # F-126: carry ids already collected so callers can salvage.
            _exc = Refused("corpus binary scan exceeds the CPU budget; "
                           "cannot verify rule-id uniqueness")
            _exc.partial_ids = set(found)  # type: ignore[attr-defined]
            raise _exc

    for m in sorted(_cand.values(), key=lambda _m: _m.start()):
        if lit is not None and _in_literal_ranges(m.start(), lit, lit_starts):
            continue
        pos = m.end()
        line_end = data.find(b"\n", pos)
        if line_end < 0:
            line_end = len(data)
        first = data[pos:line_end].split(b"#", 1)[0].strip()
        # F-124: node properties may sit between tag and payload on the
        # same line (`!!binary &a <b64>`, `!!binary &a >`); skip leading
        # anchor/tag tokens (a base64 payload never starts with &/!).
        while first[:1] in (b"&", b"!"):
            _parts = first.split(None, 1)
            first = _parts[1].strip() if len(_parts) > 1 else b""
        tokens: list[bytes] = []
        if first[:1] in (b">", b"|") or not first:
            p = line_end + 1
            while p < len(data):
                nxt = data.find(b"\n", p)
                end = len(data) if nxt < 0 else nxt
                _charge(end - p + 1)
                line = data[p:end].strip()
                if not line:
                    p = end + 1
                    continue
                # F-124: a property token may precede the payload here too.
                _ltoks = line.split()
                while _ltoks and _ltoks[0][:1] in (b"&", b"!"):
                    _ltoks.pop(0)
                if _ltoks and all(re.fullmatch(rb"[A-Za-z0-9+/=]+", _t) for _t in _ltoks):
                    tokens.extend(_ltoks)
                    p = end + 1
                    continue
                break
        else:
            # F-99: a plain !!binary payload may fold across spaces on
            # the line; join every leading base64 token, not just the
            # first, or the id is missed (fail-open duplicate check).
            for _raw in first.split():
                tok = _raw.strip(b"\"',]}")
                if not re.fullmatch(rb"[A-Za-z0-9+/=]+", tok):
                    break
                tokens.append(tok)
            # F-121: a plain-scalar payload may fold over indented
            # continuation lines; join following more-indented lines
            # that are wholly base64 tokens (a following key at or
            # below the tag line's indent ends the scalar).
            _tag_ls = data.rfind(b"\n", 0, m.start()) + 1
            _tag_indent = _line_indent(data[_tag_ls:line_end])
            _charge(line_end - pos)
            _p = line_end + 1
            while _p < len(data):
                _nxt = data.find(b"\n", _p)
                _end = len(data) if _nxt < 0 else _nxt
                _charge(_end - _p + 1)
                _line = data[_p:_end]
                if not _line.strip():
                    _p = _end + 1
                    continue
                if _line_indent(_line) < _tag_indent:
                    break
                _cont: list[bytes] = []
                _bad = False
                for _raw in _line.split(b" #", 1)[0].split():
                    # F-124: skip a leading property token on this line.
                    if not _cont and _raw[:1] in (b"&", b"!"):
                        continue
                    _tok = _raw.strip(b"\"',]}")
                    if not re.fullmatch(rb"[A-Za-z0-9+/=]+", _tok):
                        _bad = True
                        break
                    _cont.append(_tok)
                if _bad or not _cont:
                    break
                tokens.extend(_cont)
                _p = _end + 1
        if not tokens:
            continue
        payload = b"".join(tokens)
        _charge(len(payload))
        payload += b"=" * (-len(payload) % 4)
        try:
            decoded = base64.b64decode(payload, validate=True).strip()
        except ValueError:
            continue
        if re.fullmatch(_UUID, decoded, re.I):
            found.add(decoded.decode("ascii").lower())
    return found


def _span_uuids(span: bytes) -> set[str]:
    """Every UUID in an anchor span: literal, escaped-quoted, or !!binary."""
    found = {u.decode("ascii").lower() for u in _UUID_RE.findall(span)}
    for m in _UUID_ESC_RE.finditer(span):
        value = _uuid_text(m.group(1))
        if value is not None:
            found.add(value)
    # F-99: a !!binary token inside quoted literal text in the span is
    # prose, not a tag; judge it against the span's literal ranges.
    _lit = _literal_ranges(span)
    try:
        found.update(_binary_uuids(span, _lit, [r[0] for r in _lit]))
    except Refused as _exc:  # F-126: carry already-found span ids
        _exc.partial_ids = set(found) | set(getattr(_exc, "partial_ids", set()) or set())  # type: ignore[attr-defined]
        raise
    return found


def _literal_ranges(text: bytes) -> list[tuple[int, int]]:
    """Ranges whose bytes are literal text, not YAML structure (F-98):
    closed quoted scalars, comments, and block-scalar content lines.
    An `id:`/`*alias`/`&anchor` token starting inside one is prose (e.g.
    `description: "id: <uuid>"`), not a key/edge -- except a quoted key
    token `'id'`, whose colon/value follow structurally. Unterminated
    quotes are not ranges (fail closed: their tail still counts)."""
    ranges: list[tuple[int, int]] = []
    depth = 0
    block_end = -1
    for tok in _FLOW_TOKEN_RE.finditer(text):
        if tok.start() < block_end:
            continue
        if tok.lastgroup == "bindent":
            # F-121: a comment on the block-header line is literal too
            # (a fake &anchor there must not count as structural).
            _cm = re.search(rb"[>|][+-]?\d*[+-]?[ \t]*(#)", tok.group())
            if _cm:
                ranges.append((tok.start() + _cm.start(1), tok.end()))
            if depth == 0:
                start = tok.end()
                if text[start:start + 2] == b"\r\n":
                    start += 2
                elif text[start:start + 1] == b"\n":
                    start += 1
                indent = _effective_block_indent(tok.group(), len(tok.group("bindent")))
                block_end = _block_span_end(text, start, indent)
                ranges.append((start, block_end))
            continue
        token = tok.group()
        if token[:1] in (b"'", b'"'):
            # F-111: only a genuinely closed quote is literal text; an
            # unterminated token ending in an escaped/doubled quote is
            # not, so its tail still counts (fail closed). F-110: a
            # quoted `id` key token (escaped spellings included) stays
            # structural.
            if len(token) >= 2 and _quote_is_scalar_start(text, tok.start()) \
                    and _quoted_token_closed(token) and not _is_id_key_token(token):
                ranges.append((tok.start(), tok.end()))
            continue
        if token[:1] == b"#":
            ranges.append((tok.start(), tok.end()))
            continue
        if token == b"[" or token == b"{":
            if depth == 0 and not _is_flow_opener_value_start(text, tok.start()):
                continue
            depth += 1
        elif token == b"]" or token == b"}":
            depth = max(0, depth - 1)
    return ranges


def _in_literal_ranges(pos: int, ranges: list[tuple[int, int]], starts: list[int]) -> bool:
    idx = bisect.bisect_right(starts, pos) - 1
    return idx >= 0 and pos < ranges[idx][1]


def _flow_depths_at(text: bytes, positions: list[int]) -> dict[int, int]:
    """Flow depth before each position, in one token pass (F-121).

    _flow_depth_before is O(offset) per query, so asking it per anchor
    is quadratic on a file repeating `&a >` lines (one distinct name
    never trips the distinct-anchor cap). One regex token scan (C
    speed) plus a Python step per bracket/quote/comment gives every
    queried depth in O(n + tokens + positions).
    """
    depths: dict[int, int] = {}
    if not positions:
        return depths
    ordered = sorted(set(positions))
    depth = 0
    idx = 0
    block_end = -1
    for tok in _FLOW_TOKEN_RE.finditer(text):
        while idx < len(ordered) and ordered[idx] <= tok.start():
            depths[ordered[idx]] = depth
            idx += 1
        if idx >= len(ordered):
            break
        if tok.start() < block_end:
            continue  # inside a block scalar: literal content, no brackets
        if tok.lastgroup == "bindent":
            if depth == 0:
                start = tok.end()
                if text[start:start + 2] == b"\r\n":
                    start += 2
                elif text[start:start + 1] == b"\n":
                    start += 1
                indent = _effective_block_indent(tok.group(), len(tok.group("bindent")))
                block_end = _block_span_end(text, start, indent)
            continue
        token = tok.group()
        if token == b"[" or token == b"{":
            if depth == 0 and not _is_flow_opener_value_start(text, tok.start()):
                continue  # bracket inside a plain scalar is literal text
            depth += 1
        elif token == b"]" or token == b"}":
            depth = max(0, depth - 1)  # F-101: clamp stray closers
    while idx < len(ordered):
        depths[ordered[idx]] = depth
        idx += 1
    return depths


def _block_sequence_span_end(text: bytes, start: int, indent: int) -> int:
    """End of an indentless block sequence anchored on the previous line:
    `- item` lines may sit at the key's own indent (F-115), but a
    non-sequence line at that indent ends the sequence."""
    pos = start
    while pos < len(text):
        line_end = text.find(b"\n", pos)
        if line_end < 0:
            line_end = len(text)
        line = text[pos:line_end]
        stripped = line.strip()
        if stripped and not stripped.startswith(b"#"):
            line_indent = _line_indent(line)
            if line_indent < indent:
                break
            if line_indent == indent and not stripped.startswith(b"-"):
                break
        pos = line_end + 1
    return pos


def _anchor_value_span_range(text: bytes, anchor_start: int, anchor_end: int,
                             flow_depth: int | None = None) -> tuple[int, int]:
    """(start, end) offsets of the anchored value only (F-74/F-126).

    A same-line scalar/flow value ends at a flow delimiter or comment; a
    block scalar or a value on following indented lines runs to the first
    dedented line, however far away. Searching one fixed window after `&a`
    both borrowed a neighbouring field's UUID and missed a definition more
    than 512 bytes past the anchor token. The end offset lets the chunked
    oversized scan tell a span truncated by the buffer end from a complete
    one (and retain the anchor token for the next chunk).
    """
    line_start = text.rfind(b"\n", 0, anchor_start) + 1
    anchor_line = text[line_start:anchor_start]
    indent = _line_indent(anchor_line)
    # F-91: index the original text instead of copying the whole suffix
    # (`rest = text[anchor_end:]` memcpy per anchor, uncharged by callers).
    newline = text.find(b"\n", anchor_end)
    first = text[anchor_end:] if newline < 0 else text[anchor_end:newline]
    # A block scalar header is > or | alone (plus chomping/indent digits
    # and an optional comment); a plain scalar merely starting with >/|,
    # e.g. `&a >foo`, is a same-line value, not a block scalar (F-89).
    # Inside a flow collection a lone >/| is a plain scalar, not a block
    # header, so following lines must not be borrowed (F-115).
    # F-93: header fullmatch first (cheap), so the O(offset) flow-depth
    # scan is only paid for actual block-header candidates.
    if re.fullmatch(rb"[>|][+-]?\d*[+-]?[ \t]*(?:#[^\n]*)?", first.strip()) and \
            not _in_flow_prefix(anchor_line) and \
            (flow_depth if flow_depth is not None
             else _flow_depth_before(text, anchor_start)) == 0:
        if newline < 0:
            return anchor_end, anchor_end
        start = newline + 1
        return start, _block_span_end(text, start, indent)
    _rest = first.strip()
    while _rest[:1] in (b"!", b"&"):
        _parts = _rest.split(None, 1)
        _rest = _parts[1].strip() if len(_parts) > 1 else b""
    if _rest and not _rest.startswith(b"#"):
        # F-119: a same-line value may continue on following lines -- a
        # multi-line flow collection, a quoted scalar, or a plain-scalar
        # continuation -- so the first newline ends the span only when
        # none of those is open at end of line. The value kind is read
        # after any tag/anchor tokens between &anchor and the value.
        line_end_abs = anchor_end + len(first)
        vpos = anchor_end
        while vpos < line_end_abs:
            while vpos < line_end_abs and text[vpos:vpos + 1] in (b" ", b"\t"):
                vpos += 1
            if text[vpos:vpos + 1] in (b"!", b"&"):
                tok_end = vpos + 1
                while tok_end < line_end_abs and text[tok_end:tok_end + 1] not in (b" ", b"\t"):
                    tok_end += 1
                if tok_end == vpos + 1:
                    break
                vpos = tok_end
                continue
            break
        vchar = text[vpos:vpos + 1] if vpos < len(text) else b""

        def _scan_quoted(i: int, quote: bytes) -> int:
            # Offset just past the closing quote, or len(text).
            while i < len(text):
                ch = text[i:i + 1]
                if quote == b'"' and ch == b"\\" and i + 1 < len(text):
                    i += 2
                    continue
                if ch == quote:
                    if quote == b"'" and text[i + 1:i + 2] == b"'":
                        i += 2
                        continue
                    return i + 1
                i += 1
            return len(text)

        def _scan_flow(i: int, depth: int) -> int:
            # Offset just past the closer balancing `depth` openers.
            while i < len(text):
                ch = text[i:i + 1]
                if ch in (b"'", b'"') and text[i - 1:i] in (b" ", b"\t", b"\n", b",", b"[", b"{", b":", b"-"):
                    i = _scan_quoted(i + 1, ch)
                    continue
                if ch == b"#" and text[i - 1:i] in (b" ", b"\t", b"\n", b",", b"[", b"{"):
                    nl = text.find(b"\n", i)
                    i = len(text) if nl < 0 else nl + 1
                    continue
                if ch in (b"[", b"{"):
                    depth += 1
                elif ch in (b"]", b"}"):
                    depth -= 1
                    if depth == 0:
                        return i + 1
                i += 1
            return len(text)

        if vchar in (b"[", b"{"):
            return anchor_end, _scan_flow(vpos, 0)
        if vchar in (b"'", b'"'):
            return anchor_end, _scan_quoted(vpos + 1, vchar)
        # Plain/other value: end at a flow delimiter/comment outside any
        # quoted scalar on the first line, so a comma/brace inside
        # quotes does not truncate a borrowed UUID in.
        end = len(first)
        # F-133: in block context (flow_depth 0) `,`/closers are plain-scalar
        # text, not delimiters; only an enclosing flow collection ends here.
        _known_depth = flow_depth if flow_depth is not None \
            else _flow_depth_before(text, anchor_start)
        depth = 0  # F-138: commas/closers inside nested flow do not end the span
        active_quote: bytes | None = None
        i = 0
        while i < len(first):
            ch = first[i:i + 1]
            if ch in (b"'", b'"') and (i == 0 or first[i - 1:i] in (b" ", b"\t", b",", b"[", b"{", b":", b"-")):
                active_quote = ch
                i += 1
                while i < len(first):
                    c = first[i:i + 1]
                    if ch == b'"' and c == b"\\" and i + 1 < len(first):
                        i += 2
                        continue
                    if c == ch:
                        if ch == b"'" and first[i + 1:i + 2] == b"'":
                            i += 2
                            continue
                        i += 1
                        active_quote = None
                        break
                    i += 1
                continue
            if ch in (b"[", b"{"):
                depth += 1
            elif ch in (b"]", b"}"):
                if depth == 0 and _known_depth > 0:
                    end = i
                    break
                if depth > 0:
                    depth -= 1
            elif ch == b"," and depth == 0 and _known_depth > 0:
                end = i
                break
            if ch == b" " and first[i:i + 2] == b" #":
                end = i
                break
            i += 1
        if end < len(first) or newline < 0:
            return anchor_end, anchor_end + end
        if active_quote is not None:
            return anchor_end, _scan_quoted(line_end_abs + 1, active_quote)
        if depth > 0:
            return anchor_end, _scan_flow(line_end_abs + 1, depth)
        # Plain-scalar continuation: following lines indented past the
        # anchor line's indent belong to the scalar; a dedented line is
        # the next field. Inside an enclosing flow collection the
        # following lines are sibling elements, not a continuation.
        pos = line_end_abs + 1
        cont_end = pos
        saw_indented = False
        # F-89: jump blank runs via cached nonblank starts (bisect) instead
        # of walking every blank line per anchor; a dedented next nonblank
        # line ends the scan immediately and the same-line span is returned.
        _nb_starts = _nonblank_starts(text)
        _nb_idx = bisect.bisect_left(_nb_starts, pos)
        while _nb_idx < len(_nb_starts):
            _ls = _nb_starts[_nb_idx]
            _le2 = text.find(b"\n", _ls)
            _le2 = len(text) if _le2 < 0 else _le2
            _ind = 0
            while _ls + _ind < _le2 and text[_ls + _ind] in (32, 9):
                _ind += 1
            if _ind <= indent:
                if saw_indented:
                    cont_end = _ls
                break
            saw_indented = True
            cont_end = _le2 + 1 if _le2 < len(text) else len(text)
            _nb_idx += 1
        else:
            if saw_indented:
                cont_end = len(text)
        if saw_indented:
            known = flow_depth if flow_depth is not None else _flow_depth_before(text, anchor_start)
            if known == 0:
                return anchor_end, cont_end
        return anchor_end, anchor_end + end
    if newline >= 0:
        start = newline + 1
        # An indentless block sequence under the anchor line (F-115) starts
        # with `-` at the key indent; _block_span_end would stop there.
        # F-120: blank/comment separator lines may precede the `-` line.
        _is_seq = False
        _probe = start
        while _probe < len(text):
            _le = text.find(b"\n", _probe)
            _le = len(text) if _le < 0 else _le
            _line = text[_probe:_le]
            _stripped = _line.strip()
            if not _stripped:
                _nb = _nonblank_starts(text)
                _bi = bisect.bisect_left(_nb, _probe)
                _probe = _nb[_bi] if _bi < len(_nb) else len(text)
                continue
            if _stripped.startswith(b"#"):
                _probe = _le + 1
                continue
            _is_seq = _stripped.startswith(b"-") and _line_indent(_line) == indent
            break
        if _is_seq:
            return start, _block_sequence_span_end(text, start, indent)
        return start, _following_value_span_end(text, start, indent)
    return anchor_end, anchor_end


def _anchor_value_span(text: bytes, anchor_start: int, anchor_end: int) -> bytes:
    lo, hi = _anchor_value_span_range(text, anchor_start, anchor_end)
    return text[lo:hi]


def _scan_corpus_ids(text: bytes) -> set[str]:
    """UUID-shaped `id:` values in raw corpus bytes (see corpus_rule_ids)."""
    _lit = _literal_ranges(text)
    _lit_starts = [r[0] for r in _lit]
    ids = set()
    for m in _CORPUS_ID_RE.finditer(text):
        if _in_literal_ranges(m.start(), _lit, _lit_starts):
            continue
        _v = _uuid_text(m.group(1))
        if _v is not None:
            ids.add(_v)
    try:
        ids.update(_binary_uuids(text, _lit, _lit_starts))  # F-110: !!binary id values
    except Refused as _refused:  # F-126: salvage directly visible ids
        _refused.partial_ids = set(ids) | set(getattr(_refused, "partial_ids", set()) or set())  # type: ignore[attr-defined]
        raise
    # F-105: a folded plain scalar (or backslash-continued double-quoted
    # scalar) splits the UUID across lines/indented continuations, so the
    # contiguous payload regex misses it; join the id line plus its
    # more-indented continuation lines and search the compacted bytes.
    # F-111: line starts are precomputed once (bisect, not a per-match
    # rfind/slice) and every byte sliced or scanned for a folded join is
    # charged against a total budget (like the anchor-span budget
    # below); many `id:` tokens on one long line otherwise copy and
    # scan the remainder of the line once per token.
    _fold_budget = max(len(text) * 20, 1024 * 1024)
    _fold_work = 0
    _fold_line: int | None = None
    # F-119: build newline offsets lazily on the first folded-id candidate
    # instead of a full-buffer pass (and Python loop per newline) on every
    # call, including calls that later refuse on the anchor cap.
    _fold_nl: list[int] | None = None
    _fold_indents: dict[int, int] = {}
    for m in _CORPUS_ID_PREFIX_RE.finditer(text):
        if _in_literal_ranges(m.start(), _lit, _lit_starts):
            continue
        if _fold_nl is None:
            _fold_nl = [mm.start() for mm in re.finditer(rb"\n", text)]
            _fold_work += len(text)  # F-119: charge the full-buffer scan
            if _fold_work > _fold_budget:
                _exc = Refused("corpus folded-id scan exceeds the CPU budget; "
                               "cannot verify rule-id uniqueness")
                _exc.partial_ids = set(ids)  # type: ignore[attr-defined]
                raise _exc
        _nl_idx = bisect.bisect_left(_fold_nl, m.start())
        _ls = _fold_nl[_nl_idx - 1] + 1 if _nl_idx else 0
        # F-98: folded work is cumulative across lines. Resetting per
        # distinct line wiped even the one-time len(text) newline-index
        # charge, so each line could spend up to the full budget anew
        # (remainder + up to 2048 continuation bytes), summing to
        # O(lines * budget) within the corpus cap.
        _kindent = _fold_indents.get(_ls)
        if _kindent is None:
            _kindent = 0
            while _ls + _kindent < m.start() and text[_ls + _kindent] in b" \t":
                _kindent += 1
            _fold_indents[_ls] = _kindent
        _le = text.find(b"\n", m.end())
        _le = len(text) if _le < 0 else _le
        _fold_work += _le - m.end()
        if _fold_work > _fold_budget:
            _exc = Refused("corpus folded-id scan exceeds the CPU budget; "
                           "cannot verify rule-id uniqueness")
            _exc.partial_ids = set(ids)  # type: ignore[attr-defined]
            raise _exc
        _parts = [text[m.end():_le]]
        _total = len(_parts[0])
        _pos = _le + 1
        while _pos < len(text) and _total <= 2048:
            _nle = text.find(b"\n", _pos)
            _nend = len(text) if _nle < 0 else _nle
            _fold_work += _nend - _pos + 1
            if _fold_work > _fold_budget:
                _exc = Refused("corpus folded-id scan exceeds the CPU budget; "
                               "cannot verify rule-id uniqueness")
                _exc.partial_ids = set(ids)  # type: ignore[attr-defined]
                raise _exc
            _line = text[_pos:_nend]
            if _line.strip() and _line_indent(_line) <= _kindent:
                break
            if not _line.strip():
                # F-88: jump the whole blank run in one bisect (one
                # collapsed blank part preserves the single-space fold
                # separator); rescanning it per id: prefix was quadratic.
                _nb = _nonblank_starts(text)
                _bi = bisect.bisect_left(_nb, _pos)
                _parts.append(b"")
                if _bi >= len(_nb):
                    break
                _pos = _nb[_bi]
                continue
            _parts.append(_line)
            _total += len(_line)
            _pos = _nend + 1
        _stripped = [p.strip() for p in _parts]
        # F-112: YAML folding joins lines with a single space, so a UUID
        # split across plain/quoted lines is not a UUID; only a
        # backslash-continued line joins with no separator.
        _joined_parts: list[bytes] = []
        _cont_prev = False
        for _p in _stripped:
            _cont = _p.endswith(b"\\")
            if _joined_parts and not _cont_prev:
                _joined_parts.append(b" ")
            _joined_parts.append(_p[:-1] if _cont else _p)
            _cont_prev = _cont
        _joined = b"".join(_joined_parts)
        for _um in _UUID_ESC_RE.finditer(_joined):
            _v = _uuid_text(_um.group(1))
            if _v is not None:
                ids.add(_v)
    # F-72: index anchor spans once (O(n)) instead of searching the whole
    # text per recursive alias step (O(n^2)); memoise positive resolutions
    # and bound the anchor count so CPU stays bounded with the byte cap.
    anchor_spans: dict[bytes, list[tuple[int, bytes]]] = {}
    anchor_matches = [m for m in _ANCHOR_RE.finditer(text)
                      if not _in_literal_ranges(m.start(), _lit, _lit_starts)]
    # F-121: cap total occurrences (not just distinct names -- a file
    # repeating `&a >` has one distinct name and paid O(offset) flow
    # scans per anchor), precompute flow depths in one pass, and budget
    # total span bytes inside the scan (the byte budgets between chunk
    # buffers never bounded work within one _scan_corpus_ids call).
    if len(anchor_matches) > 100_000:
        # F-100: fail closed. Returning only directly-visible ids would
        # let an aliased duplicate id past the cap-check admit a draft.
        # F-120: carry the direct ids already found so the oversized
        # chunked fallback can salvage them instead of discarding them.
        _exc = _AnchorCapRefused("corpus anchor scan exceeds the anchor cap; "
                                  "cannot verify rule-id uniqueness")
        _exc.partial_ids = set(ids)  # type: ignore[attr-defined]
        raise _exc
    # F-119: refuse on distinct-anchor count before the full-buffer
    # _flow_depths_at scan / per-anchor span builds below.
    if len({m.group(1) for m in anchor_matches}) > 20_000:
        _exc = _AnchorCapRefused("corpus anchor scan exceeds the anchor cap; "
                                  "cannot verify rule-id uniqueness")
        _exc.partial_ids = set(ids)  # type: ignore[attr-defined]
        raise _exc
    _span_budget = max(len(text) * 20, 1024 * 1024)
    # F-119: charge the already-paid full-buffer _literal_ranges scan and
    # the _flow_depths_at scan below against the span budget.
    _span_work = len(text)
    _depths = _flow_depths_at(text, [m.start() for m in anchor_matches])
    _span_work += len(text)
    if _span_work > _span_budget:
        _exc = Refused("corpus anchor scan exceeds the CPU budget; "
                       "cannot verify rule-id uniqueness")
        _exc.partial_ids = set(ids)  # type: ignore[attr-defined]
        raise _exc
    for anchor in anchor_matches:
        if len(anchor_spans) > 20_000:
            _exc = _AnchorCapRefused("corpus anchor scan exceeds the anchor cap; "
                                      "cannot verify rule-id uniqueness")
            _exc.partial_ids = set(ids)  # type: ignore[attr-defined]
            raise _exc
        _lo, _hi = _anchor_value_span_range(
            text, anchor.start(), anchor.end(), _depths.get(anchor.start()))
        _span_work += _hi - _lo
        if _span_work > _span_budget:
            # Round2 F-96: carry direct ids found so far, like the anchor-cap raises.
            _exc = Refused("corpus anchor scan exceeds the CPU budget; "
                           "cannot verify rule-id uniqueness")
            _exc.partial_ids = set(ids)  # type: ignore[attr-defined]
            raise _exc
        anchor_spans.setdefault(anchor.group(1), []).append((_lo, text[_lo:_hi]))
    cache: dict[bytes, set[str]] = {}
    _resolve_work = [0]

    def _resolve(name: bytes) -> set[str]:
        # F-91/F-92: collect UUIDs from *every* span for every reachable
        # anchor (position-insensitive over-approximation: a redefined
        # anchor's earlier UUID must not be missed), following
        # alias-to-alias chains (&a [*b], &b <uuid>) transitively.
        # Iterative BFS with a visited set: no recursion depth bound, no
        # exponential re-exploration of branching DAGs, memoised
        # (including empty) results for repeated top-level names.
        if name in cache:
            return cache[name]
        found: set[str] = set()
        visited: set[bytes] = set()
        stack = [name]
        while stack:
            current = stack.pop()
            if current in visited:
                continue
            visited.add(current)
            for _off, span in anchor_spans.get(current, []):
                _resolve_work[0] += len(span)
                if _resolve_work[0] > _span_budget:
                    # Round2 F-96: carry direct/resolved-so-far ids so the
                    # caller salvages them instead of discarding `ids`.
                    _p = set(ids) | set(found)
                    for _v in cache.values():
                        _p.update(_v)
                    _exc = Refused("corpus anchor scan exceeds the CPU budget; "
                                   "cannot verify rule-id uniqueness")
                    _exc.partial_ids = _p  # type: ignore[attr-defined]
                    raise _exc
                try:
                    uuids = _span_uuids(span)
                except Refused as _refused:  # F-126: salvage ids/resolved-so-far
                    _p = set(ids) | set(found) | set(getattr(_refused, "partial_ids", set()) or set())
                    for _v in cache.values():
                        _p.update(_v)
                    _refused.partial_ids = _p  # type: ignore[attr-defined]
                    raise
                if uuids:
                    found.update(uuids)
                # F-98/F-95: alias/anchor tokens inside literal text are
                # prose, judged by full-text literal ranges at the span's
                # real offset (a substring re-scan loses block context).
                stack.extend(m.group(1) for m in _ALIAS_TOKEN_RE.finditer(span)
                             if not _in_literal_ranges(_off + m.start(), _lit, _lit_starts))
                stack.extend(m.group(1) for m in _ANCHOR_RE.finditer(span)
                             if not _in_literal_ranges(_off + m.start(), _lit, _lit_starts))
        cache[name] = found
        return found

    for m in _CORPUS_ALIAS_RE.finditer(text):
        if not _in_literal_ranges(m.start(), _lit, _lit_starts):
            ids.update(_resolve(m.group(1)))
    return ids


def _clear_nonblock(handle: IO[bytes]) -> bool:
    # F-6: _open_corpus_file sets O_NONBLOCK against a FIFO swap at open;
    # once the handle is verified regular, clear it so reads block to
    # real EOF instead of returning spuriously empty/short.
    # F-16: fail closed -- return False when the flag cannot be cleared
    # or verified (no real fileno, fcntl failure), so callers refuse /
    # credit no ids instead of treating short reads as EOF.
    try:
        import fcntl
        _fd = handle.fileno()
        _fl = fcntl.fcntl(_fd, fcntl.F_GETFL)
        fcntl.fcntl(_fd, fcntl.F_SETFL, _fl & ~os.O_NONBLOCK)
        return not fcntl.fcntl(_fd, fcntl.F_GETFL) & os.O_NONBLOCK
    except Exception:
        return False


def _direct_ids(handle: IO[bytes], size_at_open: int | None = None,
                stat_at_open: tuple[int, int, int, int, int] | None = None) -> set[str]:
    """Every `id: <uuid>` written directly in the verified prefix.

    Over-approximates on purpose (literal blocks count too): it only runs
    for a file whose full scan gave up, where a spare refusal is the safe
    direction. F-1/F-2: never reads past `size_at_open` (and at most
    MAX_DIRECT_SCAN_BYTES), and discards everything if the handle's
    identity/size moved during the pass, so ids from content appended
    after the verified snapshot can never be injected.
    """
    if not isinstance(size_at_open, int):
        return set()
    # F-17: identity must be pinned, as in corpus_rule_ids; an unverified
    # handle (stat_at_open None) credits no ids.
    if stat_at_open is None:
        return set()
    # F-12: refuse salvage that cannot cover the whole verified prefix;
    # scanning only the first MAX_DIRECT_SCAN_BYTES of a larger file
    # would silently miss ids past the cap while passing total==_bound.
    if size_at_open > MAX_DIRECT_SCAN_BYTES:
        return set()
    if not _clear_nonblock(handle):  # F-16: short reads are not EOF
        return set()
    _bound = size_at_open
    found: set[str] = set()
    try:
        _seek_ret = handle.seek(0)
        if isinstance(_seek_ret, int) and _seek_ret != 0:
            return set()
        _tell = getattr(handle, "tell", None)
        if _tell is not None and _tell() != 0:
            return set()
    except (OSError, ValueError, AttributeError):
        return set()
    tail = b""
    total = 0
    while total < _bound:
        chunk = handle.read(min(64 * 1024, _bound - total))
        if not chunk:
            break
        total += len(chunk)
        buffer = tail + chunk
        for match in _CORPUS_ID_RE.finditer(buffer):
            value = _uuid_text(match.group(1))
            if value is not None:
                found.add(value)
        tail = buffer[-4 * _SCAN_OVERLAP:]
    if total != _bound:
        return set()
    if _handle_identity(handle) != stat_at_open:
        return set()
    return found


def _suffix_is_filler_or_partial(suffix: bytes | memoryview) -> bool:
    """True if `suffix` is only filler, or filler ending in a partial UUID.

    A comment is filler (`#...` to end of line) and the UUID may sit on
    the next line or be followed by the chunk-ending newline, so besides
    the whole-suffix fullmatch, split a trailing partial UUID off and
    require everything before it to be filler (F-73).
    """
    if _FILLER_ONLY_RE.fullmatch(suffix) or _FILLER_OR_PARTIAL_UUID_RE.fullmatch(suffix):
        return True
    # Trailing-ws trim by backward scan (no copy; F-121: suffix may be a
    # memoryview over the whole buffer, copied per id: candidate).
    # F-112: a `[ \t\r\n]*\Z` regex search retries a long whitespace run
    # at every offset when the suffix ends in non-ws (O(run^2)); scanning
    # back over only the trailing run is linear and finds the same cut.
    _trim_end = len(suffix)
    while _trim_end > 0 and suffix[_trim_end - 1] in b" \t\r\n":
        _trim_end -= 1
    if _trim_end < len(suffix) and _FILLER_OR_PARTIAL_UUID_RE.fullmatch(suffix[:_trim_end]):
        return True
    # Bound the partial-UUID search to the tail window (a partial UUID
    # is <=36 chars; a longer trailing-ws run is handled above), so a
    # buffer repeating `id:` pays O(window), not O(suffix), per match.
    _win = max(0, len(suffix) - 512)
    m = _PARTIAL_END_RE.search(suffix[_win:])
    if m:
        prefix = suffix[:_win + m.start()]
        if _FILLER_ONLY_RE.fullmatch(prefix):
            return True
    return False


def _compressed_filler_tail(suffix: bytes) -> bytes:
    """Bounded retention for an over-long filler run after `id:` (F-110).

    The filler between `id:` and its UUID can be arbitrarily long
    (comments/whitespace), so retaining it verbatim can exceed
    MAX_CORPUS_RULE_BYTES on a later chunk (retained overlap + 64KiB)
    even though the UUID is only a chunk away. Keep just the last
    _SCAN_OVERLAP bytes, prefixed by `id:` plus a synthetic restart
    of whatever filler token the cut lands in (a comment `#`, a tag
    `!!`, an anchor `&`, a block header, or whitespace), so the next
    chunk's filler/UUID continuation still matches the `id:` regex
    exactly as the untruncated run would. The length of the filler
    alone therefore never refuses; only a UUID genuinely outside
    every retained buffer (handled by the anchor branch / chunk
    scans) can be missed, which the per-chunk scans cover.
    """
    cut = max(0, len(suffix) - _SCAN_OVERLAP)
    synth = b""
    # F-117: _FILLER matches one whitespace byte per token, so iterating it
    # from 0 cost ~1M Python iterations per 1MiB space run. Coalesce
    # whitespace runs and start at the cut's line: a non-whitespace filler
    # token containing `cut` cannot start before that line (comments end
    # at the newline; tags/anchors/block headers exclude whitespace), and
    # a whitespace token there yields the same synth as the old scan.
    _coalesced = re.compile(
        rb"(?:\s+|#[^\n]*|!{1,2}[^\s,\[\]{}!]+|%[^\s,\[\]{}]+"
        rb"|&[^\s,\[\]{}]+|[>|][+-]?\d*[+-]?)")
    _line_start = suffix.rfind(b"\n", 0, cut + 1) + 1
    for tok in _coalesced.finditer(suffix, _line_start):
        if tok.end() <= cut:
            continue
        if tok.start() > cut:
            break  # cut is in the partial-UUID tail after the filler
        token = tok.group()
        if tok.start() == cut:
            synth = b""  # retained tail already starts with the whole token
        elif token.startswith(b"#"):
            synth = b"#"
        elif token.startswith(b"!!"):
            synth = b"!" * min(cut - tok.start(), 2)
        elif token.startswith(b"!"):
            synth = b"!" * min(cut - tok.start(), 1)
        elif token.startswith(b"&"):
            synth = b"&"
        elif token[:1] in (b">", b"|"):
            synth = token[:1]
        else:
            synth = b" "
        break
    return b"id:" + synth + suffix[cut:]


def _next_overlap(buffer: bytes) -> bytes:
    """Tail to carry into the next chunk: the last _SCAN_OVERLAP bytes,
    extended back to an unmatched `id:` whose filler (whitespace/comments/
    tags/block header) runs past the overlap -- including filler ending in
    a partial UUID cut by this boundary -- so a UUID after a >256-byte
    gap straddling a chunk boundary still has its `id:` prefix. Retention
    is capped at MAX_CORPUS_RULE_BYTES."""
    tail = max(0, len(buffer) - _SCAN_OVERLAP)
    start = tail
    compressed_filler: bytes | None = None
    compressed_start: int | None = None
    # The retained prefix is the last qualifying `id:` (later matches
    # overwrote earlier ones), so scan candidates backwards and stop at
    # the first that qualifies instead of fitting every suffix (F-78).
    # F-121: one UUID pass for the whole buffer; a suffix contains a
    # UUID iff the last UUID starts at/after it (a UUID cannot span the
    # `id:` colon), instead of a UUID search + suffix copy per match.
    # F-125: no last-UUID shortcut -- a UUID inside filler (e.g. a
    # comment) must not skip the filler-or-partial check below.
    _view = memoryview(buffer)
    for m in reversed(list(_CORPUS_ID_PREFIX_RE.finditer(buffer))):
        # F-114: retention cap is MAX+1 bytes (the first read is MAX+1), so
        # an `id:` at offset 0 with ~1MiB of filler must not be skipped by
        # a floor of len-MAX (=1 on the first buffer).
        if m.start() >= tail:
            continue
        if _suffix_is_filler_or_partial(_view[m.end():]):
            if len(buffer) - m.start() > MAX_CORPUS_RULE_BYTES + 1:
                # F-110: long filler alone must not refuse (buffer here is
                # retained overlap + a 64KiB chunk, so this length is not
                # the gap to the UUID). Retain a compressed filler tail
                # instead; the next chunk is then scanned against `id:`.
                compressed_filler = _compressed_filler_tail(bytes(_view[m.end():]))
                compressed_start = m.start()
            start = m.start()
            break
    # F-126: also retain from an anchor whose value span runs to the buffer
    # end (block scalar / following-line value split across chunks), so the
    # next chunk rescans the whole span instead of only continuation lines
    # with no `&anchor` token to attach them to. Earliest such anchor wins.
    # F-134: retain only the *latest* anchor whose span reaches the buffer
    # end (an earlier unrelated/resolved anchor needlessly forces up to
    # MAX bytes of overlap -- rescanned every 64KiB chunk -- for each chunk).
    # F-102: latest qualifying anchor wins -- scan backwards, stop at first.
    # F-121: ignore anchor tokens in literal text (comments, quoted or
    # block-scalar content), as _scan_corpus_ids/_collect do; a fake
    # anchor there must not become the latest qualifying anchor and
    # orphan the real block anchor's continuation.
    # F-119: only pay the full-buffer literal/flow scans when an anchor
    # token exists at all, and charge both scans to the span-work budget
    # below (_awork) instead of charging bytes only.
    _raw_anchor_matches = list(_ANCHOR_RE.finditer(buffer))
    _scan_charge = 0
    if _raw_anchor_matches:
        _lit = _literal_ranges(buffer)
        _lit_starts = [r[0] for r in _lit]
        _anchor_matches = [m for m in _raw_anchor_matches
                           if not _in_literal_ranges(m.start(), _lit, _lit_starts)]
        _adepths = _flow_depths_at(buffer, [x.start() for x in _anchor_matches])
        # F-123: charge per anchor/literal token (each drives literal
        # filtering, flow-depth and span work beyond the byte scan),
        # not bytes only: 2*len could never exceed max(8*len, 1MiB),
        # so this refusal was dead code.
        _scan_charge = 2 * len(buffer) + 32 * (len(_raw_anchor_matches) + len(_lit))
        if _scan_charge > max(len(buffer) * 8, 1024 * 1024):
            raise Refused("corpus anchor scan exceeds the CPU budget; "
                          "cannot verify rule-id uniqueness")
    else:
        _anchor_matches = []
        _adepths = {}

    def _structural(am) -> bool:
        # A following-line block or flow value can really contain the
        # later anchor; a block-scalar/plain/quoted span's following
        # lines are literal content, and an anchor token there is fake.
        _le = buffer.find(b"\n", am.end())
        _first = buffer[am.end():len(buffer) if _le < 0 else _le].strip()
        while _first[:1] in (b"!", b"&"):
            _parts = _first.split(None, 1)
            _first = _parts[1].strip() if len(_parts) > 1 else b""
        return not _first or _first[:1] in (b"[", b"{")

    def _synthetic_anchor(am) -> bytes:
        # F-116: a synthetic `&name` + value-kind header line replacing
        # the real token dropped by the retention floor, so the next
        # chunk's span for this anchor still covers the retained tail
        # (and the new chunk) instead of orphaning its continuation.
        _le = buffer.find(b"\n", am.end())
        first = buffer[am.end():len(buffer) if _le < 0 else _le].strip()
        while first[:1] in (b"!", b"&"):
            _parts = first.split(None, 1)
            first = _parts[1].strip() if len(_parts) > 1 else b""
        if re.fullmatch(rb"[>|][+-]?\d*[+-]?[ \t]*(?:#[^\n]*)?", first):
            return b"&" + am.group(1) + b" " + first.split(b"#")[0].strip() + b"\n"
        if first[:1] in (b"[", b"{", b"'", b'"'):
            return b"&" + am.group(1) + b" " + first[:1] + b"\n"
        if first and not first.startswith(b"#"):
            return b"&" + am.group(1) + b" x\n"
        return b"&" + am.group(1) + b"\n"

    _latest = None
    _floored_am = None
    _encloser = None
    _earliest_qual = None  # F-118: earliest span reaching buffer end
    _awork = _scan_charge
    _seen_qual = 0
    _seen_total = 0
    for am in reversed(_anchor_matches):
        # F-100: cap total anchor occurrences examined, not only
        # qualifying ones / span work (dense tiny anchors otherwise
        # rescan per chunk to a quadratic CPU blow-up).
        _seen_total += 1
        if _seen_total > 100_000:
            raise Refused("corpus anchor scan exceeds the anchor cap; "
                          "cannot verify rule-id uniqueness")
        if am.start() >= start:
            continue
        _lo, _hi = _anchor_value_span_range(buffer, am.start(), am.end(), _adepths.get(am.start()))
        # F-99: charge the scanned extent, not just the returned span:
        # _anchor_value_span_range may walk following lines (continuation
        # / block / blank-run scans) and then return a short span, e.g.
        # a plain value discarded in flow context after the walk.
        _scan_end = _hi
        _nb = _nonblank_starts(buffer)
        _nbi = bisect.bisect_left(_nb, _hi)
        _aind = _line_indent(buffer[buffer.rfind(b"\n", 0, am.start()) + 1:am.start()])
        while _nbi < len(_nb):
            _ls2 = _nb[_nbi]
            _le2 = buffer.find(b"\n", _ls2)
            _le2 = len(buffer) if _le2 < 0 else _le2
            _scan_end = max(_scan_end, _le2)
            if _line_indent(buffer[_ls2:_le2]) <= _aind:
                break
            _nbi += 1
        _awork += _scan_end - am.start()
        if _awork > max(len(buffer) * 8, 1024 * 1024):
            # F-119: fail closed like the other corpus caps; breaking
            # would never examine earlier encloser/floored anchors.
            raise Refused("corpus anchor scan exceeds the CPU budget; "
                          "cannot verify rule-id uniqueness")
        if _seen_qual > 2000:
            raise Refused("corpus anchor scan exceeds the anchor cap; "
                          "cannot verify rule-id uniqueness")
        if _hi < len(buffer):
            continue
        _seen_qual += 1
        if _latest is not None and am.start() < len(buffer) - (MAX_CORPUS_RULE_BYTES + 1):
            # F-105: a non-latest qualifying span below the retention floor
            # would be dropped (only the latest/enclosing span is retained);
            # a pending alias for it could lose its UUID, so refuse.
            raise Refused("corpus anchor scan exceeds retention; "
                          "cannot verify rule-id uniqueness")
        if _latest is None:
            # F-100: cap retention at the bound instead of refusing every
            # draft; the retained tail is still scanned next chunk.
            _bound = len(buffer) - (MAX_CORPUS_RULE_BYTES + 1)
            if am.start() < _bound:
                _floored_am = am
            _latest = max(am.start(), _bound)
            continue
        # F-120: keep scanning past the latest qualifying anchor for
        # the nearest structural encloser that also reaches the buffer
        # end; retaining only the nested anchor loses the enclosing
        # value's following sibling lines (which may hold the UUID).
        if (am.start() < _latest and _lo <= _latest < _hi and _structural(am)
                and len(buffer) - am.start() <= MAX_CORPUS_RULE_BYTES + 1):
            _encloser = am.start()
            # No break (F-105): keep scanning for dropped floored spans.
        # F-118: a non-structural earlier qualifying anchor must not be
        # silently dropped; retain from the earliest such anchor.
        if _earliest_qual is None or am.start() < _earliest_qual:
            _earliest_qual = am.start()
    if _encloser is not None:
        start = _encloser
    elif _latest is not None:
        start = _latest
        if _earliest_qual is not None and _earliest_qual < start:
            start = _earliest_qual
    if _floored_am is not None and _encloser is None and _latest is not None and start == _latest:
        # F-116: the anchor token itself fell below the retention
        # floor; prepend a synthetic token (same name/kind) so the
        # retained tail still attaches to its pending alias.
        prefix = _synthetic_anchor(_floored_am) + b" "
        _retain_from = max(start, len(buffer) - (MAX_CORPUS_RULE_BYTES + 1 - len(prefix)))
        if compressed_filler is not None and compressed_start is not None and compressed_start >= _retain_from:
            combined = prefix + buffer[_retain_from:compressed_start] + compressed_filler
            return combined if len(combined) <= MAX_CORPUS_RULE_BYTES + 1 else prefix + compressed_filler
        if compressed_filler is not None and compressed_start is not None and compressed_start >= start:
            return prefix + compressed_filler
        if compressed_filler is not None and compressed_start is not None:
            # F-112: the retained anchor start lies after the id: the
            # compressed filler must still lead, or the next chunk loses
            # the direct-id context and misses the UUID.
            combined = prefix + compressed_filler + buffer[_retain_from:]
            return combined if len(combined) <= MAX_CORPUS_RULE_BYTES + 1 else prefix + compressed_filler
        return prefix + buffer[_retain_from:]
    if compressed_filler is not None and compressed_start is not None:
        if start == compressed_start:
            return compressed_filler
        if start > compressed_start:
            # F-112: keep the id: context ahead of the retained anchor tail.
            combined = compressed_filler + buffer[start:]
            return combined if len(combined) <= MAX_CORPUS_RULE_BYTES + 1 else compressed_filler
        if start < compressed_start:
            # F-114: an earlier qualifying anchor must not discard the
            # compressed filler; keep anchor prefix + compressed tail
            # bounded, else keep the compressed tail (id context wins).
            combined = buffer[start:compressed_start] + compressed_filler
            return combined if len(combined) <= MAX_CORPUS_RULE_BYTES + 1 else compressed_filler
    return buffer[start:]


def _open_corpus_file(path: Path) -> IO[bytes]:
    """Open a corpus entry for reading without blocking or following a link.

    F-88: O_NONBLOCK so a file swapped for a FIFO between the caller's stat
    and this open cannot block here; the fstat mode check then refuses it
    before any read. F-117: O_NOFOLLOW closes the lstat-to-open swap into a
    symlink (ELOOP surfaces as a cannot-read refusal).
    """
    def _opener(name: str, flags: int) -> int:
        return os.open(name, flags | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0))

    return open(path, "rb", opener=_opener)


def _handle_identity(handle: IO[bytes]) -> tuple[int, int, int, int, int] | None:
    """(dev, ino, size, mtime, ctime) of an open handle, or None if fstat fails."""
    try:
        info = os.fstat(handle.fileno())
        return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
    except (OSError, AttributeError, ValueError):
        return None


def _scan_oversized_rule(path: Path, handle: IO[bytes], text: bytes, size_at_open: int | None,
                         stat_at_open: tuple[int, int, int, int, int] | None, ids: set[str]) -> None:
    """Collect ids from a corpus file too large to parse, chunk by chunk.

    `text` is the first bounded read from `handle`. Adds what it finds to
    `ids`; refuses if the file changes while it is read.
    """
    # F-2/F-13: a failed seek at open (size None) falls back to the
    # fstat identity's size, as corpus_rule_ids derives it; only when
    # neither seek nor fstat pins a size/identity is this a fail-closed
    # Refused, never a TypeError from arithmetic on None below.
    if not isinstance(size_at_open, int) and stat_at_open is not None:
        size_at_open = stat_at_open[2]
    if not isinstance(size_at_open, int):
        _ident = _handle_identity(handle)
        if _ident is not None:
            stat_at_open = _ident
            size_at_open = _ident[2]
    if not isinstance(size_at_open, int) or stat_at_open is None:
        raise Refused(f"corpus rule {path.name}: changed size during scan; "
                      "cannot verify rule-id uniqueness")
    if not _clear_nonblock(handle):  # F-16: every read below blocks to EOF
        raise Refused(f"corpus rule {path.name}: changed size during scan; "
                      "cannot verify rule-id uniqueness")
    print(f"warning: skipping oversized corpus rule {path} "
          f"(larger than {MAX_CORPUS_RULE_BYTES} bytes)")
    # Scan the whole file in bounded chunks (with overlap so an id
    # straddling a chunk boundary is still seen): padding before
    # the id must not push it past the first bounded read.
    # F-92: a scan/overlap/collect refusal on this
    # oversized legacy file skips only this file (with a
    # warning) instead of refusing every draft.
    _scan_failed = [False]

    def _scan_failed_warn(exc: Refused) -> None:
        _scan_failed[0] = True
        print(f"warning: skipping oversized corpus rule {path} ({exc})")

    def _try_scan(buf: bytes) -> None:
        if _scan_failed[0]:
            return
        try:
            ids.update(_scan_corpus_ids(buf))
        except _AnchorCapRefused as exc:
            # F-104: fail closed. A duplicate alias past the
            # cap in this chunk must not be admitted just
            # because later chunks scan cleanly.
            ids.update(getattr(exc, "partial_ids", set()) or set())
            _scan_failed_warn(exc)
        except Refused as exc:
            ids.update(getattr(exc, "partial_ids", set()) or set())
            _scan_failed_warn(exc)

    def _try_overlap(buf: bytes) -> bytes:
        if _scan_failed[0]:
            return b""
        try:
            return _next_overlap(buf)
        except Refused as exc:
            # F-89: fail closed (_scan_failed -> post-loop
            # Refused, F-92). Falling back to buf[-256:]
            # drops an unmatched `id:`/partial UUID and the
            # enclosing anchor span straddling the boundary,
            # silently losing a duplicate id.
            _scan_failed_warn(exc)
            return b""

    def _try_collect(buf: bytes) -> None:
        if _scan_failed[0]:
            return
        try:
            _collect(buf)
        except Refused as exc:
            ids.update(getattr(exc, "partial_ids", set()) or set())  # F-126
            _scan_failed_warn(exc)

    _try_scan(text)
    overlap = _try_overlap(text)
    # F-105: an `id: *anchor` whose definition lands in a
    # different chunk (forward or backward) must still
    # resolve: collect refs and anchor UUIDs across chunks.
    pending_aliases: set[bytes] = set()
    anchor_uuids: dict[bytes, set[str]] = {}
    anchor_aliases: dict[bytes, list[bytes]] = {}
    _collect_work = [0]
    _collect_budget = max(size_at_open, MAX_CORPUS_RULE_BYTES) * 20
    # F-93: no incomplete-scan flag is needed -- _collect
    # raises on budget excess and _try_collect/_scan_failed
    # skip this oversized file (F-92); an incomplete graph
    # is never resolved because the skip check below
    # continues before _resolve_chunked is called.

    def _collect(buf: bytes) -> None:
        _clit = _literal_ranges(buf)
        _clit_starts = [r[0] for r in _clit]
        for m in _CORPUS_ALIAS_RE.finditer(buf):
            if not _in_literal_ranges(m.start(), _clit, _clit_starts):
                pending_aliases.add(m.group(1))
        _matches = [m for m in _ANCHOR_RE.finditer(buf)
                    if not _in_literal_ranges(m.start(), _clit, _clit_starts)]
        _cdepths = _flow_depths_at(buf, [x.start() for x in _matches])
        for am in _matches:
            # F-91: accumulate (never replace/pop) across
            # redefinitions and overlapping buffers, so an
            # anchor redefined with a different UUID still
            # contributes every UUID/edge seen.
            _lo, _hi = _anchor_value_span_range(
                buf, am.start(), am.end(), _cdepths.get(am.start()))
            _collect_work[0] += _hi - _lo
            if _collect_work[0] > _collect_budget:
                # F-113: fail closed. Returning early (and
                # resolving the incomplete graph) silently
                # drops cross-chunk aliased ids.
                raise Refused(f"corpus rule {path.name}: anchor scan exceeds the CPU budget; "
                              "cannot verify rule-id uniqueness")
            span = buf[_lo:_hi]
            uuids = _span_uuids(span)
            if uuids:
                anchor_uuids.setdefault(am.group(1), set()).update(uuids)
            # F-103: alias edges count even with UUIDs present.
            # F-120: nested anchor definitions are edges too.
            # F-95: judge edges by buffer literal ranges at
            # the span offset, not a context-free substring.
            targets = ([m.group(1) for m in _ALIAS_TOKEN_RE.finditer(span)
                         if not _in_literal_ranges(_lo + m.start(), _clit, _clit_starts)]
                       + [m.group(1) for m in _ANCHOR_RE.finditer(span)
                          if not _in_literal_ranges(_lo + m.start(), _clit, _clit_starts)])
            if targets:
                anchor_aliases.setdefault(am.group(1), []).extend(targets)
            elif not uuids and am.group(1) not in anchor_uuids and am.group(1) not in anchor_aliases:
                anchor_aliases[am.group(1)] = targets

    _try_collect(text)
    read_total = len(text)
    # F-72/F-119: charge each buffer 4x for the repeated
    # literal/flow/anchor scans in scan+collect+overlap.
    scanned_total = len(text) * 4
    while read_total < size_at_open:
        if _scan_failed[0]:
            break
        chunk = handle.read(64 * 1024)
        if not chunk:
            break
        # F-118: a short read is not a chunk boundary;
        # fill to 64KiB (or size_at_open) before scanning,
        # else scanned_total charges len(buffer) per tiny
        # read and trips the CPU budget, skipping the file.
        while len(chunk) < 64 * 1024 and read_total + len(chunk) < size_at_open:
            _want = min(64 * 1024 - len(chunk), size_at_open - read_total - len(chunk))
            _more = handle.read(_want)
            if not _more:
                break
            chunk += _more
        read_total += len(chunk)
        buffer = overlap + chunk
        scanned_total += len(buffer) * 4  # F-119: see above
        if scanned_total > max(size_at_open, MAX_CORPUS_RULE_BYTES) * 20:
            _scan_failed_warn(Refused(
                f"corpus rule {path.name}: scan exceeds the CPU budget"))
            break
        _try_scan(buffer)
        _try_collect(buffer)
        overlap = _try_overlap(buffer)
    if _scan_failed[0]:
        # F-115: an oversized legacy file whose chunked scan
        # cannot finish within caps is skipped with the
        # warning already printed (salvaged partial ids
        # kept), never refusing every draft. Non-oversized
        # scans still fail closed below/outside this branch.
        # F-135: a plainly written `id:` later in the file
        # must still block its reuse, so finish with a
        # linear pass that resolves no anchors.
        ids.update(_direct_ids(handle, size_at_open, stat_at_open))
        return
    # F-134/F-89: a file that shrank mid-scan truncates the
    # scan silently, and a file that grew past size_at_open
    # (e.g. after the seek but before/during the first read)
    # leaves a tail the size_at_open-bounded loop never
    # scans -- fail closed on either change instead of
    # admitting on a partial corpus view.
    if read_total != size_at_open:  # F-113: never skipped
        raise Refused(f"corpus rule {path.name}: changed size during scan; "
                      "cannot verify rule-id uniqueness")
    # F-94: the loop stops at size_at_open, so an append
    # during the scan leaves read_total == size_at_open
    # while the file is now longer. Recheck size/EOF
    # under the same handle and refuse any change.
    try:
        current_size = handle.seek(0, 2)
    except OSError:
        current_size = None
    if not isinstance(current_size, int):
        with contextlib.suppress(Exception):
            current_size = os.fstat(handle.fileno()).st_size
    if not isinstance(current_size, int) or current_size != size_at_open:
        raise Refused(f"corpus rule {path.name}: changed size during scan; "
                      "cannot verify rule-id uniqueness")
    if _handle_identity(handle) != stat_at_open:  # F-103: fstat failure never passes
        raise Refused(f"corpus rule {path.name}: changed size during scan; "
                      "cannot verify rule-id uniqueness")

    def _resolve_chunked() -> set[str]:
        # One BFS over every pending name (their results
        # are only unioned into ids), so the anchor graph
        # is traversed once in total, not once per name.
        # Shared work budget counting pops and edges:
        # exceeding it refuses fail-closed like the other
        # corpus scans instead of hanging on a crafted graph.
        found: set[str] = set()
        visited: set[bytes] = set()
        stack = list(pending_aliases)
        work = 0
        while stack:
            work += 1
            if work > _collect_budget:
                raise Refused(f"corpus rule {path.name}: anchor resolution exceeds the CPU budget; "
                              "cannot verify rule-id uniqueness")
            cur = stack.pop()
            if cur in visited:
                continue
            visited.add(cur)
            found.update(anchor_uuids.get(cur, set()))
            edges = anchor_aliases.get(cur, [])
            work += len(edges)
            if work > _collect_budget:
                raise Refused(f"corpus rule {path.name}: anchor resolution exceeds the CPU budget; "
                              "cannot verify rule-id uniqueness")
            stack.extend(edges)
        return found

    try:
        ids.update(_resolve_chunked())
    except Refused as exc:
        # F-115: oversized scan that cannot finish resolving
        # within caps skips this file with a warning (see
        # corpus_rule_ids docstring), it must not brick admission.
        print(f"warning: skipping oversized corpus rule {path} ({exc})")


def corpus_rule_ids(repo: Path) -> set[str]:
    """Ids already in the corpus, read leniently.

    Existing rules predate the strict drafted-rule loader: they may use
    merge keys or duplicate keys (read last-key-wins, as always), so one
    legacy file must not refuse every new draft. An oversized or malformed
    legacy file is likewise skipped for parsing (with a warning), but its
    id must not silently drop out of the duplicate check: a bounded scan
    of the bytes already read recovers any UUID-shaped `id:` so a padded
    or corrupted existing rule still refuses a re-admission of its id.
    A file that cannot be read at all cannot be scanned, so it refuses
    explicitly rather than failing open. That includes a non-regular
    corpus entry (directory, FIFO or device): it is refused as such
    instead of blocking on open. An oversized file whose chunked scan
    cannot finish within its anchor/CPU caps is skipped with a warning
    (F-92: one legacy file must not refuse every new draft); a
    non-oversized scan that cannot finish refuses (fail closed), and a
    parse failure with a completed scan is skipped with a warning.
    """
    ids: set[str] = set()
    # F-119: refuse a symlinked rules/ tree before glob follows it
    # outside the checkout; also verify the resolved tree stays inside.
    _rules_dir = repo / "rules"
    if _rules_dir.is_symlink():
        raise Refused("rules: parent directory is a symlink; "
                      "cannot verify rule-id uniqueness")
    if _rules_dir.exists():
        try:
            _rr = _rules_dir.resolve()
            _repo_r = repo.resolve()
        except OSError as exc:
            raise Refused(f"corpus rule rules: cannot read ({exc}); "
                          "cannot verify rule-id uniqueness") from exc
        if _rr != _repo_r / "rules" and _repo_r not in _rr.parents:
            raise Refused("corpus rule rules: resolves outside the checkout; "
                          "cannot verify rule-id uniqueness")
        if _rules_dir.is_symlink():
            raise Refused("rules: parent directory is a symlink; "
                          "cannot verify rule-id uniqueness")
    # F-122: walk rules/ manually instead of repo.glob(...), which
    # follows symlinked subdirectories and enumerates (stats/opens)
    # outside the checkout before any per-file symlink check. Refuse
    # a symlinked directory (or .yml/.yaml entry) on sight, without
    # descending into or following it; other entries are never
    # followed here and still pass the per-file checks below.
    _rule_paths: list[Path] = []
    if _rules_dir.is_dir():
        _stack = [_rules_dir]
        while _stack:
            _dir = _stack.pop()
            try:
                with os.scandir(_dir) as _it:
                    _entries = sorted(_it, key=lambda e: e.name)
            except OSError as exc:
                raise Refused(f"corpus rule rules: cannot read ({exc}); "
                              "cannot verify rule-id uniqueness") from exc
            for _entry in _entries:
                _epath = Path(_entry.path)
                try:
                    _is_link = _entry.is_symlink()
                    _is_dir = _entry.is_dir(follow_symlinks=False) if not _is_link else _entry.is_dir()
                except OSError as exc:
                    raise Refused(f"corpus rule {_entry.name}: cannot read ({exc}); "
                                  "cannot verify rule-id uniqueness") from exc
                if _is_link and (_is_dir or _entry.name.endswith((".yml", ".yaml"))):
                    raise Refused(f"corpus rule {_entry.name}: is a symlink; "
                                  "cannot verify rule-id uniqueness")
                if _is_dir:
                    if _entry.name.endswith((".yml", ".yaml")):
                        _rule_paths.append(_epath)
                    _stack.append(_epath)
                elif _entry.name.endswith((".yml", ".yaml")):
                    _rule_paths.append(_epath)
        _rule_paths.sort()
    for path in _rule_paths:
        # F-88: refuse directories/FIFOs/devices before opening -- a
        # plain open of a FIFO would block until a writer appears.
        try:
            _lst = path.lstat()
            _mode = _lst.st_mode
            _file_id = (_lst.st_dev, _lst.st_ino)  # F-102: compared with fstat at open
        except OSError as exc:
            raise Refused(f"corpus rule {path.name}: cannot read ({exc}); "
                          "cannot verify rule-id uniqueness") from exc
        # F-117: lstat (not stat) so a symlinked corpus file is refused
        # outright instead of being followed outside the checkout and
        # scanned without bound by the chunked oversized path.
        if stat.S_ISLNK(_mode):
            raise Refused(f"corpus rule {path.name}: is a symlink; "
                          "cannot verify rule-id uniqueness")
        try:
            _rel_parts = path.relative_to(repo).parts[:-1]
        except ValueError:
            _rel_parts = ()
        _cur = repo
        _parent_ids = []  # F-102: (path, st_dev, st_ino) rechecked after open
        for _part in _rel_parts:
            _cur = _cur / _part
            if _cur.is_symlink():
                raise Refused(f"corpus rule {path.name}: is a symlink; "
                              "cannot verify rule-id uniqueness")
            try:
                _pst = _cur.lstat()
            except OSError as exc:
                raise Refused(f"corpus rule {path.name}: cannot read ({exc}); "
                              "cannot verify rule-id uniqueness") from exc
            _parent_ids.append((_cur, _pst.st_dev, _pst.st_ino))
        if not stat.S_ISREG(_mode):
            raise Refused(f"corpus rule {path.name}: not a regular file; "
                          "cannot verify rule-id uniqueness")

        try:
            with _open_corpus_file(path) as handle:
                # F-113: one handle, no reopen/seek (a file that grows or
                # shrinks between reads cannot skip or rescan content);
                # the scan stops at the size seen at open, so a concurrently
                # growing file cannot loop the scan forever.
                try:
                    size_at_open = handle.seek(0, 2)
                    handle.seek(0)
                except OSError:
                    size_at_open = None
                # F-111: size equality alone is not a snapshot (grow then
                # shrink back to the same size, mtime reset). Pin the
                # open-time identity/mtime/ctime tuple (ctime cannot be
                # reset by utime) and refuse if any of it moved by EOF.
                stat_at_open = None
                _mode_at_open = None
                try:
                    _info0 = os.fstat(handle.fileno())
                    _mode_at_open = getattr(_info0, "st_mode", None)
                    stat_at_open = (_info0.st_dev, _info0.st_ino, _info0.st_size,
                                    _info0.st_mtime_ns, _info0.st_ctime_ns)
                except (OSError, AttributeError, ValueError):
                    stat_at_open = None
                if _mode_at_open is not None and not stat.S_ISREG(_mode_at_open):
                    raise Refused(f"corpus rule {path.name}: not a regular file; "
                                  "cannot verify rule-id uniqueness")
                # F-102: the opened file (and each parent component) must
                # be the very inode the lstat checks above saw; a swap
                # between check and open is refused, not scanned.
                if stat_at_open is not None and stat_at_open[:2] != _file_id:
                    raise Refused(f"corpus rule {path.name}: changed during scan; "
                                  "cannot verify rule-id uniqueness")
                for _pcur, _pdev, _pino in _parent_ids:
                    try:
                        _pnow = _pcur.lstat()
                    except OSError as exc:
                        raise Refused(f"corpus rule {path.name}: cannot read ({exc}); "
                                      "cannot verify rule-id uniqueness") from exc
                    if (_pnow.st_dev, _pnow.st_ino) != (_pdev, _pino) or stat.S_ISLNK(_pnow.st_mode):
                        raise Refused(f"corpus rule {path.name}: changed during scan; "
                                      "cannot verify rule-id uniqueness")
                # F-94/F-97: with no size from seek or fstat, a short or
                # empty read cannot be told from EOF, and the non-oversized
                # path would parse a truncated prefix as a complete rule
                # (hiding ids past the cut) -- fail closed like the
                # oversized branch already did. Use `is not None`: size 0
                # (empty file) is a known size, not a missing one.
                if size_at_open is None and stat_at_open is not None:
                    size_at_open = stat_at_open[2]
                if size_at_open is None:
                    raise Refused(f"corpus rule {path.name}: cannot stat during scan; "
                                  "cannot verify rule-id uniqueness")
                if stat_at_open is None:  # F-103: identity must be pinned, not partially assumed
                    raise Refused(f"corpus rule {path.name}: changed size during scan; "
                                  "cannot verify rule-id uniqueness")
                # Verified regular: O_NONBLOCK (only against a FIFO swap at
                # open) can make reads return spuriously short/empty on slow
                # filesystems; clear it so reads run to real EOF. F-16: fail
                # closed if it cannot be cleared.
                if (_mode_at_open is not None and stat.S_ISREG(_mode_at_open)
                        and not _clear_nonblock(handle)):
                    raise Refused(f"corpus rule {path.name}: changed size during scan; "
                                  "cannot verify rule-id uniqueness")

                # Loop-read until EOF or the cap: a single read() may legally
                # return short (slow/pipe-like boundaries), and treating a
                # short read as the whole file would spuriously refuse on
                # the size check below. Bounded by size_at_open when known
                # so a growing file cannot loop the read forever.
                text = b""
                _read_target = MAX_CORPUS_RULE_BYTES + 1
                if size_at_open is not None:
                    _read_target = min(_read_target, size_at_open)
                while len(text) < _read_target:
                    _chunk = handle.read(min(64 * 1024, _read_target - len(text)))
                    if not _chunk:
                        break
                    text += _chunk
                if _handle_identity(handle) != stat_at_open:  # F-103: None (fstat failure) never passes
                    raise Refused(f"corpus rule {path.name}: changed size during scan; "
                                  "cannot verify rule-id uniqueness")
                if len(text) > MAX_CORPUS_RULE_BYTES:
                    _scan_oversized_rule(path, handle, text, size_at_open, stat_at_open, ids)
                    continue
        except OSError as exc:
            raise Refused(f"corpus rule {path.name}: cannot read ({exc}); "
                          "cannot verify rule-id uniqueness") from exc
        # F-89: the single bounded read must be the whole file seen at
        # open. A short read (file shrank) or a read longer than
        # size_at_open (file grew between the seek and the read, so its
        # tail was never read) would make _load_yaml parse a partial
        # corpus view that can hide the draft's id -- fail closed.
        if size_at_open is not None and len(text) != size_at_open:
            raise Refused(f"corpus rule {path.name}: changed size during scan; "
                          "cannot verify rule-id uniqueness")
        try:
            data = _load_yaml(text, _CorpusLoader, f"corpus rule {path.name}",
                              limit=MAX_CORPUS_RULE_BYTES)
        except Refused as exc:
            if isinstance(exc, _ExpansionRefused):
                # F-121: fail closed. The raw scan only resolves directly
                # visible / single-anchor UUIDs, so a nested-anchor legacy
                # id over the expansion cap could be missed and a duplicate
                # draft id admitted; refuse instead of skipping like malformed.
                raise Refused(f"corpus rule {path.name}: {exc}; "
                              "cannot verify rule-id uniqueness") from exc
            print(f"warning: skipping malformed corpus rule {path} ({exc})")
            try:
                ids.update(_scan_corpus_ids(text))
            except Refused as scan_exc:
                # F-110: fail closed on any cap for a non-oversized file;
                # salvaged partial ids cannot prove the unscanned remainder
                # holds no duplicate draft id.
                raise Refused(f"corpus rule {path.name}: {scan_exc}; "
                              "cannot verify rule-id uniqueness") from scan_exc
            continue
        # F-89: a successful parse must not suppress the raw scan. The
        # parsed top-level id is last-key-wins and dict-only, so a valid
        # file can hide a second `id:` (duplicate key shadowed by a later
        # one, a merge-shadowed value, or an id inside a non-mapping
        # document) that the scan would have caught; union both views so
        # uniqueness stays fail-closed on the over-approximation.
        try:
            ids.update(_scan_corpus_ids(text))
        except Refused as scan_exc:
            # F-111: fail closed; the parsed id is last-key-wins, so a
            # capped scan could hide a shadowed/aliased first id.
            raise Refused(f"corpus rule {path.name}: {scan_exc}; "
                          "cannot verify rule-id uniqueness") from scan_exc
        if isinstance(data, dict):
            parsed_id = data.get("id")
            if parsed_id is not None:
                # A block-scalar id parses with a trailing newline; strip
                # it so the parsed view can match the draft id. A
                # !!binary id parses to bytes (F-122): decode it instead
                # of storing the b'...' repr, which never matches.
                if isinstance(parsed_id, bytes):
                    try:
                        _pid = parsed_id.decode("ascii")
                    except UnicodeDecodeError:
                        _pid = parsed_id.decode("utf-8", errors="ignore")
                    ids.add(_pid.strip())
                else:
                    ids.add(str(parsed_id).strip())
    return ids


def check_rule(raw: bytes, existing_ids: set[str]) -> str:
    """The drafted rule's id, once the rule meets the org's shape for a draft and its id is new."""
    rule = _load_yaml(raw, _UniqueKeyLoader, "draft rule", limit=MAX_RULE_BYTES)
    if not isinstance(rule, dict):
        raise Refused("draft rule is not a YAML mapping")
    for field in REQUIRED_RULE_FIELDS:
        if not rule.get(field):
            raise Refused(f"draft rule missing required field: {field}")
    tags = rule["tags"]
    if not isinstance(tags, list) or not any(TECHNIQUE_TAG_RE.fullmatch(str(t)) for t in tags):
        raise Refused("draft rule carries no ATT&CK technique tag (attack.tNNNN)")
    if rule["status"] != "test":
        raise Refused("draft rule status must be 'test'")
    if rule["author"] != DRAFT_AUTHOR:
        raise Refused(f"draft rule author must be {DRAFT_AUTHOR!r}")
    rule_id = str(rule["id"])
    try:
        canonical = str(uuid.UUID(rule_id))
    except ValueError as exc:
        raise Refused("draft rule id is not a UUID") from exc
    if canonical != rule_id:
        raise Refused("draft rule id is not a lower-case hyphenated UUID")
    if rule_id in existing_ids:
        raise Refused("draft rule id already exists in the corpus")
    return rule_id


_NO_SNAPSHOT = object()
_SNAPSHOT_REQUIRED = object()  # F-107: omitting `existing` must refuse, not skip the check


def with_shadow_binding(repo: Path, rule_id: str, existing: bytes | object = _SNAPSHOT_REQUIRED) -> bytes:
    """HEAD's bindings file with one shadow binding for `rule_id` appended.

    HEAD is authoritative: the new content is always generated from
    HEAD's blob (size-checked before it is loaded). `existing` is the
    bounded, no-follow snapshot from _read_existing_bindings, accepted
    for call-site symmetry but never used as the generation source --
    the snapshot is only type/size/symlink-validated there and kept for
    rollback, so a pre-modified working-tree file cannot smuggle extra
    bindings into the admission.
    """
    # F-107/F-120: omitting `existing`, passing None, or any non-bytes
    # refuses instead of skipping the HEAD-vs-working-tree comparison.
    # An explicit _NO_SNAPSHOT is only honoured after verifying on disk
    # (under the pinned parent fd) that the file is genuinely missing;
    # a present file's bytes are then compared with HEAD like any snapshot.
    if existing is _SNAPSHOT_REQUIRED or existing is None or (
            existing is not _NO_SNAPSHOT and not isinstance(existing, bytes)):
        raise Refused(f"{BINDINGS}: a bindings snapshot is required; "
                      "refusing to skip the working-tree check")
    if existing is _NO_SNAPSHOT:
        _existed, _data = _read_existing_bindings(repo / BINDINGS, repo)
        if _existed:
            existing = _data
    # `existing` is only compared with HEAD below (F-97).
    # One raw-bytes read (F-91), pinned by OID (F-115): resolve
    # HEAD:BINDINGS to its blob OID first, then size-check and read that
    # OID, so a concurrent HEAD move cannot make the checked size and
    # the parsed bytes different blobs (no cat-file/show TOCTOU).
    try:
        # F-115: pin the blob OID, then size-check that exact blob.
        oid_raw = git_bytes(repo, "rev-parse", f"HEAD:{BINDINGS}")
        try:
            oid = oid_raw.decode("ascii").strip()
        except (ValueError, UnicodeDecodeError) as exc:
            raise Refused(f"{BINDINGS}: cannot read HEAD version ({exc})") from exc
        if not re.fullmatch(r"[0-9a-f]{40,64}", oid):
            raise Refused(f"{BINDINGS}: cannot read HEAD version (bad blob id)")
        # F-95: check the blob size first so a huge HEAD blob is refused
        # before its contents are loaded into memory.
        size_raw = git_bytes(repo, "cat-file", "-s", oid)
        try:
            blob_size = int(size_raw.decode("ascii").strip())
        except (ValueError, UnicodeDecodeError) as exc:
            raise Refused(f"{BINDINGS}: larger than {MAX_BINDINGS_BYTES} bytes") from exc
        if blob_size > MAX_BINDINGS_BYTES:
            raise Refused(f"{BINDINGS}: larger than {MAX_BINDINGS_BYTES} bytes")
        raw = git_bytes(repo, "cat-file", "-p", oid)
    except Refused:
        raise
    except (ValueError, subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError) as exc:
        # F-118: a missing git binary (OSError) is a refusal, not a traceback.
        raise Refused(f"{BINDINGS}: cannot read HEAD version ({exc})") from exc
    if len(raw) > MAX_BINDINGS_BYTES:
        raise Refused(f"{BINDINGS}: larger than {MAX_BINDINGS_BYTES} bytes")
    if existing is not _NO_SNAPSHOT and existing != raw:
        # F-97/F-131: refuse to silently discard pre-modified working-tree
        # bindings; a pre-existing empty file (b"") differs too -- only a
        # genuinely missing file arrives as _NO_SNAPSHOT from admit_author.
        raise Refused(f"{BINDINGS}: working tree differs from HEAD version; "
                      "refusing to overwrite local modifications")
    try:
        doc = json.loads(raw)
    except (ValueError, RecursionError) as exc:  # F-97: deep nesting -> Refused
        raise Refused(f"{BINDINGS}: not valid JSON ({exc})") from exc
    if not isinstance(doc, dict) or not isinstance(doc.get("bindings"), list):
        raise Refused(f"{BINDINGS}: not a bindings object")
    if any(isinstance(b, dict) and b.get("id") == rule_id for b in doc["bindings"]):
        raise Refused("a binding for the draft rule id already exists")
    doc["bindings"].append(
        {"target": "vps-evaluator", "mode": "shadow", "backends": ["sqlite"], "id": rule_id}
    )
    generated = (json.dumps(doc, indent=2) + "\n").encode()
    if len(generated) > MAX_BINDINGS_BYTES:
        raise Refused(f"{BINDINGS}: larger than {MAX_BINDINGS_BYTES} bytes")
    return generated


def _parent_dir_fd(parent: Path, created_dirs: list[Path], root: Path | None = None,
                   create: bool = True) -> int:
    # F-114: normalize every non-OSError path failure (UnicodeEncodeError
    # from abspath on lone surrogates, ValueError from an embedded NUL in
    # a component) to the Refused contract instead of leaking a traceback.
    try:
        return _parent_dir_fd_impl(parent, created_dirs, root, create)
    except Refused:
        raise
    except (ValueError, UnicodeError) as exc:
        raise Refused(f"{parent.name or parent}: could not open parent directory ({exc})") from exc


def _parent_dir_fd_impl(parent: Path, created_dirs: list[Path], root: Path | None = None,
                   create: bool = True) -> int:
    """Fd for `parent`, created component-by-component below `root` (or `/`).

    Each component is opened O_NOFOLLOW relative to the previous dir_fd and
    missing ones are mkdir'ed the same way, so a symlink swap between check
    and use cannot redirect writes: the returned fd pins the real directory.
    With `root`, a parent outside it is refused and only components below
    it are checked, so a symlinked ancestor above (or at) the checkout
    itself does not refuse a legitimate write. Caller closes the fd.
    """
    if root is not None:
        try:
            relative = parent.relative_to(root)
            anchor = root
        except ValueError:
            # Different spelling of the same tree (repo='.', a trailing
            # '..', a relative vs absolute root): normalize lexically with
            # abspath (collapses '.'/'..' without resolving symlinks, so
            # components below the root are still pinned O_NOFOLLOW) and
            # retry containment against the normalized root.
            root_abs = Path(os.path.abspath(root))
            try:
                relative = Path(os.path.abspath(parent)).relative_to(root_abs)
            except ValueError:
                raise Refused(f"{parent.name or parent}: parent directory is outside the checkout") from None
            anchor = root_abs
        parts = relative.parts
        anchor = Path(os.path.abspath(anchor))  # F-96: recorded dirs match rollback spelling
    elif parent.is_absolute():
        # Lexically collapse '.'/'..' in an absolute parent (F-92): a legit
        # /tmp/x/../repo must not refuse as traversal. Relative '..' parts
        # still refuse below. Components are still opened O_NOFOLLOW.
        normalized = Path(os.path.normpath(parent))
        anchor, parts = Path(normalized.anchor), normalized.parts[1:]
    else:
        # F-107: anchor a relative parent at its absolute spelling (lexical
        # abspath, like the rooted case) so created_dirs match rollback
        # under any root spelling; a relative '..' stays traversal.
        if ".." in parent.parts:
            raise Refused("..: parent directory traversal is not allowed")
        normalized = Path(os.path.abspath(parent))
        anchor, parts = Path(normalized.anchor), normalized.parts[1:]
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    # F-123: even without a root, every component below the anchor (`/` or
    # `.`) opens O_NOFOLLOW, so a direct caller cannot be redirected through
    # a symlinked intermediate outside the tree it named. Only the anchor
    # itself is exempt (rooted case below).
    # With `root`, the anchor is the checkout itself: open it without
    # O_NOFOLLOW so a symlinked root path does not refuse a legitimate
    # write (when parent == root there are no components below it to pin).
    # Components below root still open O_NOFOLLOW via `flags`.
    anchor_flags = flags & ~getattr(os, "O_NOFOLLOW", 0)  # F-107: anchor exempt, components pinned
    # Pin the anchor inode at entry: a root swapped for a symlink after the
    # containment check opens a different directory, whose (dev, ino) will
    # not match the fstat of the fd we actually opened (F-61). A legitimately
    # symlinked root matches, since stat follows it to its target here too.
    expected_anchor = None
    if root is not None:
        # Fail closed: an unpinned anchor open (stat failed, open raced a
        # swap) must not proceed (F-75); a missing root refuses here too.
        try:
            info = os.stat(anchor)
        except OSError as exc:
            raise Refused(f"{anchor.name or anchor}: could not stat parent directory ({exc})") from exc
        expected_anchor = (info.st_dev, info.st_ino)
    try:
        current = os.open(anchor, anchor_flags)
    except OSError as exc:
        raise Refused(f"{anchor.name or anchor}: could not open parent directory ({exc})") from exc
    if expected_anchor is not None:
        try:
            opened = os.fstat(current)
        except OSError as exc:  # F-99: raw fstat OSError must become Refused
            with contextlib.suppress(OSError):
                os.close(current)
            raise Refused(f"{anchor.name or anchor}: could not stat parent directory ({exc})") from exc
        if (opened.st_dev, opened.st_ino) != expected_anchor:
            with contextlib.suppress(OSError):
                os.close(current)
            raise Refused(f"{anchor.name or anchor}: parent directory changed during admission")
    cursor = anchor
    try:
        for part in parts:
            if part in ("", "."):
                continue
            if part == "..":
                raise Refused(f"{part}: parent directory traversal is not allowed")
            cursor = cursor / part
            def _refuse_open(exc: OSError, part: str = part) -> Refused:
                if exc.errno == errno.ELOOP:
                    return Refused(f"{part}: parent directory is a symlink ({exc})")
                if exc.errno == errno.ENOTDIR:
                    return Refused(f"{part}: parent directory is not a directory ({exc})")
                return Refused(f"{part}: could not open parent directory ({exc})")

            try:
                nxt = os.open(part, flags, dir_fd=current)
            except FileNotFoundError:
                if not create:
                    # F-106: distinguish genuinely missing from a broken
                    # symlink (lstat sees it, open does not): symlink/not-dir
                    # is Refused, never _ParentMissing. Covers the race where
                    # the symlink is deleted between open and this lstat only
                    # in that the lstat then legitimately reports missing.
                    try:
                        mode = os.stat(part, dir_fd=current, follow_symlinks=False).st_mode
                    except FileNotFoundError:
                        mode = None
                    except OSError as exc:
                        raise Refused(f"{part}: could not stat parent directory ({exc})") from exc
                    if mode is not None:
                        if stat.S_ISLNK(mode):
                            raise Refused(f"{part}: parent directory is a symlink") from None
                        raise Refused(f"{part}: parent directory is not a directory") from None
                    raise _ParentMissing(f"{part}: parent directory does not exist") from None
                # Distinguish a genuinely missing component from a broken
                # symlink (present under lstat, absent under open): mkdir
                # on the latter raises FileExistsError and its retry open
                # ELOOPs, which is a symlink refusal, not a missing parent.
                try:
                    mode = os.stat(part, dir_fd=current, follow_symlinks=False).st_mode
                except FileNotFoundError:
                    mode = None
                except OSError as exc:
                    raise Refused(f"{part}: could not stat parent directory ({exc})") from exc
                if mode is not None:
                    if stat.S_ISLNK(mode):
                        raise Refused(f"{part}: parent directory is a symlink") from None
                    raise Refused(f"{part}: parent directory is not a directory") from None
                try:
                    os.mkdir(part, 0o700, dir_fd=current)  # F-101: explicit mode, not umask-default 0o777
                except FileExistsError:
                    pass  # a concurrent writer made it; do not record it as ours
                except OSError as exc:
                    raise Refused(f"{part}: could not create parent directory ({exc})") from exc
                else:
                    created_dirs.append(cursor)
                try:
                    nxt = os.open(part, flags, dir_fd=current)
                except OSError as exc:
                    raise _refuse_open(exc) from exc
            except OSError as exc:
                raise _refuse_open(exc) from exc
            with contextlib.suppress(OSError):  # F-99: close must not leak raw OSError
                os.close(current)
            current = nxt
    except BaseException:
        with contextlib.suppress(OSError):
            os.close(current)
        raise
    return current


def _ensure_parent(parent: Path, created_dirs: list[Path], root: Path | None = None) -> None:
    """mkdir `parent`, recording directories that did not exist for rollback."""
    start = len(created_dirs)
    try:
        fd = _parent_dir_fd(parent, created_dirs, root)
    except BaseException:
        # Direct callers have no admit_* rollback: undo dirs made by this
        # failed call instead of leaking them (F-93).
        _rollback([], created_dirs[start:], root)
        del created_dirs[start:]
        raise
    with contextlib.suppress(OSError):
        os.close(fd)


def _open_new_file(parent_fd: int, name: str):
    """Exclusive ('xb'-equivalent) new file in a held-open directory.

    Always os.open relative to the pinned dir_fd (never a re-walked path or
    a /proc/self/fd re-open, whose semantics differ), with O_EXCL plus
    O_NOFOLLOW where offered refusing a pre-existing or symlinked name.
    `name` must be a plain basename so it cannot escape the pinned directory.
    """
    if not name or name in (".", "..") or "/" in name or (os.sep != "/" and os.sep in name) \
            or (os.altsep and os.altsep in name):
        raise Refused(f"{name!r}: not a plain file name")
    # F-122: staged content is model-influenced; 0o600 + fchmod so a
    # permissive umask (000) cannot create world-readable 0o666 files.
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
                 0o600, dir_fd=parent_fd)
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)
        return os.fdopen(fd, "wb")
    except BaseException:
        with contextlib.suppress(OSError):  # F-75: close must not mask the failure
            os.close(fd)
        # The exclusive create already made the (empty) file; remove it so
        # a fdopen failure does not leave a partial admission that blocks
        # retry. We created it, so unlinking by name under the pinned
        # parent fd cannot remove another writer's file.
        with contextlib.suppress(OSError):
            os.unlink(name, dir_fd=parent_fd)
        raise


def _write_new_file(dest: Path, data: bytes, root: Path, created_dirs: list[Path],
                    written: list[Path], create_parent: bool = True) -> None:
    """Create `dest` exclusively under a pinned parent fd and write `data`.

    `dest` joins `written` only after we created it and before writing, so a
    partial write is rolled back while a winner's pre-existing file (open
    raises FileExistsError) is never recorded -- and thus never unlinked.
    """
    # F-140/F-142: undo dirs made by a failed _parent_dir_fd here (direct
    # callers have no admit_* rollback), and never leak the created file/fd
    # if recording it in `written` itself fails.
    _dirs_start = len(created_dirs)
    try:
        # F-113: create_parent=False gives direct callers missing-parent
        # protection instead of silently recreating a removed tree.
        parent_fd = _parent_dir_fd(dest.parent, created_dirs, root, create=create_parent)
    except BaseException:
        _rollback([], created_dirs[_dirs_start:], root)
        del created_dirs[_dirs_start:]
        raise
    try:
        handle = _open_new_file(parent_fd, dest.name)
        try:
            written.append(dest)
        except BaseException:
            with contextlib.suppress(OSError):  # F-75: must not mask the failure
                handle.close()
            with contextlib.suppress(OSError):
                os.unlink(dest.name, dir_fd=parent_fd)
            raise
        with handle:
            # F-119: write-all loop (a partial write must not silently
            # truncate) plus flush/fsync before close, like the atomic path.
            view = memoryview(data)
            offset = 0
            while offset < len(view):
                n = handle.write(view[offset:])
                if not n:
                    raise OSError("short write")
                offset += n
            handle.flush()
            with contextlib.suppress(OSError):
                os.fsync(handle.fileno())
    finally:
        with contextlib.suppress(OSError):
            os.close(parent_fd)


def _atomic_write_bytes(path: Path, data: bytes, root: Path, created_dirs: list[Path],
                        replaced: list[bool] | None = None,
                        expected: tuple[bool, bytes | None] | None = None,
                        create_parent: bool = True) -> None:
    """Write `path` via a same-directory temp file + replace, under a pinned fd.

    A failure partway leaves the previous file intact (the temp is dropped);
    the destination itself must not be a symlink. The check-to-replace race
    cannot redirect the write: rename replaces a swapped symlink/hardlink
    directory entry itself rather than following it to its target (F-76).
    On a completed replace,
    `replaced` (when given) gains True immediately -- before the finally
    clause's close -- so a post-replace failure is still recorded as a
    completed write that rollback must undo, not inferred from a clean
    return that such a failure would prevent.
    """
    # F-113: a caller-supplied snapshot (expected) proves the parent
    # existed when taken; a parent removed since must refuse
    # (_ParentMissing), never be silently recreated by this write --
    # this also covers direct callers bypassing admit_author's snapshot.
    parent_fd = _parent_dir_fd(path.parent, created_dirs, root,
                               create=create_parent and expected is None)
    tmp_name = f".{path.name}.{uuid.uuid4().hex}.tmp"

    def _dest_info():
        # lstat by name under the pinned dir_fd: no pathname re-walk, so a
        # swap after any earlier pathname check is still seen here.
        try:
            return os.stat(path.name, dir_fd=parent_fd, follow_symlinks=False)
        except FileNotFoundError:
            return None

    def _check_dest(info) -> None:
        if info is None:
            return
        if stat.S_ISLNK(info.st_mode):
            raise Refused(f"{path.name}: is a symlink")
        if not stat.S_ISREG(info.st_mode):
            raise Refused(f"{path.name}: is not a plain file")
        if info.st_nlink > 1:
            # Replacing would silently break the hardlink (F-94).
            raise Refused(f"{path.name}: has multiple hard links")

    def _read_dest_bytes(info, limit):
        # Bounded content read under parent_fd; None if it exceeds limit.
        fd = os.open(path.name, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0), dir_fd=parent_fd)
        try:
            opened = os.fstat(fd)
            if (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino):
                raise Refused(f"{path.name}: changed concurrently")
            chunks, total = [], 0
            while True:
                chunk = os.read(fd, 64 * 1024)
                if not chunk:
                    # F-121: one extra EOF probe, mirroring the
                    # expected-check above: an append landing right
                    # after this empty read (notably the first read
                    # of an empty expected file) must mismatch
                    # (None) instead of returning the truncated
                    # prefix and letting replace clobber it.
                    if os.read(fd, 1):
                        return None
                    break
                total += len(chunk)
                if total > limit:
                    return None
                chunks.append(chunk)
            return b"".join(chunks)
        finally:
            with contextlib.suppress(OSError):
                os.close(fd)

    try:
        dest_info = _dest_info()
        _check_dest(dest_info)
        # F-104: snapshot content so a same-size/mtime-preserving in-place
        # edit before replace is seen by content, not just metadata.
        _snapshot_taken, _snapshot = False, None
        if dest_info is not None:
            # F-117: a pre-existing destination that cannot be snapshotted
            # within the bound fails closed, never proceeds unverified
            # (metadata-only re-verification misses same-size edits).
            if dest_info.st_size > MAX_BINDINGS_BYTES:
                raise Refused(f"{path.name}: larger than {MAX_BINDINGS_BYTES} bytes")
            _snapshot = _read_dest_bytes(dest_info, MAX_BINDINGS_BYTES)
            if _snapshot is None:
                raise Refused(f"{path.name}: larger than {MAX_BINDINGS_BYTES} bytes")
            _snapshot_taken = True
        fd = os.open(tmp_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
                     0o600, dir_fd=parent_fd)
        try:  # F-114: own the raw fd until fdopen succeeds (or close it here)
            tmp_info = os.fstat(fd)  # F-74: pin temp inode for the mode-refresh re-open
            _handle = os.fdopen(fd, "wb")
        except BaseException:
            with contextlib.suppress(OSError):
                os.close(fd)
            raise
        with _handle as handle:
            # Preserve an existing destination's mode instead of widening
            # it to the temp's umask-based 0o666 (F-94). F-111: restrict
            # before writing content; an fchmod failure must not silently
            # leave the temp world-readable -- warn and refuse (finally
            # unlinks the temp, destination untouched).
            # F-91: never widen: preserve exactly the owner read/write
            # bits present (0o000/0o040 stay restricted, not `or 0o600`);
            # world/group/execute bits are stripped, new files get 0o600.
            desired_mode = (stat.S_IMODE(dest_info.st_mode) & 0o600) \
                if dest_info is not None else 0o600  # F-92: never keep world bits
            if not hasattr(os, "fchmod"):  # F-109: never publish at umask mode
                raise Refused(f"{path.name}: could not set safe file mode (no fchmod)")
            try:
                os.fchmod(handle.fileno(), desired_mode)
                # F-109: a silently-failing/mocked fchmod must not publish
                # the temp at a wider-than-desired mode.
                if stat.S_IMODE(os.fstat(handle.fileno()).st_mode) != desired_mode:
                    raise Refused(f"{path.name}: could not set safe file mode (verify failed)")
            except Refused:
                raise
            except OSError as exc:
                print(f"warning: could not set mode on {path.name} ({exc})")
                raise Refused(f"{path.name}: could not set safe file mode ({exc})") from exc
            # F-96: write-all loop (a partial buffered write must not
            # silently truncate the temp renamed over the destination).
            view = memoryview(data)
            offset = 0
            while offset < len(view):
                n = handle.write(view[offset:])
                if not n:
                    raise OSError("short write")
                offset += n
            handle.flush()
            with contextlib.suppress(OSError):
                os.fsync(handle.fileno())
        second_info = _dest_info()
        _check_dest(second_info)
        if expected is None:
            # F-122: with no caller snapshot, the dest sampled before
            # the temp write (dest_info) is the baseline -- not
            # second_info, sampled after it. A file created during the
            # temp write (absent at entry, present now) must refuse
            # instead of becoming the baseline _pre and being clobbered.
            if (dest_info is None) != (second_info is None):
                raise Refused(f"{path.name}: changed concurrently")
            if dest_info is not None and (
                    (second_info.st_dev, second_info.st_ino, second_info.st_size, second_info.st_mtime_ns)
                    != (dest_info.st_dev, dest_info.st_ino, dest_info.st_size, dest_info.st_mtime_ns)):
                raise Refused(f"{path.name}: changed concurrently")
        if second_info is not None and hasattr(os, "fchmod") and \
                stat.S_IMODE(second_info.st_mode) != desired_mode:
            # F-111: destination mode changed concurrently; refresh the
            # temp's mode from the fresh check instead of the stale one.
            tmp_fd = None
            try:
                # Round2 F-98: the re-open is inside the try (a 0o000 temp
                # fails PermissionError here) and converts to Refused like
                # every other path in this function, never a raw OSError.
                tmp_fd = os.open(tmp_name, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0), dir_fd=parent_fd)
                opened_tmp = os.fstat(tmp_fd)
                if (opened_tmp.st_dev, opened_tmp.st_ino) != (tmp_info.st_dev, tmp_info.st_ino):
                    raise Refused(f"{path.name}: changed concurrently")
                os.fchmod(tmp_fd, stat.S_IMODE(second_info.st_mode) & 0o600)
            except Refused:
                raise
            except OSError as exc:
                print(f"warning: could not set mode on {path.name} ({exc})")
                raise Refused(f"{path.name}: could not set safe file mode ({exc})") from exc
            finally:
                if tmp_fd is not None:
                    with contextlib.suppress(OSError):
                        os.close(tmp_fd)
        if expected is not None:
            # F-127: forward write must not clobber a concurrent writer's
            # regular-file update (symlink/hardlink are caught above, a
            # content change is not): dest must still hold the snapshot.
            want_existed, want = expected
            if want is None:
                want = b""  # F-108: same coercion as the pre-replace check below
            if not want_existed:
                if second_info is not None:
                    raise Refused(f"{path.name}: changed concurrently")
            elif second_info is None:
                raise Refused(f"{path.name}: changed concurrently")
            else:
                cur_fd = os.open(path.name, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0), dir_fd=parent_fd)
                try:
                    opened = os.fstat(cur_fd)
                    if (opened.st_dev, opened.st_ino) != (second_info.st_dev, second_info.st_ino):
                        raise Refused(f"{path.name}: changed concurrently")
                    cur = b""
                    _want_len = len(want)
                    # Read want+1 (<= lets the want-length-matching read be
                    # followed by an EOF/extra-byte probe, including for
                    # want=b""): track EOF explicitly so a short-at-EOF
                    # file mismatches on length, and confirm EOF with one
                    # more read so an append landing just after the first
                    # EOF read is seen instead of clobbered by replace.
                    _eof = False
                    while len(cur) <= _want_len:
                        chunk = os.read(cur_fd, min(64 * 1024, _want_len - len(cur) + 1))
                        if not chunk:
                            _eof = True
                            break
                        cur += chunk
                        if len(cur) > _want_len:
                            break  # oversize already proves mismatch; never read a growing file to EOF
                    if cur == want and _eof:
                        _extra = os.read(cur_fd, 1)
                        if _extra:
                            cur += _extra
                finally:
                    with contextlib.suppress(OSError):
                        os.close(cur_fd)
                if cur != want:
                    raise Refused(f"{path.name}: changed concurrently")
        # F-141/F-142: re-verify dest identity immediately before replace
        # (narrows, cannot eliminate, the check-to-replace TOCTOU window),
        # and pre-record the slot so setting it after replace allocates
        # nothing and cannot fail like append-after-replace could.
        _pre = _dest_info()
        # F-74: also compare size/mtime so an in-place concurrent edit
        # (same inode, expected=None callers) is seen, not just a swap.
        if (_pre is None) != (second_info is None) or (
                _pre is not None and (_pre.st_dev, _pre.st_ino, _pre.st_size, _pre.st_mtime_ns)
                != (second_info.st_dev, second_info.st_ino, second_info.st_size, second_info.st_mtime_ns)):
            raise Refused(f"{path.name}: changed concurrently")
        # F-104: content re-verify immediately before replace (metadata
        # alone misses same-size edits with a reset mtime).
        _ref_taken, _ref = False, b""
        if expected is not None and expected[0]:
            _ref_taken, _ref = True, expected[1] or b""
        elif _snapshot_taken:
            _ref_taken, _ref = True, _snapshot or b""
        if _ref_taken:
            if _pre is None:
                raise Refused(f"{path.name}: changed concurrently")
            if _read_dest_bytes(_pre, len(_ref)) != _ref:
                raise Refused(f"{path.name}: changed concurrently")
        _slot = None
        if replaced is not None:
            _slot = len(replaced)
            replaced.append(False)
        try:
            os.replace(tmp_name, path.name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
        except BaseException:
            if replaced is not None and _slot is not None:
                del replaced[_slot]
            raise
        if replaced is not None and _slot is not None:
            replaced[_slot] = True
    finally:
        with contextlib.suppress(OSError):
            os.unlink(tmp_name, dir_fd=parent_fd)
        with contextlib.suppress(OSError):
            os.close(parent_fd)


def _safe_unlink(path: Path, root: Path | None = None) -> bool:
    """Unlink `path` by name under an O_NOFOLLOW parent fd (never through a swapped symlink).

    Anchored at `root` when given, symmetric with the write path, so a
    symlinked ancestor above the checkout does not refuse rollback. A
    failure is warned on stdout (like the bindings-restore warning) rather
    than swallowed, since a partial admission left behind must be visible.
    """
    try:
        parent_fd = _parent_dir_fd(path.parent, [], root, create=False)
    except _ParentMissing:
        return True  # F-113: parent gone => the file is gone; unlink succeeded-by-absence
    except (Refused, OSError) as exc:
        print(f"warning: could not remove {path} ({exc})")
        return False
    try:
        os.unlink(path.name, dir_fd=parent_fd)
        return True
    except FileNotFoundError:
        return True
    except OSError as exc:
        print(f"warning: could not remove {path} ({exc})")
        return False
    finally:
        with contextlib.suppress(OSError):
            os.close(parent_fd)


def _rollback(written: list[Path], created_dirs: list[Path], root: Path | None = None) -> None:
    """Undo a partial multi-file write: remove files we wrote, then dirs we made.

    Files another writer created meanwhile are never in `written`, so a
    concurrent winner's file survives; only our own writes are removed, and
    removal is by dir_fd anchored at `root` so a parent swapped for a
    symlink cannot redirect the unlink outside the checkout. Failures are
    warned on stdout, not silently swallowed.
    """
    # F-108: pin `root` spelling once here; a relative created_dir is
    # never re-resolved against a possibly-changed cwd (created_dirs are
    # recorded absolute by _parent_dir_fd_impl) -- warn and skip instead
    # of rmdir-ing the wrong directory.
    if root is not None and not root.is_absolute():
        with contextlib.suppress(Exception):
            root = Path(os.path.abspath(root))
    for path in written:
        _safe_unlink(path, root)
    for directory in sorted(set(created_dirs), key=lambda p: len(p.parts), reverse=True):
        if not directory.is_absolute():
            print(f"warning: could not remove directory {directory} (not an absolute recorded path)")
            continue
        if not directory.name or directory.is_symlink():
            continue  # F-106: never rmdir through a symlinked intel/deploy
        try:
            parent_fd = _parent_dir_fd(directory.parent, [], root, create=False)
        except _ParentMissing:
            continue  # F-113: parent (hence this dir under it) already gone
        except (Refused, OSError) as exc:
            print(f"warning: could not remove directory {directory} ({exc})")
            continue
        try:
            os.rmdir(directory.name, dir_fd=parent_fd)
        except FileNotFoundError:
            pass
        except OSError as exc:
            print(f"warning: could not remove directory {directory} ({exc})")
        finally:
            with contextlib.suppress(OSError):
                os.close(parent_fd)


def _read_existing_bindings(path: Path, root: Path) -> tuple[bool, bytes | None]:
    """Snapshot the pre-existing bindings file under its pinned parent fd.

    Returns (False, None) only when the file itself is genuinely missing
    (parent present; callers pass _NO_SNAPSHOT/None-equivalent to
    with_shadow_binding so a missing file never compares unequal to HEAD),
    (True, data) for a plain regular file read without following
    symlinks and bounded by MAX_BINDINGS_BYTES. A symlink, a non-regular
    file, an oversized file or any other read error on an existing file
    is a Refused raised before any write, so rollback never has to guess
    whether 'no snapshot' means 'missing' (unlink) or 'unreadable' (keep).
    """
    try:
        parent_fd = _parent_dir_fd(path.parent, [], root, create=False)
    except _ParentMissing:
        # F-108: a missing parent is a distinct state from a missing
        # file. Conflating them lets admit_author regenerate (and
        # _atomic_write_bytes recreate) a deliberately removed deploy/
        # tree; refuse instead, so creation/rollback never guess.
        raise
    except Refused as exc:
        # F-116: _parent_dir_fd_impl raises plain Refused for a symlink /
        # not-a-directory parent (ELOOP wording included); keep it, but
        # name the bindings file so the snapshot refusal is attributable.
        raise Refused(f"{path.name}: cannot read ({exc})") from exc
    except (OSError, ValueError) as exc:  # F-99/F-114: never leak raw errors past the snapshot
        raise Refused(f"{path.name}: cannot read ({exc})") from exc
    try:
        try:
            info = os.stat(path.name, dir_fd=parent_fd, follow_symlinks=False)
        except FileNotFoundError:
            return False, None
        if stat.S_ISLNK(info.st_mode):
            raise Refused(f"{path.name}: is a symlink")
        if not stat.S_ISREG(info.st_mode):
            raise Refused(f"{path.name}: is not a plain file")
        if info.st_size > MAX_BINDINGS_BYTES:
            raise Refused(f"{path.name}: larger than {MAX_BINDINGS_BYTES} bytes")
        chunks: list[bytes] = []
        total = 0
        fd = os.open(path.name, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0), dir_fd=parent_fd)
        try:
            opened = os.fstat(fd)
            if (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino):
                raise Refused(f"{path.name}: changed during read")
            while True:
                chunk = os.read(fd, 64 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_BINDINGS_BYTES:
                    raise Refused(f"{path.name}: larger than {MAX_BINDINGS_BYTES} bytes")
                chunks.append(chunk)
        finally:
            with contextlib.suppress(OSError):
                os.close(fd)
        return True, b"".join(chunks)
    except Refused:
        raise
    except OSError as exc:
        # F-67: ELOOP (symlink swap) is a symlink refusal, not a generic
        # cannot-read; genuine ENOENT already returned (False, None) above.
        if exc.errno == errno.ELOOP:
            raise Refused(f"{path.name}: is a symlink ({exc})") from exc
        raise Refused(f"{path.name}: cannot read ({exc})") from exc
    finally:
        with contextlib.suppress(OSError):
            os.close(parent_fd)


def admit_author(draft: Path, repo: Path) -> dict[str, Any]:
    """Copy a drafted detection from `draft` into the clean checkout `repo`.

    `draft` holds `verdict.json` and `files/<repo-relative path>`. Three
    paths are read from it (the rule and its two fixtures); anything else in
    the artifact is ignored. The binding is generated here.
    """
    verdict = untrusted_json(draft / "verdict.json", draft)
    if not isinstance(verdict, dict):
        raise Refused("verdict is not an object")
    stem = verdict.get("stem")
    if not isinstance(stem, str) or not STEM_RE.fullmatch(stem):
        raise Refused(f"verdict stem is not a plain rule name: {stem!r}")
    rule_rel = str(verdict.get("rule_path", "")).removeprefix("work/")
    if not re.fullmatch(rf"rules/({'|'.join(PLATFORMS)})/{stem}\.yml", rule_rel):
        raise Refused(f"verdict rule_path must be rules/<{'|'.join(PLATFORMS)}>/{stem}.yml, got: {rule_rel!r}")
    summary_value = verdict.get("summary")
    if summary_value is not None and not isinstance(summary_value, str):
        # clean() would str() this into the PR body, credentials included.
        raise Refused("verdict summary must be a string")
    if isinstance(summary_value, str):
        refuse_credential_text(summary_value, "verdict summary")
    fixtures = [f"tests/{stem}/positive/001.json", f"tests/{stem}/negative/001.json"]

    staged: dict[str, bytes] = {}
    for rel in (rule_rel, *fixtures):
        dest = repo / rel
        if dest.exists() or dest.is_symlink():
            raise Refused(f"{rel} already exists: a draft adds a detection, it never replaces one")
        staged[rel] = plain_file(draft / "files" / rel, draft, MAX_RULE_BYTES).read_bytes()
        if SECRET_SHAPES.search(staged[rel].decode("utf-8", "replace")):
            raise Refused(f"{rel} carries a credential-shaped value; use a documentation example")

    rule_id = check_rule(staged[rule_rel], corpus_rule_ids(repo))
    for rel in fixtures:
        try:
            event = json.loads(staged[rel])
        except ValueError as exc:
            raise Refused(f"fixture {rel} is not valid JSON ({exc})") from exc
        if not isinstance(event, dict):
            raise Refused(f"fixture {rel} is not a JSON object")
    paths = sorted([*staged, BINDINGS])
    written: list[Path] = []
    created_dirs: list[Path] = []
    bindings_path = repo / BINDINGS
    # Pinned-fd, symlink-free, bounded snapshot (see _read_existing_bindings)
    # BEFORE generating the new bindings, so its protections cover the read
    # used to build them: distinguishes missing from unreadable-existing
    # and never sizes an attacker-swapped target into memory unbounded.
    # F-121: a missing deploy/ parent (_ParentMissing) refuses here
    # (it propagates as Refused) instead of being silently recreated
    # with HEAD bindings; only a genuinely missing file (parent
    # present, bindings_existed=False) passes _NO_SNAPSHOT below.
    bindings_existed, original_bindings = _read_existing_bindings(bindings_path, repo)
    bindings = with_shadow_binding(
        repo, rule_id, _NO_SNAPSHOT if not bindings_existed else original_bindings)
    bindings_replaced: list[bool] = []
    bindings_written = False
    try:
        for rel, data in staged.items():
            try:
                _write_new_file(repo / rel, data, repo, created_dirs, written)
            except FileExistsError:
                raise Refused(f"{rel} already exists: a draft adds a detection, it never replaces one") from None
            except Refused:
                raise
            except OSError as exc:
                raise Refused(f"could not write {rel} ({exc})") from exc
        try:
            _atomic_write_bytes(bindings_path, bindings, repo, created_dirs, bindings_replaced,
                                expected=(bindings_existed, original_bindings))
        except Refused:
            raise
        except OSError as exc:
            raise Refused(f"could not write {BINDINGS} ({exc})") from exc
        # Only a completed replace needs rollback; a failed atomic write
        # already left the previous file (or its absence) intact. Recorded
        # inside _atomic_write_bytes, so a post-replace close failure that
        # raises out of it still counts as written (checked in except).
        bindings_written = bool(bindings_replaced)
        require_exact_changes(repo, paths)
    except BaseException:
        # A failure halfway must not leave a partial admission behind.
        # Restore/unlink bindings FIRST: a just-created deploy/ still holds
        # the new bindings.json, so rolling back directories first would
        # rmdir-fail ENOTEMPTY and then leave the empty deploy/ behind.
        if bindings_replaced:
            bindings_written = True
        if bindings_written:
            def _restore_bindings() -> bool:
                # Never clobber a concurrent writer: only undo our own
                # generated content still on disk (F-96/F-97).
                try:
                    current_existed, current = _read_existing_bindings(bindings_path, repo)
                except _ParentMissing:
                    # F-95: deploy/ removed mid-admission = our file gone.
                    current_existed, current = False, None
                except Refused as exc:
                    # F-116: deploy/ replaced by a symlink/not-dir midway:
                    # cannot verify or restore through it; warn, never follow.
                    print(f"warning: could not restore {BINDINGS} ({exc})")
                    return False
                if current_existed and current != bindings:
                    print(f"warning: could not restore {BINDINGS} (changed concurrently)")
                    return False
                restore_dirs: list[Path] = []
                try:
                    if bindings_existed and original_bindings is not None:
                        try:
                            _atomic_write_bytes(bindings_path, original_bindings, repo, restore_dirs,
                                                expected=(True, bindings))
                        except _ParentMissing:
                            # Round2 F-97: deploy/ removed mid-admission;
                            # the restore cannot recreate it. Report that
                            # accurately instead of a generic failure.
                            print(f"warning: could not restore {BINDINGS} "
                                  "(deploy/ removed during admission)")
                            return False
                        return True
                    if not bindings_existed:
                        return _safe_unlink(bindings_path, repo)
                finally:
                    created_dirs.extend(restore_dirs)
                print(f"warning: could not restore {BINDINGS} (original unreadable)")
                return False

            restored = False
            _parent_gone = False
            for _attempt in range(2):  # one retry: a transient restore failure must not leave the new bindings (F-80)
                try:
                    restored = _restore_bindings()
                except Exception as exc:
                    print(f"warning: could not restore {BINDINGS} ({exc})")
                if restored:
                    break
            if not restored:
                # F-114: never leave our generated bindings silently in
                # place (a retry would treat them as pre-modified
                # working-tree state). Roll the path back too -- but
                # only when the bytes on disk are still ours; a
                # concurrent writer's different content is never
                # clobbered (F-96/F-97), and is surfaced by the
                # partial-admission warning below instead.
                _ours = False
                try:
                    _cur_existed, _cur = _read_existing_bindings(bindings_path, repo)
                    _ours = _cur_existed and _cur == bindings
                except _ParentMissing:
                    # Round2 F-97: deploy/ is gone, so no bindings file
                    # remains in place; say so (and surface partial state
                    # below) instead of the inaccurate leaving-in-place.
                    _parent_gone = True
                    _ours = False
                except Exception:
                    _ours = False
                if _ours:
                    written.append(bindings_path)
                    print(f"warning: could not restore {BINDINGS}; removing the new bindings file")
                elif _parent_gone:
                    print(f"warning: could not restore {BINDINGS}; deploy/ was removed during admission")
                else:
                    print(f"warning: could not restore {BINDINGS}; leaving the new bindings file in place")
        _rollback(written, created_dirs, repo)
        # F-76: surface in the report that a failed restore left partial
        # state behind (the original refusal already sets exit 1).
        if bindings_written and not restored and (_parent_gone or os.path.lexists(bindings_path)):
            print(f"warning: partial admission remains at {BINDINGS} after failed rollback")
        raise
    return {"stem": stem, "rule_path": rule_rel, "paths": paths,
            "summary": clean(verdict.get("summary"))}


def require_exact_changes(repo: Path, paths: list[str]) -> None:
    """The checkout differs from HEAD by exactly `paths`.

    A path git ignores would be dropped by `git add` without a word, and a
    path outside the list would be one nobody validated.
    """
    status = git(repo, "status", "--porcelain", "--no-renames", "--untracked-files=all")
    changed = {line[3:] for line in status.splitlines()}
    if changed != set(paths):
        raise Refused(f"checkout differs from the admitted paths: {sorted(changed ^ set(paths))}")


# --- intake -----------------------------------------------------------------


def bounded_strings(value: object, name: str) -> list[str]:
    if not isinstance(value, list) or len(value) > MAX_LIST_ITEMS:
        raise Refused(f"'{name}' must be a list of at most {MAX_LIST_ITEMS} strings")
    if not all(isinstance(v, str) and len(v) <= MAX_ITEM_CHARS for v in value):
        raise Refused(f"'{name}' entries must be strings of at most {MAX_ITEM_CHARS} characters")
    return value


def item_text(item: dict[str, Any]) -> str:
    """Every string the source gave for an item: what an indicator may be quoted from."""
    return "\n".join(str(v) for v in item.values() if isinstance(v, str)).lower()


def admit_drop(drop: object, known: dict[str, dict[str, Any]], seen: set[str]) -> dict[str, Any]:
    """One intel drop in the org schema. Identity and references come from the fetched item."""
    if not isinstance(drop, dict):
        raise Refused("not an object")
    drop_id = str(drop.get("id"))
    if drop_id not in known:
        raise Refused(f"id {drop.get('id')!r} is not a fetched item")
    if drop_id in seen:
        raise Refused("duplicate drop for one item")
    seen.add(drop_id)
    summary = drop.get("summary")
    if not isinstance(summary, str) or not summary.strip() or len(summary) > MAX_SUMMARY_CHARS:
        raise Refused(f"'summary' must be a non-empty string of at most {MAX_SUMMARY_CHARS} characters")
    if re.search(r"[\x00-\x08\x0b-\x1f\x7f]", summary):
        raise Refused("'summary' carries control characters")
    refuse_credential_text(summary, "'summary'")
    techniques = bounded_strings(drop.get("techniques"), "techniques")
    if not all(TECHNIQUE_ID_RE.fullmatch(t) for t in techniques):
        raise Refused("techniques must be ATT&CK ids (T1059 or T1059.004)")
    item = known[drop_id]
    indicators = bounded_strings(drop.get("indicators", []), "indicators")
    source_text = item_text(item)
    invented = [i for i in indicators if not i.strip() or i.lower() not in source_text]
    if invented:
        raise Refused(f"indicators not present in the fetched item: {invented[:3]!r}")
    if drop.get("sample_events", []) != []:
        raise Refused("'sample_events' must be empty: the source carries no events")
    context_only = drop.get("context_only", not indicators)
    if not isinstance(context_only, bool):
        raise Refused("'context_only' must be true or false")
    return {
        "id": item["id"],
        "source": item["source"],
        "summary": summary,
        "techniques": techniques,
        "indicators": indicators,
        "sample_events": [],
        "references": item.get("references", []),
        # No literal indicator means nothing a detection could match, whatever the model says.
        "context_only": context_only or not indicators,
    }


def admit_intake(items_path: Path, drops_path: Path, repo: Path, today: str) -> list[str]:
    """Write one `intel/<today>-<slug>.json` per admitted drop; return the paths written.

    `items_path` is the fetch job's own output (the workflow checks its digest);
    `drops_path` is the model's.
    """
    # F-117: isinstance guard (non-str must Refused, not TypeError) and a
    # real calendar date, not just digit shape (2026-99-99).
    if not isinstance(today, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", today):
        raise Refused(f"date must be YYYY-MM-DD, got: {today!r}")
    try:
        import datetime as _dt
        _dt.date(int(today[0:4]), int(today[5:7]), int(today[8:10]))
    except ValueError:
        raise Refused(f"date must be a real YYYY-MM-DD date, got: {today!r}") from None
    known = {str(item["id"]): item for item in json.loads(items_path.read_text())}
    payload = untrusted_json(drops_path, drops_path.parent)
    drops = payload.get("drops") if isinstance(payload, dict) else None
    if not isinstance(drops, list):
        raise Refused("drops.json carries no drops list")
    seen: set[str] = set()
    admitted = []
    for drop in drops:
        try:
            admitted.append(admit_drop(drop, known, seen))
        except Refused as exc:
            raise Refused(f"refused drop {drop!r:.120}: {exc}") from exc
    # Stage every write first (destinations checked for all drops), then write.
    # Staging cannot make the write loop atomic against a concurrent writer
    # or a mid-loop failure, so a failure rolls back the files this run wrote
    # (never a file another writer created) to leave the checkout as found.
    staged: list[tuple[Path, str, bytes]] = []
    staged_rels: set[str] = set()
    for drop in admitted:
        slug = re.sub(r"[^a-z0-9]+", "-", str(drop["id"]).lower()).strip("-")
        if not slug:
            raise Refused(f"drop id {drop['id']!r} produces an empty intel slug")
        rel = f"intel/{today}-{slug}.json"
        if rel in staged_rels:
            raise Refused(f"{rel} is the destination of two drops")
        staged_rels.add(rel)
        dest = repo / rel
        if dest.exists() or dest.is_symlink():
            raise Refused(f"{rel} already exists")
        staged.append((dest, rel, (json.dumps(drop, indent=2) + "\n").encode()))
    written: list[str] = []
    written_paths: list[Path] = []
    created_dirs: list[Path] = []
    try:
        for dest, rel, payload in staged:
            try:
                _write_new_file(dest, payload, repo, created_dirs, written_paths)
            except FileExistsError:
                raise Refused(f"{rel} already exists") from None
            except Refused:
                raise
            except OSError as exc:
                raise Refused(f"could not write {rel} ({exc})") from exc
            written.append(rel)
        require_exact_changes(repo, written)
    except BaseException:
        # F-123: roll back only dirs this run recorded in created_dirs;
        # a lexists sample taken before writes must not rmdir an
        # intel/ a concurrent writer created in between.
        _rollback(written_paths, created_dirs, repo)
        raise
    return written


# --- tune -------------------------------------------------------------------


def build_tune_report(clusters_path: Path, proposals_path: Path | None, threshold: float) -> str:
    """The tune issue body. Counts come from the cluster job; proposals are model text."""
    # F-109: refuse a non-number; never mask it as no-crossing.
    if isinstance(threshold, bool) or not isinstance(threshold, (int, float)):
        raise Refused(f"threshold must be a number, got: {threshold!r}")
    if isinstance(threshold, float) and not math.isfinite(threshold):  # F-101: nan/inf never compare as legacy >= did
        raise Refused(f"threshold must be finite, got: {threshold!r}")
    try:
        data = json.loads(clusters_path.read_text())
    # F-113: unreadable, bad JSON or encoding, deep nesting, huge-int digit limit.
    except (OSError, ValueError, RecursionError, MemoryError) as exc:
        raise Refused(f"clusters file is not valid JSON ({exc})") from exc
    if not isinstance(data, dict) or not isinstance(data.get("clusters"), list):
        raise Refused("clusters file is not a clusters object")
    clusters = data["clusters"]
    # Degrade rather than refuse on malformed/legacy entries (only
    # true_positive defaulting was intended to change): non-dict entries
    # are skipped with a warning, missing/non-numeric counts render as 0
    # and never qualify, and numeric counts -- float-formatted, huge-int
    # or non-finite sentinels from existing producers -- format through
    # exactly as before instead of breaking the report.
    def _count(entry: dict, field: str) -> Any:
        value = entry.get(field, 0)
        # F-112: degrade, never refuse, on legacy counts: missing,
        # bool or non-numeric (e.g. true_positive='0', alerts=true)
        # renders 0, as existing producers have always been read.
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            return 0
        return value

    def _over_threshold(entry: dict) -> bool:
        false_positive = entry.get("false_positive")
        if isinstance(false_positive, bool) or not isinstance(false_positive, (int, float)):
            return False  # F-112: legacy non-numeric/bool/missing never qualifies
        # F-101: threshold is guaranteed finite above; non-finite counts
        # use legacy >= semantics directly (nan>=x False, +inf>=x True,
        # -inf>=x False) and never reach Fraction(), which raises on them.
        if isinstance(false_positive, float) and not math.isfinite(false_positive):
            return false_positive >= threshold
        return Fraction(false_positive) >= Fraction(threshold)

    rows = []
    skipped = 0
    for entry in clusters:
        if not isinstance(entry, dict):
            skipped += 1  # F-112: legacy non-dict entries degrade (skipped), not refused
            continue
        rows.append(entry)
    eligible = {c["rule_id"] for c in rows
                if isinstance(c.get("rule_id"), str) and _over_threshold(c)}
    proposals = []
    if proposals_path is not None:
        payload = untrusted_json(proposals_path, proposals_path.parent)
        drafted = payload.get("proposals") if isinstance(payload, dict) else None
        open_rules = set(eligible)
        for p in drafted if isinstance(drafted, list) else []:
            # One proposal per rule, and only for a rule that crossed the threshold.
            # Non-string/unhashable rule_ids are dropped, not crashed on (F-99).
            if isinstance(p, dict) and isinstance(p.get("rule_id"), str) and p["rule_id"] in open_rules:
                open_rules.discard(p["rule_id"])
                proposals.append({k: clean(p.get(k)) for k in PROPOSAL_FIELDS})
            else:
                print(f"dropped a proposal (rule under the threshold, or already proposed): {str(p)[:80]!r}")
    lines = [
        TUNE_MARKER, "## Detection tune report", "",
        "| Rule | Alerts | False-positive | True-positive |",
        "| --- | --- | --- | --- |",
    ]
    def _rule_cell(entry: dict) -> str:
        # F-93/F-104: only a string rule_id is rendered (clean() bounds it);
        # other non-string values render empty instead of str()-ifying
        # unbounded model-controlled dict/list content into the body. A
        # missing/None rule_id keeps the pre-existing `None` rendering.
        value = entry.get("rule_id")
        if value is None:
            return "None"
        if not isinstance(value, str):
            return ""  # F-112: legacy numeric/other rule_id renders empty, not refused
        return clean(value).replace("\\", "\\\\").replace("`", "'").replace("|", "\\|")

    lines += [
        f"| `{_rule_cell(c)}` | {_count(c, 'alerts')} | {_count(c, 'false_positive')} | {_count(c, 'true_positive')} |"
        for c in rows
    ]
    if proposals:
        lines += [
            "",
            "## Tuning proposals (drafts - a proposal becomes a change only as a "
            "human-merged PR that re-proves the rule's fixtures)",
            "",
        ]
        for p in proposals:
            lines += [
                f"### `{clean(p['rule_id']).replace(chr(96), chr(39))}`", "",  # F-116: same clean() as the table cell
                f"- Mechanism: {p['mechanism']}",
                f"- Proposed change: {p['change']}",
                f"- Blinding risk: {p['risk']}", "",
            ]
    elif eligible:
        lines += ["", f"{len(eligible)} rule(s) crossed the false-positive threshold; no usable proposal was drafted."]
    elif any(_over_threshold(c) for c in rows):
        # F-146: a threshold-crossing row with a non-string rule_id is not
        # eligible for a proposal, but must not read as "no rule crossed".
        lines += ["", "A rule crossed the false-positive threshold but has no usable (string) rule_id."]
    else:
        lines += ["", "No rule crossed the false-positive threshold this cycle."]
    if skipped:
        lines += ["", f"{skipped} malformed cluster entries were skipped."]
    if data.get("truncated"):
        lines += ["", "> The alert list hit the 200-issue cap: counts are a lower bound."]
    return "\n".join(lines) + "\n"


# --- CLI --------------------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    sub = parser.add_subparsers(dest="command", required=True)
    author = sub.add_parser("author", help="admit a drafted detection into a clean checkout")
    author.add_argument("--draft", type=Path, required=True, help="downloaded artifact directory")
    author.add_argument("--repo", type=Path, required=True, help="clean detections checkout")
    author.add_argument("--out", type=Path, required=True, help="where to write the admitted summary JSON")
    intake = sub.add_parser("intake", help="admit mapped intel drops into a clean checkout")
    intake.add_argument("--items", type=Path, required=True, help="the fetch job's new-items.json")
    intake.add_argument("--drops", type=Path, required=True, help="the model job's drops.json")
    intake.add_argument("--repo", type=Path, required=True, help="clean detections checkout")
    intake.add_argument("--date", required=True, help="YYYY-MM-DD prefix for the drop files")
    intake.add_argument("--out", type=Path, required=True, help="where to write the admitted paths JSON")
    tune = sub.add_parser("tune", help="build the tune report body")
    tune.add_argument("--clusters", type=Path, required=True, help="the cluster job's clusters.json")
    tune.add_argument("--proposals", type=Path, help="the model job's proposals.json, if it ran")
    tune.add_argument("--threshold", type=float, required=True)
    tune.add_argument("--out", type=Path, required=True, help="where to write the issue body")
    args = parser.parse_args(argv)
    try:
        if args.command == "author":
            admitted = admit_author(args.draft, args.repo)
            args.out.write_text(json.dumps(admitted, indent=2) + "\n")
            print(f"draft admitted: {admitted['rule_path']}")
        elif args.command == "intake":
            if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", args.date):
                parser.error("--date must be YYYY-MM-DD")
            written = admit_intake(args.items, args.drops, args.repo, args.date)
            args.out.write_text(json.dumps({"paths": written}, indent=2) + "\n")
            print(f"{len(written)} drop(s) admitted")
        else:
            args.out.write_text(build_tune_report(args.clusters, args.proposals, args.threshold))
            print("report built")
    except Refused as exc:
        print(f"refused: {exc}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
