"""Part D of #231: text that a program keeps as data and never runs, for C21 (maisecrets/ssh_consent.py).

A config word (DOCKER_HOST, GIT_SSH_COMMAND, sshCommand) or a path below ~/.ssh in such text sets nothing and starts
nothing. Two checks live here: whether a Python program on stdin only reads and edits files (an allow list of modules
and calls, Gate B round 2), and whether a file that a command writes is a text file that nothing runs or reads as
settings. Each check answers False when it cannot tell: the caller then asks as before."""
from __future__ import annotations

import ast
import itertools
import os
import re

# the modules a file edit may import, and the names it may use from them (None: any name that is no dunder)
_MODULES: dict[str, set[str] | None] = {
    "pathlib": {"Path", "PurePath", "PosixPath", "PurePosixPath"},
    "os": {"path", "getcwd", "listdir", "makedirs", "walk", "sep", "linesep", "fspath"},
    "os.path": None, "re": None, "json": None, "textwrap": None, "difflib": None, "string": None,
    "io": {"StringIO", "BytesIO", "open"},
    "sys": {"argv", "stdin", "stdout", "stderr", "exit"},
}
_BUILTINS = {"open", "print", "len", "str", "int", "float", "bool", "bytes", "list", "dict", "set", "frozenset",
             "tuple", "sorted", "reversed", "enumerate", "zip", "range", "min", "max", "sum", "any", "all",
             "isinstance", "repr", "abs", "round", "ord", "chr", "hex", "format", "SystemExit", "True", "False",
             "None", "slice", "divmod", "hash", "id", "type", "object", "NotImplemented", "Ellipsis"}
_EXCEPTION = re.compile(r"[A-Z]\w*(?:Error|Exception|Warning)\Z")
# methods that change a file other than by writing text into it
_FILE_CHANGES = {"chmod", "lchmod", "chown", "symlink_to", "hardlink_to", "link_to", "unlink", "rmdir", "rename"}
_WRITES = {"write_text", "write_bytes", "touch", "mkdir"}
# a file that nothing runs: its last part ends in one of these (.py only with a content check, or for an edit)
_TEXT_EXT = re.compile(r"\.(?:md|markdown|txt|rst|adoc|csv|tsv|log|html?|patch|diff)\Z", re.I)
# a file that a program runs or reads as settings, also when its name looks like text (Gate B round 2, R2-2)
_RUN_LATER = re.compile(r"(?:^|/)(?:\.(?!\.?(?:/|\Z))[^/]*|conftest\.py|sitecustomize\.py|usercustomize\.py|"
                        r"setup\.py|noxfile\.py|[^/]*\.pth|(?:GNU)?[Mm]akefile|[Jj]ustfile|Taskfile[^/]*|"
                        r"package\.json|[^/]*\.(?:sh|bash|zsh|fish|mk|command)|etc|[^/]*rc|[^/]*profile|"
                        r"environment|ssh_config(?:\.d)?|ssh)(?:/|\Z)", re.I)
# text that sets a name which changes what ssh or git run or where they look (R2-2): such text into a file asks
CRITICAL_NAME = (r"(?:PATH|GIT_SSH\w*|GIT_\w*COMMAND\w*|GIT_CONFIG\w*|GIT_EXEC_PATH|GIT_ASKPASS|DOCKER_HOST|"
                 r"DOCKER_CONTEXT|SSH_\w+|\w*_SSH\w*|\w*SSH_COMMAND\w*|LD_\w+|DYLD_\w+|BASH_ENV|ENV|HOME|ZDOTDIR|"
                 r"PROMPT_COMMAND|IFS|PS4|SHELLOPTS|BASHOPTS|CDPATH|PYTHON\w*|NODE_OPTIONS|PERL5\w*|RUBY\w*)")
_SETS_CRITICAL = re.compile(r"(?:^|[\s;&|'\"(])(?:export\s+|declare\s+-x\s+|setenv\s+)?" + CRITICAL_NAME + r"\s*=",
                            re.I)


def sets_critical(text: str) -> bool:
    return bool(_SETS_CRITICAL.search(text))


def _ssh_reads(path: str) -> bool:
    try:
        from . import ssh_files
        return ssh_files.ssh_reads(path)
    except Exception:  # noqa: BLE001 - a check that cannot run takes the path for one ssh reads
        return True


def _quiet_target(path: str, py: bool = False) -> bool:
    """A file a command may write text into: no variable, no folder or file that a program runs or reads as settings
    (no dot folder or dot file, no startup, env, build or script file, nothing in /etc), not one ssh reads through the
    ssh files baseline or PATH, and a text file by its name (or a .py file when py is set)."""
    if not path or re.search(r"[$`*?\[{]", path) or _RUN_LATER.search(path.replace("\\", "/")):
        return False
    if not (_TEXT_EXT.search(path) or py and path.endswith(".py")):
        return False
    return not _ssh_reads(path)


def text_file(path: str, body: str = "") -> bool:
    """A file that a command may write `body` into without a question: a quiet target (a .py file only when its program
    only edits files), and no text that sets a name which changes what ssh or git run."""
    path = path.replace("\\", "")
    if path in ("/dev/null", "/dev/stdout", "/dev/stderr"):
        return True
    if sets_critical(body) or not _quiet_target(path, py=True):
        return False
    return python_only_edits(body)[0] if path.endswith(".py") else True


class _Edit:
    """One pass over a parsed program: the allow list of names and calls, and the files it writes."""

    def __init__(self, tree: ast.Module):
        self.tree = tree
        self.parent: dict[ast.AST, ast.AST] = {}
        for node in ast.walk(tree):
            for child in ast.iter_child_nodes(node):
                self.parent[child] = node
        self.modules: dict[str, str] = {}        # local name -> module
        self.imported: set[str] = set()          # names taken with from … import
        self.funcs = {n.name: n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)}
        self.stores: dict[str, int] = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Name) and not isinstance(node.ctx, ast.Load):
                self.stores[node.id] = self.stores.get(node.id, 0) + 1
        self.written: list[str] = []

    # --- the values of a path --------------------------------------------------------------------------------
    def values(self, node: ast.AST | None, depth: int = 0) -> list[str] | None:
        """Every string a path expression can have, built from constants: a name bound once at module level, a
        parameter of a local function whose every call passes constants, a join, expanduser, Path(…) and its /."""
        if node is None or depth > 12:
            return None
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return [node.value]
        if isinstance(node, ast.Name):
            func = self._function_of(node)
            if func is not None and node.id in [a.arg for a in func.args.args]:
                return self._param_values(func, node.id, depth)
            if self.stores.get(node.id) == 1:
                for top in self.tree.body:
                    if isinstance(top, ast.Assign) and len(top.targets) == 1 and isinstance(top.targets[0], ast.Name) \
                            and top.targets[0].id == node.id:
                        return self.values(top.value, depth + 1)
            return None
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Div)):
            a, b = self.values(node.left, depth + 1), self.values(node.right, depth + 1)
            if a is None or b is None or len(a) * len(b) > 64:
                return None
            return [x + y if isinstance(node.op, ast.Add) else os.path.join(x, y) for x, y in itertools.product(a, b)]
        if isinstance(node, ast.Call) and not node.keywords:
            name = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", "")
            if name in ("Path", "PurePath", "PosixPath", "join"):
                parts = [self.values(a, depth + 1) for a in node.args]
                if any(p is None for p in parts) or not parts:
                    return None
                combos = list(itertools.islice(itertools.product(*parts), 65))
                return None if len(combos) > 64 else [os.path.join(*c) for c in combos]
            if name in ("expanduser", "abspath", "normpath", "resolve", "absolute") and len(node.args) <= 1:
                return self.values(node.args[0] if node.args else getattr(node.func, "value", None), depth + 1)
        return None

    def _function_of(self, node: ast.AST) -> ast.FunctionDef | None:
        while node in self.parent:
            node = self.parent[node]
            if isinstance(node, ast.FunctionDef):
                return node
        return None

    def _param_values(self, func: ast.FunctionDef, name: str, depth: int) -> list[str] | None:
        """A parameter: every call of the function passes a constant there, and the function is used only by calls
        (no *args, no other use of its name, the parameter is not set again in its body)."""
        if func.args.vararg or func.args.kwarg or func.args.posonlyargs or func.args.kwonlyargs or any(
                isinstance(n, ast.Name) and n.id == name and not isinstance(n.ctx, ast.Load) for n in ast.walk(func)):
            return None
        index = [a.arg for a in func.args.args].index(name)
        defaults = func.args.defaults
        default = defaults[index - (len(func.args.args) - len(defaults))] if index >= len(func.args.args) - len(
            defaults) else None
        out: list[str] = []
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Name) and node.id == func.name and isinstance(node.ctx, ast.Load):
                call = self.parent.get(node)
                if not (isinstance(call, ast.Call) and call.func is node):
                    return None                          # the function used as a value
                if any(isinstance(a, ast.Starred) for a in call.args) or any(k.arg is None for k in call.keywords):
                    return None
                arg = call.args[index] if index < len(call.args) else next(
                    (k.value for k in call.keywords if k.arg == name), default)
                got = self.values(arg, depth + 1)
                if got is None:
                    return None
                out += got
        return out or None

    # --- the allow list --------------------------------------------------------------------------------------
    def _module_of(self, node: ast.AST) -> str | None:
        if isinstance(node, ast.Name):
            return self.modules.get(node.id)
        if isinstance(node, ast.Attribute):
            inner = self._module_of(node.value)
            if inner and f"{inner}.{node.attr}" in _MODULES:
                return f"{inner}.{node.attr}"
        return None

    def _target(self, node: ast.AST | None) -> bool:
        got = self.values(node)
        if not got:
            return False
        self.written += got
        return True

    def check(self) -> bool:
        for node in ast.walk(self.tree):
            if isinstance(node, (ast.ClassDef, ast.AsyncFunctionDef, ast.Await, ast.AsyncWith, ast.AsyncFor,
                                 ast.Global, ast.Nonlocal)):
                return False
            if isinstance(node, ast.FunctionDef) and node.decorator_list:
                return False
            if isinstance(node, ast.Import):
                for a in node.names:
                    if a.name not in _MODULES:
                        return False
                    self.modules[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]
            elif isinstance(node, ast.ImportFrom):
                allowed = _MODULES.get(node.module or "", set()) if node.module in _MODULES else set()
                if node.level or node.module not in _MODULES:
                    return False
                for a in node.names:
                    if a.name == "*" or a.name.startswith("_") or allowed is not None and a.name not in allowed:
                        return False
                    full = f"{node.module}.{a.name}"
                    if full in _MODULES:
                        self.modules[a.asname or a.name] = full
                    else:
                        self.imported.add(a.asname or a.name)
        bound = set(self.stores) | set(self.funcs) | self.imported | set(self.modules) | {
            n.arg for n in ast.walk(self.tree) if isinstance(n, ast.arg)} | {
            n.name for n in ast.walk(self.tree) if isinstance(n, ast.ExceptHandler) and n.name}
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load) and node.id not in bound \
                    and node.id not in _BUILTINS and not _EXCEPTION.match(node.id) and node.id != "__name__":
                return False                             # a builtin off the list: exec, getattr, globals, input …
            if isinstance(node, ast.Attribute):
                if node.attr.startswith("_"):
                    return False
                mod = self._module_of(node.value)
                if mod is not None:
                    names = _MODULES[mod]
                    if names is not None and node.attr not in names:
                        return False
            if isinstance(node, ast.Call) and not self._call(node):
                return False
        return True

    def _call(self, node: ast.Call) -> bool:
        f = node.func
        if isinstance(f, ast.Name):
            if f.id in self.funcs or f.id in self.imported and f.id != "open":
                return True
            if f.id == "open":
                return self._open(node)
            return f.id in _BUILTINS or bool(_EXCEPTION.match(f.id))
        if not isinstance(f, ast.Attribute):
            return False
        mod = self._module_of(f.value)
        if mod is not None:
            if f"{mod}.{f.attr}" in ("io.open",):
                return self._open(node)
            if f"{mod}.{f.attr}" == "os.makedirs":
                return self._target(node.args[0] if node.args else None)
            return True                                  # the attribute check allowed it
        if f.attr in _FILE_CHANGES:
            return False
        if f.attr == "replace" and len(node.args) < 2:
            return False                                 # Path.replace(target); str.replace(old, new)
        if f.attr in _WRITES:
            return self._target(f.value)
        if f.attr == "open":                             # Path(…).open("w")
            mode = node.args[0] if node.args else next((k.value for k in node.keywords if k.arg == "mode"), None)
            return self._mode(mode, f.value)
        return True

    def _open(self, node: ast.Call) -> bool:
        mode = node.args[1] if len(node.args) > 1 else next((k.value for k in node.keywords if k.arg == "mode"), None)
        target = node.args[0] if node.args else next((k.value for k in node.keywords if k.arg == "file"), None)
        return self._mode(mode, target)

    def _mode(self, mode: ast.AST | None, target: ast.AST | None) -> bool:
        if mode is None:
            return True
        if not (isinstance(mode, ast.Constant) and isinstance(mode.value, str)
                and re.fullmatch(r"[rwax][bt]?\+?", mode.value)):
            return False
        return mode.value.startswith("r") and "+" not in mode.value or self._target(target)


def python_only_edits(body: str) -> tuple[bool, list[str]]:
    """(True, written files) when the Python program only reads and edits files: it imports only pathlib, os.path,
    re, json, textwrap, io, sys, difflib and string, calls only allowed names, local functions and methods of what they
    return, and each file it writes is a quiet target whose name it builds from constants. (False, []) when it cannot
    tell or the body does not parse (#231 field case d; Gate B round 2, R2-1)."""
    try:
        tree = ast.parse(body)
        edit = _Edit(tree)
        if not edit.check():
            return False, []
        if not all(_quiet_target(w, py=True) for w in edit.written):
            return False, []
        return True, edit.written
    except Exception:  # noqa: BLE001 - a program this check cannot read asks as before
        return False, []
