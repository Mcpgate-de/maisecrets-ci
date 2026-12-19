"""Part D of #231: text that a program keeps as data and never runs, for C21 (maisecrets/ssh_consent.py).

A config word (DOCKER_HOST, GIT_SSH_COMMAND, sshCommand) or a path below ~/.ssh in such text sets nothing and starts
nothing. Two checks live here: whether a Python program on stdin only reads and writes files (no process, no
environment, no write below ~/.ssh or into a startup file), and whether a file that a command writes is a text file
that nothing runs. Each check answers False when it cannot tell: the caller then asks as before."""
from __future__ import annotations

import ast
import os
import re

# a module that starts a process, opens a connection, loads code or edits files in place
_DENY_MODULES = {"subprocess", "pty", "socket", "ctypes", "importlib", "multiprocessing", "asyncio", "pexpect",
                 "paramiko", "fabric", "invoke", "sh", "plumbum", "runpy", "webbrowser", "fileinput", "code",
                 "telnetlib", "concurrent", "threading", "_thread", "signal", "sysconfig", "site", "builtins",
                 "pickle", "marshal", "shelve", "cffi", "imp", "zipimport", "pkgutil", "atexit"}
# an attribute that starts a process, changes the environment or looks up a program (os.system, shutil.which)
_DENY_ATTRS = re.compile(r"(?:system|popen\w*|exec\w*|spawn\w*|putenv|unsetenv|fork\w*|posix_spawn\w*|startfile|"
                         r"which|kill\w*|setuid|setgid|chroot|load_module|__\w+__)\Z")
_DENY_NAMES = {"exec", "eval", "compile", "__import__", "globals", "locals", "vars", "breakpoint", "getattr",
               "setattr", "delattr", "input", "help", "open_code", "__builtins__"}
_ENV_WRITES = {"update", "setdefault", "pop", "popitem", "clear", "__setitem__", "__delitem__"}
_OPENS = {"open", "io.open", "codecs.open"}
# calls that change the file of an argument: the index of that argument
_CHANGES_ARG = {"os.rename": 1, "os.replace": 1, "os.link": 1, "os.symlink": 1, "os.makedirs": 0, "os.mkdir": 0,
                "os.chmod": 0, "os.chown": 0, "os.remove": 0, "os.unlink": 0, "os.rmdir": 0, "os.removedirs": 0,
                "os.truncate": 0, "os.utime": 0, "os.open": 0, "shutil.copy": 1, "shutil.copy2": 1,
                "shutil.copyfile": 1, "shutil.copytree": 1, "shutil.move": 1, "shutil.rmtree": 0, "shutil.chown": 0,
                "shutil.copymode": 1, "shutil.copystat": 1}
_PATH_CHANGES = {"write_text", "write_bytes", "rename", "replace", "symlink_to", "hardlink_to", "mkdir", "touch",
                 "unlink", "chmod", "rmdir", "lchmod"}
# a file that nothing runs: its last part ends in one of these
_TEXT_EXT = re.compile(r"\.(?:md|markdown|txt|rst|adoc|json|jsonl|csv|tsv|log|html?|patch|diff)\Z", re.I)
_RUN_LATER = re.compile(r"(?:^|/)(?:\.ssh(?:/|\Z)|\.git/|\.config/git/|\.gitconfig\Z|\.env\w*\Z|[^/]*\.env\Z|"
                        r"environment\Z|[^/]*rc\Z|[^/]*profile\Z|\.zsh\w*\Z|\.bash\w*\Z|\.k?shrc\Z|ssh_config\Z|"
                        r"(?:GNU)?[Mm]akefile\Z|[Jj]ustfile\Z|Taskfile[^/]*\Z|[^/]*\.(?:sh|bash|zsh|fish|mk|command)\Z)",
                        re.I)
_STARTUP = re.compile(r"(?:^|/)\.(?:bash|zsh|profile|kshrc|mkshrc|envrc|config/fish|tmux)")


def _dotted(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        inner = _dotted(node.value)
        return f"{inner}.{node.attr}" if inner else ""
    return ""


class _Paths:
    """The string value of an expression the program builds from constants: a name bound once to a constant, a join,
    expanduser, Path(…) and the / of a Path. None when it cannot tell."""

    def __init__(self, tree: ast.AST):
        stores: dict[str, int] = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Name) and not isinstance(node.ctx, ast.Load):
                stores[node.id] = stores.get(node.id, 0) + 1
            elif isinstance(node, ast.arg):
                stores[node.arg] = stores.get(node.arg, 2) + 2          # a parameter takes any value
            elif isinstance(node, (ast.Global, ast.Nonlocal)):
                for name in node.names:
                    stores[name] = 2
        self.const = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name) \
                    and stores.get(node.targets[0].id) == 1:
                self.const[node.targets[0].id] = node.value

    def value(self, node: ast.AST | None, depth: int = 0) -> str | None:
        if node is None or depth > 20:
            return None
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value
        if isinstance(node, ast.Name) and node.id in self.const:
            return self.value(self.const[node.id], depth + 1)
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Div)):
            a, b = self.value(node.left, depth + 1), self.value(node.right, depth + 1)
            if a is None or b is None:
                return None
            return a + b if isinstance(node.op, ast.Add) else os.path.join(a, b)
        if isinstance(node, ast.JoinedStr):
            parts = [self.value(v, depth + 1) if not isinstance(v, ast.FormattedValue)
                     else self.value(v.value, depth + 1) for v in node.values]
            return None if None in parts else "".join(parts)
        if isinstance(node, ast.Call) and not node.keywords:
            name = _dotted(node.func).rsplit(".", 1)[-1]
            args = [self.value(a, depth + 1) for a in node.args]
            if None in args:
                return None
            if name in ("Path", "PurePath", "PosixPath", "join"):
                return os.path.join(*args) if args else "."
            if name in ("expanduser", "abspath", "normpath", "realpath", "expandvars", "resolve", "absolute") \
                    and len(args) <= 1:
                inner = args[0] if args else self.value(getattr(node.func, "value", None), depth + 1)
                return inner
        return None


def _quiet_target(path: str) -> bool:
    """A file the program may write: built from constants, not below ~/.ssh, no startup, env, git or build file."""
    if not path or "$" in path:
        return False
    return not _RUN_LATER.search(path) and not _STARTUP.search(path)


def python_only_edits(body: str) -> tuple[bool, list[str]]:
    """(True, written files) when the Python program reads and writes files only: no process, no network, no loaded
    code, no change of the environment, and each file it writes is known and quiet. (False, []) when it cannot tell
    or the body does not parse (#231 field case d)."""
    try:
        return _python_only_edits(body)
    except Exception:  # noqa: BLE001 - a program this check cannot read asks as before
        return False, []


def _python_only_edits(body: str) -> tuple[bool, list[str]]:
    try:
        tree = ast.parse(body)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return False, []
    paths = _Paths(tree)
    written: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import) and any(a.name.split(".")[0] in _DENY_MODULES for a in node.names):
            return False, []
        if isinstance(node, ast.ImportFrom):
            if (node.module or "").split(".")[0] in _DENY_MODULES or node.level:
                return False, []
            if any(a.name == "*" or _DENY_ATTRS.match(a.name) or a.name == "environ" for a in node.names):
                return False, []
        if isinstance(node, ast.Attribute):
            if _DENY_ATTRS.match(node.attr):
                return False, []
            if node.attr == "environ" and not isinstance(node.ctx, ast.Load):
                return False, []
        if isinstance(node, ast.Name) and node.id in _DENY_NAMES:
            return False, []
        if isinstance(node, (ast.Assign, ast.AugAssign, ast.Delete)):
            for t in (node.targets if isinstance(node, (ast.Assign, ast.Delete)) else [node.target]):
                if isinstance(t, ast.Subscript) and _dotted(t.value).endswith("environ"):
                    return False, []
        if not isinstance(node, ast.Call):
            continue
        name = _dotted(node.func)
        if isinstance(node.func, ast.Attribute) and node.func.attr in _ENV_WRITES \
                and _dotted(node.func.value).endswith("environ"):
            return False, []
        if name in _OPENS or name.endswith(".open") and isinstance(node.func, ast.Attribute):
            mode = node.args[1] if len(node.args) > 1 else next(
                (k.value for k in node.keywords if k.arg == "mode"), None)
            if name in _OPENS:
                target = node.args[0] if node.args else next((k.value for k in node.keywords if k.arg == "file"), None)
            else:
                target = node.func.value          # Path(…).open("w")
                mode = node.args[0] if node.args else mode
            text = paths.value(mode) if mode is not None else "r"
            if text is None or set(text) & set("wax+"):
                written.append(paths.value(target) or "")
            continue
        if name in _CHANGES_ARG:
            at = _CHANGES_ARG[name]
            written.append(paths.value(node.args[at]) if len(node.args) > at else "")
            continue
        if isinstance(node.func, ast.Attribute) and node.func.attr in _PATH_CHANGES \
                and not isinstance(node.func.value, ast.Constant):
            if node.func.attr == "replace" and len(node.args) >= 2:
                continue                          # str.replace(old, new): Path.replace takes one target
            if node.func.attr in ("rename", "replace", "symlink_to", "hardlink_to"):
                written.append(paths.value(node.func.value) or "")
                written.append(paths.value(node.args[0]) if node.args else "")
            else:
                written.append(paths.value(node.func.value) or "")
    if not all(_quiet_target(w) for w in written):
        return False, []
    return True, written


def text_file(path: str, body: str = "") -> bool:
    """A file that a command may write text into without a question: a text file by its name (.md, .txt, .json …),
    or a .py file whose program only edits files. Never below ~/.ssh, a startup, env, git or build file."""
    path = path.replace("\\", "")
    if path in ("/dev/null", "/dev/stdout", "/dev/stderr"):
        return True
    if not _quiet_target(path):
        return False
    if path.endswith(".py"):
        return python_only_edits(body)[0]
    return bool(_TEXT_EXT.search(path))
