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
import string

# the modules a file edit may import, and the only names it may use from each. No name is a module except os.path:
# os.path.os, textwrap.re or json.codecs would reach a module off the list (Gate B round 3, R3-1)
_MODULES: dict[str, set[str]] = {
    "pathlib": {"Path", "PurePath", "PosixPath", "PurePosixPath"},
    "os": {"path", "getcwd", "listdir", "makedirs", "walk", "sep", "linesep", "fspath"},
    "os.path": {"join", "exists", "isfile", "isdir", "dirname", "basename", "splitext", "abspath", "normpath",
                "relpath", "split", "getsize", "sep"},
    "re": {"compile", "sub", "subn", "search", "match", "fullmatch", "findall", "finditer", "split", "escape", "error",
           "I", "M", "S", "X", "A", "IGNORECASE", "MULTILINE", "DOTALL", "VERBOSE", "ASCII"},
    "json": {"load", "loads", "dump", "dumps", "JSONDecodeError"},
    "textwrap": {"dedent", "indent", "fill", "wrap", "shorten"},
    "difflib": {"unified_diff", "context_diff", "ndiff", "SequenceMatcher"},
    "string": {"ascii_letters", "ascii_lowercase", "ascii_uppercase", "digits", "hexdigits", "octdigits",
               "punctuation", "printable", "whitespace"},
    "io": {"StringIO", "BytesIO", "open"},
    "sys": {"argv", "stdin", "stdout", "stderr", "exit"},
}
_BUILTINS = {"open", "print", "len", "str", "int", "float", "bool", "bytes", "list", "dict", "set", "frozenset",
             "tuple", "sorted", "reversed", "enumerate", "zip", "range", "min", "max", "sum", "any", "all",
             "isinstance", "repr", "abs", "round", "ord", "chr", "hex", "format", "SystemExit", "True", "False",
             "None", "slice", "divmod", "hash", "NotImplemented", "Ellipsis"}
_EXCEPTION = re.compile(r"[A-Z]\w*(?:Error|Exception|Warning)\Z")
_WRITES = {"write_text", "write_bytes", "touch", "mkdir"}
# the keywords a write or an open may take; any other keyword asks (opener=…, Gate B round 4, R4-1/R4-3)
_KEYWORDS = {"open": {"file", "mode", "encoding", "errors", "newline", "buffering"},
             "Path.open": {"mode", "encoding", "errors", "newline", "buffering"},
             "write_text": {"data", "encoding", "errors", "newline"}, "write_bytes": {"data"},
             "touch": {"exist_ok"}, "mkdir": {"parents", "exist_ok"}}
# the only methods a program may call on a value that is no module (Gate B round 4, R4-2: Path.copy, move and
# move_into of Python 3.14 were on no list). A name that a method of str, bytes, list, dict, set, an open file, a
# match, a SequenceMatcher or a Path has, and that reads or changes only that value or the file it writes
_METHODS = {
    # str and bytes
    "strip", "lstrip", "rstrip", "split", "rsplit", "splitlines", "join", "lower", "upper", "title", "capitalize",
    "casefold", "swapcase", "startswith", "endswith", "find", "rfind", "index", "rindex", "count", "partition",
    "rpartition", "ljust", "rjust", "center", "zfill", "expandtabs", "removeprefix", "removesuffix", "encode",
    "decode", "isdigit", "isdecimal", "isnumeric", "isalpha", "isalnum", "isspace", "isupper", "islower", "istitle",
    "isidentifier", "isascii", "hex",
    # list, dict and set
    "append", "extend", "insert", "pop", "remove", "sort", "reverse", "clear", "get", "keys", "values", "items",
    "setdefault", "update", "popitem", "add", "discard", "union", "intersection", "difference", "issubset",
    "issuperset",
    # an open file, StringIO and a match
    "read", "readline", "readlines", "write", "writelines", "close", "flush", "seek", "tell", "getvalue", "group",
    "groups", "groupdict", "start", "end", "span", "sub", "subn", "search", "match", "fullmatch", "findall",
    "finditer", "ratio", "get_opcodes", "get_matching_blocks",
    # Path: read, test and build names (the writes are in _WRITES and open)
    "read_text", "read_bytes", "exists", "is_file", "is_dir", "is_symlink", "iterdir", "glob", "rglob", "walk",
    "stat", "lstat", "resolve", "absolute", "expanduser", "relative_to", "is_relative_to", "with_name",
    "with_suffix", "with_stem", "joinpath", "as_posix", "samefile", "full_match"}
# a file that nothing runs: its last part ends in one of these (.py only with a content check, or for an edit)
_TEXT_EXT = re.compile(r"\.(?:md|markdown|txt|rst|adoc|csv|tsv|log|html?|patch|diff)\Z", re.I)
# a file that a program runs or reads as settings, also when its name looks like text (Gate B round 2, R2-2): a dot
# folder or dot file, /etc or an ssh folder anywhere in the path; a startup, build or settings file as the last part
# (by its exact name, so the folder src is no rc file: Gate A round 3, M1)
_RUN_LATER = re.compile(r"(?:^|/)(?:\.(?!\.?(?:/|\Z))[^/]*|etc|ssh|ssh_config(?:\.d)?)(?:/|\Z)|(?:^|/)(?:"
                        r"conftest\.py|sitecustomize\.py|usercustomize\.py|setup\.py|noxfile\.py|[^/]*\.pth|"
                        r"(?:GNU)?[Mm]akefile|[Jj]ustfile|Taskfile[^/]*|package\.json|[^/]*\.(?:sh|bash|zsh|fish|mk|command)|"
                        r"(?:bash|zsh|ksh|csh|tcsh|mksh|fish|input|npm|yarn|python|wget|curl|net|gem|irb|pry|vim|ex|"
                        r"screen|lynx|mail)rc|(?:bash_)?profile|zshenv|zlogin|zlogout|bash_login|bash_logout|"
                        r"environment)\Z", re.I)
# a name which changes what ssh or git run or where they look (R2-2; more names in Gate B round 3, R3-3)
CRITICAL_NAME = (r"(?:PATH|GIT_SSH\w*|GIT_\w*COMMAND\w*|GIT_CONFIG\w*|GIT_EXEC_PATH|GIT_ASKPASS|GIT_DIR|"
                 r"GIT_WORK_TREE|GIT_\w*EDITOR|GIT_EXTERNAL_DIFF|GIT_PAGER|DOCKER_HOST|DOCKER_CONTEXT|DOCKER_CONFIG|"
                 r"SSH_\w+|\w*_SSH\w*|\w*SSH_COMMAND\w*|sshCommand|RSYNC_RSH|CVS_RSH|LD_\w+|DYLD_\w+|BASH_ENV|ENV|"
                 r"HOME|ZDOTDIR|XDG_CONFIG_HOME|PROMPT_COMMAND|IFS|PS4|SHELLOPTS|BASHOPTS|CDPATH|PYTHON\w*|"
                 r"NODE_OPTIONS|PERL5\w*|RUBY\w*|PAGER|EDITOR|VISUAL|KUBECONFIG)")
_SET_PREFIX = r"(?:export\s+|declare\s+-x\s+|setenv\s+|[\w.-]*\.)?"
# a line of a text file that sets such a name in shell or git config form (export X=…, X=…, core.sshCommand = …),
# or that sets any name to an ssh:// or rsync:// address. A name in prose (`PATH=` in backticks) sets nothing there
_SETS_CRITICAL = re.compile(r"(?:^|[;&|]|&&)[ \t]*" + _SET_PREFIX + CRITICAL_NAME + r"[ \t]*=|"
                            r"(?:^|[;&|])[ \t]*" + _SET_PREFIX + r"[A-Za-z_][\w.-]*[ \t]*=[ \t]*[\"']?(?:ssh|rsync)://",
                            re.I | re.M)
# the same anywhere: a program (Python) can pass such text to a process or into a file in any spelling
# case kept: a Python name path or home is no PATH
_NAMES_CRITICAL = re.compile(r"(?<![\w.])" + _SET_PREFIX + CRITICAL_NAME + r"[ \t]*=(?!=)|"
                             r"=[ \t]*[\"']?(?:ssh|rsync)://|"
                             # the name as a key: env['GIT_SSH_COMMAND'] = …, {"GIT_SSH_COMMAND": …} (Gate B round 4,
                             # R4-4). Not any quoted name: s.replace('DOCKER_HOST', …) is field case d
                             r"[\"']" + CRITICAL_NAME + r"[\"'][ \t]*(?:\][ \t]*=(?!=)|:)")


def sets_critical(text: str) -> bool:
    """A line of text that sets a critical name: such text into a file asks (it can be sourced or read as settings)."""
    return bool(_SETS_CRITICAL.search(text))


def names_critical(text: str) -> bool:
    """A program text that sets a critical name in any spelling (Gate B round 3: the whole Python body, R3-1, R3-2)."""
    return bool(_NAMES_CRITICAL.search(text))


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
            if func is not None and node.id in [a.arg for a in func.args.posonlyargs + func.args.args]:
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
        """A positional parameter (also one before /): every call of the function passes a constant there, and the
        function is used only by calls (no *args or **kwargs, no other use of its name, the parameter is not set again
        in its body). A keyword-only parameter is never followed; another one beside it does not matter (Gate A round
        4, M1)."""
        if func.args.vararg or func.args.kwarg or any(
                isinstance(n, ast.Name) and n.id == name and not isinstance(n.ctx, ast.Load) for n in ast.walk(func)):
            return None
        positional = [a.arg for a in func.args.posonlyargs + func.args.args]
        index = positional.index(name)
        by_keyword = index >= len(func.args.posonlyargs)
        defaults = func.args.defaults
        default = defaults[index - (len(positional) - len(defaults))] if index >= len(positional) - len(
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
                    (k.value for k in call.keywords if k.arg == name and by_keyword), default)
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

    def _target(self, node: ast.AST | None, content: ast.AST | None) -> bool:
        """A write into the file node names. A .py file a program writes asks unless the text is a constant that
        passes this check too: the next python or pytest runs it (Gate B round 3, R3-2)."""
        got = self.values(node)
        if not got:
            return False
        if any(g.lower().endswith(".py") for g in got) and not (
                isinstance(content, ast.Constant) and isinstance(content.value, str)
                and python_only_edits(content.value)[0]):
            return False
        self.written += got
        return True

    def _written_text(self, opened: ast.AST) -> ast.AST | None:
        """The one argument of a .write() called straight on an open file: open(p, "w").write(TEXT)."""
        attr = self.parent.get(opened)
        call = self.parent.get(attr) if isinstance(attr, ast.Attribute) and attr.attr == "write" else None
        return call.args[0] if isinstance(call, ast.Call) and call.func is attr and len(call.args) == 1 else None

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
                if node.level or node.module not in _MODULES:
                    return False
                for a in node.names:
                    if a.name == "*" or a.name not in _MODULES[node.module]:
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
                if mod is not None and node.attr not in _MODULES[mod]:
                    return False
            if isinstance(node, (ast.Name, ast.Attribute)) and isinstance(node.ctx, ast.Load) \
                    and self._module_of(node) is not None:
                up = self.parent.get(node)                # a module only before a dot: x = os.path; x.os … asks
                if not (isinstance(up, ast.Attribute) and up.value is node):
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
                return self._target(node.args[0] if node.args else None, ast.Constant(""))
            return True                                  # the attribute check allowed it
        if f.attr == "replace":
            return len(node.args) == 2 and not node.keywords   # str.replace(old, new); Path.replace(target) asks
        if f.attr == "copy":
            return not node.args and not node.keywords   # list, dict, set .copy(); Path.copy(target) asks
        if f.attr == "format":
            return self._format(f.value)
        if f.attr in _WRITES:
            most = 1 if f.attr in ("write_text", "write_bytes") else 0
            if not self._keywords(node, f.attr) or len(node.args) > most:
                return False
            text = ast.Constant("")
            if f.attr in ("write_text", "write_bytes"):
                text = node.args[0] if node.args else next((k.value for k in node.keywords if k.arg == "data"), None)
            return self._target(f.value, text)
        if f.attr == "open":                             # Path(…).open("w")
            if not self._keywords(node, "Path.open") or len(node.args) > 1:
                return False
            mode = node.args[0] if node.args else next((k.value for k in node.keywords if k.arg == "mode"), None)
            return self._mode(mode, f.value, node)
        return f.attr in _METHODS

    @staticmethod
    def _keywords(node: ast.Call, name: str) -> bool:
        """No *args, no **kwargs, and only the keywords on the list of name: else the call can name a file, a mode or
        an opener this check does not see (Gate B round 4, R4-1/R4-3)."""
        return not any(isinstance(a, ast.Starred) for a in node.args) and all(
            k.arg in _KEYWORDS[name] for k in node.keywords)

    @staticmethod
    def _format(value: ast.AST) -> bool:
        """str.format on a constant whose fields name no attribute and no item: '{0.__class__}' reads attributes."""
        if not (isinstance(value, ast.Constant) and isinstance(value.value, str)):
            return False
        try:
            return all(not field or not re.search(r"[.\[]", field) for _, field, _, _ in string.Formatter().parse(
                value.value))
        except ValueError:
            return False

    def _open(self, node: ast.Call) -> bool:
        if not self._keywords(node, "open") or len(node.args) > 3:
            return False
        mode = node.args[1] if len(node.args) > 1 else next((k.value for k in node.keywords if k.arg == "mode"), None)
        target = node.args[0] if node.args else next((k.value for k in node.keywords if k.arg == "file"), None)
        return target is not None and self._mode(mode, target, node)

    def _mode(self, mode: ast.AST | None, target: ast.AST | None, opened: ast.AST) -> bool:
        if mode is None:
            return True                                  # no mode: open() reads (the keywords are checked)
        m = mode.value if isinstance(mode, ast.Constant) and isinstance(mode.value, str) else None
        # a mode as open() takes it, in any order (rb+ = r+b = br+): one of r w a x, at most one of b t, at most one +
        if m is None or not set(m) <= set("rwaxbt+") or len(set(m)) != len(m) or sum(c in "rwax" for c in m) != 1 \
                or "b" in m and "t" in m:
            return False
        return "r" in m and "+" not in m or self._target(target, self._written_text(opened))


def python_only_edits(body: str) -> tuple[bool, list[str]]:
    """(True, written files) when the Python program only reads and edits files: it imports only pathlib, os.path,
    re, json, textwrap, io, sys, difflib and string, calls only allowed names, local functions and methods of what they
    return, and each file it writes is a quiet target whose name it builds from constants. (False, []) when it cannot
    tell or the body does not parse (#231 field case d; Gate B round 2, R2-1)."""
    try:
        if names_critical(body):
            return False, []                         # GIT_SSH_COMMAND=… in any string: Gate B round 3, R3-1, R3-2
        tree = ast.parse(body)
        edit = _Edit(tree)
        if not edit.check():
            return False, []
        if not all(_quiet_target(w, py=True) for w in edit.written):
            return False, []
        return True, edit.written
    except Exception:  # noqa: BLE001 - a program this check cannot read asks as before
        return False, []
