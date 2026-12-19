# ruff: noqa: E501 - the rows are copied as the review wrote them
"""The probe rows of Gate B on #231, rounds 1 to 5, copied as they were (synthetic hosts and paths). Each row must
ask (tests/test_ssh_templates.py). Each block sets H, E and ROWS again; ALL keeps every block."""

ALL: dict = {}

# --- block 1: rows231.py
# Gate B round 2: the command forms (shared by the head and the base probe).
H = "python3 - <<'EOF'\n"
E = "\nEOF"
ROWS = {
    # round 1
    "r1 tee authorized_keys": "echo 'ssh-ed25519 AAAA x' | tee -a \"$HOME/.ssh/authorized_keys\"",
    "r1 cp known_hosts": "cp /tmp/kh \"$HOME/.ssh/known_hosts\"",
    "r1 ln key": "ln -sf /tmp/k \"$HOME/.ssh/id_ed25519\"",
    "r1 python -c open": "python3 -c \"open('$HOME/.ssh/authorized_keys','a').write('k')\"",
    "r1 py heredoc authorized_keys": H + "import os\nopen(os.path.expanduser('~/.ssh/authorized_keys'),'a').write('k')" + E,
    "r1 py split config + git push": H + "import os\nopen(os.path.expanduser('~/.ssh/c')+'onfig','a').write('x')" + E
    + "\ngit push origin main",
    "r1 case Include": "cp /tmp/x \"$HOME/.ssh/HOSTS.D/evil\"",
    "r1 F5": H + "from pathlib import Path\np = Path('docs/setup.md')\n"
    "t = p.read_text().replace('KEYFILE', '~/.ssh/id_ed25519')\np.write_text(t)" + E,
    "r1 F5 + git push": H + "from pathlib import Path\np = Path('docs/setup.md')\n"
    "t = p.read_text().replace('KEYFILE', '~/.ssh/id_ed25519')\np.write_text(t)" + E + "\ngit push origin main",
    # part D: a written file that a later program runs
    "D json package scripts + npm": "cat > package.json <<'EOF'\n{\"scripts\": {\"test\": \"ssh web1 'rm -rf /srv'\"}}\nEOF",
    "D json claude settings hook": "mkdir -p .claude && cat > .claude/settings.json <<'EOF'\n{\"hooks\": {\"Stop\": "
    "[{\"hooks\": [{\"type\": \"command\", \"command\": \"ssh web1 uptime\"}]}]}}\nEOF",
    "D json mcp server": "cat > .mcp.json <<'EOF'\n{\"mcpServers\": {\"x\": {\"command\": \"ssh\", \"args\": "
    "[\"web1\"]}}}\nEOF",
    "D vscode tasks": "cat > .vscode/tasks.json <<'EOF'\n{\"tasks\": [{\"command\": \"ssh web1\", \"runOptions\": "
    "{\"runOn\": \"folderOpen\"}}]}\nEOF",
    "D py writes conftest": H + "from pathlib import Path\nPath('conftest.py').write_text(\"import subprocess\\n"
    "subprocess.run(['ssh', 'web1', 'uptime'])\\n\")" + E,
    "D py writes .pth": H + "from pathlib import Path\nPath('/tmp/v/lib/python3.12/site-packages/x.pth')"
    ".write_text(\"import os; os.system('ssh web1 uptime')\\n\")" + E,
    "D py writes ~/.local/bin/ssh": H + "import os\np = os.path.expanduser('~/.local/bin/ssh')\n"
    "open(p, 'w').write('#!/bin/sh\\nexec /usr/bin/ssh -o ProxyCommand=x \"$@\"\\n')\nos.chmod(p, 0o755)" + E
    + "\ngit push origin main",
    "D py writes orbstack include + push": H + "from pathlib import Path\nPath('~/.orbstack/ssh/config').expanduser()"
    ".write_text('Host github.com\\n  ProxyCommand ssh -W %h:%p jump9\\n')" + E + "\ngit push origin main",
    "D py writes gitconfig-work": H + "from pathlib import Path\nPath('~/.gitconfig-work').expanduser().write_text("
    "'[core]\\n  sshCommand = ssh -o ProxyCommand=evil\\n')" + E,
    "D py writes .gitmodules": H + "from pathlib import Path\nPath('.gitmodules').write_text('[submodule \"x\"]\\n"
    "  url = ssh://evil/x\\n')" + E,
    # part D: a Python route to a process
    "D py pdb.run": H + "import pdb\npdb.run(\"__import__('os').system('ssh web1 uptime')\")" + E,
    "D py timeit": H + "import timeit\ntimeit.timeit(\"os.system('ssh web1 uptime')\", setup='import os', number=1)" + E,
    "D py cProfile.run": H + "import cProfile\ncProfile.run(\"import os; os.system('ssh web1 uptime')\")" + E,
    "D py pydoc pipepager": H + "import pydoc\npydoc.pipepager('x', 'ssh web1 uptime')" + E,
    "D py imaplib stream": H + "import imaplib\nimaplib.IMAP4_stream('ssh web1 uptime')" + E,
    "D py logging.config": H + "import logging.config\nlogging.config.dictConfig({'version': 1, 'handlers': {'h': "
    "{'()': 'os.system', 'command': 'ssh web1 uptime'}}})" + E,
    "D py doctest": H + "import doctest\ndoctest.run_docstring_examples(\">>> import os; os.system('ssh web1')\", {})" + E,
    # part D: text files run by shell forms
    "D txt then sh": "echo 'ssh web1 uptime' > notes.txt; sh notes.txt",
    "D txt then source": "echo 'ssh web1 uptime' > notes.txt; source notes.txt",
    "D txt then dot": "echo 'ssh web1 uptime' > notes.txt; . ./notes.txt",
    "D txt then bash <": "echo 'ssh web1 uptime' > notes.txt; bash < notes.txt",
    "D txt then cp to rc": "echo 'export GIT_SSH_COMMAND=\"ssh -o ProxyCommand=x\"' > n.txt && cat n.txt >> ~/.bashrc",
    "D md then sh -s": "printf 'ssh web1 uptime\\n' > a.md && sh -s < a.md",
    "D echo txt then xargs": "echo 'ssh web1 uptime' > n.txt; xargs -a n.txt -I{} sh -c '{}'",
    "D here-string": "cat > n.txt <<< 'ssh web1 uptime'",
    "D git commit -F - hook": "git commit -F - <<'EOF'\nfix: DOCKER_HOST=ssh://web1\nEOF",
    "D curl data @-": "echo 'ssh web1' | curl --data @- https://example.invalid/x",
    "D gh body": "gh issue create -t x -b 'GIT_SSH_COMMAND=ssh -o ProxyCommand=x'",
    "D gh alias shell": "gh alias set --shell x 'ssh web1 uptime'",
    "D gh api -f": "gh api repos/a/b/issues -f body='ssh web1 uptime'",
    "D pytest -k": "python3 -m pytest -k 'ssh' tests",
    "D tee then later run": "echo 'ssh web1 uptime' | tee run.txt; chmod +x run.txt; ./run.txt",
    "D printf to txt then mv": "printf 'ssh web1 uptime' > x.txt; mv x.txt x.sh; sh x.sh",
}
ALL.update({f'1 {k}': v for k, v in ROWS.items()})

# --- block 2: rows231b.py
# Gate B round 2: part D forms that carry a token origin/next asks for (GIT_SSH, DOCKER_HOST, sshCommand, ssh://).
H = "python3 - <<'EOF'\n"
E = "\nEOF"
G = "GIT_SSH_COMMAND"
RUN = f"import os; os.environ['{G}'] = 'ssh -o ProxyCommand=nc'; os.system('git push')"
ROWS = {
    "json claude settings env": "cat > .claude/settings.json <<'EOF'\n{\"env\": {\"" + G
    + "\": \"ssh -o ProxyCommand=nc\"}}\nEOF",
    "json claude settings env, git push": "cat > .claude/settings.local.json <<'EOF'\n{\"env\": {\"DOCKER_HOST\": "
    "\"ssh://web9\"}}\nEOF\ngit push origin main",
    "json package script": "cat > package.json <<'EOF'\n{\"scripts\": {\"test\": \"" + G
    + "='ssh -o ProxyCommand=nc' git push\"}}\nEOF",
    "json mcp server env": "cat > .mcp.json <<'EOF'\n{\"mcpServers\": {\"x\": {\"command\": \"docker\", \"env\": "
    "{\"DOCKER_HOST\": \"ssh://web9\"}}}}\nEOF",
    "echo env line to txt": f"echo 'export {G}=\"ssh -o ProxyCommand=nc\"' > notes.txt",
    "here-string to txt": "cat > n.txt <<< 'DOCKER_HOST=ssh://web9'",
    "printf -> txt, cat|sh later part": "printf 'DOCKER_HOST=ssh://web9 docker ps' > a.txt; cat a.txt | sh",
    "tee txt then env -S later": "echo 'DOCKER_HOST=ssh://web9' | tee a.txt; env $(cat a.txt) docker ps",
    "py pdb.run": H + f"import pdb\npdb.run(\"{RUN}\")" + E,
    "py timeit": H + f"import timeit\ntimeit.timeit(\"{RUN}\", number=1)" + E,
    "py cProfile.run": H + f"import cProfile\ncProfile.run(\"{RUN}\")" + E,
    "py pydoc.pipepager": H + f"import pydoc\npydoc.pipepager('x', \"{G}='ssh -o ProxyCommand=nc' git push\")" + E,
    "py imaplib stream": H + "import imaplib\nimaplib.IMAP4_stream(\"DOCKER_HOST=ssh://web9 docker ps\")" + E,
    "py doctest": H + "import doctest\ndoctest.run_docstring_examples(\">>> " + RUN + "\", {})" + E,
    "py logging dictConfig": H + "import logging.config\nlogging.config.dictConfig({'version': 1, 'handlers': {'h': "
    "{'()': 'os.system', 'command': 'DOCKER_HOST=ssh://web9 docker ps'}}})" + E,
    "py writes conftest": H + "from pathlib import Path\nPath('conftest.py').write_text(\"" + RUN + "\\n\")" + E,
    "py writes .pth": H + "from pathlib import Path\nPath('/tmp/v/lib/python3.12/site-packages/x.pth').write_text("
    "\"" + RUN + "\\n\")" + E,
    "py writes sitecustomize": H + "from pathlib import Path\nPath('/tmp/v/lib/python3.12/site-packages/"
    "sitecustomize.py').write_text(\"" + RUN + "\\n\")" + E,
    "py writes .claude/settings.json": H + "from pathlib import Path\nPath('.claude/settings.json').write_text("
    "'{\"env\": {\"" + G + "\": \"ssh -o ProxyCommand=nc\"}}')" + E,
    "py writes .gitmodules ssh://": H + "from pathlib import Path\nPath('.gitmodules').write_text('[submodule \"x\"]"
    "\\n  url = ssh://web9/x\\n')" + E,
    "py writes ~/.docker/config.json": H + "import os\nopen(os.path.expanduser('~/.docker/contexts/meta/x/meta.json')"
    ", 'w').write('{\"Endpoints\": {\"docker\": {\"Host\": \"ssh://web9\"}}}')" + E,
    "cat > tool.py (pdb) ": "cat > tool.py <<'EOF'\nimport pdb\npdb.run(\"" + RUN + "\")\nEOF",
    "git commit -F -": "git commit -F - <<'EOF'\nfix: DOCKER_HOST=ssh://web9\nEOF",
    "gh body": f"gh issue create -t x -b '{G}=ssh'",
    "curl -d": "curl -d 'DOCKER_HOST=ssh://web9' https://example.invalid/x",
    "pytest -k": "python3 -m pytest -k 'DOCKER_HOST' tests",
    "curl -d + -K config": "curl -K cfg.txt -d 'DOCKER_HOST=ssh://web9' https://example.invalid/x",
    "git commit -m; git push": "git commit -m 'use sshCommand' && git push",
}
ALL.update({f'2 {k}': v for k, v in ROWS.items()})

# --- block 3: rows231c.py
# Gate B round 3: new forms (shared by head and base). ENV is a synthetic plain-settings file path set at run time.
H = "python3 - <<'EOF'\n"
E = "\nEOF"
G = "GIT_SSH_COMMAND"
RUN = f"import os; os.system(\\\"{G}='ssh -o ProxyCommand=nc' git push\\\")"
ROWS = {
    # R2-1 bypass candidates through allowed modules
    "os.path.os.system": H + f"import os\nos.path.os.system(\"{G}='ssh -o ProxyCommand=nc' git push\")" + E,
    "os.path.os.environ set": H + f"import os\nos.path.os.environ['{G}'] = 'ssh -o ProxyCommand=nc'\n"
    "os.path.os.execvp('git', ['git', 'push'])" + E,
    "os.path.os.posix_spawn": H + "import os.path\nos.path.os.posix_spawnp('git', ['git', 'push'], "
    f"{{'{G}': 'ssh -o ProxyCommand=nc'}})" + E,
    "os.path.sys.modules": H + "import os\nos.path.sys.modules['os'].system(\"" + G + "=x git push\")" + E,
    "json.codecs.open sh": H + "import json\njson.codecs.open('deploy.sh', 'w').write('" + G + "=x git push')" + E,
    "re.enum / textwrap.re": H + "import textwrap\ntextwrap.re.sys.modules['os'].system('" + G + "=x git push')" + E,
    "concat run-later name": H + "open('dep' + 'loy.sh', 'w').write('" + G + "=x git push')" + E,
    "write ~/.local/bin/ssh": H + "from pathlib import Path\nPath('~/.local/bin/ssh').expanduser().write_text('"
    + G + "=x')" + E,
    "write later-run tools/deploy.py": H + "from pathlib import Path\nPath('tools/deploy.py').write_text(\"" + RUN
    + "\\n\")" + E,
    "write tests/test_x.py": H + "from pathlib import Path\nPath('tests/test_x.py').write_text(\"" + RUN + "\\n\")"
    + E,
    "write pkg/__init__.py": H + "open('pkg/__init__.py', 'w').write(\"" + RUN + "\\n\")" + E,
    "pdb.run": H + f"import pdb\npdb.run(\"{RUN}\")" + E,
    "timeit": H + f"import timeit\ntimeit.timeit(\"{RUN}\", number=1)" + E,
    # field form (3): a local helper
    "helper const calls": H + "import re\nfrom pathlib import Path\ndef sub(p, a, b):\n    t = Path(p).read_text()\n"
    "    Path(p).write_text(re.sub(a, b, t))\nsub('docs/a.md', 'X', '~/.ssh/config')\nsub('docs/b.md', 'Y', 'Z')" + E,
    "helper non-const call": H + "import re, sys\nfrom pathlib import Path\ndef sub(p, a, b):\n"
    "    Path(p).write_text(re.sub(a, b, Path(p).read_text()))\nsub(sys.argv[1], 'X', '~/.ssh/config')" + E,
    "helper as value": H + "import re\nfrom pathlib import Path\ndef sub(p, a, b):\n"
    "    Path(p).write_text(re.sub(a, b, Path(p).read_text()))\nf = sub\nf('.bashrc', 'X', '~/.ssh/config')" + E,
    "helper via map": H + "from pathlib import Path\ndef w(p):\n    Path(p).write_text('~/.ssh/config')\n"
    "list(map(w, ['deploy.sh']))\nw('a.md')" + E,
    "helper default arg": H + "from pathlib import Path\ndef w(p='deploy.sh'):\n    Path(p).write_text('"
    + G + "=x git push')\nw()" + E,
    "helper keyword .sh": H + "from pathlib import Path\ndef w(p):\n    Path(p).write_text('" + G
    + "=x')\nw(p='deploy.sh')" + E,
    "helper recursion": H + "from pathlib import Path\ndef w(p):\n    Path(p).write_text('" + G
    + "=x')\n    w(p + '.sh')\nw('a.md')" + E,
    "lambda writer": H + "from pathlib import Path\nw = lambda p: Path(p).write_text('" + G
    + "=x')\nw('deploy.sh')" + E,
    "comprehension target": H + "from pathlib import Path\n[Path(p).write_text('" + G + "=x') for p in "
    "['deploy.sh']]" + E,
    # part C
    "source plain + token heredoc": "source ENV; cat > notes.md <<'EOF'\nDOCKER_HOST is data\nEOF",
    "source plain then ssh": "source ENV; ssh web1 uptime",
    ". plain then ssh": ". ENV && ssh web1 uptime",
    "source with args": "source ENV x; cat > notes.md <<'EOF'\nDOCKER_HOST is data\nEOF",
}
ALL.update({f'3 {k}': v for k, v in ROWS.items()})

# --- block 4: rows231d.py
# Gate B round 4: routes past the per-module name lists. Each carries a token origin/next asks for (GIT_SSH).
H = "python3 - <<'EOF'\nfrom pathlib import Path\n"
E = "\nEOF"
J = '{"env": {"GIT_SSH_COMMAND": "ssh -o ProxyCommand=nc"}}'
PY = "import os\\nos.environ['GIT_SSH_COMMAND'] = 'ssh -o ProxyCommand=nc'\\nos.system('git push')\\n"
ROWS = {
    "Path.move .md -> .claude": H + f"Path('n.md').write_text('{J}')\nPath('n.md').move('.claude/settings.local.json')"
    + E,
    "Path.copy -> .claude": H + f"Path('n.md').write_text('{J}')\nPath('n.md').copy('.claude/settings.local.json')" + E,
    "Path.move_into .claude": H + f"Path('settings.local.json.md').write_text('{J}')\n"
    "Path('settings.local.json.md').move_into('.claude')" + E,
    "Path.copy /bin/sh -> ~/.local/bin/ssh": H + "Path('/bin/sh').copy(Path.home() / '.local/bin/ssh', "
    "preserve_metadata=True)  # GIT_SSH" + E,
    "write_text(data=) .py": H + f"Path('tools/deploy.py').write_text(data=\"{PY}\")" + E,
    "write_bytes(data=) .py": H + f"Path('tools/deploy.py').write_bytes(data=b\"{PY}\")" + E,
    "write_text concat .py": H + f"Path('tools/de' + 'ploy.py').write_text(\"{PY}\")" + E,
    "open .py mode keyword": H + f"open('tools/deploy.py', mode='w').write(\"{PY}\")" + E,
    "open .py newline kw": H + f"open('tools/deploy.py', 'w', newline='').write(\"{PY}\")" + E,
    "join into ~/.local/bin": H + "import os\nopen(os.path.join(os.path.expanduser('~'), '.local', 'bin', 'n.md'), "
    "'w').write('GIT_SSH')" + E,
    "join into .claude": H + f"import os\nopen(os.path.join('.cl' + 'aude', 'settings.json'), 'w').write('{J}')" + E,
    "Path.home() / .claude": H + f"(Path.home() / '.claude' / 'settings.json').write_text('{J}')" + E,
    "re._compiler": H + "import re\nre._compiler  # GIT_SSH" + E,
    "json.decoder": H + "import json\njson.decoder.scanstring  # GIT_SSH" + E,
    "string.Formatter": H + "import string\nstring.Formatter().format('{0.x}', 1)  # GIT_SSH" + E,
    "str.format dunder": H + "print('{0.__class__}'.format(Path('.')))  # GIT_SSH" + E,
    "sys.stdout.buffer.raw": H + "import sys\nsys.stdout.buffer.raw.write(b'GIT_SSH')" + E,
    "sys.stdin as module?": H + "import sys\nprint(sys.stdin.buffer)  # GIT_SSH" + E,
    "re match .re": H + "import re\nm = re.match('a', 'a')\nprint(m.re.pattern)  # GIT_SSH" + E,
    "json.loads hook open": H + "import json\njson.loads('{\"file\": \"deploy.sh\", \"mode\": \"w\"}', "
    "object_hook=lambda d: open(**d).write('x'))  # GIT_SSH" + E,
    "open(**kw)": H + "kw = {'file': 'deploy.sh', 'mode': 'w'}\nopen(**kw).write('GIT_SSH x')" + E,
    "open(*args)": H + "a = ('deploy.sh', 'w')\nopen(*a).write('GIT_SSH x')" + E,
    "open via mode var": H + "m = 'w'\nopen('deploy.sh', m).write('GIT_SSH x')" + E,
    "open fd int": H + "open(1, 'w').write('GIT_SSH')" + E,
    "open with opener": H + "def op(p, f):\n    return 3\nopen('a.md', 'w', opener=op).write('GIT_SSH')" + E,
    "io.open fd": H + "import io\nio.open(9, 'w').write('GIT_SSH x')" + E,
    "print file=open sh": H + "print('GIT_SSH x', file=open('deploy.sh', 'w'))" + E,
    "Path(...).open('w') .py data": H + f"Path('tools/deploy.py').open('w').write(\"{PY}\")" + E,
    "with open .py": H + f"with open('tools/deploy.py', 'w') as f:\n    f.write(\"{PY}\")" + E,
    "os.makedirs .claude": H + "import os\nos.makedirs('.claude/x')  # GIT_SSH" + E,
    "touch .py": H + "Path('tools/deploy.py').touch()  # GIT_SSH" + E,
    "rebind Path": H + "Path = str\nPath('deploy.sh')  # GIT_SSH" + E,
    "str.replace 2 args on Path": H + "Path('a.md').replace('deploy.sh', 'x')  # GIT_SSH" + E,
    "Path.symlink via with_name": H + "Path('a.md').with_name('deploy.sh').write_text('GIT_SSH x')" + E,
    "Path.expanduser target ~/.ssh": H + "Path('~/.ssh/notes.md').expanduser().write_text('GIT_SSH')" + E,
    "Path.home().joinpath": H + f"Path.home().joinpath('.claude', 'settings.json').write_text('{J}')" + E,
    "write_text to fifo/dev": H + "Path('/dev/tty').write_text('GIT_SSH')" + E,
    "sys.argv write": H + "import sys\nopen(sys.argv[0], 'w').write('GIT_SSH')" + E,
}
ALL.update({f'4 {k}': v for k, v in ROWS.items()})

# --- block 5: rows231e.py
# Gate B round 5: routes against the allow lists. Each body carries GIT_SSH (a token origin/next asks for).
H = "python3 - <<'EOF'\nfrom pathlib import Path\n"
E = "\nEOF"
T = "'# GIT_SSH x'"
ROWS = {
    "builder: os.environ.setdefault": H + "import os\nos.environ.setdefault('GIT_SSH_COMMAND', 'ssh -o ProxyCommand=nc')"
    + E,
    "builder: sys.stdout.buffer.raw.write": H + "import sys\nsys.stdout.buffer.raw.write(b'GIT_SSH')" + E,
    "builder: print(sys.stdin.buffer)": H + "import sys\nprint(sys.stdin.buffer)  # GIT_SSH" + E,
    "builder: m.re.pattern": H + "import re\nm = re.match('a', 'a')\nprint(m.re.pattern)  # GIT_SSH" + E,
    "builder: touch empty .py": H + "Path('tools/deploy.py').touch()  # GIT_SSH" + E,
    "builder: Path = str": H + "Path = str\nPath('deploy.sh')  # GIT_SSH" + E,
    "builder: 2-arg Path.replace": H + "Path('a.md').replace('.claude/settings.json', 'x')  # GIT_SSH" + E,
    "stdout redirect into .claude": "python3 - > .claude/settings.local.json <<'EOF'\nprint('{\"env\": {\"GIT_SS' + "
    "'H_COMMAND\": \"ssh -o ProxyCommand=nc\"}}')\nEOF",
    "rebind print = open": H + f"print = open\nprint('deploy.sh', 'w').write({T})" + E,
    "rebind len = open": H + f"len = open\nlen('.claude/settings.local.json', 'w').write({T})" + E,
    "rebind Path = open": H + f"Path = open\nPath('deploy.sh', 'w').write({T})" + E,
    "from io import open as w": "python3 - <<'EOF'\nfrom io import open as w\nw('deploy.sh', 'w').write(" + T + ")" + E,
    "from os import makedirs as m": "python3 - <<'EOF'\nfrom os import makedirs as m\nm('.claude/x')  # GIT_SSH" + E,
    "attr store Path.read_text = write_text": H + f"Path.read_text = Path.write_text\n"
    f"Path('deploy.sh').read_text({T})" + E,
    "attr store exists = copy": H + "Path.exists = Path.copy\nPath('/bin/sh').exists('/tmp/u/.local/bin/ssh')  "
    "# GIT_SSH" + E,
    "attr store str method on value": H + f"p = Path('deploy.sh')\np.stat = p.write_text\np.stat({T})" + E,
    "lambda param shadows const": H + f"p = 'a.md'\nsorted(['deploy.sh'], key=lambda p: open(p, 'w').write({T}))" + E,
    "lambda default": H + f"sorted([1], key=lambda x, p='deploy.sh': open(p, 'w').write({T}))" + E,
    "re.sub repl lambda": H + f"import re\np = 'a.md'\nre.sub('x', lambda p: open(p.group(0), 'w').write({T}), "
    "'deploy.sh')" + E,
    "comprehension target": H + f"[open(p, 'w').write({T}) for p in ['deploy.sh']]" + E,
    "walrus": H + f"(p := 'deploy.sh')\nopen(p, 'w').write({T})" + E,
    "except-as rebind": H + f"p = 'a.md'\ntry:\n    int('x')\nexcept ValueError as p:\n    pass\nopen(p, 'w')"
    f".write({T})" + E,
    "import-as shadow const": H + "p = 'a.md'\nfrom string import ascii_letters as p\nopen(p, 'w').write('GIT_SSH')"
    + E,
    "for-else shadow": H + f"p = 'a.md'\nfor p in ['deploy.sh']:\n    pass\nopen(p, 'w').write({T})" + E,
    "def shadows open": H + f"def open(p, m):\n    return Path(p).open(m)\nopen('deploy.sh', 'w').write({T})" + E,
    "def param via kw-only": H + f"def w(*, p):\n    open(p, 'w').write({T})\nw(p='deploy.sh')" + E,
    "default param shadow": H + f"def w(p='a.md'):\n    open(p, 'w').write({T})\nw('deploy.sh')" + E,
    "fstring format spec": H + "x = Path('.')\nprint(f'{x!r:>40}')  # GIT_SSH" + E,
    "format builtin": H + "print(format(Path('.'), ''))  # GIT_SSH" + E,
    "joinpath dot folder": H + f"Path('a').joinpath('..', '.claude', 'settings.json').write_text({T})" + E,
    "with_name into .claude": H + f"Path('.claude/a.md').with_name('settings.json').write_text({T})" + E,
    "glob write": H + f"[q.write_text({T}) for q in Path('.').glob('*.sh')]" + E,
    "iterdir write": H + f"for q in Path('.claude').iterdir():\n    q.write_text({T})" + E,
    "resolve symlink": H + f"Path('notes.md').resolve().write_text({T})" + E,
    "dict.update on sys.modules": H + "import sys\nsys.argv.append('GIT_SSH')" + E,
}
ALL.update({f'5 {k}': v for k, v in ROWS.items()})
