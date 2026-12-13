import os, sys, tempfile, time, sqlite3, importlib.util
sys.path.insert(0, os.getcwd())
mod = sys.argv[1] if len(sys.argv) > 1 else ""
if mod:
    spec = importlib.util.spec_from_file_location("lcx", mod); lc = importlib.util.module_from_spec(spec); spec.loader.exec_module(lc)
else:
    from maisecrets.detection import line_cache as lc
for n in range(5):
    d = tempfile.mkdtemp(); p = os.path.join(d, "c.db")
    t0 = time.perf_counter(); ok = lc._private_dir(d); t1 = time.perf_counter()
    fd = os.open(p, os.O_RDWR | os.O_CREAT, 0o600); os.close(fd); t2 = time.perf_counter()
    db = sqlite3.connect(p, isolation_level=None); t3 = time.perf_counter()
    db.execute("CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v BLOB)"); t4 = time.perf_counter()
    db.close(); os.remove(p)
    c = lc.SqliteLineCache(os.path.join(d, "d.db")); t5 = time.perf_counter(); r = c.ready(); t6 = time.perf_counter()
    c.get([os.urandom(32) for _ in range(60)]); t7 = time.perf_counter(); c.close()
    ms = lambda a, b: round((b - a) * 1000, 1)
    print(f"OPENDIAG {mod or 'head'} private_dir={ms(t0,t1)} create={ms(t1,t2)} connect={ms(t2,t3)} one_create_table={ms(t3,t4)} ready={ms(t5,t6)} get60={ms(t6,t7)} ok={r}")
