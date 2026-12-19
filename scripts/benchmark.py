"""측정 전용 하네스. 모든 판정은 빌드된 FileGuard CLI 결과를 사용한다."""
from pathlib import Path
import os
import platform
import hashlib
import statistics
import subprocess
import tempfile
import time
import select

root = Path(__file__).resolve().parents[1]
fg = root / "fileguard"
clock = time.perf_counter_ns


def cli(directory, cmd):
    return subprocess.check_output([fg, cmd, "box"], cwd=directory, text=True)


def config(login="no", password="no", empty="no", key="yes"):
    return (f"PermitRootLogin {login}\nPasswordAuthentication {password}\n"
            f"PermitEmptyPasswords {empty}\nPubkeyAuthentication {key}\n")


def classification(work):
    safe = config()
    cases = [
        ("comment", safe, safe + "# comment\n", False),
        ("spacing", safe, safe.replace(" ", "   "), False),
        ("improve", config("yes"), safe, False),
        ("root", safe, config("yes"), True),
        ("password", safe, config(password="yes"), True),
        ("both", safe, config("yes", "yes"), True),
        ("empty", safe, config(empty="yes"), True),
        ("key-off", safe, config(key="no"), True),
    ]
    for label, old, new, truth in cases:
        d = work / label
        box = d / "box"
        box.mkdir(parents=True)
        target = box / "sshd_config"
        target.write_text(old)
        cli(d, "init")
        target.write_text(new)
        result = cli(d, "check")
        risk = result.split("[", 1)[1].split("]", 1)[0]
        sha = hashlib.sha256(old.encode()).digest() != hashlib.sha256(new.encode()).digest()
        alert = risk in {"MEDIUM", "HIGH", "CRITICAL"}
        print(label, "violation" if truth else "normal", "SHA-alert", sha, "FG", risk, alert)
        assert alert == truth and sha


def scale(work):
    for count in (10, 100, 1000):
        d = work / str(count)
        box = d / "box"
        box.mkdir(parents=True)
        for i in range(count):
            (box / str(i)).write_bytes(b"A"*1024)
        cli(d, "init")
        samples = []
        for _ in range(7):
            start = clock()
            assert "changes=0" in cli(d, "check")
            samples.append((clock()-start)/1e6)
        print(f"{count} files check median of 7: {statistics.median(samples):.3f} ms")


def usage(pid):
    fields = Path(f"/proc/{pid}/stat").read_text().split()
    ticks = int(fields[13]) + int(fields[14])
    kb = int(fields[23])*os.sysconf("SC_PAGE_SIZE")//1024
    return ticks, kb


def live(work):
    box = work / "box"
    box.mkdir()
    target = box / "sshd_config"
    target.write_text(config())
    cli(work, "init")
    p = subprocess.Popen([fg, "watch", "box"], cwd=work, stdout=subprocess.PIPE, bufsize=0)

    def until(marker):
        while select.select([p.stdout], [], [], 5)[0]:
            line = p.stdout.readline()
            if not line:
                break
            if marker in line:
                return
        raise RuntimeError(marker)

    try:
        until(b"WATCHING")
        child = int(Path(f"/proc/{p.pid}/task/{p.pid}/children").read_text())
        samples = []
        ids = [child, p.pid]
        before = [usage(pid)[0] for pid in ids]
        begin = clock()
        for i in range(50):
            staging = work / "staged"
            staging.write_text(config("no" if i % 2 else "yes"))
            start = clock()
            staging.replace(target)
            until(b"EVT-")
            samples.append((clock()-start)/1e6)
            time.sleep(.02)
        duration = (clock()-begin)/1e9
        for name, pid, previous in zip(["watcher", "analyzer"], ids, before):
            ticks, kb = usage(pid)
            cpu = 100*(ticks-previous)/os.sysconf("SC_CLK_TCK")/duration
            print(f"{name}: {cpu:.2f}% CPU ({ticks-previous} ticks / {duration:.3f}s), RSS {kb} KiB")
        print(f"rename to EVT (50) median {statistics.median(samples):.3f} ms, p95 {sorted(samples)[47]:.3f} ms")
    finally:
        p.terminate()
        p.wait(timeout=5)
        assert p.returncode == 0


print(platform.platform(), platform.machine(), os.sysconf("SC_CLK_TCK"), "ticks/s")
with tempfile.TemporaryDirectory(dir=root, prefix=".run-bench-") as directory:
    work = Path(directory)
    classification(work)
    scale(work)
    live(work)
