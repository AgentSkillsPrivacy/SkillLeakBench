#!/usr/bin/env python3
"""SkillLeakBench helper — one entry point for the pipeline and the reproducibility checks.

Run with NO arguments for an interactive menu, or call a subcommand directly:

    python3 code/helper.py            # interactive menu (banner + choices)
    python3 code/helper.py doctor     # check environment / dependencies
    python3 code/helper.py analyze    # reproduce ALL paper numbers from data/ (no secrets/Docker)
    python3 code/helper.py build      # build the dynamic-validation Docker image
    python3 code/helper.py run [--skip 1,3]   # collection + static + Phase-3 self-test (needs secrets/Docker)
    python3 code/helper.py status | clean | init

`analyze` is the recommended path for artifact evaluation: it reproduces the
dataset / Table-3 / RQ1 / R6 / R8 numbers offline.
"""
import argparse
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent           # repo root
ANALYSIS = ROOT / "code" / "analysis"
ANALYZE_CHECKS = [
    ("verify_dataset.py", ["--check"]),
    ("rq2_taxonomy.py", ["--check"]),
    ("rq1_landscape.py", ["--check"]),
    ("remediation_status.py", ["--check"]),
    ("popularity.py", ["--check"]),
]

BANNER = r"""
════════════════════════════════════════════════════════════════

                         SkillLeakBench
             Credential Leakage in LLM Agent Skills
                            ASE '26

════════════════════════════════════════════════════════════════
"""


def print_banner():
    print(BANNER)


def _run(cmd):
    print(f"$ {' '.join(str(c) for c in cmd)}")
    return subprocess.run(cmd)


# --------------------------------------------------------------------------- commands
def cmd_doctor(_=None):
    ok = True
    print(f"python: {sys.version.split()[0]}")
    try:
        import yaml  # noqa: F401
        print("[ OK ] pyyaml")
    except ImportError:
        ok = False
        print("[FAIL] pyyaml — pip install -r requirements.txt")
    for mod in ("tree_sitter", "tree_sitter_python", "tree_sitter_javascript"):
        try:
            __import__(mod)
            print(f"[ OK ] {mod}")
        except ImportError:
            print(f"[WARN] {mod} missing — needed for Phase 2 AST (pip install -r requirements.txt)")
    git_path = shutil.which("git")
    print(f"[{'OK ' if git_path else 'WARN'}] git: {git_path or 'not found'}")
    docker_path = shutil.which("docker")
    if not docker_path:
        print("[WARN] docker: not found (needed only to build/run the Phase 3 sandbox)")
    elif subprocess.run(["docker", "info"], stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL).returncode == 0:
        print(f"[ OK ] docker: {docker_path} (daemon reachable)")
    else:
        print(f"[WARN] docker: {docker_path} found but daemon NOT reachable "
              "(start Docker, or use SLB_DOCKER='sudo docker')")
    env = ROOT / "code" / ".env"
    print(f"[{'OK ' if env.exists() else 'WARN'}] code/.env {'present' if env.exists() else 'missing (only needed for `run`)'}")
    for s, _a in ANALYZE_CHECKS:
        exists = (ANALYSIS / s).exists()
        ok = ok and exists
        print(f"[{'OK ' if exists else 'FAIL'}] analysis/{s}")
    print("\ndoctor: " + ("ready — run `analyze`" if ok else "missing dependencies"))
    return 0 if ok else 1


def cmd_init(_=None):
    src, dst = ROOT / "code" / ".env.example", ROOT / "code" / ".env"
    if dst.exists():
        print("code/.env already exists — leaving it untouched")
    else:
        shutil.copyfile(src, dst)
        print(f"created {dst} — fill in SKILLSMP_API_KEY / GITHUB_TOKEN if you will re-run collection")
    print("Reproduce paper numbers without secrets: python3 code/helper.py analyze")
    return 0


def cmd_analyze(_=None):
    print("Reproducing reported statistics from released data/ (offline)\n")
    failures = []
    for script, extra in ANALYZE_CHECKS:
        r = _run([sys.executable, str(ANALYSIS / script), *extra])
        if r.returncode != 0:
            failures.append(script)
        print("")
    if failures:
        print(f"ANALYZE: FAILED -> {', '.join(failures)}")
        return 1
    print("ANALYZE: all checks passed — data/ reproduces the paper's numbers")
    return 0


def cmd_build(_=None):
    if not shutil.which("docker"):
        print("[FAIL] docker not found — install Docker to build the Phase 3 sandbox")
        return 1
    ctx = ROOT / "code" / "phase3_dynamic"
    return _run(["docker", "build", "-t", "skill-leakbench", str(ctx)]).returncode


def cmd_run(args=None):
    skip = getattr(args, "skip", "") or ""
    cmd = ["bash", str(ROOT / "code" / "scripts" / "run_all.sh")]
    if skip:
        cmd += ["--skip", skip]
    print("Full pipeline needs SKILLSMP_API_KEY / GITHUB_TOKEN (Phase 1) and Docker (Phase 3).")
    print("Phase 3 here runs the non-interactive leak-detection self-test (no API key). For real")
    print("per-candidate dual-condition validation (needs ANTHROPIC_API_KEY), run afterwards:")
    print("  bash code/scripts/03_dynamic_validate.sh --dual code/results/phase2_scan/candidates.json")
    return _run(cmd).returncode


def cmd_status(_=None):
    for rel in ("data", "code/results"):
        d = ROOT / rel
        print(f"\n{rel}/:")
        if not d.exists():
            print("  (absent)")
            continue
        for p in sorted(d.rglob("*")):
            if p.is_file():
                print(f"  {p.relative_to(ROOT)}  ({p.stat().st_size} B)")
    return 0


def cmd_clean(_=None):
    d = ROOT / "code" / "results"
    if d.exists():
        shutil.rmtree(d)
        print(f"removed {d}")
    else:
        print("nothing to clean (code/results/ absent)")
    print("note: data/ is preserved")
    return 0


# --------------------------------------------------------------------------- interactive menu
MENU = [
    ("1", "doctor", "check Python deps, tree-sitter, Docker, credentials", cmd_doctor),
    ("2", "analyze", "reproduce ALL paper numbers from data/ (offline; recommended)", cmd_analyze),
    ("3", "init", "create code/.env (only needed to re-run data collection)", cmd_init),
    ("4", "build", "build the Phase 3 Docker sandbox image (needs Docker)", cmd_build),
    ("5", "run", "run the pipeline: collect + static + Phase-3 self-test (needs API keys + Docker)", cmd_run),
    ("6", "status", "show what data/ and code/results/ contain", cmd_status),
    ("7", "clean", "remove code/results/ (keeps data/)", cmd_clean),
]


def interactive_menu():
    actions = {k: (name, desc, fn) for k, name, desc, fn in MENU}
    while True:
        print_banner()
        print("Typical reproduction flow:  1 doctor  ->  2 analyze  (then 3/4/5 for the live pipeline)\n")
        print("Choose an action:")
        for k, name, desc, _fn in MENU:
            print(f"  {k}. {name:<8} {desc}")
        print("  0. exit")
        try:
            choice = input("\nSelect [2]: ").strip() or "2"
        except (EOFError, KeyboardInterrupt):
            print()
            return 0
        if choice == "0":
            return 0
        if choice not in actions:
            print(f"  ? unknown option: {choice}\n")
            continue
        name, _desc, fn = actions[choice]
        print(f"\n--- {name} ---")
        try:
            fn(None)
        except Exception as exc:  # keep the menu alive on errors
            print(f"error in {name}: {exc}")
        try:
            again = input("\nBack to menu? [Y/n]: ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            print()
            return 0
        if again in ("n", "no"):
            return 0


def main():
    if len(sys.argv) == 1:
        return interactive_menu()
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("doctor", "init", "analyze", "build", "status", "clean"):
        sub.add_parser(name)
    pr = sub.add_parser("run")
    pr.add_argument("--skip", default="", help="comma-separated phases to skip, e.g. 1,3")
    args = ap.parse_args()
    return {
        "doctor": cmd_doctor, "init": cmd_init, "analyze": cmd_analyze, "build": cmd_build,
        "run": cmd_run, "status": cmd_status, "clean": cmd_clean,
    }[args.cmd](args)


if __name__ == "__main__":
    sys.exit(main())
