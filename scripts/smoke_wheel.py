from pathlib import Path
import importlib.util, os, shutil, subprocess, sys, tempfile

root=Path(__file__).resolve().parents[1]
wheels=sorted((root/"dist").glob("aegis_fw-*.whl"),key=lambda p:p.stat().st_mtime)
if not wheels: raise SystemExit("no wheel found; run python -m build --wheel first")
with tempfile.TemporaryDirectory(prefix=".aegis-wheel-smoke-", dir=root) as temp:
    target=Path(temp)/"installed"
    # Install into an isolated target and resolve the wheel's runtime
    # dependencies there so the smoke test does not rely on ambient packages.
    if importlib.util.find_spec("pip") is not None:
        install=[sys.executable,"-m","pip","install","--target",str(target),str(wheels[-1])]
    else:
        uv=shutil.which("uv")
        if not uv: raise SystemExit("pip is unavailable; install pip or uv to run the wheel smoke test")
        install=[uv,"--cache-dir",str(root/".uv-cache"),"pip","install","--python",sys.executable,
                 "--target",str(target),str(wheels[-1])]
    subprocess.run(install,check=True)
    env={**os.environ,"PYTHONPATH":str(target)}
    policy=Path(temp)/"policy.yaml"
    subprocess.run([sys.executable,"-m","aegis.cli","init","--out",str(policy)],cwd=temp,env=env,check=True)
    subprocess.run([sys.executable,"-m","aegis.cli","validate",str(policy)],cwd=temp,env=env,check=True)
    subprocess.run([sys.executable,"-m","aegis.proxy","--help"],cwd=temp,env=env,check=True,stdout=subprocess.DEVNULL)
print("installed wheel CLI smoke passed:",wheels[-1].name)
