from pathlib import Path
import os, subprocess, sys, tempfile

root=Path(__file__).resolve().parents[1]
wheels=sorted((root/"dist").glob("aegis_fw-*.whl"),key=lambda p:p.stat().st_mtime)
if not wheels: raise SystemExit("no wheel found; run python -m build --wheel first")
with tempfile.TemporaryDirectory(prefix="aegis-wheel-smoke-") as temp:
    target=Path(temp)/"installed"
    # The smoke test targets the built artifact; the CI environment already
    # installs project dependencies. Avoid network resolution in offline runs.
    subprocess.run([sys.executable,"-m","pip","install","--no-deps","--target",str(target),str(wheels[-1])],check=True)
    env={**os.environ,"PYTHONPATH":str(target)}
    policy=Path(temp)/"policy.yaml"
    subprocess.run([sys.executable,"-m","aegis.cli","init","--out",str(policy)],cwd=temp,env=env,check=True)
    subprocess.run([sys.executable,"-m","aegis.cli","validate",str(policy)],cwd=temp,env=env,check=True)
    subprocess.run([sys.executable,"-m","aegis.proxy","--help"],cwd=temp,env=env,check=True,stdout=subprocess.DEVNULL)
print("installed wheel CLI smoke passed:",wheels[-1].name)
