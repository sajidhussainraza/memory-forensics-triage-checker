import subprocess, sys
raise SystemExit(subprocess.call([sys.executable,"-m","unittest","discover","-s","tests"]))
