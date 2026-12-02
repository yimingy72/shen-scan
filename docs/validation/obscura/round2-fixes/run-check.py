import json,os,subprocess,sys,time
from pathlib import Path
root=Path(__file__).resolve().parent
name=sys.argv[1]
command=sys.argv[2:]
env=dict(os.environ, GOMAXPROCS="2", GOMEMLIMIT="1500MiB", OBSCURA_TEST_LAUNCHER=str(Path.cwd()/"bin/obscura/launch.py"))
start=time.time()
with (root/(name+".txt")).open("wb") as output:
 result=subprocess.run(command,env=env,stdout=output,stderr=subprocess.STDOUT)
record={"command":command,"cwd":str(Path.cwd()),"exit_code":result.returncode,"elapsed_seconds":round(time.time()-start,3),"environment":{key:env[key] for key in ("GOMAXPROCS","GOMEMLIMIT","OBSCURA_TEST_LAUNCHER")}}
(root/(name+".json")).write_text(json.dumps(record,indent=2)+"\n")
(root/(name+".exit")).write_text(str(result.returncode)+"\n")
print(json.dumps(record),flush=True)
print((root/(name+".txt")).read_text()[-14000:])
sys.exit(result.returncode)
