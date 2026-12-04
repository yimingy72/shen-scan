import datetime
import json
import os
import pathlib
import subprocess
import sys

directory = pathlib.Path(__file__).resolve().parent
label, *command = sys.argv[1:]
start = datetime.datetime.now(datetime.timezone.utc).isoformat()
env = dict(os.environ, GOMAXPROCS='2', GOFLAGS='-p=1', GOMEMLIMIT='1500MiB')
env['PATH'] = '/var/lib/orca/.local/share/pi-node/node-v22.23.5-linux-x64/bin:' + env['PATH']
with (directory / (label + '.stdout')).open('x') as stdout, (directory / (label + '.stderr')).open('x') as stderr:
    result = subprocess.run(command, stdout=stdout, stderr=stderr, env=env)
entry = dict(name=label, command=command, cwd=os.getcwd(), start_utc=start,
             end_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(), exit_code=result.returncode)
with (directory / 'commands.jsonl').open('a') as log:
    log.write(json.dumps(entry) + '\n')
print(json.dumps(entry), flush=True)
print((directory / (label + '.stdout')).read_text()[-3500:])
print((directory / (label + '.stderr')).read_text()[-1800:])
raise SystemExit(result.returncode)
