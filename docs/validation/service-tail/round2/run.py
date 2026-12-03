#!/usr/bin/env python3
"""Record local validation argv and exit status without a shell."""
import datetime
import json
from pathlib import Path
import subprocess
import sys
import time

output = Path(__file__).resolve().parent
name, *command = sys.argv[1:]
started = datetime.datetime.now(datetime.timezone.utc).isoformat()
clock = time.monotonic()
with (output / (name + '.log')).open('wb') as log:
    result = subprocess.run(command, stdout=log, stderr=subprocess.STDOUT)
record = {'name': name, 'started_utc': started, 'cwd': str(Path.cwd()),
          'argv': command, 'seconds_including_lock_wait': round(time.monotonic() - clock, 3),
          'exit_code': result.returncode}
with (output / 'commands.jsonl').open('a') as log:
    log.write(json.dumps(record) + '\n')
print(json.dumps(record), flush=True)
print((output / (name + '.log')).read_text(errors='replace')[-18000:], flush=True)
sys.exit(result.returncode)
