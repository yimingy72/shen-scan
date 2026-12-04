#!/usr/bin/python3
import os,subprocess,sys
with open("/var/lib/orca/orca/workspaces/shen-scan/service-throughput-fix/docs/validation/service-throughput/evidence/final-loopback/legacy16.xml",'wb') as x, open("/var/lib/orca/orca/workspaces/shen-scan/service-throughput-fix/docs/validation/service-throughput/evidence/final-loopback/legacy16.stderr",'wb') as e:
 p=subprocess.Popen(["/tmp/service-tail-validation/nmap/root/usr/bin/nmap"]+sys.argv[1:],stdout=subprocess.PIPE,stderr=e)
 for data in iter(lambda:os.read(p.stdout.fileno(),65536),b''):
  x.write(data);x.flush();sys.stdout.buffer.write(data);sys.stdout.buffer.flush()
 sys.exit(p.wait())
