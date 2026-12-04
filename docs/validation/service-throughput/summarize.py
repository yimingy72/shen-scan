#!/usr/bin/env python3
"""Read-only reduction of the saved local loopback evidence."""
import csv
import hashlib
import json
from pathlib import Path
import sys
import xml.etree.ElementTree as ET

out = Path(__file__).resolve().parent / 'evidence'
root = out / (sys.argv[1] if len(sys.argv) > 1 else 'final-loopback')
data = json.loads((root / 'loopback.json').read_text())
selected = data['selected']
rows, summary = [], []
for case, batches in [('legacy16', [data['legacy']]), ('safe4', data['safe'])]:
    observations = {o['port']: o for b in batches for o in b['observations']}
    xml_ports, xml_files = set(), []
    for b in batches:
        path = root / Path(b['xml']).name
        raw = path.read_bytes()
        records = []
        error = ''
        try:
            for event, element in ET.iterparse(path, events=('end',)):
                if element.tag == 'port':
                    records.append(int(element.attrib['portid']))
        except ET.ParseError as e:
            error = str(e)
        xml_ports.update(records)
        xml_files.append(dict(file=str(path.relative_to(out)), bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest(),
                              complete_port_elements=records, parse_error=error))
    probe_entries = 0
    for i, ep in enumerate(selected):
        events = [e for e in data['connections'] if e['case'] == case and e['port'] == ep['port']]
        payload_bytes = sum(e['rx_bytes'] for e in events)
        # A TCP scan's first short connect alone is not proof of version
        # probing. Reconnection, application payload, or a complete XML result
        # corroborate that it progressed beyond that boundary in this fixture.
        entered = len(events) > 1 or payload_bytes > 0 or ep['port'] in xml_ports
        probe_entries += int(entered)
        o = observations.get(ep['port'], {})
        rows.append(dict(case=case, port=ep['port'], fixture='ssh' if i % 4 == 3 else 'silent',
                         accepts=len(events), rx_bytes=payload_bytes, max_connection_seconds=max([e['closed_seconds']-e['accepted_seconds'] for e in events] or [0]),
                         version_entry_corroborated=entered, xml_port=ep['port'] in xml_ports,
                         outcome=o.get('outcome', ''), coverage=o.get('coverage', ''), error=o.get('error', '')))
    counts = {}
    for o in observations.values():
        counts[o['outcome']] = counts.get(o['outcome'], 0) + 1
    summary.append(dict(case=case, selected=len(selected), dispatched=sum(len(b['endpoints']) for b in batches),
                        version_entry_corroborated=probe_entries, xml_ports=len(xml_ports),
                        observations=len(observations), outcomes=counts,
                        complete=sum(o['coverage'] == 'complete' for o in observations.values()),
                        wall_seconds=data['legacy']['seconds'] if case == 'legacy16' else data['safe_wall_seconds'],
                        batch_seconds=[b['seconds'] for b in batches], xml_files=xml_files))
with (out / 'per-port.csv').open('w') as f:
    writer = csv.DictWriter(f, fieldnames=list(rows[0]), lineterminator='\n')
    writer.writeheader()
    writer.writerows(rows)
(out / 'loopback-summary.json').write_text(json.dumps(summary, indent=2) + '\n')
print(json.dumps(summary, indent=2))
