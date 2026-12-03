// Read-only extraction: execute the actual e9b08f2 hook, not a reimplementation.
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const root = process.cwd();
const dir = path.join(root, '.cache/parent-browser-coverage');
const source = fs.readFileSync(path.join(root, 'web/src/ui.tsx'), 'utf8');
const cache = source.slice(source.indexOf('type LoadCacheEntry'), source.indexOf('export function usePageActive'));
const hook = source.slice(source.indexOf('type LoadState'), source.indexOf('const statuses:'));
const prefix = "import { createContext, useCallback, useContext, useEffect, useRef, useState } from 'react'\n";
fs.writeFileSync(path.join(dir, 'ui-hook.ts'), prefix + cache + hook);
const digest = text => crypto.createHash('sha256').update(text).digest('hex');
fs.writeFileSync(path.join(dir, 'ui-hook-provenance.json'), JSON.stringify({
  source: 'web/src/ui.tsx', source_sha256: digest(source),
  extracted_ranges: ['type LoadCacheEntry through PageActiveContext declaration', 'type LoadState through the end of useLoad'],
  modifications: ['replace the import section with the same React hook imports; omit unrelated UI rendering components and ApiClient type-only import'],
  cache_sha256: digest(cache), hook_sha256: digest(hook), extracted_sha256: digest(prefix + cache + hook),
}, null, 2) + '\n');
