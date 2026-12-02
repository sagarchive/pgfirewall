#!/usr/bin/env python3
import json, sys

expected_count = int(sys.argv[1])
expected_max_id = int(sys.argv[2])
ids=[]
for raw in sys.stdin:
    raw=raw.strip()
    if not raw or raw == 'null':
        continue
    try:
        obj=json.loads(raw)
    except json.JSONDecodeError:
        continue
    after=obj.get('after') if isinstance(obj,dict) else None
    if not isinstance(after,dict):
        continue
    if 'id' in after:
        ids.append(int(after['id']))

uniq=set(ids)
expected=set(range(1, expected_max_id+1))
missing=sorted(expected-uniq)
extra=sorted(uniq-expected)
duplicates=len(ids)-len(uniq)
print(json.dumps({
  'messages_with_ids': len(ids),
  'unique_ids': len(uniq),
  'expected_count': expected_count,
  'expected_max_id': expected_max_id,
  'duplicates': duplicates,
  'missing_count': len(missing),
  'extra_count': len(extra),
  'missing_sample': missing[:20],
  'extra_sample': extra[:20],
}, sort_keys=True))
if len(uniq) != expected_count or missing or extra:
    raise SystemExit(1)
