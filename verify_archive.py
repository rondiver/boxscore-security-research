"""Optional independent check against a local copy of the Boxscore dated exports."""
import csv
import json
import sys
from datetime import timedelta
from pathlib import Path

from reproduce import END, ROOT, read, replay


def verify(sec):
    state = replay()
    since = (END - timedelta(days=29)).isoformat()
    cohort = {key for key, (added, _) in state.items() if since <= added <= END.isoformat()}
    rows = []
    for i in range(206):
        day = (END - timedelta(days=205-i)).isoformat()
        doc = json.loads((sec / day / 'data.json').read_text())
        results = doc['results']
        if doc['day'] != day or doc['published_count'] != len(results):
            raise ValueError('Incomplete edition ' + day)
        matches = [(r['cve_id'], r['rank']) for r in results if r['cve_id'] in cohort]
        for key, rank in matches or [('', '')]:
            rows.append([day, str(len(results)), key, str(rank)])
    with (ROOT / 'sources/editions.csv').open() as f:
        if rows != list(csv.reader(f))[1:]:
            raise ValueError('Archived edition matches differ')
    for row in read('data/edition-matches.csv'):
        if row['cve_id'] not in cohort:
            raise ValueError('Record outside cohort')
    print('Verified edition dates, row counts, matches and ranks against 206 original exports.')


if __name__ == '__main__':
    verify(Path(sys.argv[1]))
