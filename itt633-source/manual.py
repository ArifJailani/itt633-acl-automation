"""Add manually observed tests; never guesses whether an access test passed."""
import datetime as dt, os
from pathlib import Path
from lab import need,dump,ROOT
os.chdir(ROOT);os.umask(0o077)
stage=input('Stage (pre/post/restored): ').strip();need(stage in ('pre','post','restored'),'Invalid stage')
rows=[]
while True:
    src=input('Source node (Enter to finish): ').strip()
    if not src:break
    dest=input('Destination and service: ').strip()
    expected=input('Expected ALLOW/DENY: ').strip().upper()
    actual=input('Observed ALLOW/DENY/ERROR: ').strip().upper()
    evidence=input('Evidence filename + observed output (no passwords): ').strip()
    need(expected in ('ALLOW','DENY') and actual in ('ALLOW','DENY','ERROR') and evidence and dest,'Incomplete observation')
    rows.append(dict(source=src,destination=dest,expected=expected,actual=actual,evidence=evidence,status='PASS' if expected==actual else 'FAIL'))
need(rows,'No observations')
p=Path('runs')/(dt.datetime.now().strftime('%Y%m%d-%H%M%S-%f')+'-manual-'+stage);p.mkdir(parents=True)
dump(p/'manual.json',rows);print(p/'manual.json')
