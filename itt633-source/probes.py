"""Client probes run on six clients via SSH keys. Password never enters JSON or argv."""
import base64,datetime as dt,getpass,hashlib,json,os,shlex,subprocess,sys,uuid
from pathlib import Path
from lab import inputs,need,dump,ROOT
os.chdir(ROOT);os.umask(0o077)
stage=sys.argv[1] if len(sys.argv)==2 else ''
need(stage in ('pre','post','restored'),'Use probes.py pre|post|restored')
inv,_,_=inputs()
ftp=getpass.getpass('FTP password (ftpuser): ')
need(ftp and not any(c in ftp for c in '\r\n\0'),'Invalid password')
filehash=input('Expected SHA256 of original FTP test file on server: ').strip().lower()
import re
need(re.fullmatch('[0-9a-f]{64}',filehash),'Expected a SHA256 digest')
marker=input('HTTP marker [ITT633 ACL Automation Project]: ') or 'ITT633 ACL Automation Project'
# curl config supplied on stdin, avoiding credentials in process arguments.
esc=ftp.replace('\\','\\\\').replace('"','\\"')
credential='user = "ftpuser:'+esc+'"'
report=[]
for name,host in inv['clients'].items():
    guest=name.startswith('Guest'); admin=name.startswith('Admin')
    peer='192.168.10.11' if not admin else '192.168.20.11'
    tests={
      'dns_udp':('dig @192.168.40.20 web.acl-project.test A +notcp +short +tries=1 +time=3', '192.168.40.10','ip'),
      'dns_tcp':('dig @192.168.40.20 ftp.acl-project.test A +tcp +short +tries=1 +time=3','192.168.40.30','ip'),
      'http':('curl -fsS --max-time 8 http://web.acl-project.test/',marker,'contains'),
      'ftp':("printf '%s\\n' "+shlex.quote(credential)+" | curl -fsS --ftp-pasv --connect-timeout 4 --max-time 12 -K - ftp://ftp.acl-project.test/upload/adminpc1-test.txt",filehash,'hash'),
      'ssh_server':('ssh-keyscan -T 4 -t ed25519 192.168.40.10','ssh-ed25519','contains'),
      'ping_server':('ping -c 2 -W 2 192.168.40.10','','rc'),
      'cross_vlan':('ping -c 2 -W 2 '+peer,'','rc'),
    }
    if not guest:tests['to_guest']=('ping -c 2 -W 2 192.168.30.11','','rc')
    shell='set +x\nt=$(mktemp -d) || exit 70\ntrap \'rm -rf "$t"\' EXIT\n'
    for k,(command,_,_) in tests.items():
        shell+='( '+command+' ) >"$t/out" 2>"$t/err"; rc=$?\n'
        shell+="printf '"+k+" %s %s %s\\n' \"$rc\" \"$(base64 -w0 <\"$t/out\")\" \"$(base64 -w0 <\"$t/err\")\"\n"
    proc=subprocess.run(['ssh','-T','-o','BatchMode=yes','-o','StrictHostKeyChecking=yes','-o','ConnectTimeout=5','labclient@'+host,'bash -s'],input=shell,text=True,capture_output=True)
    records={}
    for line in proc.stdout.splitlines():
        fields=line.split(' ')
        if len(fields)==4 and fields[0] in tests:
            k,rc,o,e=fields;records[k]=(int(rc),base64.b64decode(o),base64.b64decode(e).decode(errors='replace'))
    for k,(_,expected,mode) in tests.items():
        allow=stage!='post' or not ((k in ('ssh_server','ftp') and not admin) or (guest and k in ('ping_server','cross_vlan')) or k=='to_guest')
        row=dict(client=name,source=host,test=k,expected='ALLOW' if allow else 'DENY')
        if proc.returncode or k not in records:row.update(status='ERROR',actual='Probe not collected; check SSH key/host key',detail=proc.stderr[:300])
        else:
            rc,o,e=records[k];s=o.decode(errors='replace')
            ok=rc==0 and (mode=='rc' or (mode=='hash' and hashlib.sha256(o).hexdigest()==expected) or (mode=='ip' and expected in s.splitlines()) or (mode=='contains' and expected in s))
            # Authentication/path/DNS failures are not evidence of FTP ACL blocking.
            blocked=(k in ('cross_vlan','to_guest','ping_server') and rc==1) or (k=='ftp' and rc in (7,28)) or (k=='ssh_server' and rc==1 and not o and not e.strip())
            row.update(actual='ALLOW' if ok else ('UNREACHABLE' if blocked else 'ERROR'),status='PASS' if (ok if allow else blocked) else 'FAIL',rc=rc,detail=e[:250])
            if mode=='hash' and rc==0:row['received_sha256']=hashlib.sha256(o).hexdigest()
        report.append(row)
    print(name,[(r['test'],r['status']) for r in report if r['client']==name])
run=Path('runs')/(dt.datetime.now().strftime('%Y%m%d-%H%M%S')+'-clients-'+stage+'-'+uuid.uuid4().hex[:5]);run.mkdir(parents=True)
dump(run/'clients.json',report);print(run/'clients.json')
sys.exit(int(any(r['status']!='PASS' for r in report)))
