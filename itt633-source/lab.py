#!/usr/bin/env python3
import argparse, concurrent.futures as cf, datetime as dt, getpass, ipaddress as ip
import json, os, re, sys, uuid
from pathlib import Path
import yaml
from jinja2 import Environment, FileSystemLoader, StrictUndefined
ROOT=Path(__file__).resolve().parent
os.chdir(ROOT); os.umask(0o077)
def need(ok,msg):
    if not ok: raise ValueError(msg)
def dump(p,x): p.write_text(json.dumps(x,indent=2)+'\n')
def check_port(s):
    need(s.isdecimal() and 1<=int(s)<=65535,'Invalid port '+s)
def rule(line):
    t=line.split(); seq=int(t.pop(0)); act=t.pop(0); proto=t.pop(0)
    need(1<=seq<=2147483647 and act in ('permit','deny') and proto in ('ip','icmp','tcp','udp'),'Invalid sequence/action/protocol')
    def addr():
        a=t.pop(0)
        if a=='any': return 'any'
        n=ip.IPv4Network(a,strict=True)
        return 'host '+str(n.network_address) if n.prefixlen==32 else f'{n.network_address} {n.hostmask}'
    def ports():
        if not t or t[0] not in ('eq','range'):return []
        need(proto in ('tcp','udp'),'Ports require TCP/UDP')
        op=t.pop(0); a=t.pop(0);check_port(a)
        if op=='eq':return [op,a]
        b=t.pop(0);check_port(b);need(int(a)<=int(b),'Reversed range');return [op,a,b]
    fields=[str(seq),act,proto,addr(),*ports(),addr(),*ports()]
    need(not t or (proto=='tcp' and t==['established']) or (proto=='icmp' and t in (['echo'],['echo-reply'])),'Invalid flag/trailing tokens')
    return ' '.join(fields+t)
def inputs():
    inv=yaml.safe_load(Path('inventory.yml').read_text()); pol=yaml.safe_load(Path('policy.yml').read_text())
    need(pol['direction']=='in','Only verified inbound lab layout supported')
    need(pol['management']=={'name':'MGMT_SSH_ONLY','authorized':'192.168.99.10'},'Management baseline changed')
    targets={'R1':{'ADMIN_POLICY':'FastEthernet0/1.10','STAFF_POLICY':'FastEthernet0/1.20'},'R2':{'GUEST_POLICY':'FastEthernet0/1.30'}}
    need(set(inv['routers'])==set(targets),'Expected both routers')
    for i,(k,m) in enumerate(targets.items(),1):
        v=inv['routers'][k];need(v['targets']==m and v['device_type']=='cisco_ios' and str(ip.IPv4Address(v['host']))==f'192.168.99.{i}','Unexpected device/interface: '+k)
    need(inv['clients']=={f'{r}Pc{i}':f'192.168.{v}.{10+i}' for r,v in [('Admin',10),('Staff',20),('Guest',30)] for i in (1,2)},'Client inventory mismatch')
    rules={n:[rule(x) for x in a] for n,a in pol['acls'].items()}
    need(set(rules)==set().union(*[set(m) for m in targets.values()]),'ACL mismatch')
    for n,a in rules.items():
        seq=[int(s.split()[0]) for s in a];need(seq==sorted(set(seq)) and a[-1].endswith(' deny ip any any'),'Order/final deny: '+n)
        need(not any(s.endswith(' ip any any') for s in a[:-1]),'Early catch-all: '+n)
    tmpl=Environment(loader=FileSystemLoader('templates'),undefined=StrictUndefined,trim_blocks=True,lstrip_blocks=True).get_template('router.j2')
    return inv,rules,{k:tmpl.render(targets=m,rules=rules,direction='in').strip().splitlines() for k,m in targets.items()}
def section(cfg,h):
    m=re.search(r'^'+re.escape(h)+r'\s*?\n((?:[ \t]+[^\n]*\n)*)',cfg+'\n',re.M)
    return None if not m else [s.strip() for s in m[1].splitlines() if s.strip()]
def norm(s):
    s=re.sub(r'^\d+\s+','',s.strip())
    s=re.sub(r'\s*\(\d+ matches?\)$','',s)
    aliases={'domain':'53','www':'80','http':'80','ftp':'21','ssh':'22'}
    return ' '.join(aliases.get(w,w) for w in s.split())
def management(cfg):
    mg=section(cfg,'ip access-list standard MGMT_SSH_ONLY')
    entries=[norm(x).replace('host ','') for x in mg or [] if not x.startswith('remark ')]
    lines=re.findall(r'^line vty [^\n]+',cfg,re.M)
    return entries in (['permit 192.168.99.10'],['permit 192.168.99.10','deny any']) and bool(lines) and all({'access-class MGMT_SSH_ONLY in','transport input ssh'}<=set(section(cfg,l) or []) for l in lines)
def inspect(cfg,targets,rules,clean=False):
    problems=[]
    if not management(cfg):problems.append('Unexpected VTY/management ACL')
    for n,f in targets.items():
        block=section(cfg,'interface '+f); acl=section(cfg,'ip access-list extended '+n)
        if block is None:problems.append('Missing interface '+f);continue
        bind=[x for x in block if x.startswith('ip access-group ') and x.endswith(' in')]
        if bind!=([] if clean else ['ip access-group '+n+' in']):problems.append(f'{f}: inbound={bind}')
        expected=[norm(x) for x in rules[n]]
        actual=[norm(x) for x in acl or []]
        if (clean and acl is not None) or (not clean and (acl is None or expected!=actual)):
            problems.append({'acl':n,'expected':[] if clean else expected,'actual':actual})
        refs=re.findall(r'^\s*ip access-group '+re.escape(n)+r' (?:in|out)\s*$',cfg,re.M)
        if len(refs)!=(0 if clean else 1):problems.append('Unexpected attachment count: '+n)
    return problems
def main():
    p=argparse.ArgumentParser();p.add_argument('action',choices='render baseline deploy verify rollback'.split());p.add_argument('--from-run');a=p.parse_args()
    inv,rules,cmd=inputs()
    run=Path('runs')/(dt.datetime.now().strftime('%Y%m%d-%H%M%S')+'-'+a.action+'-'+uuid.uuid4().hex[:5]);run.mkdir(parents=True);print('Run:',run,flush=True)
    for k,v in cmd.items():(run/(k+'.cli')).write_text('\n'.join(v)+'\n')
    if a.action=='render':return
    old=None
    if a.action=='rollback':
        need(a.from_run,'rollback needs --from-run runs/<deploy-run>');old=Path(a.from_run)
        manifest=json.loads((old/'manifest.json').read_text())
        need(manifest=={'action':'deploy','routers':inv['routers'],'rules':rules},'Run or policy differs from deployment')
    dump(run/'manifest.json',{'action':a.action,'routers':inv['routers'],'rules':rules})
    from netmiko import ConnectHandler
    user=input('Router SSH username [acladmin]: ').strip() or 'acladmin'
    pw=getpass.getpass('Router password: '); en=getpass.getpass('Enable secret (Enter if privileged): ')
    def job(k,v):
        result={'router':k,'host':v['host'],'status':'FAIL','changed':False};targets=v['targets']
        try:
            if old and not (old/(k+'.started')).exists():
                result.update(status='SKIP',reason='No writes attempted in this deploy run');return result
            with ConnectHandler(host=v['host'],device_type=v['device_type'],username=user,password=pw,secret=en,ssh_strict=True,system_host_keys=True,conn_timeout=8,auth_timeout=12,banner_timeout=15) as c:
                if not c.check_enable_mode():c.enable()
                need(c.find_prompt().strip()==k+'#','Wrong router hostname/prompt')
                def read():
                    cfg=c.send_command('show running-config').replace('\r','')
                    need('hostname '+k in cfg and re.search(r'^end\s*$',cfg,re.M),'Incomplete config')
                    return cfg
                def write(lines):
                    if lines:c.send_config_set(lines,error_pattern=r'(?im)^\s*% ?(?:Invalid|Incomplete|Ambiguous|Error|Failed|Cannot|Unable|Duplicate|.*already exists)',cmd_verify=True)
                cfg=read();(run/(k+'-before.cfg')).write_text(cfg)
                if a.action=='deploy':
                    issues=inspect(cfg,targets,rules,True)
                    if issues:result['differences']=issues;raise ValueError('Deploy requires a clean pre-ACL baseline; no changes sent')
                    (run/(k+'.started')).touch();result['changed']='attempted';write(cmd[k]);cfg=read();result['changed']=True
                elif old:
                    before=(old/(k+'-before.cfg')).read_text();need(not inspect(before,targets,rules,True),'Backup not clean')
                    need(management(cfg),'Management differs; review via console')
                    remove=[]
                    for n,f in targets.items():
                        block=section(cfg,'interface '+f);need(block is not None,'Missing '+f)
                        binds=[s for s in block if s.startswith('ip access-group ') and s.endswith(' in')]
                        need(binds in ([],['ip access-group '+n+' in']),'Unexpected binding '+f)
                        refs=re.findall(r'^\s*ip access-group '+re.escape(n)+r' (?:in|out)\s*$',cfg,re.M)
                        need(len(refs)==len(binds),'ACL referenced elsewhere: '+n)
                        if binds:remove+=['interface '+f,'no '+binds[0],'exit']
                        if section(cfg,'ip access-list extended '+n) is not None:remove+=['no ip access-list extended '+n]
                    write(remove);result['changed']=bool(remove);cfg=read()
                (run/(k+'-after.cfg')).write_text(cfg)
                (run/(k+'-counters.txt')).write_text(c.send_command('show ip access-lists'))
                issues=inspect(cfg,targets,rules,a.action in ('baseline','rollback'));result.update(status='FAIL' if issues else 'PASS',differences=issues)
        except Exception as e:result['error']=f'{type(e).__name__}: {e}'
        return result
    with cf.ThreadPoolExecutor(max_workers=2) as pool:
        jobs=[pool.submit(job,k,v) for k,v in inv['routers'].items()]; report=[f.result() for f in jobs]
    dump(run/'routers.json',report)
    for r in report:print(r['router'],r['status'],r.get('error',''),flush=True)
    sys.exit(int(any(r['status']=='FAIL' for r in report)))
if __name__=='__main__':main()
