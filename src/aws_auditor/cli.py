import argparse
import sys
import boto3
from botocore.exceptions import BotoCoreError, ClientError
from . import checks  # register controls
from .core import REGISTRY, Context, Finding, run_control, error_code, now
from .report import write_reports


def main(argv=None):
    p=argparse.ArgumentParser(description='Read-only selected CIS v5 AWS configuration auditor')
    p.add_argument('--profile', help='AWS CLI named profile (SSO/role credentials supported)')
    region=p.add_mutually_exclusive_group(); region.add_argument('--regions',nargs='+'); region.add_argument('--all-regions',action='store_true')
    p.add_argument('--expected-account',help='Abort unless caller account matches this ID')
    p.add_argument('--output',default=None)
    p.add_argument('--controls',nargs='+',choices=sorted(REGISTRY))
    p.add_argument('--list-controls',action='store_true')
    p.add_argument('--demo',action='store_true',help='Synthetic report; does not contact AWS')
    p.add_argument('--fail-on',choices=['NONE','MEDIUM','HIGH','CRITICAL'],default='NONE')
    a=p.parse_args(argv)
    if a.list_controls:
        for c,_ in REGISTRY.values(): print(f'{c.id:22} {c.cis or "-":8} {c.coverage:14} {c.title}')
        return 0
    selected=[(c,fn) for c,fn in REGISTRY.values() if not a.controls or c.id in a.controls]
    try:
        if a.demo:
            account='000000000000'; regions=['eu-west-1']; findings=[]
            for i,(c,_) in enumerate(selected):
                status=('FAIL','PASS','ERROR','MANUAL','NOT_APPLICABLE')[i%5]
                if c.coverage=='partial' and status=='PASS': status='MANUAL'
                findings.append(Finding(c,'global' if c.scope=='global' else regions[0],f'demo-resource-{i+1:02}',status,'Synthetic example only; no AWS API called'))
        else:
            session=boto3.Session(profile_name=a.profile)
            base=(a.regions or [session.region_name or 'eu-west-1'])[0]
            account=session.client('sts',region_name=base).get_caller_identity()['Account']
            if a.expected_account and account!=a.expected_account: raise ValueError('Caller account does not match expected account')
            if a.all_regions:
                rows=session.client('ec2',region_name=base).describe_regions(AllRegions=False)['Regions']; regions=sorted({r['RegionName'] for r in rows})
            else: regions=list(dict.fromkeys(a.regions or [base]))
            if not regions: raise ValueError('No regions selected')
            findings=[]
            for i,r in enumerate(regions):
                ctx=Context(session,account,r)
                for c,fn in selected:
                    if c.scope=='global' and i: continue
                    print(f'Checking {c.id} ({"global" if c.scope=="global" else r})',file=sys.stderr)
                    findings.extend(run_control(c,fn,ctx))
        output=a.output or 'reports/assessment-'+now().strftime('%Y%m%dT%H%M%S%fZ')
        meta=write_reports(findings,output,account,regions,a.demo)
    except (BotoCoreError,ClientError,ValueError,OSError) as exc:
        print(f'Audit aborted: {error_code(exc)}',file=sys.stderr); return 3
    print(f'Reports: {output} | {meta["counts"]}')
    if any(f.status=='ERROR' for f in findings): return 2
    ranks={'MEDIUM':1,'HIGH':2,'CRITICAL':3}
    if a.fail_on!='NONE' and any(f.status=='FAIL' and ranks[f.control.severity]>=ranks[a.fail_on] for f in findings): return 1
    return 0

if __name__=='__main__': raise SystemExit(main())
