import csv
import json
from collections import Counter
from html import escape
from pathlib import Path
from .core import now

STATUSES=('PASS','FAIL','ERROR','MANUAL','NOT_APPLICABLE')

def summarize(findings):
    counts=Counter(f.status for f in findings)
    return {s:counts[s] for s in STATUSES}


def write_reports(findings, output, account, regions, demo=False):
    path=Path(output); path.mkdir(parents=True,exist_ok=True,mode=0o700)
    # Refuse overwriting existing assessments.
    for filename in ('assessment.json','assessment.csv','assessment.html'):
        if (path/filename).exists(): raise FileExistsError(path/filename)
    rows=[dict(control_id=f.control.id,cis_v5=f.control.cis,coverage=f.control.coverage,service=f.control.service,severity=f.control.severity,region=f.region,resource=f.resource,status=f.status,title=f.control.title,evidence=f.evidence,remediation=f.control.remediation) for f in findings]
    counts=summarize(findings)
    assessed=[f for f in findings if f.control.coverage=='mapped' and f.status in ('PASS','FAIL')]
    score=round(100*sum(f.status=='PASS' for f in assessed)/len(assessed),1) if assessed else None
    meta=dict(timestamp=now().isoformat(),account=account,regions=regions,synthetic_demo=demo,benchmark='CIS AWS Foundations v5.0.0 selected checks',counts=counts,observed_mapped_resource_pass_percent=score,findings=rows)
    def write(name,text):
        with (path/name).open('x',encoding='utf-8') as file:
            file.write(text)
        (path/name).chmod(0o600)
    write('assessment.json',json.dumps(meta,indent=2))
    def safe(v):
        # Avoid spreadsheet formula injection from resource identifiers.
        v=str(v)
        return "'"+v if v.lstrip().startswith(('=','+','-','@')) or v.startswith(('\t','\r','\n')) else v
    import io
    buf=io.StringIO(newline=''); columns=['control_id','cis_v5','coverage','service','severity','region','resource','status','title','evidence','remediation']; writer=csv.DictWriter(buf,fieldnames=columns); writer.writeheader(); writer.writerows({k:safe(v) for k,v in row.items()} for row in rows)
    write('assessment.csv',buf.getvalue())
    def h(v): return escape(str(v),quote=True)
    table=''.join('<tr data-status="'+h(r['status'])+'">'+''.join('<td>'+h(r[k])+'</td>' for k in columns)+'</tr>' for r in rows)
    metrics=''.join(f'<div class="metric"><span>{h(k)}</span><strong>{v}</strong></div>' for k,v in counts.items())
    write('assessment.html',f'''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>AWS security assessment</title><style>
body{{font:14px system-ui,sans-serif;background:#f4f6f8;color:#172536;margin:32px}}h1{{font-size:28px;margin-bottom:4px}}.metrics{{display:flex;gap:12px;flex-wrap:wrap;margin:24px 0}}.metric{{background:white;border:1px solid #dce2e8;padding:16px 20px;min-width:110px;border-radius:8px}}strong{{display:block;font-size:26px}}.table{{overflow:auto;background:white}}table{{border-collapse:collapse;width:100%;min-width:1300px}}td,th{{padding:10px;border-bottom:1px solid #dce2e8;vertical-align:top;text-align:left}}th{{background:#23364b;color:white}}tr[data-status=FAIL] td:nth-child(8){{color:#a21b24;font-weight:bold}}tr[data-status=PASS] td:nth-child(8){{color:#126348;font-weight:bold}}tr[data-status=ERROR] td:nth-child(8),tr[data-status=MANUAL] td:nth-child(8){{color:#8a5200;font-weight:bold}}.note{{max-width:1000px;line-height:1.6}}@media print{{body{{margin:8px}}.table{{overflow:visible}}table{{min-width:0;font-size:8px}}}}
</style></head><body><h1>AWS cloud security assessment</h1><p>{'SYNTHETIC DEMO — not a live assessment' if demo else 'Confidential — configuration metadata'}</p><p>Account: {h(account)} | Regions: {h(', '.join(regions))} | {h(meta['timestamp'])}</p><div class="metrics">{metrics}</div><p class="note">Observed pass rate among determinate mapped resource results: {h(str(score)+'%' if score is not None else 'N/A')}. This is not a CIS compliance score. Partial, supplementary, manual, error and not-applicable results are excluded; unimplemented requirements are not assessed.</p><p class="note">Review errors and manual items before relying on results. Severity is assigned by this project. Selected CIS v5.0.0 mappings only. <a href="https://docs.aws.amazon.com/securityhub/latest/userguide/cis-aws-foundations-benchmark.html">AWS mapping reference</a>.</p><div class="table"><table><thead><tr>{''.join('<th>'+h(k.replace('_',' '))+'</th>' for k in columns)}</tr></thead><tbody>{table}</tbody></table></div></body></html>''')
    return meta
