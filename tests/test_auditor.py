import json
from datetime import datetime, timezone, timedelta
from types import SimpleNamespace
from unittest.mock import Mock
import boto3
import pytest
from botocore.stub import Stubber
from botocore.exceptions import ClientError
from aws_auditor import checks
from aws_auditor.core import Context, REGISTRY, run_control, Finding
from aws_auditor.report import write_reports
from aws_auditor.cli import main

class Fake:
    account='123456789012'
    region='eu-west-1'
    def __init__(self, rows=None, responses=None):
        self.data=rows or {}; self.responses=responses or {}
    def rows(self, service, op, field, **kwargs):
        return self.data.get(op,[])
    def client(self, service, region=None):
        return SimpleNamespace(**{k: (lambda response: lambda **kwargs: response)(v) for k,v in self.responses.items()})

def assess(id,ctx):
    return run_control(*REGISTRY[id],ctx)

@pytest.mark.parametrize('encrypted,status',[(True,'PASS'),(False,'FAIL')])
def test_ebs_default(encrypted,status):
    ctx=Fake(responses={'get_ebs_encryption_by_default':{'EbsEncryptionByDefault':encrypted}})
    assert assess('EC2.7',ctx)[0].status==status

@pytest.mark.parametrize('ipv6,protocol,start,end,cidr,expected',[
    (False,'tcp',22,22,'0.0.0.0/0',True),(False,'tcp',443,443,'0.0.0.0/0',False),
    (False,'tcp',0,65535,'0.0.0.0/0',True),(True,'-1',None,None,'::/0',True),
    (True,'6',3380,3390,'::/0',True),(False,'tcp',22,22,'10.0.0.0/8',False),
    (False,'icmp',-1,-1,'0.0.0.0/0',False)])
def test_admin_range(ipv6,protocol,start,end,cidr,expected):
    key,field=('Ipv6Ranges','CidrIpv6') if ipv6 else ('IpRanges','CidrIp')
    assert checks.public_admin({'IpProtocol':protocol,'FromPort':start,'ToPort':end,key:[{field:cidr}]},ipv6)==expected

@pytest.mark.parametrize('flag,status',[(True,'PASS'),(False,'FAIL')])
def test_rds_encrypt(flag,status):
    assert assess('RDS.3',Fake({'describe_db_instances':[{'DBInstanceIdentifier':'db','StorageEncrypted':flag}]}))[0].status==status

@pytest.mark.parametrize('flag,status',[(True,'FAIL'),(False,'PASS')])
def test_rds_public(flag,status):
    assert assess('RDS.2',Fake({'describe_db_instances':[{'DBInstanceIdentifier':'db','PubliclyAccessible':flag}]}))[0].status==status

@pytest.mark.parametrize('flag,status',[(True,'PASS'),(False,'FAIL')])
def test_efs(flag,status):
    assert assess('EFS.8',Fake({'describe_file_systems':[{'FileSystemId':'fs','Encrypted':flag}]}))[0].status==status

@pytest.mark.parametrize('flag,status',[(True,'FAIL'),(False,'PASS')])
def test_default_sg(flag,status):
    assert assess('EC2.2',Fake({'describe_security_groups':[{'GroupName':'default','GroupId':'sg','IpPermissions':[],'IpPermissionsEgress':[{}] if flag else []}]}))[0].status==status

@pytest.mark.parametrize('token,status',[('required','PASS'),('optional','FAIL')])
def test_imds(token,status):
    assert assess('EC2.8',Fake({'describe_instances':[{'Instances':[{'InstanceId':'i','State':{'Name':'running'},'MetadataOptions':{'HttpTokens':token}}]}]}))[0].status==status

@pytest.mark.parametrize('traffic,delivery,status',[('ALL','SUCCESS','PASS'),('REJECT','SUCCESS','PASS'),('ACCEPT','SUCCESS','FAIL'),('ALL','FAILED','FAIL')])
def test_flow(traffic,delivery,status):
    ctx=Fake({'describe_flow_logs':[{'ResourceId':'vpc','FlowLogStatus':'ACTIVE','TrafficType':traffic,'DeliverLogsStatus':delivery}],'describe_vpcs':[{'VpcId':'vpc'}]})
    assert assess('EC2.6',ctx)[0].status==status

@pytest.mark.parametrize('days,status',[(89,'PASS'),(91,'FAIL')])
def test_key_age(days,status):
    ctx=Fake({'list_users':[{'UserName':'demo'}],'list_access_keys':[{'Status':'Active','CreateDate':datetime.now(timezone.utc)-timedelta(days=days)}]})
    assert assess('IAM.3',ctx)[0].status==status

@pytest.mark.parametrize('n,status',[(0,'PASS'),(1,'FAIL')])
def test_root_keys(n,status):
    assert assess('IAM.4',Fake(responses={'get_account_summary':{'SummaryMap':{'AccountAccessKeysPresent':n}}}))[0].status==status

def test_root_missing_mfa_manual():
    assert assess('IAM.9',Fake(responses={'get_account_summary':{'SummaryMap':{'AccountMFAEnabled':0}}}))[0].status=='MANUAL'

def test_no_resources_not_pass():
    assert assess('EBS.ENCRYPT',Fake())[0].status=='NOT_APPLICABLE'

def test_partial_pass_is_manual():
    assert assess('EC2.53',Fake({'describe_security_groups':[{'GroupId':'sg','IpPermissions':[]}]}))[0].status=='MANUAL'

def test_partial_fail_detected():
    p={'IpProtocol':'-1','IpRanges':[{'CidrIp':'0.0.0.0/0'}]}
    assert assess('EC2.53',Fake({'describe_security_groups':[{'GroupId':'sg','IpPermissions':[p]}]}))[0].status=='FAIL'

@pytest.fixture
def session():
    return boto3.Session(aws_access_key_id='testing',aws_secret_access_key='testing',region_name='eu-west-1')

def test_aws_access_denied(session):
    ctx=Context(session,'123456789012','eu-west-1'); client=ctx.client('ec2')
    with Stubber(client) as stub:
        stub.add_client_error('get_ebs_encryption_by_default','UnauthorizedOperation')
        row=assess('EC2.7',ctx)[0]
        assert (row.status,row.evidence)==('ERROR','UnauthorizedOperation')

def test_aws_success(session):
    ctx=Context(session,'123456789012','eu-west-1'); client=ctx.client('ec2')
    with Stubber(client) as stub:
        stub.add_response('get_ebs_encryption_by_default',{'EbsEncryptionByDefault':True},{})
        assert assess('EC2.7',ctx)[0].status=='PASS'

def test_pagination_and_cache(session):
    ctx=Context(session,'123456789012','eu-west-1'); client=ctx.client('ec2')
    with Stubber(client) as stub:
        stub.add_response('describe_volumes',{'Volumes':[{'VolumeId':'vol-1','Encrypted':True}],'NextToken':'next'}, {})
        stub.add_response('describe_volumes',{'Volumes':[{'VolumeId':'vol-2','Encrypted':False}]},{'NextToken':'next'})
        assert [f.status for f in assess('EBS.ENCRYPT',ctx)]==['PASS','FAIL']
        assert len(ctx.rows('ec2','describe_volumes','Volumes'))==2
        stub.assert_no_pending_responses()

def test_s3_policy_absence_not_error(session):
    ctx=Context(session,'123456789012','eu-west-1'); c=ctx.client('s3')
    with Stubber(c) as stub:
        stub.add_response('list_buckets',{'Buckets':[{'Name':'example-test-bucket'}]}, {})
        stub.add_client_error('get_bucket_policy_status','NoSuchBucketPolicy',expected_params={'Bucket':'example-test-bucket','ExpectedBucketOwner':ctx.account})
        stub.add_response('get_bucket_acl',{'Grants':[]},{'Bucket':'example-test-bucket','ExpectedBucketOwner':ctx.account})
        assert assess('S3.PUBLIC',ctx)[0].status=='PASS'

def test_report_safe_and_score(tmp_path):
    c=REGISTRY['IAM.4'][0]; partial=REGISTRY['EC2.53'][0]
    data=[Finding(c,'global','=HYPERLINK("x")','FAIL','<script>alert(1)</script>'),Finding(c,'global','root','PASS','ok'),Finding(partial,'eu-west-1','sg','FAIL','partial'),Finding(c,'global','other','ERROR','denied')]
    meta=write_reports(data,tmp_path,'123456789012',['eu-west-1'])
    assert meta['observed_mapped_resource_pass_percent']==50
    assert '&lt;script&gt;' in (tmp_path/'assessment.html').read_text()
    assert '<script>' not in (tmp_path/'assessment.html').read_text()
    assert "'=HYPERLINK" in (tmp_path/'assessment.csv').read_text()
    assert json.loads((tmp_path/'assessment.json').read_text())['counts']['ERROR']==1
    with pytest.raises(FileExistsError): write_reports(data,tmp_path,'123456789012',[])

def test_demo_never_uses_credentials(monkeypatch,tmp_path):
    monkeypatch.setattr(boto3,'Session',Mock(side_effect=AssertionError('No AWS access in demo')))
    assert main(['--demo','--output',str(tmp_path)])==2
    assert json.loads((tmp_path/'assessment.json').read_text())['synthetic_demo'] is True

def test_expected_account_guard(monkeypatch,tmp_path):
    sts=Mock(); sts.get_caller_identity.return_value={'Account':'123456789012'}
    sess=Mock(region_name='eu-west-1'); sess.client.return_value=sts
    monkeypatch.setattr(boto3,'Session',lambda **kwargs:sess)
    assert main(['--expected-account','000000000000','--output',str(tmp_path)])==3
    assert not (tmp_path/'assessment.json').exists()

def test_registry_mapping():
    assert len(REGISTRY)==33
    assert all(bool(c.cis)==(c.coverage!='supplementary') for c,_ in REGISTRY.values())

@pytest.mark.parametrize('devices,status',[([], 'FAIL'),([{'SerialNumber':'mfa'}],'PASS')])
def test_console_mfa(devices,status):
    ctx=Fake({'list_users':[{'UserName':'demo'}],'list_mfa_devices':devices},{'get_login_profile':{}})
    assert assess('IAM.5',ctx)[0].status==status

def test_console_absent_and_denied(session):
    ctx=Context(session,'123456789012','eu-west-1'); c=ctx.client('iam'); ctx.cache[('iam','list_users','Users','[]')]=[{'UserName':'no-console'},{'UserName':'denied'}]
    with Stubber(c) as stub:
        stub.add_client_error('get_login_profile','NoSuchEntity',expected_params={'UserName':'no-console'})
        stub.add_client_error('get_login_profile','AccessDenied',expected_params={'UserName':'denied'})
        assert [f.status for f in assess('IAM.5',ctx)]==['NOT_APPLICABLE','ERROR']

@pytest.mark.parametrize('logging,selectors,status',[(True,{'EventSelectors':[{'IncludeManagementEvents':True,'ReadWriteType':'All'}]},'PASS'),(False,{},'FAIL'),(True,{'AdvancedEventSelectors':[{}]},'MANUAL'),(True,{'EventSelectors':[{'IncludeManagementEvents':True,'ReadWriteType':'ReadOnly'}]},'FAIL')])
def test_cloudtrail(logging,selectors,status):
    ctx=Fake(responses={'describe_trails':{'trailList':[{'IsMultiRegionTrail':True,'HomeRegion':'eu-west-1','TrailARN':'demo'}]},'get_trail_status':{'IsLogging':logging},'get_event_selectors':selectors})
    assert assess('CloudTrail.1',ctx)[0].status==status

@pytest.mark.parametrize('public,status',[(True,'FAIL'),(False,'PASS')])
def test_s3_policy_indicator(public,status):
    ctx=Fake({'list_buckets':[{'Name':'demo'}]}, {'get_bucket_policy_status':{'PolicyStatus':{'IsPublic':public}},'get_bucket_acl':{'Grants':[]}})
    assert assess('S3.PUBLIC',ctx)[0].status==status

@pytest.mark.parametrize('flag,status',[(True,'PASS'),(False,'FAIL')])
def test_kms_rotation(flag,status):
    ctx=Fake({'list_keys':[{'KeyId':'demo'}]}, {'describe_key':{'KeyMetadata':{'KeyManager':'CUSTOMER','KeySpec':'SYMMETRIC_DEFAULT','Origin':'AWS_KMS','KeyState':'Enabled'}},'get_key_rotation_status':{'KeyRotationEnabled':flag}})
    assert assess('KMS.4',ctx)[0].status==status
