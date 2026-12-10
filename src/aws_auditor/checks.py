"""Original configuration checks; mappings reference AWS's CIS v5 comparison table."""
from botocore.exceptions import BotoCoreError, ClientError
from .core import check, result, per_resource, error_code, now


def iam_users(c):
    return c.rows('iam','list_users','Users')

@check('IAM.4','1.3','IAM','global','CRITICAL','Root access keys absent','Remove root access keys after reviewing dependencies.')
def root_keys(c):
    n = c.client('iam').get_account_summary()['SummaryMap']['AccountAccessKeysPresent']
    yield result('root', n == 0, f'Root access keys present: {n}')

@check('IAM.9','1.4','IAM','global','CRITICAL','Root MFA','Configure root MFA or verify centralized root credential removal.')
def root_mfa(c):
    summary = c.client('iam').get_account_summary()['SummaryMap']
    n = summary['AccountMFAEnabled']
    if not n and (summary.get('AccountPasswordPresent') == 1 or summary.get('AccountAccessKeysPresent') == 1):
        yield result('root',False,'Root credentials present and MFA not reported')
    elif not n:
        yield 'root','MANUAL','MFA not reported; verify whether root credentials have been centrally removed, otherwise enable MFA.'
    else:
        yield result('root', n == 1, 'Root MFA enabled')

@check('IAM.15','1.7','IAM','global','MEDIUM','Password length at least 14','Set the account IAM password minimum to at least 14 characters.')
def password_length(c):
    yield password(c, 'MinimumPasswordLength', 14)

@check('IAM.16','1.8','IAM','global','MEDIUM','Password reuse prevention','Configure password history of 24 passwords.')
def password_reuse(c):
    yield password(c, 'PasswordReusePrevention', 24)

def password(c, field, minimum):
    try:
        value = c.client('iam').get_account_password_policy()['PasswordPolicy'].get(field,0)
    except ClientError as exc:
        if error_code(exc) != 'NoSuchEntity': raise
        value = 0
    return result(c.account, value >= minimum, f'{field}: {value}; target: {minimum}')

@check('IAM.5','1.9','IAM','global','HIGH','Console IAM users require MFA','Enroll console users in MFA; remove unused console passwords.')
def user_mfa(c):
    for u in iam_users(c):
        name = u['UserName']
        def inspect():
            try: c.client('iam').get_login_profile(UserName=name)
            except ClientError as exc:
                if error_code(exc) == 'NoSuchEntity': return name,'NOT_APPLICABLE','No console password'
                raise
            mfa = c.rows('iam','list_mfa_devices','MFADevices',UserName=name)
            return result(name,bool(mfa),f'MFA devices: {len(mfa)}')
        yield per_resource(name,inspect)

@check('IAM.3','1.13','IAM','global','HIGH','Active access key age','Rotate active access keys within 90 days; prefer temporary credentials.')
def access_key_age(c):
    for u in iam_users(c):
        name = u['UserName']
        try: keys = c.rows('iam','list_access_keys','AccessKeyMetadata',UserName=name)
        except (ClientError, BotoCoreError) as exc:
            yield name,'ERROR',error_code(exc); continue
        for i,k in enumerate(keys,1):
            if k['Status'] != 'Active': continue
            age = (now()-k['CreateDate']).total_seconds()/86400
            yield result(f'{name}/active-key-{i}',age <= 90,f'Age: {age:.1f} days')

@check('IAM.2','1.14','IAM','global','MEDIUM','No policies directly attached to IAM users','Assign permissions through groups or roles instead.')
def direct_policies(c):
    for u in iam_users(c):
        name = u['UserName']
        def inspect():
            a = c.rows('iam','list_attached_user_policies','AttachedPolicies',UserName=name)
            b = c.rows('iam','list_user_policies','PolicyNames',UserName=name)
            return result(name,not(a or b),f'Managed: {len(a)}; inline: {len(b)}')
        yield per_resource(name,inspect)

@check('IAM.28','1.19','IAM','regional','MEDIUM','External access analyzer enabled','Enable an account- or organization-level external access analyzer.')
def analyzer(c):
    analyzers = c.rows('accessanalyzer','list_analyzers','analyzers')
    ok = any(a['type'] in ('ACCOUNT','ORGANIZATION') and a['status']=='ACTIVE' for a in analyzers)
    if ok: yield result(c.account,True,'Active external analyzer visible')
    else: yield c.account,'MANUAL','No active external analyzer visible; confirm delegated organization coverage or enable an analyzer.'


def buckets(c):
    return c.rows('s3','list_buckets','Buckets')

@check('S3.1','2.1.4','S3','global','HIGH','Bucket public-access blocks','Enable all four public access protections; review account-level enforcement.','partial')
def bucket_blocks(c):
    for b in buckets(c):
        name=b['Name']
        def inspect():
            try: cfg=c.client('s3').get_public_access_block(Bucket=name,ExpectedBucketOwner=c.account)['PublicAccessBlockConfiguration']
            except ClientError as exc:
                if error_code(exc) != 'NoSuchPublicAccessBlockConfiguration': raise
                cfg={}
            flags=['BlockPublicAcls','IgnorePublicAcls','BlockPublicPolicy','RestrictPublicBuckets']
            missing=[f for f in flags if not cfg.get(f)]
            if missing: return name,'MANUAL','Bucket settings missing: '+', '.join(missing)+'; evaluate effective account/organization protections.'
            return result(name,True,'All four bucket protections configured; policy/ACL assessment separate')
        yield per_resource(name,inspect)

@check('S3.PUBLIC','', 'S3','global','HIGH','Public bucket policy or ACL indicators','Investigate public policy/ACL grants; apply public access blocks.','supplementary')
def bucket_public(c):
    for b in buckets(c):
        name=b['Name']
        def inspect():
            client=c.client('s3')
            try: public=client.get_bucket_policy_status(Bucket=name,ExpectedBucketOwner=c.account)['PolicyStatus']['IsPublic']
            except ClientError as exc:
                if error_code(exc) != 'NoSuchBucketPolicy': raise
                public=False
            grants=client.get_bucket_acl(Bucket=name,ExpectedBucketOwner=c.account)['Grants']
            public_acl=any(g['Grantee'].get('URI','').endswith(('/AllUsers','/AuthenticatedUsers')) for g in grants)
            return result(name,not(public or public_acl),f'Public policy indicator: {public}; public ACL indicator: {public_acl}; not an effective access test')
        yield per_resource(name,inspect)

@check('S3.20','2.1.2','S3','global','MEDIUM','Bucket MFA delete','Assess versioning and MFA delete requirements; configure where applicable.')
def bucket_mfa_delete(c):
    for b in buckets(c):
        name=b['Name']
        def inspect():
            v=c.client('s3').get_bucket_versioning(Bucket=name,ExpectedBucketOwner=c.account)
            return result(name,v.get('MFADelete')=='Enabled',f'MFA delete: {v.get("MFADelete","not configured")}')
        yield per_resource(name,inspect)

@check('S3.ACCOUNT','', 'S3','global','HIGH','Account public access block','Enable all four account public access blocks.','supplementary')
def account_blocks(c):
    try: cfg=c.client('s3control').get_public_access_block(AccountId=c.account)['PublicAccessBlockConfiguration']
    except ClientError as exc:
        if error_code(exc) != 'NoSuchPublicAccessBlockConfiguration': raise
        cfg={}
    yield result(c.account,all(cfg.get(x,False) for x in ('BlockPublicAcls','IgnorePublicAcls','BlockPublicPolicy','RestrictPublicBuckets')),'Account block settings: '+str(cfg))


def groups(c): return c.rows('ec2','describe_security_groups','SecurityGroups')

def public_admin(permission, ipv6=False):
    key, field, cidr = ('Ipv6Ranges','CidrIpv6','::/0') if ipv6 else ('IpRanges','CidrIp','0.0.0.0/0')
    if not any(r.get(field)==cidr for r in permission.get(key,[])): return False
    protocol=permission['IpProtocol']
    if protocol=='-1': return True
    if protocol not in ('tcp','6','udp','17'): return False
    return any(permission['FromPort']<=p<=permission['ToPort'] for p in (22,3389))

@check('EC2.53','5.3','EC2','regional','HIGH','Public IPv4 SSH/RDP exposure','Restrict administrative ingress to approved private sources.','partial')
def sg4(c):
    for g in groups(c):
        yield result(g['GroupId'],not any(public_admin(p) for p in g['IpPermissions']),'SSH/RDP rule check only; other remote administration ports require review')

@check('EC2.54','5.4','EC2','regional','HIGH','Public IPv6 SSH/RDP exposure','Restrict administrative ingress to approved IPv6 sources.','partial')
def sg6(c):
    for g in groups(c):
        yield result(g['GroupId'],not any(public_admin(p,True) for p in g['IpPermissions']),'SSH/RDP rule check only; other remote administration ports require review')

@check('EC2.2','5.5','EC2','regional','HIGH','Default security groups empty','Migrate workloads to dedicated security groups and remove default group rules.')
def default_sg(c):
    for g in groups(c):
        if g['GroupName']=='default': yield result(g['GroupId'],not(g['IpPermissions'] or g['IpPermissionsEgress']),'Inbound/outbound rule counts: '+str((len(g['IpPermissions']),len(g['IpPermissionsEgress']))))

@check('EC2.7','5.1.1','EC2','regional','MEDIUM','EBS default encryption','Enable EBS encryption by default in this region.')
def ebs_default(c):
    v=c.client('ec2').get_ebs_encryption_by_default()['EbsEncryptionByDefault']
    yield result(c.account,v,f'Default encryption: {v}')

@check('EBS.ENCRYPT','', 'EC2','regional','HIGH','Existing EBS volumes encrypted','Plan encrypted volume migration using snapshots and backups.','supplementary')
def ebs_volumes(c):
    for v in c.rows('ec2','describe_volumes','Volumes'):
        yield result(v['VolumeId'],v['Encrypted'],f'Encrypted: {v["Encrypted"]}')

@check('EC2.8','5.7','EC2','regional','HIGH','IMDSv2 required','Require IMDSv2 tokens after checking workload compatibility.')
def imds(c):
    for r in c.rows('ec2','describe_instances','Reservations'):
        for i in r['Instances']:
            if i['State']['Name'] in ('terminated','shutting-down'): continue
            v=i['MetadataOptions']['HttpTokens']
            yield result(i['InstanceId'],v=='required',f'HttpTokens: {v}')

@check('EC2.6','3.7','VPC','regional','MEDIUM','VPC reject flow logging','Enable VPC-level flow logging for rejected or all traffic.')
def flow_logs(c):
    logs=c.rows('ec2','describe_flow_logs','FlowLogs')
    for v in c.rows('ec2','describe_vpcs','Vpcs'):
        active=any(l['ResourceId']==v['VpcId'] and l['FlowLogStatus']=='ACTIVE' and l['TrafficType'] in ('ALL','REJECT') and l.get('DeliverLogsStatus')!='FAILED' for l in logs)
        yield result(v['VpcId'],active,'Active VPC-level reject/all logging (Security Lake not evaluated)')

@check('EFS.8','2.3.1','EFS','regional','HIGH','EFS data encryption','Migrate unencrypted file systems to encrypted replacements.')
def efs(c):
    for f in c.rows('efs','describe_file_systems','FileSystems'):
        yield result(f['FileSystemId'],f['Encrypted'],f'Encrypted: {f["Encrypted"]}')

@check('RDS.2','2.2.3','RDS','regional','HIGH','RDS public access disabled','Use private subnets and disable public accessibility.')
def rds_public(c):
    for d in c.rows('rds','describe_db_instances','DBInstances'):
        yield result(d['DBInstanceIdentifier'],not d['PubliclyAccessible'],f'PubliclyAccessible: {d["PubliclyAccessible"]}')

@check('RDS.3','2.2.1','RDS','regional','HIGH','RDS storage encryption','Plan encrypted snapshot restore/migration.')
def rds_encrypt(c):
    for d in c.rows('rds','describe_db_instances','DBInstances'):
        yield result(d['DBInstanceIdentifier'],d['StorageEncrypted'],f'StorageEncrypted: {d["StorageEncrypted"]}')

@check('RDS.13','2.2.2','RDS','regional','MEDIUM','RDS automatic minor upgrades','Enable automatic minor upgrades with a maintenance window.')
def rds_upgrade(c):
    for d in c.rows('rds','describe_db_instances','DBInstances'):
        if d['Engine'].startswith('aurora') or d['Engine'].startswith('custom-'):
            yield d['DBInstanceIdentifier'],'MANUAL','Engine-specific cluster/upgrade applicability requires review'; continue
        yield result(d['DBInstanceIdentifier'],d['AutoMinorVersionUpgrade'],f'AutoMinorVersionUpgrade: {d["AutoMinorVersionUpgrade"]}')

@check('KMS.4','3.6','KMS','regional','MEDIUM','Eligible customer KMS key rotation','Enable automatic rotation for eligible symmetric customer-managed keys.')
def kms_rotation(c):
    for k in c.rows('kms','list_keys','Keys'):
        key=k['KeyId']
        def inspect():
            client=c.client('kms'); m=client.describe_key(KeyId=key)['KeyMetadata']
            if m['KeyManager']!='CUSTOMER' or m['KeySpec']!='SYMMETRIC_DEFAULT' or m['Origin']!='AWS_KMS' or m['KeyState']!='Enabled': return key,'NOT_APPLICABLE','Not an enabled eligible customer-managed symmetric key'
            if m.get('MultiRegion') and m.get('MultiRegionConfiguration',{}).get('MultiRegionKeyType')=='REPLICA': return key,'MANUAL','Evaluate rotation on primary key in its home region'
            v=client.get_key_rotation_status(KeyId=key)['KeyRotationEnabled']
            return result(key,v,f'Rotation enabled: {v}')
        yield per_resource(key,inspect)


def trails(c):
    return c.client('cloudtrail').describe_trails(includeShadowTrails=True)['trailList']

@check('CloudTrail.1','3.1','CloudTrail','regional','HIGH','Active multi-region management event trail','Enable a multi-region trail recording read and write management events.')
def trail_active(c):
    unknown=False
    errors=[]
    for t in trails(c):
        if not t['IsMultiRegionTrail']: continue
        try:
            client=c.client('cloudtrail',t['HomeRegion']); arn=t['TrailARN']
            if not client.get_trail_status(Name=arn)['IsLogging']: continue
            selectors=client.get_event_selectors(TrailName=arn)
            if any(s['IncludeManagementEvents'] and s['ReadWriteType']=='All' and not s.get('ExcludeManagementEventSources') for s in selectors.get('EventSelectors',[])):
                yield result(c.account,True,'Active multi-region trail with all basic management events'); return
            if selectors.get('AdvancedEventSelectors'): unknown=True
        except (ClientError, BotoCoreError) as exc: errors.append(error_code(exc))
    if errors: yield c.account,'ERROR','Unable to inspect all candidate trails: '+', '.join(sorted(set(errors)))
    elif unknown: yield c.account,'MANUAL','Advanced selectors or inaccessible organization trail require verification'
    else: yield result(c.account,False,'No qualifying active multi-region trail found')

@check('CloudTrail.2','3.5','CloudTrail','regional','HIGH','CloudTrail KMS encryption','Configure a suitable KMS key for CloudTrail log encryption.')
def trail_encrypt(c):
    for t in trails(c):
        if t['HomeRegion']==c.region: yield result(t['TrailARN'],bool(t.get('KmsKeyId')),'KMS key configured: '+str(bool(t.get('KmsKeyId'))))

@check('CloudTrail.4','3.2','CloudTrail','regional','MEDIUM','CloudTrail log integrity validation','Enable CloudTrail log file validation.')
def trail_validation(c):
    for t in trails(c):
        if t['HomeRegion']==c.region: yield result(t['TrailARN'],t['LogFileValidationEnabled'],f'Validation: {t["LogFileValidationEnabled"]}')

@check('CloudTrail.7','3.4','CloudTrail','regional','MEDIUM','CloudTrail bucket access logging','Enable server access logging on the trail destination bucket.')
def trail_bucket_logging(c):
    for t in trails(c):
        if t['HomeRegion']!=c.region: continue
        name=t['S3BucketName']
        yield per_resource(name,lambda: result(name,bool(c.client('s3').get_bucket_logging(Bucket=name,ExpectedBucketOwner=c.account).get('LoggingEnabled')),'Server access logging configuration inspected; cross-account buckets require owner review'))

@check('Config.1','3.3','Config','regional','HIGH','AWS Config recording active','Enable continuous resource recording using the AWS Config service-linked role.','partial')
def config_recording(c):
    client=c.client('config'); recorders=client.describe_configuration_recorders()['ConfigurationRecorders']; statuses=client.describe_configuration_recorder_status()['ConfigurationRecordersStatus']
    active={s['name'] for s in statuses if s.get('recording')}
    ok=any(r['name'] in active and r['recordingGroup'].get('allSupported') and 'AWSServiceRoleForConfig' in r.get('roleARN','').split('/')[-1] and r.get('recordingMode',{}).get('recordingFrequency','CONTINUOUS')=='CONTINUOUS' for r in recorders)
    yield result(c.account,ok,'Active all-supported continuous recorder and role checked; global-resource and exclusions coverage require review')

@check('SecurityHub.ENABLED','', 'SecurityHub','regional','MEDIUM','Security Hub enabled','Enable Security Hub CSPM and review enabled standards.','supplementary')
def securityhub(c):
    try: c.client('securityhub').describe_hub()
    except ClientError as exc:
        if error_code(exc)=='InvalidAccessException':
            yield c.account,'MANUAL','Hub unavailable or caller unauthorized; verify enablement'; return
        raise
    yield result(c.account,True,'Security Hub accessible')

@check('EC2.21','5.2','VPC','regional','HIGH','Network ACL public IPv4 administration rules','Review ACL rule ordering and restrict public SSH/RDP access.','partial')
def nacl(c):
    for a in c.rows('ec2','describe_network_acls','NetworkAcls'):
        exposed=False
        for e in a['Entries']:
            if e['Egress'] or e['RuleAction']!='allow' or e.get('CidrBlock')!='0.0.0.0/0': continue
            if e['Protocol']=='-1': exposed=True
            elif e['Protocol'] in ('6','17'):
                ports=e.get('PortRange',{'From':0,'To':65535})
                exposed |= any(ports['From']<=p<=ports['To'] for p in (22,3389))
        yield result(a['NetworkAclId'],not exposed,'Public allow rule inspection only; effective ordered reachability not evaluated')

@check('IAM.26','1.18','IAM','global','MEDIUM','IAM server certificate expiration','Replace expired certificates and remove obsolete IAM certificates.')
def expired_certs(c):
    for cert in c.rows('iam','list_server_certificates','ServerCertificateMetadataList'):
        exp=cert['Expiration']
        yield result(cert['ServerCertificateName'],exp>now(),f'Expires: {exp.isoformat()}')

@check('IAM.22','1.11','IAM','global','HIGH','Unused active IAM access keys','Deactivate unused keys following dependency review; verify unused console credentials separately.','partial')
def unused_keys(c):
    for u in iam_users(c):
        name=u['UserName']
        try: keys=c.rows('iam','list_access_keys','AccessKeyMetadata',UserName=name)
        except (ClientError, BotoCoreError) as exc:
            yield name,'ERROR',error_code(exc); continue
        for i,k in enumerate(keys,1):
            if k['Status']!='Active': continue
            def inspect():
                last=c.client('iam').get_access_key_last_used(AccessKeyId=k['AccessKeyId'])['AccessKeyLastUsed'].get('LastUsedDate',k['CreateDate'])
                days=(now()-max(last,k['CreateDate'])).total_seconds()/86400
                return result(f'{name}/active-key-{i}',days<=45,f'Days since last use or creation: {days:.1f}; passwords not evaluated')
            yield per_resource(f'{name}/active-key-{i}',inspect)
