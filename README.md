# CSPM Mini Platform

Run a local, read-only review of an AWS account against **40 selected controls** from the CIS Amazon Web Services Foundations Benchmark v7.0.0. Inspect the evidence behind each finding, document risk decisions using NIST SP 800-30 Rev. 1 and export the results from MySQL.

This is a single-user tool. The web server listens on [127.0.0.1:5000](http://127.0.0.1:5000/). You can install it, migrate an empty database and explore the interface without AWS credentials. Connecting to AWS and running a scan require an authorized identity.

## What you can assess

| Control IDs | Scope |
|---|---|
| 2.1.1, 2.1.5, 2.1.6, 2.2–2.12, 2.14, 2.15, 2.17, 2.18, 2.20, 2.21 | Account contacts, AWS Organizations, IAM, IAM Access Analyzer and selected S3, SQS, SNS and Lambda resource policies |
| 3.1.1–3.1.4, 3.2.1–3.2.3, 3.3.1 | S3, RDS and EFS settings, including EC2 route-table evidence for RDS subnets |
| 4.2–4.5, 4.10 | CloudTrail, AWS Config, KMS, S3 log destinations, CloudFront, ELBv2, API Gateway and CloudWatch Logs |
| 5.1, 5.2, 5.6, 5.7, 5.8, 5.10, 5.16 | Selected CloudWatch monitoring and SNS notification paths, plus Security Hub CSPM |

See the [control registry](cspm/rules/registry.py) for individual criteria and manual review conditions. Some checks require human judgment. Selecting every control covers the project's catalog only. It does not establish certification or full benchmark compliance.

## Architecture and project layout

The browser uses Flask, Jinja templates, Bootstrap, JavaScript and Chart.js. A background job runs the Boto3 scanner, evaluates failed findings and commits results through MySQL Connector/Python. The dashboard, history and reports read committed records. No Node build, Prowler installation or external reporting service is required.

| Path | Purpose |
|---|---|
| [cspm/web](cspm/web/) | Loopback Flask server, routes, job management, templates and local assets |
| [cspm/rules](cspm/rules/) | Versioned control definitions |
| [cspm/scanner](cspm/scanner/) | Evidence collection, regional scheduling, assessments and CLI |
| [cspm/risk](cspm/risk/) | NIST scales, matrices, review validation and replay |
| [cspm/database](cspm/database/) | Connections, [schema migration](cspm/database/migrations/001_additive.sql), queries and persistence |
| [tests](tests/) | Mock AWS tests, risk tests, isolated MySQL and Flask integration tests |
| [requirements.txt](requirements.txt) and [requirements-dev.txt](requirements-dev.txt) | Runtime and test dependencies |

## Install on Windows

Use PowerShell from the project root, the folder containing `requirements.txt`. Download the source ZIP and extract it first, or clone your chosen repository. Keep the same PowerShell window for the setup steps.

### 1. Install prerequisites and create a virtual environment

- Install [64-bit Python](https://www.python.org/downloads/windows/) with the Python launcher. Python 3.11 and 3.12 have been exercised. The clean installation was checked with Python 3.12.4 on Windows 11.
- Install [MySQL Community Server 8.0](https://dev.mysql.com/doc/refman/8.0/en/windows-installation.html) with InnoDB and the MySQL command-line client. Start the local service. The instructions use TCP port 3306.
- For AWS access, use [AWS CLI v2 for Windows](https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html) to manage a profile. The scanner uses Boto3 directly.

```powershell
py -3.12 -m venv .venv
$python = Join-Path $PWD '.venv\Scripts\python.exe'
& $python -m pip install -r requirements.txt
& $python -m pip check
& $python -c "from cspm.web import create_app; print(create_app().name)"
```

Use `py -3.11` instead if appropriate. Activation is optional because all commands use the virtual environment's Python directly. The project requires Flask, Flask-WTF, Werkzeug, Boto3 and MySQL Connector/Python. Pip resolves their dependencies, including Jinja2 and Botocore.

### 2. Create an empty MySQL database

Use a MySQL administrator for this one-time setup. The following examples assume a new database and new local user. If either already exists, have your database administrator review the existing configuration before proceeding.

```powershell
Get-Service -Name 'MySQL*'
$mysql = Join-Path $env:ProgramFiles 'MySQL\MySQL Server 8.0\bin\mysql.exe'
& $mysql --protocol=TCP --host=127.0.0.1 --port=3306 --user=root --password
```

At the MySQL prompt, create a dedicated local user. The example uses MySQL 8.0.18 or later to generate a password. Save the returned password in a password manager. Do not post the output.

```sql
CREATE DATABASE cspm_platform CHARACTER SET utf8mb4;
CREATE USER 'cspm_app'@'127.0.0.1' IDENTIFIED BY RANDOM PASSWORD;
GRANT SELECT, INSERT, UPDATE, CREATE, REFERENCES
  ON cspm_platform.* TO 'cspm_app'@'127.0.0.1';
EXIT;
```

### 3. Configure the connection and initialize the schema

The app reads process environment variables. [.env.example](.env.example) documents the names. Copying it to `.env` alone has no effect. Do not put passwords in the repository.

```powershell
$python = Join-Path $PWD '.venv\Scripts\python.exe'
$env:CSPM_DB_HOST = '127.0.0.1'
$env:CSPM_DB_PORT = '3306'
$env:CSPM_DB_NAME = 'cspm_platform'
$env:CSPM_DB_USER = 'cspm_app'
$dbPassword = Read-Host 'MySQL password for cspm_app' -AsSecureString
$env:CSPM_DB_PASSWORD = [System.Net.NetworkCredential]::new('', $dbPassword).Password
Remove-Variable dbPassword
```

Run this once on the new database, before removing setup privileges.

```powershell
& $python -m cspm.database migrate
```

Expect migration version 1 and `applied: true` on first use. It creates five application tables and checks their structure. With setup privileges, repeating the command should report `applied: false`. No legacy schema, seed scan or test fixture is required. Back up an existing installation before running migrations.

After migration, remove the setup privileges using the administrator account.

```powershell
& $mysql --protocol=TCP --host=127.0.0.1 --port=3306 --user=root --password --execute="REVOKE CREATE, REFERENCES ON cspm_platform.* FROM 'cspm_app'@'127.0.0.1';"
```

Keep SELECT, INSERT and UPDATE for normal use. A later migration or schema verification requires setup access again. Both the database username and password variables are required. The defaults for omitted host, port and database name are `localhost`, `3306` and `cspm_platform`.

### 4. Configure AWS for scanning

Install the official [AWS CLI v2 Windows installer](https://awscli.amazonaws.com/AWSCLIV2.msi) and open a new terminal if the command is unavailable. When starting a new shell, repeat the connection settings from step 3.

For organizations using [IAM Identity Center](https://docs.aws.amazon.com/cli/latest/userguide/cli-configure-sso.html), use an approved read-only permission set and short-lived credentials.

```powershell
aws --version
aws configure sso --profile cspm-readonly
aws sso login --profile cspm-readonly
$env:AWS_PROFILE = 'cspm-readonly'
$env:AWS_DEFAULT_REGION = 'ap-southeast-1'
aws sts get-caller-identity --profile $env:AWS_PROFILE
```

The last command contacts AWS. Check the account privately. If you already have an authorized named profile, set the two environment variables to match it and use its normal sign-in process. For a standard non-SSO CLI profile, use `aws configure --profile cspm-readonly` only if your administrator permits that authentication method. Never use root credentials. Keep credential files outside the project. Boto3 uses the standard AWS profile files unless `AWS_CONFIG_FILE` or `AWS_SHARED_CREDENTIALS_FILE` overrides their paths.

#### Required read permissions

Ask an AWS administrator to scope permissions to the accounts and resources you are authorized to inspect. This is an action inventory for the full catalog, not a ready-to-attach policy. Resource conditions, service availability, organization membership and explicit denies affect visibility. Verification calls STS GetCallerIdentity and EC2 DescribeRegions. It does not test every service permission.


| IAM service prefix | Actions (combine as `prefix:Action`) |
|---|---|
| `accessanalyzer` | `ListAnalyzers` |
| `account` | `GetAlternateContact` |
| `apigateway` | `GET` |
| `cloudfront` | `GetDistributionConfig`, `ListDistributions` |
| `cloudtrail` | `DescribeTrails`, `GetEventSelectors`, `GetTrailStatus` |
| `cloudwatch` | `DescribeAlarms` |
| `config` | `DescribeConfigurationRecorders`, `DescribeConfigurationRecorderStatus`, `DescribeDeliveryChannels` |
| `ec2` | `DescribeRegions`, `DescribeRouteTables` |
| `elasticfilesystem` | `DescribeFileSystems` |
| `elasticloadbalancing` | `DescribeLoadBalancerAttributes`, `DescribeLoadBalancers` |
| `iam` | `GetAccessKeyLastUsed`, `GetAccountPasswordPolicy`, `GetAccountSummary`, `GetCredentialReport`, `GetLoginProfile`, `GetPolicyVersion`, `ListAccessKeys`, `ListAttachedUserPolicies`, `ListEntitiesForPolicy`, `ListGroupsForUser`, `ListMFADevices`, `ListOrganizationsFeatures`, `ListPolicies`, `ListServerCertificates`, `ListUserPolicies`, `ListUsers`, `ListVirtualMFADevices` |
| `kms` | `DescribeKey` |
| `lambda` | `GetPolicy`, `ListFunctions` |
| `logs` | `DescribeDeliveries`, `DescribeDeliverySources`, `DescribeMetricFilters` |
| `organizations` | `DescribeOrganization`, `DescribeResourcePolicy`, `ListAWSServiceAccessForOrganization`, `ListDelegatedAdministrators` |
| `rds` | `DescribeDBInstances` |
| `s3` | `GetAccountPublicAccessBlock`, `GetBucketLocation`, `GetBucketLogging`, `GetBucketPolicy`, `GetBucketPublicAccessBlock`, `GetBucketVersioning`, `ListAllMyBuckets` |
| `securityhub` | `DescribeHub` |
| `sns` | `GetTopicAttributes`, `ListSubscriptionsByTopic`, `ListTopics` |
| `sqs` | `GetQueueAttributes`, `ListQueues` |

Scope API Gateway GET access to the relevant REST and HTTP API collections and stages. STS GetCallerIdentity needs no explicit allow. The scanner reads existing IAM credential reports. If a report is unavailable, ask the account administrator to review it separately.

### 5. Start the web application

```powershell
& $python -m cspm.web
```

Open [http://127.0.0.1:5000/](http://127.0.0.1:5000/) in a browser with JavaScript enabled. An empty dashboard is expected before the first committed scan. Leave PowerShell open while using the app. Wait for any job to finish before pressing Ctrl+C to stop it.

After a restart, start MySQL if needed, open PowerShell in the project root, repeat the **environment settings** in steps 3 and 4, refresh your AWS login if needed and run step 5. The virtual environment and migrated tables persist. The app generates a session key on startup unless you provide a private, random `CSPM_FLASK_SECRET_KEY`. A new key invalidates old sessions.

## Run and review a scan

1. In **New Scan**, select **Verify AWS connection**. This contacts AWS. Confirm the account and available Regions. To switch accounts, stop the server after jobs finish, change the profile in PowerShell, sign in and restart. Verify again before scanning.
2. Select controls and Regions, or choose all available entries. Regional concurrency ranges from 1 to 17 workers and defaults to 17. Start with a small authorized scope. Lower concurrency if services throttle requests.
3. Select **Review and start scan**, check the scope and choose **Start read-only scan**. Monitor the progress page. The session can reuse verification and previous selections. Reverify if the session expires or the identity changes.
4. Use **Dashboard** to inspect totals and regional results. In **CIS Findings**, filter by scan, control, service, Region or status, or search for a resource. Open a finding to read the evidence, reasoning, limitations and remediation guidance.
5. In **Scan History**, open a committed run to review its scope and results. Under **Reports**, choose the scan and download JSON for structured details or CSV for one row per observation with CIS status, NIST status and final risk where available.

### Interpret the results

A control can produce multiple observations. For example, checking several database instances can produce several outcomes for one control.

| Status | Meaning |
|---|---|
| PASS | The observed evidence satisfies the implemented check. |
| FAIL | The evidence shows a deviation from the criterion. |
| ERROR | Collection or evaluation failed. Check the recorded error and permissions. |
| NOT_APPLICABLE | The check does not apply to the observed scope. |
| MANUAL_REVIEW | Additional evidence or a human decision is required. |

Let **decided** be the number of PASS plus FAIL observations.

- **Compliance** = 100 × PASS / decided.
- **Result coverage** = 100 × decided / (decided + ERROR + MANUAL_REVIEW). NOT_APPLICABLE is excluded.
- **Selected rule coverage** = 100 × distinct selected controls / catalog size (40). This measures selection, independently of collection success.

The first two percentages are unavailable when their denominator is zero. Values are rounded to two decimal places. High compliance can coexist with limited coverage.

### Complete a NIST risk assessment

Open **Risk Assessments** and select a failed finding. Review the threat source, event, potential consequences, protections, gaps and assumptions. Enter the reviewer name, supporting sources and observations. Justify each rating. For IAM control 2.10, include evidence of effective permissions when assessing impact.

Choose **Calculate and save revision**. The engine uses the five qualitative levels from Very Low through Very High. It combines likelihood of initiation or occurrence with likelihood of adverse impact using NIST SP 800-30 Rev. 1 Table G-5. Table I-2 combines overall likelihood with impact magnitude to determine risk. Missing evidence or required unverified assumptions can leave a review pending. Inspect revision history for earlier decisions. A risk review does not change the CIS verdict or remediate AWS resources.

## Run tests offline after installing dependencies

```powershell
& $python -m pip install -r requirements-dev.txt
Remove-Item Env:CSPM_RUN_MYSQL_TESTS -ErrorAction SilentlyContinue
$env:AWS_EC2_METADATA_DISABLED = 'true'
& $python -m pytest -q
```

AWS operations in the tests use mocks. Database integration cases are gated. On Windows, use the following wrapper for the complete suite. Run it on a trusted machine because the temporary server uses a local test account with an empty password.

```powershell
& $python tests/run_with_mysql.py --pytest
```

The wrapper starts a separate loopback MySQL process, checks its port and data directory, loads the legacy compatibility fixture and stops the server afterward. It prints the retained temporary directory. Use `--mysql-bin "D:\MySQL\bin"` if the three MySQL executables are installed elsewhere. Never enable integration tests against a working database.

## Troubleshooting

| Symptom | What to check |
|---|---|
| Python or a module is missing | Run `py -0p`, confirm the installed Python version, then use the same `$python` for pip and startup. Run commands from the extracted root. |
| MySQL connection refused or access denied | Check the service, TCP port, username, account host and password in the server's PowerShell session. Verify the user can connect with the MySQL client. |
| Tables missing or schema verification fails | Check the database name and migration privileges. Run step 3 on the intended database. Preserve existing data and investigate any checksum mismatch before proceeding. |
| Local page unavailable | Check that the Flask process is still running and port 5000 is free. Use the exact loopback URL above. |
| Verification fails | Check profile spelling, login expiry, default Region and EC2 DescribeRegions permission. Refresh SSO, restart the app and verify again. |
| Some checks return errors or need review | Read the evidence for denied calls, missing reports, regional service availability or organization restrictions. Verification alone cannot establish access to every resource. |
| Form rejected after restart | Reload the page and verify again to refresh session and CSRF tokens. |

## Security, costs and limitations

- Use only on a trusted local computer. There is no multi-user login. Keep the Flask server on loopback and avoid public hosting or port forwarding. Protect MySQL, backups, browser sessions and exports. They can contain account IDs, resource names, policies and reviewer information.
- Keep secrets out of commands, files under version control and screenshots. Process variables are readable by the application and inherited by child processes. Close the shell after use or clear sensitive variables.
- Read-only requests can still incur AWS charges, consume quotas or generate audit logs. Check [AWS pricing](https://aws.amazon.com/pricing/) for the services and Regions involved. The scanner does not apply fixes.
- Results reflect the identity, evidence and time of collection. Global services and bucket locations can appear outside the selected regional scope. An active IPv4 or IPv6 default route to an internet gateway informs the RDS subnet check. Routing alone cannot establish database reachability. A configured log destination alone cannot establish delivery, protection or field completeness.
- Jobs run inside the server process. Stopping it can interrupt an unfinished scan. Keep exports private and review them before sharing.

## References and redistribution

- [CIS Amazon Web Services Foundations Benchmark](https://www.cisecurity.org/benchmark/amazon_web_services) and [CIS Benchmarks portal](https://portal.cisecurity.org/benchmarks). Request an authorized copy of v7.0.0 from CIS and follow its terms. The PDF is excluded. Finding links open the official page by default. Only if your terms permit local serving, place a private copy at `cspm/web/static/cis-aws-foundations-v7.0.0.pdf` for local use. Never commit or redistribute it.
- [NIST SP 800-30 Revision 1, Guide for Conducting Risk Assessments](https://csrc.nist.gov/pubs/sp/800/30/r1/final), particularly Appendices G, H and I.
- [Third-party notices](THIRD_PARTY_NOTICES.md) cover bundled browser assets. They do not grant a license to the project source.
