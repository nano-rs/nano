// SPDX-License-Identifier: AGPL-3.0-or-later

export interface ParsedSqsQueue {
  region: string | null;
  accountId: string | null;
  queueName: string | null;
  queueArn: string | null;
}

const SQS_URL_RE = /^https?:\/\/sqs\.([a-z0-9-]+)\.amazonaws\.com(?:\.cn)?\/(\d{12})\/([a-zA-Z0-9_.-]+)(?:[/?#].*)?$/i;

/** Strip control characters and escape for safe double-quoted HCL / YAML string literals. */
function escapeQuotedString(raw: string): string {
  return raw
    .replace(/[\r\n\t\0]/g, '')
    .replace(/\\/g, '\\\\')
    .replace(/"/g, '\\"')
    .replace(/\$\{/g, '$$$${')
    .replace(/%\{/g, '%%{');
}

function sanitizeBucketName(raw: string | undefined): string {
  const cleaned = (raw ?? '')
    .trim()
    .replace(/^s3:\/\//i, '')
    .replace(/\/.*$/, '')
    .replace(/[^a-zA-Z0-9._-]/g, '');
  return cleaned || 'your-cloudtrail-bucket';
}

function sanitizeRoleName(raw: string): string {
  const cleaned = raw.trim().replace(/[^a-zA-Z0-9+=,.@_-]/g, '');
  return cleaned || 'nano-siem-log-puller';
}

export function parseSqsQueueUrl(url: string): ParsedSqsQueue {
  const trimmed = url.trim();
  const match = SQS_URL_RE.exec(trimmed);
  if (!match) {
    return { region: null, accountId: null, queueName: null, queueArn: null };
  }
  const region = match[1].toLowerCase();
  const accountId = match[2];
  const queueName = match[3];
  return {
    region,
    accountId,
    queueName,
    queueArn: `arn:aws:sqs:${region}:${accountId}:${queueName}`,
  };
}

export interface AwsSnippetInput {
  queueUrl: string;
  bucketName?: string;
  externalId?: string;
  roleName?: string;
  /** Set false for raw SQS-only queues that do not fetch S3 objects. */
  includeS3Read?: boolean;
}

export function buildAwsTerraformSnippet({
  queueUrl,
  bucketName,
  externalId,
  roleName = 'nano-siem-log-puller',
  includeS3Read = true,
}: AwsSnippetInput): string {
  const parsed = parseSqsQueueUrl(queueUrl);
  const queueArn = parsed.queueArn ?? 'arn:aws:sqs:us-east-1:123456789012:cloudtrail-logs';
  const cleanBucket = sanitizeBucketName(bucketName);
  const cleanRole = sanitizeRoleName(roleName);
  const ext = (externalId ?? '').trim();
  const safeExt = ext ? escapeQuotedString(ext) : '';

  const conditionBlock = safeExt
    ? `\n    condition {\n      test     = "StringEquals"\n      variable = "sts:ExternalId"\n      values   = ["${safeExt}"]\n    }`
    : '';

  const s3Statement = includeS3Read
    ? `\n\n  statement {\n    sid       = "ReadLogObjects"\n    actions   = ["s3:GetObject"]\n    resources = ["arn:aws:s3:::${cleanBucket}/*"]\n  }\n\n  # Optional: include if your bucket or queue uses SSE-KMS\n  statement {\n    sid       = "DecryptLogObjects"\n    actions   = ["kms:Decrypt"]\n    resources = ["arn:aws:kms:${parsed.region ?? 'us-east-1'}:${parsed.accountId ?? '123456789012'}:key/YOUR_KMS_KEY_ID"]\n  }`
    : '';

  return `# Least-privilege pull policy for nano SIEM
data "aws_iam_policy_document" "nano_trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "AWS"
      identifiers = ["arn:aws:iam::YOUR_NANO_ACCOUNT_ID:root"]
    }${conditionBlock}
  }
}

resource "aws_iam_role" "nano_puller" {
  name               = "${cleanRole}"
  assume_role_policy = data.aws_iam_policy_document.nano_trust.json
}

data "aws_iam_policy_document" "nano_pull" {
  statement {
    sid = "ConsumeLogQueue"
    actions = [
      "sqs:ReceiveMessage",
      "sqs:DeleteMessage",
      "sqs:ChangeMessageVisibility",
      "sqs:GetQueueAttributes"
    ]
    resources = ["${queueArn}"]
  }${s3Statement}
}

resource "aws_iam_role_policy" "nano_pull" {
  name   = "${cleanRole}-pull"
  role   = aws_iam_role.nano_puller.id
  policy = data.aws_iam_policy_document.nano_pull.json
}`;
}

export function buildAwsCloudFormationSnippet({
  queueUrl,
  bucketName,
  externalId,
  roleName = 'nano-siem-log-puller',
  includeS3Read = true,
}: AwsSnippetInput): string {
  const parsed = parseSqsQueueUrl(queueUrl);
  const queueArn = parsed.queueArn ?? 'arn:aws:sqs:us-east-1:123456789012:cloudtrail-logs';
  const cleanBucket = sanitizeBucketName(bucketName);
  const cleanRole = sanitizeRoleName(roleName);
  const ext = (externalId ?? '').trim();
  const safeExt = ext ? escapeQuotedString(ext) : '';

  const conditionYaml = safeExt
    ? `\n            Condition:\n              StringEquals:\n                sts:ExternalId: "${safeExt}"`
    : '';

  const s3Yaml = includeS3Read
    ? `\n              - Sid: ReadLogObjects\n                Effect: Allow\n                Action:\n                  - s3:GetObject\n                Resource: "arn:aws:s3:::${cleanBucket}/*"\n              # Optional: include if your bucket or queue uses SSE-KMS\n              - Sid: DecryptLogObjects\n                Effect: Allow\n                Action:\n                  - kms:Decrypt\n                Resource: "arn:aws:kms:${parsed.region ?? 'us-east-1'}:${parsed.accountId ?? '123456789012'}:key/YOUR_KMS_KEY_ID"`
    : '';

  return `AWSTemplateFormatVersion: "2010-09-09"
Description: Least-privilege pull policy IAM role for nano log pull
Parameters:
  NanoPrincipalArn:
    Type: String
    Description: ARN of your nano host IAM role or AWS account root
Resources:
  NanoPullRole:
    Type: AWS::IAM::Role
    Properties:
      RoleName: "${cleanRole}"
      AssumeRolePolicyDocument:
        Version: "2012-10-17"
        Statement:
          - Effect: Allow
            Principal:
              AWS: !Ref NanoPrincipalArn
            Action: sts:AssumeRole${conditionYaml}
      Policies:
        - PolicyName: "${cleanRole}-pull"
          PolicyDocument:
            Version: "2012-10-17"
            Statement:
              - Sid: ConsumeLogQueue
                Effect: Allow
                Action:
                  - sqs:ReceiveMessage
                  - sqs:DeleteMessage
                  - sqs:ChangeMessageVisibility
                  - sqs:GetQueueAttributes
                Resource: "${queueArn}"${s3Yaml}
Outputs:
  RoleArn:
    Value: !GetAtt NanoPullRole.Arn`;
}
