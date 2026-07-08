"""
Detection Lambda.

Triggered by an S3 PUT event when the generator uploads a new log batch.
Runs rule-based checks + a simple statistical anomaly check over the batch,
writes any alerts to DynamoDB, and publishes CRITICAL alerts to SNS.

IAM role for this function should be scoped to:
  - s3:GetObject on the specific raw-logs bucket/prefix only
  - dynamodb:PutItem on the specific alerts table only
  - sns:Publish on the specific topic only
No broader permissions are required.
"""

import json
import os
import statistics
import urllib.parse
import uuid
from collections import defaultdict
from datetime import datetime, timezone, timedelta

import boto3

DYNAMODB_TABLE_NAME = os.environ["ALERTS_TABLE_NAME"]
SNS_TOPIC_ARN = os.environ.get("SNS_TOPIC_ARN")  # optional — critical alerts just skip SNS if unset
AWS_REGION = os.environ.get("AWS_REGION", "ap-south-1")

# Thresholds — tune these instead of hardcoding logic changes
FAILED_LOGIN_THRESHOLD = int(os.environ.get("FAILED_LOGIN_THRESHOLD", "5"))
PORT_SCAN_THRESHOLD = int(os.environ.get("PORT_SCAN_THRESHOLD", "10"))
ZSCORE_THRESHOLD = float(os.environ.get("ZSCORE_THRESHOLD", "2.5"))
ALERT_TTL_DAYS = int(os.environ.get("ALERT_TTL_DAYS", "30"))

s3 = boto3.client("s3", region_name=AWS_REGION)
dynamodb = boto3.resource("dynamodb", region_name=AWS_REGION)
sns = boto3.client("sns", region_name=AWS_REGION)
table = dynamodb.Table(DYNAMODB_TABLE_NAME)


def _now_iso():
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _ttl_epoch():
    return int((datetime.now(timezone.utc) + timedelta(days=ALERT_TTL_DAYS)).timestamp())


def load_batch(bucket, key):
    obj = s3.get_object(Bucket=bucket, Key=key)
    body = json.loads(obj["Body"].read())
    return body.get("records", [])


def detect_brute_force(records):
    alerts = []
    failed_by_ip_user = defaultdict(int)
    for r in records:
        if r.get("event_type") == "login_failed":
            failed_by_ip_user[(r["source_ip"], r.get("user_id"))] += 1

    for (ip, user), count in failed_by_ip_user.items():
        if count >= FAILED_LOGIN_THRESHOLD:
            alerts.append({
                "alert_type": "BRUTE_FORCE",
                "severity": "CRITICAL",
                "source_ip": ip,
                "details": f"{count} failed logins against user '{user}' in one batch",
            })
    return alerts


def detect_port_scan(records):
    alerts = []
    ports_by_ip = defaultdict(set)
    for r in records:
        ports_by_ip[r["source_ip"]].add(r.get("dest_port"))

    for ip, ports in ports_by_ip.items():
        if len(ports) >= PORT_SCAN_THRESHOLD:
            alerts.append({
                "alert_type": "PORT_SCAN",
                "severity": "HIGH",
                "source_ip": ip,
                "details": f"{len(ports)} distinct destination ports touched by one source IP",
            })
    return alerts


def detect_impossible_travel(records):
    alerts = []
    countries_by_user = defaultdict(set)
    ip_by_user = defaultdict(set)
    for r in records:
        if r.get("event_type") == "login_success" and r.get("user_id") and r.get("country"):
            countries_by_user[r["user_id"]].add(r["country"])
            ip_by_user[r["user_id"]].add(r["source_ip"])

    for user, countries in countries_by_user.items():
        if len(countries) > 1:
            alerts.append({
                "alert_type": "IMPOSSIBLE_TRAVEL",
                "severity": "CRITICAL",
                "source_ip": ", ".join(sorted(ip_by_user[user])),
                "details": f"User '{user}' logged in from countries {sorted(countries)} in one batch",
            })
    return alerts


def detect_volume_anomaly(records):
    """Statistical check: flag source IPs whose request volume is a z-score outlier."""
    alerts = []
    counts_by_ip = defaultdict(int)
    for r in records:
        counts_by_ip[r["source_ip"]] += 1

    values = list(counts_by_ip.values())
    if len(values) < 3:
        return alerts  # not enough data to compute meaningful stats

    mean = statistics.mean(values)
    stdev = statistics.pstdev(values)
    if stdev == 0:
        return alerts

    for ip, count in counts_by_ip.items():
        z = (count - mean) / stdev
        if z >= ZSCORE_THRESHOLD:
            alerts.append({
                "alert_type": "VOLUME_ANOMALY",
                "severity": "MEDIUM",
                "source_ip": ip,
                "details": f"Request count {count} is a statistical outlier (z-score {z:.2f})",
            })
    return alerts


def write_alert(alert):
    item = {
        "alert_id": str(uuid.uuid4()),
        "timestamp": _now_iso(),
        "ttl": _ttl_epoch(),
        **alert,
    }
    table.put_item(Item=item)
    return item


def publish_critical(item):
    if item["severity"] != "CRITICAL":
        return
    if not SNS_TOPIC_ARN:
        print(f"SNS_TOPIC_ARN not set — skipping notification for critical alert {item['alert_id']}")
        return
    sns.publish(
        TopicArn=SNS_TOPIC_ARN,
        Subject=f"[CRITICAL] {item['alert_type']} detected",
        Message=json.dumps(item, indent=2),
    )


def lambda_handler(event, context):
    total_alerts = 0

    for record in event.get("Records", []):
        bucket = record["s3"]["bucket"]["name"]
        key = urllib.parse.unquote_plus(record["s3"]["object"]["key"])

        log_records = load_batch(bucket, key)
        if not log_records:
            continue

        all_alerts = (
            detect_brute_force(log_records)
            + detect_port_scan(log_records)
            + detect_impossible_travel(log_records)
            + detect_volume_anomaly(log_records)
        )

        for alert in all_alerts:
            item = write_alert(alert)
            publish_critical(item)
            total_alerts += 1

    return {
        "statusCode": 200,
        "body": json.dumps({"alerts_generated": total_alerts}),
    }