import json
import os
import boto3
from boto3.dynamodb.conditions import Key

dynamodb = boto3.resource("dynamodb")
table = dynamodb.Table(os.environ["ALERTS_TABLE_NAME"])

GSI_NAME = "severity-timestamp-index"


def decimal_to_native(obj):
    """
    Convert DynamoDB Decimal types into int/float.
    """
    from decimal import Decimal

    if isinstance(obj, list):
        return [decimal_to_native(i) for i in obj]

    if isinstance(obj, dict):
        return {k: decimal_to_native(v) for k, v in obj.items()}

    if isinstance(obj, Decimal):
        if obj % 1 == 0:
            return int(obj)
        return float(obj)

    return obj


def response(status_code, body):
    return {
        "statusCode": status_code,
        "headers": {
            "Content-Type": "application/json",
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Headers": "*",
            "Access-Control-Allow-Methods": "GET,OPTIONS"
        },
        "body": json.dumps(body)
    }


def lambda_handler(event, context):

    try:

        params = event.get("queryStringParameters") or {}

        severity = params.get("severity")

        if severity:

            result = table.query(
                IndexName=GSI_NAME,
                KeyConditionExpression=Key("severity").eq(severity)
            )

            items = result.get("Items", [])

        else:

            result = table.scan()

            items = result.get("Items", [])

        items = decimal_to_native(items)

        items.sort(
            key=lambda x: x.get("timestamp", ""),
            reverse=True
        )

        return response(200, items)

    except Exception as e:

        return response(
            500,
            {
                "error": str(e)
            }
        )