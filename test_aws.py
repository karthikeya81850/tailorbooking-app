import boto3
import os

region = os.getenv("AWS_REGION", "ap-southeast-2")

dynamodb = boto3.resource(
    "dynamodb",
    region_name=region
)

table = dynamodb.Table("TailorBooking_Users")

try:
    response = table.scan(Limit=5)

    print("DynamoDB access successful!")
    print("Items found:", len(response["Items"]))

except Exception as e:
    print("AWS error:", e)