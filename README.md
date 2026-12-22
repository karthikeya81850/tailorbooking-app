# TailorBooking
Flask application for tailoring appointments, measurement records, order tracking, tailor assignment, pickup/delivery scheduling, feedback and escalations.

## Stack
Python + Flask + Boto3; EC2 + Gunicorn; DynamoDB; IAM instance profile; SNS.

## Run locally
1. Python 3.11+ and AWS CLI required.
2. `python3 -m venv .venv && source .venv/bin/activate`
3. `pip install -r requirements.txt`
4. Export values from `.env.example` in your shell. Flask does not auto-load that example file.
5. Ensure AWS credentials are configured securely for local testing.
6. `flask --app app init-aws`
7. Set `ADMIN_NAME`, `ADMIN_EMAIL`, `ADMIN_PASSWORD` (12+ chars) in environment and run `flask --app app create-admin`.
8. `flask --app app run` (development only).

## AWS data model
Tables: TailorBooking_Users(user_id), TailorBooking_Appointments(appointment_id), TailorBooking_Orders(order_id), TailorBooking_Measurements(measurement_id), TailorBooking_Feedback(feedback_id), TailorBooking_Escalations(escalation_id), TailorBooking_Deliveries(delivery_id). Each uses a UUID partition key and on-demand billing. Low-volume student app uses paginated scans; production should add GSIs and Query access patterns.

## SNS
Create a Standard topic, subscribe an email and confirm the subscription. Set SNS_TOPIC_ARN. SNS acceptance is not proof of final email delivery. Avoid publishing private customer data.

## Security and limitations
Passwords are hashed; role routes and CSRF tokens are enforced. On EC2 use an IAM instance profile, never static AWS keys. Use HTTPS and COOKIE_SECURE=true for production. Student baseline does not include payments, SMS, email verification, password reset, appointment slot locking or production-grade audit/monitoring. Avoid real personal measurements in demos. AWS costs may apply.
