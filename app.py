import os, uuid, secrets, logging
from decimal import Decimal
from datetime import date, datetime
from functools import wraps
import boto3
from botocore.exceptions import ClientError, BotoCoreError
from boto3.dynamodb.conditions import Attr
from flask import Flask, render_template, request, redirect, url_for, session, flash, abort
from werkzeug.security import generate_password_hash, check_password_hash

app=Flask(__name__)
app.secret_key=os.environ.get("FLASK_SECRET_KEY","CHANGE-THIS-SECRET")
app.config.update(SESSION_COOKIE_HTTPONLY=True,SESSION_COOKIE_SAMESITE="Lax",
 SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE","false").lower()=="true",PERMANENT_SESSION_LIFETIME=3600)
logging.basicConfig(level=logging.INFO)
log=logging.getLogger("tailorbooking")
REGION=os.getenv("AWS_REGION","us-east-1")
PREFIX=os.getenv("DYNAMODB_TABLE_PREFIX","TailorBooking")
SNS_TOPIC_ARN=os.getenv("SNS_TOPIC_ARN","")
ENDPOINT=os.getenv("AWS_ENDPOINT_URL") or None

def db(): return boto3.resource("dynamodb",region_name=REGION,endpoint_url=ENDPOINT)
def tbl(n): return db().Table(f"{PREFIX}_{n}")
def stamp(): return datetime.utcnow().replace(microsecond=0).isoformat()+"Z"
def scan(t,expr=None):
    args={}
    if expr is not None: args["FilterExpression"]=expr
    out=[]
    while True:
        r=t.scan(**args); out.extend(r.get("Items",[]))
        if not r.get("LastEvaluatedKey"): return out
        args["ExclusiveStartKey"]=r["LastEvaluatedKey"]
def notify(subject,message):
    if not SNS_TOPIC_ARN: return False
    try:
        boto3.client("sns",region_name=REGION,endpoint_url=ENDPOINT).publish(
            TopicArn=SNS_TOPIC_ARN,Subject=subject[:100],Message=message)
        return True
    except (ClientError,BotoCoreError) as e:
        log.warning("SNS publish failed: %s",type(e).__name__); return False
def csrf():
    if "_csrf" not in session: session["_csrf"]=secrets.token_urlsafe(32)
    return session["_csrf"]
app.jinja_env.globals["csrf_token"]=csrf
@app.before_request
def csrf_check():
    if request.method=="POST":
        v=request.form.get("_csrf","")
        if not v or not secrets.compare_digest(v,session.get("_csrf","")): abort(400)
def login_required(f):
    @wraps(f)
    def w(*a,**k):
        if not session.get("uid"): return redirect(url_for("login"))
        return f(*a,**k)
    return w
def roles(*allowed):
    def deco(f):
        @wraps(f)
        @login_required
        def w(*a,**k):
            if session.get("role") not in allowed: abort(403)
            return f(*a,**k)
        return w
    return deco
def user(uid): return tbl("Users").get_item(Key={"user_id":uid}).get("Item")
def fail(e):
    log.exception("Backend/AWS error: %s",type(e).__name__)
    flash("The operation failed. Check AWS configuration and server logs.","danger")

@app.cli.command("init-aws")
def init_aws():
    client=boto3.client("dynamodb",region_name=REGION,endpoint_url=ENDPOINT)
    keys={"Users":"user_id","Appointments":"appointment_id","Orders":"order_id",
          "Measurements":"measurement_id","Feedback":"feedback_id","Escalations":"escalation_id","Deliveries":"delivery_id"}
    for name,key in keys.items():
        tn=f"{PREFIX}_{name}"
        try: client.describe_table(TableName=tn)
        except client.exceptions.ResourceNotFoundException:
            client.create_table(TableName=tn,KeySchema=[{"AttributeName":key,"KeyType":"HASH"}],
              AttributeDefinitions=[{"AttributeName":key,"AttributeType":"S"}],BillingMode="PAY_PER_REQUEST",
              Tags=[{"Key":"Project","Value":"TailorBooking"}])
    for name in keys: client.get_waiter("table_exists").wait(TableName=f"{PREFIX}_{name}")
    print("TailorBooking DynamoDB tables are ready.")

@app.cli.command("create-admin")
def create_admin():
    name=os.getenv("ADMIN_NAME",""); email=os.getenv("ADMIN_EMAIL","").lower().strip(); pw=os.getenv("ADMIN_PASSWORD","")
    if not name or "@" not in email or len(pw)<12: raise SystemExit("Set ADMIN_NAME, ADMIN_EMAIL and ADMIN_PASSWORD (12+ chars).")
    if scan(tbl("Users"),Attr("email").eq(email)): raise SystemExit("Email already exists.")
    tbl("Users").put_item(Item={"user_id":str(uuid.uuid4()),"name":name,"email":email,
      "password_hash":generate_password_hash(pw),"role":"admin","status":"active","created_at":stamp()})
    print("Admin created.")

@app.route("/")
def home(): return render_template("home.html")
@app.route("/register",methods=["GET","POST"])
def register():
    if request.method=="POST":
        name=request.form.get("name","").strip(); email=request.form.get("email","").lower().strip()
        pw=request.form.get("password",""); role=request.form.get("role","customer")
        if not name or "@" not in email or len(pw)<10 or role not in ("customer","tailor"):
            flash("Enter valid details; password must contain at least 10 characters.","danger")
        else:
            try:
                if scan(tbl("Users"),Attr("email").eq(email)): flash("Email already registered.","danger")
                else:
                    tbl("Users").put_item(Item={"user_id":str(uuid.uuid4()),"name":name,"email":email,
                     "phone":request.form.get("phone",""),"password_hash":generate_password_hash(pw),
                     "role":role,"status":"pending" if role=="tailor" else "active","created_at":stamp()})
                    flash("Registered. Tailor accounts need admin approval." if role=="tailor" else "Registration complete. Log in.","success")
                    return redirect(url_for("login"))
            except (ClientError,BotoCoreError) as e: fail(e)
    return render_template("register.html")
@app.route("/login",methods=["GET","POST"])
def login():
    if request.method=="POST":
        try:
            matches=scan(tbl("Users"),Attr("email").eq(request.form.get("email","").lower().strip()))
            u=matches[0] if matches else None
            if not u or not check_password_hash(u.get("password_hash",""),request.form.get("password","")):
                flash("Invalid email or password.","danger")
            elif u.get("status")!="active": flash("Account is awaiting approval or inactive.","warning")
            else:
                session.clear(); session.update(uid=u["user_id"],role=u["role"],name=u["name"]); session.permanent=True
                return redirect(url_for("dashboard"))
        except (ClientError,BotoCoreError) as e: fail(e)
    return render_template("login.html")
@app.route("/logout", methods=["GET"])
@login_required
def logout():
    session.clear()
    return redirect(url_for("home"))
@app.route("/dashboard")
@login_required
def dashboard():
    return redirect(url_for({"customer":"customer","tailor":"tailor","admin":"admin"}[session["role"]]))
@app.route("/customer")
@roles("customer")
def customer():
    uid=session["uid"]
    return render_template("customer.html",appointments=scan(tbl("Appointments"),Attr("customer_id").eq(uid)),
      orders=scan(tbl("Orders"),Attr("customer_id").eq(uid)),measurements=scan(tbl("Measurements"),Attr("customer_id").eq(uid)),
      deliveries=scan(tbl("Deliveries"),Attr("customer_id").eq(uid)))
@app.route("/tailor")
@roles("tailor")
def tailor(): return render_template("tailor.html",orders=scan(tbl("Orders"),Attr("tailor_id").eq(session["uid"])))
@app.route("/admin")
@roles("admin")
def admin():
    users=scan(tbl("Users"))
    return render_template("admin.html",users=users,pending=[u for u in users if u.get("role")=="tailor" and u.get("status")=="pending"],
      appointments=scan(tbl("Appointments")),orders=scan(tbl("Orders")),
      feedback=scan(tbl("Feedback")),issues=scan(tbl("Escalations")))
@app.post("/admin/approve/<uid>")
@roles("admin")
def approve(uid):
    try:
        tbl("Users").update_item(
            Key={"user_id": uid},
            UpdateExpression="SET #s = :v",
            ConditionExpression="#r = :r",
            ExpressionAttributeNames={
                "#s": "status",
                "#r": "role"
            },
            ExpressionAttributeValues={
                ":v": "active",
                ":r": "tailor"
            }
        )

        flash("Tailor approved successfully!", "success")

    except (ClientError, BotoCoreError) as e:
        flash(f"Approval failed: {e}", "danger")

    return redirect(url_for("admin"))
@app.route("/book",methods=["GET","POST"])
@roles("customer")
def book():
    if request.method=="POST":
        try:
            d=date.fromisoformat(request.form.get("day",""))
            service=request.form.get("service",""); slot=request.form.get("slot","")
            if d<date.today() or not service or not slot: raise ValueError()
            ap={"appointment_id":str(uuid.uuid4()),"customer_id":session["uid"],"customer_name":session["name"],
              "service":service,"day":str(d),"slot":slot,"notes":request.form.get("notes",""),"status":"requested","created_at":stamp()}
            tbl("Appointments").put_item(Item=ap,ConditionExpression="attribute_not_exists(appointment_id)")
            notify("TailorBooking appointment request",f"Appointment request: {service}, {d}, {slot}.")
            flash("Appointment request submitted.","success"); return redirect(url_for("customer"))
        except ValueError: flash("Choose a valid future date, service and slot.","danger")
        except (ClientError,BotoCoreError) as e: fail(e)
    return render_template("book.html")
@app.route("/measurements",methods=["GET","POST"])
@roles("customer")
def measurements():
    if request.method=="POST":
        try:
            fields=("chest","waist","hips","shoulder","sleeve","length")
            values={k:Decimal(request.form.get(k,"")) for k in fields}
            if any(v<=0 or v>300 for v in values.values()): raise ValueError()
            tbl("Measurements").put_item(Item={"measurement_id":str(uuid.uuid4()),"customer_id":session["uid"],
              "values":values,"notes":request.form.get("notes",""),"created_at":stamp()})
            flash("Measurements saved.","success"); return redirect(url_for("customer"))
        except ValueError: flash("Enter positive measurement values in centimetres.","danger")
        except (ClientError,BotoCoreError) as e: fail(e)
    return render_template("measurements.html")
@app.post("/admin/order/<aid>")
@roles("admin")
def make_order(aid):
    try:
        a=tbl("Appointments").get_item(Key={"appointment_id":aid}).get("Item")
        if not a: abort(404)
        oid=str(uuid.uuid4())
        tbl("Orders").put_item(Item={"order_id":oid,"appointment_id":aid,"customer_id":a["customer_id"],
         "customer_name":a["customer_name"],"service":a["service"],"tailor_id":"","status":"confirmed","created_at":stamp()})
        tbl("Appointments").update_item(Key={"appointment_id":aid},UpdateExpression="SET #s=:s",
          ExpressionAttributeNames={"#s":"status"},ExpressionAttributeValues={":s":"confirmed"})
        notify("TailorBooking booking confirmed",f"Your {a['service']} appointment was confirmed.")
        flash("Order created.","success")
    except (ClientError,BotoCoreError) as e: fail(e)
    return redirect(url_for("admin"))
@app.post("/admin/assign/<oid>")
@roles("admin")
def assign(oid):
    tid=request.form.get("tailor_id","")
    try:
        t=user(tid)
        if not t or t.get("role")!="tailor" or t.get("status")!="active": flash("Select an approved tailor.","danger")
        else:
            tbl("Orders").update_item(Key={"order_id":oid},UpdateExpression="SET tailor_id=:t,#s=:s",
             ExpressionAttributeNames={"#s":"status"},ExpressionAttributeValues={":t":tid,":s":"assigned"})
            flash("Order assigned.","success")
    except (ClientError,BotoCoreError) as e: fail(e)
    return redirect(url_for("admin"))
@app.post("/order/status/<oid>")
@roles("tailor","admin")
def status(oid):
    s=request.form.get("status",""); allowed=["assigned","stitching","ready_for_pickup","out_for_delivery","completed"]
    try:
        o=tbl("Orders").get_item(Key={"order_id":oid}).get("Item")
        if not o: abort(404)
        if session["role"]=="tailor" and o.get("tailor_id")!=session["uid"]: abort(403)
        if s not in allowed: abort(400)
        tbl("Orders").update_item(Key={"order_id":oid},UpdateExpression="SET #s=:s,updated_at=:u",
          ExpressionAttributeNames={"#s":"status"},ExpressionAttributeValues={":s":s,":u":stamp()})
        notify("TailorBooking order update",f"Order status updated to {s}.")
        flash("Order status updated.","success")
    except (ClientError,BotoCoreError) as e: fail(e)
    return redirect(url_for("tailor" if session["role"]=="tailor" else "admin"))
@app.route("/delivery/<oid>",methods=["GET","POST"])
@roles("customer","admin")
def delivery(oid):
    o=tbl("Orders").get_item(Key={"order_id":oid}).get("Item")
    if not o: abort(404)
    if session["role"]=="customer" and o.get("customer_id")!=session["uid"]: abort(403)
    if request.method=="POST":
        try:
            p=date.fromisoformat(request.form.get("pickup","")); d=date.fromisoformat(request.form.get("delivery",""))
            if p<date.today() or d<p: raise ValueError()
            tbl("Deliveries").put_item(Item={"delivery_id":oid,"order_id":oid,"customer_id":o["customer_id"],
             "pickup_date":str(p),"delivery_date":str(d),"status":"scheduled"})
            flash("Delivery schedule saved.","success"); return redirect(url_for("customer"))
        except ValueError: flash("Dates must be valid; delivery cannot precede pickup.","danger")
        except (ClientError,BotoCoreError) as e: fail(e)
    return render_template("delivery.html",order=o)
@app.route("/feedback",methods=["GET","POST"])
@roles("customer")
def feedback():
    if request.method=="POST":
        msg=request.form.get("message",""); rating=request.form.get("rating","")
        if not msg or rating not in ("1","2","3","4","5"): flash("Enter feedback and a rating.","danger")
        else:
            try:
                tbl("Feedback").put_item(Item={"feedback_id":str(uuid.uuid4()),"customer_id":session["uid"],"message":msg,"rating":int(rating),"status":"new","created_at":stamp()})
                flash("Feedback submitted.","success"); return redirect(url_for("customer"))
            except (ClientError,BotoCoreError) as e: fail(e)
    return render_template("feedback.html")
@app.route("/issue",methods=["GET","POST"])
@roles("customer")
def issue():
    if request.method=="POST":
        sub=request.form.get("subject",""); msg=request.form.get("message","")
        if not sub or not msg: flash("Complete both fields.","danger")
        else:
            try:
                tbl("Escalations").put_item(Item={"escalation_id":str(uuid.uuid4()),"customer_id":session["uid"],"subject":sub,"message":msg,"status":"open","created_at":stamp()})
                flash("Issue submitted.","success"); return redirect(url_for("customer"))
            except (ClientError,BotoCoreError) as e: fail(e)
    return render_template("issue.html")
@app.post("/admin/resolve/<eid>")
@roles("admin")
def resolve(eid):
    try:
        tbl("Escalations").update_item(Key={"escalation_id":eid},UpdateExpression="SET #s=:s",
          ExpressionAttributeNames={"#s":"status"},ExpressionAttributeValues={":s":"resolved"})
        flash("Issue resolved.","success")
    except (ClientError,BotoCoreError) as e: fail(e)
    return redirect(url_for("admin"))
@app.errorhandler(403)
def forbidden(e): return render_template("error.html",code=403,message="You cannot access this page."),403
@app.errorhandler(404)
def missing(e): return render_template("error.html",code=404,message="Record or page not found."),404
@app.errorhandler(400)
def invalid(e): return render_template("error.html",code=400,message="Invalid request or expired security token."),400
if __name__=="__main__": app.run(host="127.0.0.1",port=int(os.getenv("PORT","5000")))
