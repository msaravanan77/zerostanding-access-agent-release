"""data: demo buckets (+ seed objects), DynamoDB tables (docs/design.md section 7, decision D4) and the entitlements seed."""
import boto3
from boto3.dynamodb.conditions import Key

import aws
import config
import state

S = "S"
SEED = {"invoices": ("invoice-001.txt", b"invoice 001: 1,234.56 EUR (demo data)"),
        "other": ("secret.txt", b"nobody is granted this object")}

# name -> (key schema [(attr, HASH|RANGE)], GSIs {index: [(attr, HASH|RANGE)]}, ttl attribute)
TABLE_SPECS = {
    "entitlements": ([("user_id", "HASH"), ("sk", "RANGE")], {}, None),
    "grants": ([("grant_id", "HASH")], {"design_user": [("design_user", "HASH"), ("issued_at", "RANGE")]}, None),
    "escalations": ([("request_id", "HASH")], {"design_status": [("design_status", "HASH"), ("created_at", "RANGE")]}, None),
    "daily_count": ([("pk", "HASH")], {}, "ttl"),
    "audit": ([("pk", "HASH"), ("sk", "RANGE")], {}, None),
}


def _bucket(s3, name, key, body, st):
    try:
        s3.head_bucket(Bucket=name)
    except aws.ClientError as e:
        if aws.code(e) not in ("404", "NoSuchBucket", "NotFound"):
            raise
        s3.create_bucket(Bucket=name)
        st.created("s3 bucket", name)
        aws.log(f"created bucket {name}")
    s3.put_public_access_block(Bucket=name, PublicAccessBlockConfiguration={
        "BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True})
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": aws.tag_list()})
    s3.put_object(Bucket=name, Key=key, Body=body)


def _table(ddb, name, keys, gsis, st):
    try:
        ddb.describe_table(TableName=name)
    except ddb.exceptions.ResourceNotFoundException:
        attrs = {a for a, _ in keys} | {a for idx in gsis.values() for a, _ in idx}
        kw = {}
        if gsis:
            kw["GlobalSecondaryIndexes"] = [{"IndexName": n, "KeySchema": [{"AttributeName": a, "KeyType": t} for a, t in ks],
                                             "Projection": {"ProjectionType": "ALL"}} for n, ks in gsis.items()]
        ddb.create_table(TableName=name, BillingMode="PAY_PER_REQUEST", Tags=aws.tag_list(),
                         AttributeDefinitions=[{"AttributeName": a, "AttributeType": S} for a in sorted(attrs)],
                         KeySchema=[{"AttributeName": a, "KeyType": t} for a, t in keys], **kw)
        st.created("dynamodb table", name)
        aws.log(f"created table {name}")


def run(st):
    s3, ddb = aws.client("s3"), aws.client("dynamodb")
    inv, other = config.bucket_names(aws.account())
    state.update(bucket_invoices=inv, bucket_other=other)
    for name, kind in ((inv, "invoices"), (other, "other")):
        _bucket(s3, name, *SEED[kind], st)

    for logical, (keys, gsis, ttl) in TABLE_SPECS.items():
        _table(ddb, config.TABLES[logical], keys, gsis, st)
    for logical, (keys, gsis, ttl) in TABLE_SPECS.items():
        name = config.TABLES[logical]
        aws.wait(lambda name=name: ddb.describe_table(TableName=name)["Table"]["TableStatus"], {"ACTIVE"}, (), name, 300, 3)
        if ttl and ddb.describe_time_to_live(TableName=name)["TimeToLiveDescription"]["TimeToLiveStatus"] == "DISABLED":
            ddb.update_time_to_live(TableName=name, TimeToLiveSpecification={"Enabled": True, "AttributeName": ttl})
    state.update(tables=config.TABLES)

    table = boto3.Session(profile_name=config.PROFILE, region_name=config.REGION).resource("dynamodb").Table(config.TABLES["entitlements"])
    seed = aws.template_json(config.ENTITLEMENTS)
    for e in seed:
        table.put_item(Item={**e, "sk": f"{e['service']}#{e['resource']}"})

    # ---- verify
    shapes = {}
    for logical, (keys, gsis, ttl) in TABLE_SPECS.items():
        t = ddb.describe_table(TableName=config.TABLES[logical])["Table"]
        got_keys = [(k["AttributeName"], k["KeyType"]) for k in t["KeySchema"]]
        got_gsis = {g["IndexName"]: [(k["AttributeName"], k["KeyType"]) for k in g["KeySchema"]] for g in t.get("GlobalSecondaryIndexes", [])}
        shapes[logical] = got_keys == keys and got_gsis == gsis and t["TableStatus"] == "ACTIVE"
    st.check("tables ACTIVE with the planned keys and indexes", all(shapes.values()), shapes, "all true")
    ttl_status = ddb.describe_time_to_live(TableName=config.TABLES["daily_count"])["TimeToLiveDescription"]["TimeToLiveStatus"]
    st.check("daily-count TTL enabled", ttl_status in ("ENABLED", "ENABLING"), ttl_status, "ENABLED")
    counts = {u: len(table.query(KeyConditionExpression=Key("user_id").eq(u))["Items"]) for u in config.USERS}
    st.check("entitlements seeded (alice 1, bob 2, carol 0)", counts == {"alice": 1, "bob": 2, "carol": 0}, counts,
             {"alice": 1, "bob": 2, "carol": 0})
    objs = {}
    for name, kind in ((inv, "invoices"), (other, "other")):
        try:
            s3.head_object(Bucket=name, Key=SEED[kind][0])
            objs[name] = True
        except aws.ClientError:
            objs[name] = False
    st.check("demo buckets hold their seed objects", all(objs.values()), objs, "all true")
