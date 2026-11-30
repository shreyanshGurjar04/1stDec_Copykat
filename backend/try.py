"""
import_db.py  (fixed for single-machine nested JSON)
------------------------------------------------------
JSON shape expected:
{
  "machine_id": 1,
  "machine_status": "AV",
  "pages_left": 100,
  ...
  "print_jobs": [
    { "id": 1, "phone_no": "...", "pages_printed": 30, ... },
    ...
  ]
}

Run with:  python import_db.py
"""

import os
import sys
import json
import django

# ── Bootstrap Django ──────────────────────────────────────────────────────────
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "backend.settings")
django.setup()

from api.models import Machine, PrintJob

JSON_FILE = "old_data.json"

if not os.path.exists(JSON_FILE):
    print(f"❌  {JSON_FILE} not found.")
    sys.exit(1)

with open(JSON_FILE, "r") as f:
    data = json.load(f)

# ── Handle both single object AND list of objects ─────────────────────────────
if isinstance(data, dict):
    machines_raw = [data]          # wrap single machine in a list
elif isinstance(data, list):
    machines_raw = data
else:
    print("❌  Unexpected JSON format.")
    sys.exit(1)

print(f"Loaded {JSON_FILE} — {len(machines_raw)} machine(s) found.\n")

machine_created = machine_skipped = 0
job_created     = job_skipped     = 0

for machine_data in machines_raw:
    # ── 1. Create / get the Machine ───────────────────────────────────────────
    machine_id = machine_data.get("machine_id")
    if machine_id is None:
        print("  ⚠  Entry missing machine_id — skipping.")
        continue

    machine, created = Machine.objects.get_or_create(
        machine_id=machine_id,
        defaults={
            "token":              machine_data.get("token", "default_token"),
            "machine_status":     machine_data.get("machine_status", "AV"),
            "machine_report":     machine_data.get("machine_report", "OK"),
            "pages_left":         machine_data.get("pages_left"),
            "pages_init":         machine_data.get("pages_init"),
            "pages_init_pending": machine_data.get("pages_init_pending", False),
        }
    )

    if created:
        machine_created += 1
        print(f"  ✓ Machine {machine_id} created.")
    else:
        machine_skipped += 1
        print(f"  — Machine {machine_id} already exists, skipping.")

    # ── 2. Create PrintJobs nested inside this machine ────────────────────────
    jobs_raw = machine_data.get("print_jobs", [])
    print(f"    Found {len(jobs_raw)} print job(s) for machine {machine_id}.")

    for row in jobs_raw:
        old_pk = row.get("id")

        # Skip if already imported
        if old_pk and PrintJob.objects.filter(id=old_pk).exists():
            job_skipped += 1
            continue

        try:
            kwargs = dict(
                machine       = machine,
                pdf           = row.get("pdf"),
                barcode_val   = row.get("barcode_val"),
                revenue       = row.get("revenue"),
                no_of_copies  = row.get("no_of_copies"),
                pages_printed = row.get("pages_printed"),
                phone_no      = row.get("phone_no"),
                print_type    = row.get("print_type", "S"),
                status        = row.get("status", "PENDING"),
                otp           = row.get("otp"),
            )
            if old_pk:
                kwargs["id"] = old_pk

            job = PrintJob.objects.create(**kwargs)

            # Preserve original created_at if present
            created_at = row.get("created_at")
            if created_at:
                job.created_at = created_at
                job.save(update_fields=["created_at"])

            job_created += 1

        except Exception as e:
            print(f"    ✗ PrintJob id={old_pk}: {e}")
            job_skipped += 1

# ── 3. Reset SQLite sequences ─────────────────────────────────────────────────
from django.db import connection

db_engine = connection.settings_dict["ENGINE"]

if "postgresql" in db_engine:
    with connection.cursor() as cursor:
        for table in ["api_machine", "api_printjob"]:
            cursor.execute(f"""
                SELECT setval(
                    pg_get_serial_sequence('{table}', 'id'),
                    COALESCE((SELECT MAX(id) FROM {table}), 1)
                );
            """)
            print(f"  ✓ Sequence reset: {table} → {cursor.fetchone()[0]}")
elif "sqlite3" in db_engine:
    with connection.cursor() as cursor:
        for table in ["api_machine", "api_printjob"]:
            cursor.execute(f"DELETE FROM sqlite_sequence WHERE name='{table}';")
    print("\n  ✓ SQLite sequences reset.")

# ── Summary ───────────────────────────────────────────────────────────────────
print(f"""
{'='*45}
Machines  → created: {machine_created}  |  skipped: {machine_skipped}
PrintJobs → created: {job_created}  |  skipped: {job_skipped}
{'='*45}
""")