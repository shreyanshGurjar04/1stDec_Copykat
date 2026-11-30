import json
from collections import Counter
from datetime import datetime, timezone, timedelta

# ── Config ───────────────────────────────────────────────────────────────────
DATA_FILE      = "Backend_Copykat/backend/old_data.json"
IGNORE_NUMBERS = {"7486086769"}
TOP_N          = 10
IST            = timezone(timedelta(hours=5, minutes=30))

# ── Helpers ───────────────────────────────────────────────────────────────────
def slot_label(h: int) -> str:
    def fmt(hour):
        suffix = "AM" if hour < 12 else "PM"
        display = hour % 12 or 12
        return f"{display}:00 {suffix}"
    return f"{fmt(h)} → {fmt(h + 1)}"

def bar(count: int, max_count: int, width: int = 28) -> str:
    filled = int(round(count / max_count * width))
    return "█" * filled + "░" * (width - filled)

# ── Load data ─────────────────────────────────────────────────────────────────
with open(DATA_FILE, "r") as f:
    raw = json.load(f)

if isinstance(raw, list):
    jobs = raw
elif "print_jobs" in raw:
    jobs = raw["print_jobs"]
elif "results" in raw:
    jobs = raw["results"]
else:
    raise ValueError("Unrecognised JSON structure.")

# ── Analyse ───────────────────────────────────────────────────────────────────
hour_jobs    = Counter()
hour_revenue = Counter()
hour_pages   = Counter()
ignored = skipped = 0

for job in jobs:
    if job.get("status") != "DONE":
        skipped += 1
        continue
    if str(job.get("phone_no", "")).strip() in IGNORE_NUMBERS:
        ignored += 1
        continue
    try:
        dt_utc = datetime.fromisoformat(job["created_at"].replace("Z", "+00:00"))
        dt_ist = dt_utc.astimezone(IST)   # UTC → IST (+5:30)
        hour   = dt_ist.hour
    except (KeyError, ValueError):
        skipped += 1
        continue

    hour_jobs[hour]    += 1
    hour_revenue[hour] += float(job.get("revenue", 0))
    hour_pages[hour]   += int(job.get("pages_printed", 0))

if not hour_jobs:
    print("⚠  No valid jobs found after filtering.")
    exit()

top_hours = hour_jobs.most_common(TOP_N)
max_jobs  = top_hours[0][1]
medals    = ["🥇", "🥈", "🥉"]

# ── Print report ──────────────────────────────────────────────────────────────
W = 62
print("\n" + "=" * W)
print("         📊  CopyKat — Peak Hour Analysis (IST)")
print("=" * W)
print(f"  File            : {DATA_FILE}")
print(f"  Timezone        : IST (UTC+5:30)")
print(f"  Total in file   : {len(jobs)}")
print(f"  Jobs analysed   : {sum(hour_jobs.values())}")
print(f"  Ignored (test)  : {ignored}  →  {IGNORE_NUMBERS}")
print(f"  Skipped (other) : {skipped}")
print(f"  Showing top {TOP_N} peak slots")
print("=" * W)

for rank, (hour, count) in enumerate(top_hours):
    medal   = medals[rank] if rank < len(medals) else f"#{rank+1}"
    revenue = hour_revenue[hour]
    pages   = hour_pages[hour]
    b       = bar(count, max_jobs)

    print(f"\n  {medal}  Rank #{rank+1}  ·  {slot_label(hour)} IST")
    print(f"      Jobs     : {b}  {count}")
    print(f"      Revenue  : ₹{revenue:.2f}")
    print(f"      Pages    : {pages}")
    print(f"      Avg rev  : ₹{revenue/count:.2f} / job")

print("\n" + "=" * W)
print("  Full hourly breakdown (IST):")
print("  " + "-" * (W - 2))
for hour in sorted(hour_jobs):
    c   = hour_jobs[hour]
    rev = hour_revenue[hour]
    b   = bar(c, max_jobs, 20)
    print(f"  {slot_label(hour):>26} IST  {b}  {c:>3} jobs  ₹{rev:.0f}")
print("=" * W + "\n")