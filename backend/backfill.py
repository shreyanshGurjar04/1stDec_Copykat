"""
Standalone backfill script — run from the backend/ directory:

    python backfill.py
    python backfill.py --dry-run
    python backfill.py --date 2026-03-12

No management command setup needed.
"""

import os
import sys
import django
import argparse
from collections import defaultdict
from datetime import datetime, timezone as dt_timezone, timedelta

# ── Bootstrap Django ──────────────────────────────────────────────────────────
# Adjust 'backend.settings' if your settings module has a different name.
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "backend.settings")
django.setup()

# ── Now safe to import models ─────────────────────────────────────────────────
from django.utils import timezone
from api.models import PrintJob, KatCoinWallet   # adjust app label if needed

# ── Constants ─────────────────────────────────────────────────────────────────
PAGES_PER_COIN   = 15
COIN_EXPIRY_DAYS = 7

# ── Argument parsing ──────────────────────────────────────────────────────────
parser = argparse.ArgumentParser(
    description="Backfill KatCoins from PrintJobs on a given date."
)
parser.add_argument(
    "--date",
    default="2026-03-12",
    help="Target date in YYYY-MM-DD format (default: 2026-03-12).",
)
parser.add_argument(
    "--dry-run",
    action="store_true",
    default=False,
    help="Preview without writing to the database.",
)
args = parser.parse_args()

# ── Parse date ────────────────────────────────────────────────────────────────
try:
    target_date = datetime.strptime(args.date, "%Y-%m-%d").date()
except ValueError:
    print(f"ERROR: Invalid date format '{args.date}'. Use YYYY-MM-DD.")
    sys.exit(1)

day_start = datetime(target_date.year, target_date.month, target_date.day,
                     0, 0, 0, tzinfo=dt_timezone.utc)
day_end   = day_start + timedelta(days=1)

prefix = "[DRY RUN] " if args.dry_run else ""
print(f"\n{prefix}Backfilling KatCoins for {target_date}")
print("=" * 55)

# ── Fetch DONE jobs on that date ──────────────────────────────────────────────
jobs = PrintJob.objects.filter(
    created_at__gte=day_start,
    created_at__lt=day_end,
    status="DONE",
)

total_jobs = jobs.count()
print(f"Found {total_jobs} DONE job(s) on {target_date}.\n")

if total_jobs == 0:
    print("Nothing to process. Exiting.")
    sys.exit(0)

# ── Group pages by phone number ───────────────────────────────────────────────
pages_by_phone: dict[str, int] = defaultdict(int)
skipped = 0

for job in jobs:
    if not job.phone_no:
        print(f"  WARNING: Skipping job #{job.id} — no phone_no.")
        skipped += 1
        continue
    pages_by_phone[job.phone_no] += (job.pages_printed or 0)

if skipped:
    print(f"\n{skipped} job(s) skipped (no phone number).\n")

# ── Process each wallet ───────────────────────────────────────────────────────
print(f"{'Phone':<20} {'Total Pages':>12} {'Coins Earned':>14}")
print("-" * 50)

total_coins    = 0
wallets_new    = 0
wallets_updated = 0

skipped_under_15 = 0

for phone_no, total_pages in sorted(pages_by_phone.items()):
    coins_earned = total_pages // PAGES_PER_COIN

    # ── Skip entirely if under 15 pages — no DB entry, no coins ──────────────
    if coins_earned == 0:
        print(f"{phone_no:<20} {total_pages:>12} {'—':>14}  (skipped — under {PAGES_PER_COIN} pages)")
        skipped_under_15 += 1
        continue

    print(f"{phone_no:<20} {total_pages:>12} {coins_earned:>14}")
    total_coins += coins_earned

    if args.dry_run:
        continue   # skip DB writes

    wallet, created = KatCoinWallet.objects.get_or_create(phone_no=phone_no)
    wallet.expire_if_needed()   # zero out stale coins first

    wallet.coins         += coins_earned
    wallet.pages_printed += total_pages
    wallet.expires_at     = timezone.now() + timedelta(days=COIN_EXPIRY_DAYS)
    wallet.save(update_fields=["coins", "pages_printed", "expires_at"])

    if created:
        wallets_new += 1
    else:
        wallets_updated += 1

# ── Summary ───────────────────────────────────────────────────────────────────
print("-" * 50)

if args.dry_run:
    eligible = len([p for p in pages_by_phone.values() if p // PAGES_PER_COIN > 0])
    print(f"\n[DRY RUN] Would award {total_coins} coin(s) across {eligible} wallet(s).")
    print(f"  Skipped (< {PAGES_PER_COIN} pages) : {skipped_under_15}")
    print("  No changes written.")
else:
    print(f"\nDone!")
    print(f"  Total coins awarded      : {total_coins}")
    print(f"  Wallets created          : {wallets_new}")
    print(f"  Wallets updated          : {wallets_updated}")
    print(f"  Skipped (< {PAGES_PER_COIN} pages) : {skipped_under_15}")