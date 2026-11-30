from django.core.management.base import BaseCommand
from ...views import retry_stuck_payments


class Command(BaseCommand):
    help = "Finalize paid-but-unprinted staged orders and expire never-paid ones. Run every minute from cron."

    def handle(self, *args, **opts):
        retry_stuck_payments()