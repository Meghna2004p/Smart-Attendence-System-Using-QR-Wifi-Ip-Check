from django.core.management.base import BaseCommand
from django.utils import timezone
from django.db import transaction
from datetime import timedelta

from attendance.models import AttendanceSession, AttendanceRecord


class Command(BaseCommand):
    help = 'Clean up old attendance data'

    def add_arguments(self, parser):
        parser.add_argument(
            '--days',
            type=int,
            default=90,
            help='Delete attendance data older than X days (default: 90)'
        )
        parser.add_argument(
            '--dry-run',
            action='store_true',
            help='Show what would be deleted without actually deleting'
        )
        parser.add_argument(
            '--sessions-only',
            action='store_true',
            help='Only clean up sessions, keep attendance records'
        )
        parser.add_argument(
            '--expired-only',
            action='store_true',
            help='Only delete expired/cancelled sessions'
        )

    @transaction.atomic
    def handle(self, *args, **options):
        cutoff_date = timezone.now() - timedelta(days=options['days'])
        
        self.stdout.write(f"Cleaning up data older than {cutoff_date.strftime('%Y-%m-%d %H:%M:%S')}")
        
        if options['expired_only']:
            # Only delete expired and cancelled sessions
            sessions_to_delete = AttendanceSession.objects.filter(
                created_at__lt=cutoff_date,
                status__in=['expired', 'cancelled']
            )
            self.stdout.write(f"Targeting expired/cancelled sessions only")
        else:
            # Delete sessions older than cutoff date
            sessions_to_delete = AttendanceSession.objects.filter(
                created_at__lt=cutoff_date
            )

        session_count = sessions_to_delete.count()
        
        if not options['sessions_only']:
            # Get attendance records for these sessions
            records_to_delete = AttendanceRecord.objects.filter(
                session__in=sessions_to_delete
            )
            record_count = records_to_delete.count()
        else:
            record_count = 0

        # Show what would be deleted
        self.stdout.write(f"Sessions to delete: {session_count}")
        if not options['sessions_only']:
            self.stdout.write(f"Attendance records to delete: {record_count}")

        if session_count == 0:
            self.stdout.write(self.style.SUCCESS("No data to clean up!"))
            return

        if options['dry_run']:
            self.stdout.write(self.style.WARNING("DRY RUN - No data was actually deleted"))
            
            # Show some examples
            if session_count > 0:
                self.stdout.write("\nExample sessions that would be deleted:")
                for session in sessions_to_delete[:5]:
                    self.stdout.write(f"  - {session.course.code}: {session.title} ({session.start_time.strftime('%Y-%m-%d')})")
                
                if session_count > 5:
                    self.stdout.write(f"  ... and {session_count - 5} more")
        else:
            # Confirm deletion
            confirm = input(f"\nAre you sure you want to delete {session_count} sessions" + 
                          (f" and {record_count} attendance records" if not options['sessions_only'] else "") +
                          "? [y/N]: ")
            
            if confirm.lower() != 'y':
                self.stdout.write("Operation cancelled.")
                return

            # Perform deletion
            if not options['sessions_only']:
                deleted_records = records_to_delete.delete()[0]
                self.stdout.write(self.style.SUCCESS(f"✓ Deleted {deleted_records} attendance records"))

            deleted_sessions = sessions_to_delete.delete()[0]
            self.stdout.write(self.style.SUCCESS(f"✓ Deleted {deleted_sessions} attendance sessions"))
            
            self.stdout.write(self.style.SUCCESS("Cleanup completed successfully!"))

        # Show current data statistics
        self.stdout.write("\nCurrent data statistics:")
        self.stdout.write(f"  - Total sessions: {AttendanceSession.objects.count()}")
        self.stdout.write(f"  - Total records: {AttendanceRecord.objects.count()}")
        self.stdout.write(f"  - Active sessions: {AttendanceSession.objects.filter(status='active').count()}")
        self.stdout.write(f"  - Completed sessions: {AttendanceSession.objects.filter(status='completed').count()}")
        self.stdout.write(f"  - Expired sessions: {AttendanceSession.objects.filter(status='expired').count()}")