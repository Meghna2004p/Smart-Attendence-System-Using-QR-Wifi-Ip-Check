from django.core.management.base import BaseCommand
from django.utils import timezone
from attendance.models import AttendanceSession


class Command(BaseCommand):
    help = 'Cleanup expired attendance sessions and update their status'

    def add_arguments(self, parser):
        parser.add_argument(
            '--dry-run',
            action='store_true',
            help='Show what would be updated without making changes',
        )
        parser.add_argument(
            '--extend-active',
            action='store_true',
            help='Extend QR expiry for currently active sessions',
        )

    def handle(self, *args, **options):
        now = timezone.now()
        updated_count = 0
        extended_count = 0

        # Find sessions that should be expired
        expired_sessions = AttendanceSession.objects.filter(
            status='active',
            end_time__lt=now
        )

        # Find sessions with expired QR codes but still within session time
        qr_expired_sessions = AttendanceSession.objects.filter(
            status='active',
            qr_expires_at__lt=now,
            end_time__gt=now
        )

        if options['dry_run']:
            self.stdout.write(
                self.style.WARNING(f'DRY RUN: Would expire {expired_sessions.count()} sessions')
            )
            self.stdout.write(
                self.style.WARNING(f'DRY RUN: Would find {qr_expired_sessions.count()} sessions with expired QR codes')
            )
            
            for session in expired_sessions:
                self.stdout.write(f'  - Would expire: {session.title} (ended {session.end_time})')
            
            for session in qr_expired_sessions:
                self.stdout.write(f'  - QR expired: {session.title} (QR expired {session.qr_expires_at})')
            
            return

        # Use the new auto-management method
        results = AttendanceSession.auto_manage_sessions()
        updated_count = results['completed']
        activated_count = results['activated']
        
        if results['activated'] > 0:
            self.stdout.write(f'Auto-activated {results["activated"]} sessions')
        
        if results['completed'] > 0:
            self.stdout.write(f'Auto-completed {results["completed"]} sessions')

        # Optionally extend QR codes for active sessions
        if options['extend_active']:
            for session in qr_expired_sessions:
                session.extend_qr_expiry()
                extended_count += 1
                self.stdout.write(f'Extended QR for session: {session.title}')

        # Summary
        total_actions = updated_count + extended_count + activated_count
        
        if updated_count > 0:
            self.stdout.write(
                self.style.SUCCESS(f'Successfully completed {updated_count} expired sessions')
            )
        
        if activated_count > 0:
            self.stdout.write(
                self.style.SUCCESS(f'Successfully activated {activated_count} scheduled sessions')
            )
        
        if extended_count > 0:
            self.stdout.write(
                self.style.SUCCESS(f'Successfully extended QR codes for {extended_count} sessions')
            )
        
        if total_actions == 0:
            self.stdout.write(
                self.style.SUCCESS('No sessions needed management')
            )
