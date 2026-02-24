from django.core.management.base import BaseCommand
from django.utils import timezone
from datetime import timedelta
from attendance.models import AttendanceSession


class Command(BaseCommand):
    help = 'Quick fix for QR timeout issues - activate recent sessions and extend QR expiry'

    def add_arguments(self, parser):
        parser.add_argument(
            '--extend-minutes',
            type=int,
            default=60,
            help='Minutes to extend QR code expiry (default: 60)',
        )

    def handle(self, *args, **options):
        now = timezone.now()
        extend_minutes = options['extend_minutes']
        
        # Find scheduled sessions that should be active (started but not ended)
        sessions_to_activate = AttendanceSession.objects.filter(
            status='scheduled',
            start_time__lte=now,
            end_time__gt=now
        )
        
        if not sessions_to_activate.exists():
            # If no scheduled sessions, find the most recent scheduled session
            recent_session = AttendanceSession.objects.filter(
                status='scheduled'
            ).order_by('-created_at').first()
            
            if recent_session:
                sessions_to_activate = [recent_session]
                self.stdout.write(f'Found recent session to activate: {recent_session.title}')
            else:
                self.stdout.write(self.style.WARNING('No sessions found to activate'))
                return

        activated_count = 0
        for session in sessions_to_activate:
            # Activate the session
            session.status = 'active'
            
            # Extend QR expiry significantly
            session.qr_expires_at = now + timedelta(minutes=extend_minutes)
            
            # Save changes
            session.save(update_fields=['status', 'qr_expires_at', 'updated_at'])
            
            activated_count += 1
            
            self.stdout.write(
                self.style.SUCCESS(
                    f'✓ Activated: {session.title}\n'
                    f'  Status: {session.status}\n'
                    f'  QR expires at: {session.qr_expires_at}\n'
                    f'  Can mark attendance: {session.can_mark_attendance()}'
                )
            )
        
        if activated_count > 0:
            self.stdout.write(
                self.style.SUCCESS(f'\nSuccessfully activated {activated_count} sessions!')
            )
            self.stdout.write(
                self.style.SUCCESS(f'QR codes extended for {extend_minutes} minutes from now')
            )
        else:
            self.stdout.write(self.style.WARNING('No sessions were activated'))