from django.core.management.base import BaseCommand
from django.utils import timezone
from datetime import timedelta
from attendance.models import AttendanceSession


class Command(BaseCommand):
    help = 'Check current QR code status for all active sessions'

    def handle(self, *args, **options):
        now = timezone.now()
        
        # Get all sessions with their status
        all_sessions = AttendanceSession.objects.all().order_by('-created_at')[:10]
        
        if not all_sessions:
            self.stdout.write(self.style.WARNING('No sessions found'))
            return
        
        self.stdout.write(f'Current time: {now.strftime("%Y-%m-%d %H:%M:%S")}')
        self.stdout.write('-' * 80)
        
        active_count = 0
        for session in all_sessions:
            # Calculate time until QR expiry
            if session.qr_expires_at > now:
                time_until_expiry = session.qr_expires_at - now
                minutes_left = int(time_until_expiry.total_seconds() / 60)
                expiry_status = f"Expires in {minutes_left} min"
                expiry_color = self.style.SUCCESS if minutes_left > 10 else self.style.WARNING
            else:
                expiry_status = "EXPIRED"
                expiry_color = self.style.ERROR
            
            # Session status
            if session.status == 'active':
                status_color = self.style.SUCCESS
                active_count += 1
            elif session.status == 'scheduled':
                status_color = self.style.WARNING
            else:
                status_color = self.style.ERROR
            
            # Attendance marking capability
            can_mark = "YES" if session.can_mark_attendance() else "NO"
            can_mark_color = self.style.SUCCESS if session.can_mark_attendance() else self.style.ERROR
            
            self.stdout.write(
                f'{status_color(f"[{session.status.upper()}]")} '
                f'{session.title} | '
                f'{expiry_color(expiry_status)} | '
                f'Can mark: {can_mark_color(can_mark)}'
            )
        
        self.stdout.write('-' * 80)
        self.stdout.write(f'Active sessions: {active_count}')
        
        # Quick actions
        if active_count == 0:
            self.stdout.write(
                self.style.WARNING(
                    '\nNo active sessions! You may want to run:\n'
                    '  python manage.py fix_qr_timeout\n'
                    '  python manage.py cleanup_sessions'
                )
            )
        else:
            expired_active = AttendanceSession.objects.filter(
                status='active',
                qr_expires_at__lt=now
            ).count()
            
            if expired_active > 0:
                self.stdout.write(
                    self.style.WARNING(
                        f'\n{expired_active} active sessions have expired QR codes!\n'
                        'Run: python manage.py cleanup_sessions --extend-active'
                    )
                )