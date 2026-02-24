from django.core.management.base import BaseCommand, CommandError
from django.contrib.auth import get_user_model
from django.utils import timezone
from django.db import transaction
from datetime import datetime, timedelta
import random
from faker import Faker

from attendance.models import Course, Enrollment, CampusSubnet, AttendanceSession, AttendanceRecord

User = get_user_model()
fake = Faker()


class Command(BaseCommand):
    help = 'Create sample data for testing the attendance system'

    def add_arguments(self, parser):
        parser.add_argument(
            '--students',
            type=int,
            default=20,
            help='Number of students to create (default: 20)'
        )
        parser.add_argument(
            '--teachers',
            type=int,
            default=3,
            help='Number of teachers to create (default: 3)'
        )
        parser.add_argument(
            '--courses',
            type=int,
            default=5,
            help='Number of courses to create (default: 5)'
        )
        parser.add_argument(
            '--sessions',
            type=int,
            default=10,
            help='Number of attendance sessions to create (default: 10)'
        )
        parser.add_argument(
            '--clear',
            action='store_true',
            help='Clear existing data before creating new data'
        )

    @transaction.atomic
    def handle(self, *args, **options):
        if options['clear']:
            self.stdout.write('Clearing existing data...')
            AttendanceRecord.objects.all().delete()
            AttendanceSession.objects.all().delete()
            Enrollment.objects.all().delete()
            Course.objects.all().delete()
            User.objects.filter(role__in=['teacher', 'student']).delete()
            CampusSubnet.objects.all().delete()
            self.stdout.write(self.style.SUCCESS('✓ Existing data cleared'))

        # Create campus subnets
        self.stdout.write('Creating campus subnets...')
        subnets = [
            ('Main Campus WiFi', '192.168.1.0/24', 'Primary campus network'),
            ('Library WiFi', '192.168.2.0/24', 'Library network'),
            ('Student Dorms', '192.168.3.0/24', 'Dormitory network'),
            ('Admin Building', '10.0.1.0/24', 'Administrative building'),
            ('Testing Network', '127.0.0.1/32', 'Localhost for testing'),
        ]
        
        for name, subnet, description in subnets:
            CampusSubnet.objects.get_or_create(
                name=name,
                subnet=subnet,
                defaults={'description': description, 'is_active': True}
            )
        self.stdout.write(self.style.SUCCESS('✓ Campus subnets created'))

        # Create admin user if not exists
        admin_user, created = User.objects.get_or_create(
            username='admin',
            defaults={
                'email': 'admin@university.edu',
                'first_name': 'System',
                'last_name': 'Administrator',
                'role': 'admin',
                'is_staff': True,
                'is_superuser': True,
            }
        )
        if created:
            admin_user.set_password('admin123')
            admin_user.save()
            self.stdout.write(self.style.SUCCESS('✓ Admin user created (username: admin, password: admin123)'))

        # Create teachers
        self.stdout.write(f'Creating {options["teachers"]} teachers...')
        teachers = []
        for i in range(options['teachers']):
            teacher = User.objects.create_user(
                username=f'teacher_{i+1}',
                email=f'teacher{i+1}@university.edu',
                first_name=fake.first_name(),
                last_name=fake.last_name(),
                role='teacher',
                teacher_id=f'TCH{i+1:05d}',
                phone_number=fake.phone_number()[:15],
                password='password123'
            )
            teachers.append(teacher)
        self.stdout.write(self.style.SUCCESS(f'✓ {len(teachers)} teachers created'))

        # Create students
        self.stdout.write(f'Creating {options["students"]} students...')
        students = []
        for i in range(options['students']):
            student = User.objects.create_user(
                username=f'student_{i+1:03d}',
                email=f'student{i+1:03d}@university.edu',
                first_name=fake.first_name(),
                last_name=fake.last_name(),
                role='student',
                student_id=f'STU{i+1:05d}',
                phone_number=fake.phone_number()[:15],
                password='password123'
            )
            students.append(student)
        self.stdout.write(self.style.SUCCESS(f'✓ {len(students)} students created'))

        # Create courses
        self.stdout.write(f'Creating {options["courses"]} courses...')
        course_templates = [
            ('CS101', 'Introduction to Computer Science', 3, 'Fall 2024'),
            ('MATH201', 'Calculus I', 4, 'Fall 2024'),
            ('ENG102', 'English Composition', 3, 'Fall 2024'),
            ('PHYS301', 'Physics I', 4, 'Fall 2024'),
            ('HIST105', 'World History', 3, 'Fall 2024'),
            ('BIO201', 'General Biology', 4, 'Fall 2024'),
            ('CHEM101', 'General Chemistry', 4, 'Fall 2024'),
            ('PSY101', 'Introduction to Psychology', 3, 'Fall 2024'),
        ]
        
        courses = []
        for i in range(options['courses']):
            template = course_templates[i % len(course_templates)]
            course_code = f"{template[0][:3]}{100 + i}"
            
            course = Course.objects.create(
                code=course_code,
                name=template[1],
                teacher=random.choice(teachers),
                credits=template[2],
                semester=template[3],
                description=fake.text(max_nb_chars=200),
                max_students=random.randint(15, 30),
                is_active=True
            )
            courses.append(course)
        self.stdout.write(self.style.SUCCESS(f'✓ {len(courses)} courses created'))

        # Create enrollments
        self.stdout.write('Creating enrollments...')
        enrollment_count = 0
        for course in courses:
            # Enroll 60-90% of students in each course
            num_enrollments = random.randint(
                int(len(students) * 0.6), 
                min(int(len(students) * 0.9), course.max_students or len(students))
            )
            enrolled_students = random.sample(students, num_enrollments)
            
            for student in enrolled_students:
                Enrollment.objects.create(
                    student=student,
                    course=course,
                    status='enrolled'
                )
                enrollment_count += 1
        self.stdout.write(self.style.SUCCESS(f'✓ {enrollment_count} enrollments created'))

        # Create attendance sessions
        self.stdout.write(f'Creating {options["sessions"]} attendance sessions...')
        session_types = ['lecture', 'lab', 'tutorial', 'quiz', 'exam']
        statuses = ['completed', 'expired', 'active', 'scheduled']
        
        for i in range(options['sessions']):
            course = random.choice(courses)
            
            # Generate random start time in the past 30 days
            days_ago = random.randint(0, 30)
            start_time = timezone.now() - timedelta(days=days_ago)
            start_time = start_time.replace(
                hour=random.randint(8, 17),
                minute=random.choice([0, 30]),
                second=0,
                microsecond=0
            )
            end_time = start_time + timedelta(hours=random.randint(1, 3))
            
            session = AttendanceSession.objects.create(
                course=course,
                teacher=course.teacher,
                title=f"Week {i//2 + 1} {random.choice(session_types).title()}",
                attendance_type=random.choice(session_types),
                location=f"Room {random.randint(101, 999)}",
                start_time=start_time,
                end_time=end_time,
                status=random.choice(statuses),
                attendance_window_minutes=15,
                notes=fake.sentence() if random.random() > 0.7 else '',
            )
            
            # Create attendance records for completed/expired sessions
            if session.status in ['completed', 'expired']:
                enrolled_students = list(course.enrollments.filter(status='enrolled'))
                
                # 70-95% attendance rate
                attendance_rate = random.uniform(0.7, 0.95)
                attending_count = int(len(enrolled_students) * attendance_rate)
                attending_students = random.sample(enrolled_students, attending_count)
                
                for enrollment in attending_students:
                    # Vary attendance time
                    minutes_variation = random.randint(-5, 20)  # Can be early or late
                    marked_time = session.start_time + timedelta(minutes=minutes_variation)
                    
                    # Determine status based on timing
                    if minutes_variation <= 0:
                        status = 'present'
                    elif minutes_variation <= 15:
                        status = 'late'
                    else:
                        status = 'late'  # Very late
                    
                    AttendanceRecord.objects.create(
                        session=session,
                        student=enrollment.student,
                        status=status,
                        marked_at=marked_time,
                        ip_address=f"192.168.{random.randint(1, 3)}.{random.randint(1, 254)}",
                        location_verified=random.random() > 0.1,  # 90% verified
                        user_agent=fake.user_agent(),
                        is_manual=random.random() < 0.05  # 5% manual entries
                    )

        self.stdout.write(self.style.SUCCESS(f'✓ {options["sessions"]} attendance sessions created'))

        # Print summary
        self.stdout.write('\n' + '='*50)
        self.stdout.write(self.style.SUCCESS('SAMPLE DATA CREATION COMPLETE'))
        self.stdout.write('='*50)
        self.stdout.write(f'👤 Users created:')
        self.stdout.write(f'   - Admin: 1 (username: admin)')
        self.stdout.write(f'   - Teachers: {len(teachers)}')
        self.stdout.write(f'   - Students: {len(students)}')
        self.stdout.write(f'📚 Courses: {len(courses)}')
        self.stdout.write(f'📝 Enrollments: {enrollment_count}')
        self.stdout.write(f'🎯 Sessions: {options["sessions"]}')
        self.stdout.write(f'✅ Attendance Records: {AttendanceRecord.objects.count()}')
        self.stdout.write(f'🌐 Campus Subnets: {CampusSubnet.objects.count()}')
        self.stdout.write('\n📋 Test Credentials:')
        self.stdout.write('   - Admin: username=admin, password=admin123')
        self.stdout.write('   - Teachers: username=teacher_X, password=password123')
        self.stdout.write('   - Students: username=student_XXX, password=password123')
        self.stdout.write('\n🚀 You can now login to /admin/ and explore the system!')