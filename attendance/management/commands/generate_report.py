from django.core.management.base import BaseCommand
from django.contrib.auth import get_user_model
from django.db.models import Count, Q, Avg
from django.utils import timezone
from datetime import datetime, timedelta
import csv
import json

from attendance.models import Course, Enrollment, AttendanceSession, AttendanceRecord

User = get_user_model()


class Command(BaseCommand):
    help = 'Generate various attendance reports'

    def add_arguments(self, parser):
        parser.add_argument(
            '--type',
            type=str,
            choices=['summary', 'student', 'course', 'teacher', 'detailed'],
            default='summary',
            help='Type of report to generate (default: summary)'
        )
        parser.add_argument(
            '--format',
            type=str,
            choices=['json', 'csv', 'txt'],
            default='txt',
            help='Output format (default: txt)'
        )
        parser.add_argument(
            '--output',
            type=str,
            help='Output file path (default: stdout)'
        )
        parser.add_argument(
            '--course',
            type=str,
            help='Filter by course code'
        )
        parser.add_argument(
            '--teacher',
            type=str,
            help='Filter by teacher username'
        )
        parser.add_argument(
            '--student',
            type=str,
            help='Filter by student username'
        )
        parser.add_argument(
            '--days',
            type=int,
            default=30,
            help='Number of days to include in report (default: 30)'
        )
        parser.add_argument(
            '--min-attendance',
            type=float,
            help='Filter students with attendance below this percentage'
        )

    def handle(self, *args, **options):
        report_type = options['type']
        
        # Calculate date range
        end_date = timezone.now()
        start_date = end_date - timedelta(days=options['days'])
        
        self.stdout.write(f"Generating {report_type} report for {options['days']} days...")
        
        # Generate report based on type
        if report_type == 'summary':
            report_data = self.generate_summary_report(start_date, end_date, options)
        elif report_type == 'student':
            report_data = self.generate_student_report(start_date, end_date, options)
        elif report_type == 'course':
            report_data = self.generate_course_report(start_date, end_date, options)
        elif report_type == 'teacher':
            report_data = self.generate_teacher_report(start_date, end_date, options)
        elif report_type == 'detailed':
            report_data = self.generate_detailed_report(start_date, end_date, options)
        
        # Output report
        self.output_report(report_data, options)
        
    def generate_summary_report(self, start_date, end_date, options):
        total_sessions = AttendanceSession.objects.filter(
            start_time__range=[start_date, end_date]
        ).count()
        
        total_records = AttendanceRecord.objects.filter(
            session__start_time__range=[start_date, end_date]
        ).count()
        
        total_students = User.objects.filter(role='student').count()
        total_teachers = User.objects.filter(role='teacher').count()
        total_courses = Course.objects.filter(is_active=True).count()
        
        # Attendance by status
        attendance_by_status = AttendanceRecord.objects.filter(
            session__start_time__range=[start_date, end_date]
        ).values('status').annotate(count=Count('id'))
        
        # Average attendance rate
        avg_attendance = AttendanceRecord.objects.filter(
            session__start_time__range=[start_date, end_date]
        ).values('session').annotate(
            attendance_count=Count('id'),
            enrolled_count=Count('session__course__enrollments', filter=Q(session__course__enrollments__status='enrolled'))
        ).aggregate(
            avg_rate=Avg('attendance_count') * 100.0
        )
        
        return {
            'report_type': 'Summary Report',
            'date_range': f"{start_date.strftime('%Y-%m-%d')} to {end_date.strftime('%Y-%m-%d')}",
            'total_sessions': total_sessions,
            'total_attendance_records': total_records,
            'total_students': total_students,
            'total_teachers': total_teachers,
            'total_courses': total_courses,
            'attendance_by_status': {item['status']: item['count'] for item in attendance_by_status},
            'average_attendance_rate': avg_attendance['avg_rate'] or 0,
        }
    
    def generate_student_report(self, start_date, end_date, options):
        students_query = User.objects.filter(role='student')
        
        if options.get('student'):
            students_query = students_query.filter(username=options['student'])
        
        student_data = []
        
        for student in students_query:
            # Get student's enrollment and attendance data
            enrollments = student.enrollments.filter(status='enrolled')
            total_sessions = 0
            attended_sessions = 0
            
            for enrollment in enrollments:
                course_sessions = AttendanceSession.objects.filter(
                    course=enrollment.course,
                    start_time__range=[start_date, end_date],
                    status__in=['completed', 'expired']
                ).count()
                
                student_attendance = AttendanceRecord.objects.filter(
                    student=student,
                    session__course=enrollment.course,
                    session__start_time__range=[start_date, end_date]
                ).count()
                
                total_sessions += course_sessions
                attended_sessions += student_attendance
            
            attendance_rate = (attended_sessions / total_sessions * 100) if total_sessions > 0 else 0
            
            # Filter by minimum attendance if specified
            if options.get('min_attendance') and attendance_rate >= options['min_attendance']:
                continue
            
            student_data.append({
                'student_id': student.student_id or student.username,
                'name': student.get_full_name(),
                'email': student.email,
                'enrolled_courses': enrollments.count(),
                'total_sessions': total_sessions,
                'attended_sessions': attended_sessions,
                'attendance_rate': round(attendance_rate, 2)
            })
        
        return {
            'report_type': 'Student Attendance Report',
            'students': student_data
        }
    
    def generate_course_report(self, start_date, end_date, options):
        courses_query = Course.objects.filter(is_active=True)
        
        if options.get('course'):
            courses_query = courses_query.filter(code=options['course'])
        
        if options.get('teacher'):
            courses_query = courses_query.filter(teacher__username=options['teacher'])
        
        course_data = []
        
        for course in courses_query:
            sessions = AttendanceSession.objects.filter(
                course=course,
                start_time__range=[start_date, end_date]
            )
            
            total_sessions = sessions.count()
            completed_sessions = sessions.filter(status__in=['completed', 'expired']).count()
            
            # Get attendance statistics
            total_possible_attendance = 0
            total_actual_attendance = 0
            enrolled_count = course.enrollments.filter(status='enrolled').count()
            
            for session in sessions.filter(status__in=['completed', 'expired']):
                total_possible_attendance += enrolled_count
                total_actual_attendance += session.attendance_records.count()
            
            attendance_rate = (total_actual_attendance / total_possible_attendance * 100) if total_possible_attendance > 0 else 0
            
            course_data.append({
                'course_code': course.code,
                'course_name': course.name,
                'teacher': course.teacher.get_full_name(),
                'enrolled_students': enrolled_count,
                'total_sessions': total_sessions,
                'completed_sessions': completed_sessions,
                'total_attendance_records': total_actual_attendance,
                'attendance_rate': round(attendance_rate, 2)
            })
        
        return {
            'report_type': 'Course Attendance Report',
            'courses': course_data
        }
    
    def generate_teacher_report(self, start_date, end_date, options):
        teachers_query = User.objects.filter(role='teacher')
        
        if options.get('teacher'):
            teachers_query = teachers_query.filter(username=options['teacher'])
        
        teacher_data = []
        
        for teacher in teachers_query:
            courses = teacher.taught_courses.filter(is_active=True)
            total_sessions = 0
            total_students = 0
            total_attendance = 0
            
            for course in courses:
                sessions = AttendanceSession.objects.filter(
                    course=course,
                    start_time__range=[start_date, end_date],
                    status__in=['completed', 'expired']
                )
                
                course_sessions = sessions.count()
                enrolled = course.enrollments.filter(status='enrolled').count()
                attendance = AttendanceRecord.objects.filter(
                    session__in=sessions
                ).count()
                
                total_sessions += course_sessions
                total_students += enrolled * course_sessions  # Total possible attendance
                total_attendance += attendance
            
            attendance_rate = (total_attendance / total_students * 100) if total_students > 0 else 0
            
            teacher_data.append({
                'teacher_name': teacher.get_full_name(),
                'username': teacher.username,
                'email': teacher.email,
                'courses_taught': courses.count(),
                'total_sessions': total_sessions,
                'total_attendance_records': total_attendance,
                'attendance_rate': round(attendance_rate, 2)
            })
        
        return {
            'report_type': 'Teacher Report',
            'teachers': teacher_data
        }
    
    def generate_detailed_report(self, start_date, end_date, options):
        records_query = AttendanceRecord.objects.filter(
            session__start_time__range=[start_date, end_date]
        ).select_related('student', 'session', 'session__course')
        
        if options.get('course'):
            records_query = records_query.filter(session__course__code=options['course'])
        
        if options.get('student'):
            records_query = records_query.filter(student__username=options['student'])
        
        if options.get('teacher'):
            records_query = records_query.filter(session__teacher__username=options['teacher'])
        
        detailed_data = []
        
        for record in records_query:
            detailed_data.append({
                'date': record.session.start_time.strftime('%Y-%m-%d'),
                'time': record.session.start_time.strftime('%H:%M'),
                'course_code': record.session.course.code,
                'session_title': record.session.title,
                'student_id': record.student.student_id or record.student.username,
                'student_name': record.student.get_full_name(),
                'attendance_status': record.get_status_display(),
                'marked_at': record.marked_at.strftime('%Y-%m-%d %H:%M:%S'),
                'minutes_after_start': record.minutes_after_start,
                'location_verified': record.location_verified,
                'entry_type': 'Manual' if record.is_manual else 'Automatic'
            })
        
        return {
            'report_type': 'Detailed Attendance Report',
            'records': detailed_data
        }
    
    def output_report(self, report_data, options):
        output_format = options['format']
        output_file = options.get('output')
        
        if output_format == 'json':
            output = json.dumps(report_data, indent=2, default=str)
        elif output_format == 'csv':
            output = self.format_as_csv(report_data)
        else:  # txt format
            output = self.format_as_text(report_data)
        
        if output_file:
            with open(output_file, 'w', encoding='utf-8') as f:
                f.write(output)
            self.stdout.write(self.style.SUCCESS(f"Report saved to {output_file}"))
        else:
            self.stdout.write(output)
    
    def format_as_csv(self, data):
        # This would need to be customized based on report type
        # For now, returning JSON format
        return json.dumps(data, indent=2, default=str)
    
    def format_as_text(self, data):
        output = []
        output.append("=" * 60)
        output.append(f"ATTENDANCE REPORT: {data.get('report_type', 'Unknown')}")
        output.append("=" * 60)
        
        if 'date_range' in data:
            output.append(f"Date Range: {data['date_range']}")
            output.append("")
        
        # Format based on report type
        if 'students' in data:
            output.append("STUDENT ATTENDANCE:")
            output.append("-" * 40)
            for student in data['students']:
                output.append(f"Student: {student['name']} ({student['student_id']})")
                output.append(f"  Enrolled Courses: {student['enrolled_courses']}")
                output.append(f"  Sessions: {student['attended_sessions']}/{student['total_sessions']}")
                output.append(f"  Attendance Rate: {student['attendance_rate']}%")
                output.append("")
        
        elif 'courses' in data:
            output.append("COURSE ATTENDANCE:")
            output.append("-" * 40)
            for course in data['courses']:
                output.append(f"Course: {course['course_code']} - {course['course_name']}")
                output.append(f"  Teacher: {course['teacher']}")
                output.append(f"  Enrolled Students: {course['enrolled_students']}")
                output.append(f"  Sessions: {course['completed_sessions']}/{course['total_sessions']}")
                output.append(f"  Attendance Rate: {course['attendance_rate']}%")
                output.append("")
        
        elif 'teachers' in data:
            output.append("TEACHER REPORT:")
            output.append("-" * 40)
            for teacher in data['teachers']:
                output.append(f"Teacher: {teacher['teacher_name']} ({teacher['username']})")
                output.append(f"  Courses Taught: {teacher['courses_taught']}")
                output.append(f"  Total Sessions: {teacher['total_sessions']}")
                output.append(f"  Attendance Rate: {teacher['attendance_rate']}%")
                output.append("")
        
        elif 'records' in data:
            output.append("DETAILED RECORDS:")
            output.append("-" * 40)
            for record in data['records'][:20]:  # Limit to first 20 for readability
                output.append(f"{record['date']} {record['time']} - {record['course_code']}")
                output.append(f"  {record['student_name']}: {record['attendance_status']}")
                if len(data['records']) > 20:
                    output.append(f"... and {len(data['records']) - 20} more records")
                    break
        
        else:
            # Summary report
            for key, value in data.items():
                if key not in ['report_type', 'date_range']:
                    output.append(f"{key.replace('_', ' ').title()}: {value}")
        
        return "\n".join(output)