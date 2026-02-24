from django.contrib import admin
from django.contrib.admin import SimpleListFilter
from django.db.models import Count, Q, Avg, Max, Min
from django.urls import path
from django.shortcuts import render, redirect
from django.contrib import messages
from django.utils.html import format_html
from django.utils.safestring import mark_safe
from django.http import HttpResponse, JsonResponse
from django.core.exceptions import ValidationError
from django.utils import timezone
from datetime import datetime, timedelta
import csv
import json
from .models import CampusSubnet, Course, Enrollment, AttendanceSession, AttendanceRecord

# Custom Filters
class ActiveFilter(SimpleListFilter):
    title = 'Active Status'
    parameter_name = 'active_status'
    
    def lookups(self, request, model_admin):
        return [
            ('active', 'Active Only'),
            ('inactive', 'Inactive Only'),
        ]
    
    def queryset(self, request, queryset):
        if self.value() == 'active':
            return queryset.filter(is_active=True)
        elif self.value() == 'inactive':
            return queryset.filter(is_active=False)
        return queryset

@admin.register(CampusSubnet)
class CampusSubnetAdmin(admin.ModelAdmin):
    list_display = (
        'name', 'subnet', 'get_status_display', 'description_truncated', 
        'is_active', 'created_at', 'updated_at'
    )
    list_filter = (ActiveFilter, 'created_at', 'updated_at')
    search_fields = ('name', 'subnet', 'description')
    list_editable = ('is_active',)
    readonly_fields = ('created_at', 'updated_at')
    
    fieldsets = (
        ('Basic Information', {
            'fields': ('name', 'subnet', 'is_active')
        }),
        ('Additional Details', {
            'fields': ('description',),
            'classes': ('wide',)
        }),
        ('Timestamps', {
            'fields': ('created_at', 'updated_at'),
            'classes': ('collapse',)
        }),
    )
    
    def get_status_display(self, obj):
        if obj.is_active:
            return format_html(
                '<span style="color: green; font-weight: bold;">✓ Active</span>'
            )
        return format_html(
            '<span style="color: red; font-weight: bold;">✗ Inactive</span>'
        )
    get_status_display.short_description = 'Status'
    get_status_display.admin_order_field = 'is_active'
    
    def description_truncated(self, obj):
        if obj.description:
            return obj.description[:50] + '...' if len(obj.description) > 50 else obj.description
        return '-'
    description_truncated.short_description = 'Description'
    
    actions = ['activate_subnets', 'deactivate_subnets']
    
    def activate_subnets(self, request, queryset):
        updated = queryset.update(is_active=True)
        self.message_user(request, f'{updated} subnets were activated.')
    activate_subnets.short_description = "Activate selected subnets"
    
    def deactivate_subnets(self, request, queryset):
        updated = queryset.update(is_active=False)
        self.message_user(request, f'{updated} subnets were deactivated.')
    deactivate_subnets.short_description = "Deactivate selected subnets"

@admin.register(Course)
class CourseAdmin(admin.ModelAdmin):
    list_display = (
        'code', 'name', 'teacher', 'credits', 'get_enrollment_count', 
        'get_capacity_display', 'semester', 'get_status_display', 'created_at'
    )
    list_filter = (
        ActiveFilter, 'teacher', 'credits', 'semester', 'created_at', 'updated_at'
    )
    search_fields = ('code', 'name', 'teacher__username', 'teacher__first_name', 'teacher__last_name', 'semester')
    # raw_id_fields = ('teacher',)  # Temporarily commented out for testing
    list_per_page = 25
    
    fieldsets = (
        ('Course Information', {
            'fields': ('code', 'name', 'teacher', 'credits', 'semester')
        }),
        ('Enrollment Settings', {
            'fields': ('max_students', 'is_active'),
            'classes': ('wide',)
        }),
        ('Description', {
            'fields': ('description',),
            'classes': ('wide',)
        }),
        ('Timestamps', {
            'fields': ('created_at', 'updated_at'),
            'classes': ('collapse',)
        }),
    )
    
    readonly_fields = ('created_at', 'updated_at')
    
    def get_queryset(self, request):
        queryset = super().get_queryset(request)
        return queryset.select_related('teacher').annotate(
            enrollment_count=Count('enrollments', filter=Q(enrollments__status='enrolled'))
        )
    
    def get_enrollment_count(self, obj):
        return getattr(obj, 'enrollment_count', 0) if hasattr(obj, 'enrollment_count') else obj.enrollment_count()
    get_enrollment_count.short_description = 'Enrolled Students'
    
    def get_capacity_display(self, obj):
        enrolled = getattr(obj, 'enrollment_count', 0) if hasattr(obj, 'enrollment_count') else obj.enrollment_count()
        if obj.max_students:
            percentage = (enrolled / obj.max_students) * 100
            color = 'green' if percentage < 80 else 'orange' if percentage < 100 else 'red'
            return format_html(
                '<span style="color: {}">{}/{} ({}%)</span>',
                color, enrolled, obj.max_students, int(percentage)
            )
        return f'{enrolled}/∞'
    get_capacity_display.short_description = 'Capacity'
    
    def get_status_display(self, obj):
        if obj.is_active:
            return format_html(
                '<span style="color: green; font-weight: bold;">✓ Active</span>'
            )
        return format_html(
            '<span style="color: red; font-weight: bold;">✗ Inactive</span>'
        )
    get_status_display.short_description = 'Status'
    get_status_display.admin_order_field = 'is_active'
    
    actions = [
        'activate_courses', 'deactivate_courses', 'export_course_data', 
        'generate_enrollment_report'
    ]
    
    def activate_courses(self, request, queryset):
        updated = queryset.update(is_active=True)
        self.message_user(request, f'{updated} courses were activated.')
    activate_courses.short_description = "Activate selected courses"
    
    def deactivate_courses(self, request, queryset):
        updated = queryset.update(is_active=False)
        self.message_user(request, f'{updated} courses were deactivated.')
    deactivate_courses.short_description = "Deactivate selected courses"
    
    def export_course_data(self, request, queryset):
        response = HttpResponse(content_type='text/csv')
        response['Content-Disposition'] = 'attachment; filename="courses.csv"'
        
        writer = csv.writer(response)
        writer.writerow([
            'Code', 'Name', 'Teacher', 'Credits', 'Semester', 'Max Students',
            'Current Enrollments', 'Status', 'Created', 'Description'
        ])
        
        for course in queryset.select_related('teacher'):
            writer.writerow([
                course.code, course.name, course.teacher.get_full_name(),
                course.credits, course.semester, course.max_students or 'Unlimited',
                course.enrollment_count(), 'Active' if course.is_active else 'Inactive',
                course.created_at.strftime('%Y-%m-%d'), course.description[:100]
            ])
        
        return response
    export_course_data.short_description = "Export selected courses to CSV"
    
    def generate_enrollment_report(self, request, queryset):
        # This would generate a detailed enrollment report
        self.message_user(
            request, 
            "Enrollment report generation feature will be implemented in advanced version.",
            level=messages.INFO
        )
    generate_enrollment_report.short_description = "Generate enrollment report"

class EnrollmentStatusFilter(SimpleListFilter):
    title = 'Enrollment Status'
    parameter_name = 'enrollment_status'
    
    def lookups(self, request, model_admin):
        return Enrollment.STATUS_CHOICES
    
    def queryset(self, request, queryset):
        if self.value():
            return queryset.filter(status=self.value())
        return queryset

@admin.register(Enrollment)
class EnrollmentAdmin(admin.ModelAdmin):
    list_display = (
        'student', 'course', 'get_status_display', 'grade', 
        'get_attendance_percentage', 'enrolled_at', 'updated_at'
    )
    list_filter = (
        EnrollmentStatusFilter, 'course', 'course__teacher', 
        'enrolled_at', 'updated_at'
    )
    search_fields = (
        'student__username', 'student__first_name', 'student__last_name',
        'course__code', 'course__name', 'grade'
    )
    raw_id_fields = ('student', 'course')
    list_per_page = 25
    list_select_related = ('student', 'course', 'course__teacher')
    
    fieldsets = (
        ('Enrollment Information', {
            'fields': ('student', 'course', 'status')
        }),
        ('Academic Information', {
            'fields': ('grade', 'notes'),
            'classes': ('wide',)
        }),
        ('Timestamps', {
            'fields': ('enrolled_at', 'updated_at'),
            'classes': ('collapse',)
        }),
    )
    
    readonly_fields = ('enrolled_at', 'updated_at')
    
    def get_queryset(self, request):
        return super().get_queryset(request).select_related(
            'student', 'course', 'course__teacher'
        )
    
    def get_status_display(self, obj):
        status_colors = {
            'enrolled': 'green',
            'dropped': 'red', 
            'completed': 'blue',
            'failed': 'darkred'
        }
        color = status_colors.get(obj.status, 'black')
        return format_html(
            '<span style="color: {}; font-weight: bold;">{}</span>',
            color, obj.get_status_display()
        )
    get_status_display.short_description = 'Status'
    get_status_display.admin_order_field = 'status'
    
    def get_attendance_percentage(self, obj):
        percentage = obj.attendance_percentage
        if percentage >= 80:
            color = 'green'
        elif percentage >= 60:
            color = 'orange'
        else:
            color = 'red'
        
        return format_html(
            '<span style="color: {}; font-weight: bold;">{}%</span>',
            color, round(percentage, 1)
        )
    get_attendance_percentage.short_description = 'Attendance %'
    
    actions = [
        'mark_as_completed', 'mark_as_dropped', 'export_enrollment_data',
        'generate_attendance_report'
    ]
    
    def mark_as_completed(self, request, queryset):
        updated = queryset.update(status='completed')
        self.message_user(request, f'{updated} enrollments marked as completed.')
    mark_as_completed.short_description = "Mark selected enrollments as completed"
    
    def mark_as_dropped(self, request, queryset):
        updated = queryset.update(status='dropped')
        self.message_user(request, f'{updated} enrollments marked as dropped.')
    mark_as_dropped.short_description = "Mark selected enrollments as dropped"
    
    def export_enrollment_data(self, request, queryset):
        response = HttpResponse(content_type='text/csv')
        response['Content-Disposition'] = 'attachment; filename="enrollments.csv"'
        
        writer = csv.writer(response)
        writer.writerow([
            'Student ID', 'Student Name', 'Course Code', 'Course Name', 
            'Status', 'Grade', 'Attendance %', 'Enrolled Date'
        ])
        
        for enrollment in queryset.select_related('student', 'course'):
            writer.writerow([
                enrollment.student.student_id or enrollment.student.username,
                enrollment.student.get_full_name(),
                enrollment.course.code,
                enrollment.course.name,
                enrollment.get_status_display(),
                enrollment.grade or '-',
                f'{round(enrollment.attendance_percentage, 1)}%',
                enrollment.enrolled_at.strftime('%Y-%m-%d')
            ])
        
        return response
    export_enrollment_data.short_description = "Export selected enrollments to CSV"
    
    def generate_attendance_report(self, request, queryset):
        self.message_user(
            request,
            "Attendance report generation feature will be implemented in advanced version.",
            level=messages.INFO
        )
    generate_attendance_report.short_description = "Generate attendance report"

class SessionStatusFilter(SimpleListFilter):
    title = 'Session Status'
    parameter_name = 'session_status'
    
    def lookups(self, request, model_admin):
        return AttendanceSession.STATUS_CHOICES
    
    def queryset(self, request, queryset):
        if self.value():
            return queryset.filter(status=self.value())
        return queryset

class AttendanceTypeFilter(SimpleListFilter):
    title = 'Attendance Type'
    parameter_name = 'attendance_type'
    
    def lookups(self, request, model_admin):
        return AttendanceSession.ATTENDANCE_TYPE_CHOICES
    
    def queryset(self, request, queryset):
        if self.value():
            return queryset.filter(attendance_type=self.value())
        return queryset

@admin.register(AttendanceSession)
class AttendanceSessionAdmin(admin.ModelAdmin):
    list_display = (
        'course', 'title', 'attendance_type', 'teacher', 'get_time_display', 
        'get_status_display', 'get_attendance_summary', 'location'
    )
    list_filter = (
        SessionStatusFilter, AttendanceTypeFilter, 'course', 'teacher', 
        'start_time', 'created_at'
    )
    search_fields = (
        'title', 'course__code', 'course__name', 'teacher__username', 
        'teacher__first_name', 'teacher__last_name', 'location'
    )
    readonly_fields = (
        'id', 'qr_token', 'created_at', 'updated_at', 'get_qr_code_display'
    )
    raw_id_fields = ('teacher',)
    list_per_page = 20
    date_hierarchy = 'start_time'
    
    fieldsets = (
        ('Session Information', {
            'fields': (
                'course', 'teacher', 'title', 'attendance_type', 
                'location', 'notes'
            )
        }),
        ('Schedule', {
            'fields': (
                'start_time', 'end_time', 'attendance_window_minutes'
            ),
            'classes': ('wide',)
        }),
        ('Settings', {
            'fields': (
                'status', 'require_location_verification', 
                'auto_close_after_end'
            )
        }),
        ('QR Code & Security', {
            'fields': ('qr_token', 'qr_expires_at', 'get_qr_code_display'),
            'classes': ('collapse',)
        }),
        ('System Information', {
            'fields': ('id', 'created_at', 'updated_at'),
            'classes': ('collapse',)
        }),
    )
    
    def get_queryset(self, request):
        return super().get_queryset(request).select_related(
            'course', 'teacher', 'course__teacher'
        ).annotate(
            attendance_count=Count('attendance_records')
        )
    
    def get_time_display(self, obj):
        start_str = obj.start_time.strftime('%Y-%m-%d %H:%M')
        end_str = obj.end_time.strftime('%H:%M')
        duration = obj.end_time - obj.start_time
        hours, remainder = divmod(duration.total_seconds(), 3600)
        minutes = remainder // 60
        
        time_info = f'{start_str} - {end_str}'
        if hours > 0:
            time_info += f' ({int(hours)}h {int(minutes)}m)'
        else:
            time_info += f' ({int(minutes)}m)'
        
        return time_info
    get_time_display.short_description = 'Schedule'
    get_time_display.admin_order_field = 'start_time'
    
    def get_status_display(self, obj):
        status_colors = {
            'scheduled': 'blue',
            'active': 'green',
            'expired': 'orange',
            'completed': 'darkgreen',
            'cancelled': 'red'
        }
        color = status_colors.get(obj.status, 'black')
        icon = '\u25CF'  # Filled circle
        
        # Add additional status info
        status_text = obj.get_status_display()
        if obj.status == 'active' and not obj.can_mark_attendance():
            status_text += ' (Expired)'
            color = 'orange'
        
        return format_html(
            '<span style="color: {}; font-weight: bold;">{} {}</span>',
            color, icon, status_text
        )
    get_status_display.short_description = 'Status'
    get_status_display.admin_order_field = 'status'
    
    def get_attendance_summary(self, obj):
        attended = getattr(obj, 'attendance_count', obj.get_attendance_count())
        total_enrolled = obj.get_enrolled_students_count()
        
        if total_enrolled == 0:
            return '0/0 (0%)'
        
        percentage = (attended / total_enrolled) * 100
        color = 'green' if percentage >= 80 else 'orange' if percentage >= 60 else 'red'
        
        return format_html(
            '<span style="color: {}; font-weight: bold;">{}/{} ({}%)</span>',
            color, attended, total_enrolled, int(percentage)
        )
    get_attendance_summary.short_description = 'Attendance'
    
    def get_qr_code_display(self, obj):
        if obj.qr_token:
            return format_html(
                '<code style="font-size: 10px; background: #f0f0f0; padding: 2px;">{}</code><br>'
                '<small>Expires: {}</small>',
                obj.qr_token[:20] + '...',
                obj.qr_expires_at.strftime('%Y-%m-%d %H:%M')
            )
        return '-'
    get_qr_code_display.short_description = 'QR Token Info'
    
    actions = [
        'activate_sessions', 'complete_sessions', 'cancel_sessions',
        'regenerate_qr_codes', 'extend_qr_expiry', 'export_session_data', 'export_attendance_data'
    ]
    
    def activate_sessions(self, request, queryset):
        updated = queryset.filter(status='scheduled').update(status='active')
        self.message_user(request, f'{updated} sessions were activated.')
    activate_sessions.short_description = "Activate selected sessions"
    
    def complete_sessions(self, request, queryset):
        updated = queryset.filter(status__in=['active', 'expired']).update(status='completed')
        self.message_user(request, f'{updated} sessions were marked as completed.')
    complete_sessions.short_description = "Mark selected sessions as completed"
    
    def cancel_sessions(self, request, queryset):
        updated = queryset.exclude(status='completed').update(status='cancelled')
        self.message_user(request, f'{updated} sessions were cancelled.')
    cancel_sessions.short_description = "Cancel selected sessions"
    
    def regenerate_qr_codes(self, request, queryset):
        count = 0
        for session in queryset:
            session.regenerate_qr_token()
            count += 1
        self.message_user(request, f'QR codes regenerated for {count} sessions.')
    regenerate_qr_codes.short_description = "Regenerate QR codes"
    
    def extend_qr_expiry(self, request, queryset):
        count = 0
        for session in queryset.filter(status='active'):
            session.extend_qr_expiry()
            count += 1
        self.message_user(request, f'QR code expiry extended for {count} active sessions.')
    extend_qr_expiry.short_description = "Extend QR code expiry by 30 minutes"
    
    def export_session_data(self, request, queryset):
        response = HttpResponse(content_type='text/csv')
        response['Content-Disposition'] = 'attachment; filename="attendance_sessions.csv"'
        
        writer = csv.writer(response)
        writer.writerow([
            'Course', 'Title', 'Type', 'Teacher', 'Start Time', 'End Time',
            'Status', 'Location', 'Attended', 'Total Enrolled', 'Attendance %'
        ])
        
        for session in queryset.select_related('course', 'teacher'):
            attended = session.get_attendance_count()
            total = session.get_enrolled_students_count()
            percentage = (attended / total * 100) if total > 0 else 0
            
            writer.writerow([
                session.course.code,
                session.title,
                session.get_attendance_type_display(),
                session.teacher.get_full_name(),
                session.start_time.strftime('%Y-%m-%d %H:%M'),
                session.end_time.strftime('%Y-%m-%d %H:%M'),
                session.get_status_display(),
                session.location or '-',
                attended,
                total,
                f'{round(percentage, 1)}%'
            ])
        
        return response
    export_session_data.short_description = "Export session data to CSV"
    
    def export_attendance_data(self, request, queryset):
        response = HttpResponse(content_type='text/csv')
        response['Content-Disposition'] = 'attachment; filename="attendance_records.csv"'
        
        writer = csv.writer(response)
        writer.writerow([
            'Course', 'Session', 'Student ID', 'Student Name', 'Status',
            'Marked At', 'IP Address', 'Minutes After Start'
        ])
        
        for session in queryset.select_related('course'):
            for record in session.attendance_records.select_related('student'):
                writer.writerow([
                    session.course.code,
                    session.title,
                    record.student.student_id or record.student.username,
                    record.student.get_full_name(),
                    record.get_status_display(),
                    record.marked_at.strftime('%Y-%m-%d %H:%M:%S'),
                    record.ip_address,
                    record.minutes_after_start
                ])
        
        return response
    export_attendance_data.short_description = "Export attendance records to CSV"

class AttendanceStatusFilter(SimpleListFilter):
    title = 'Attendance Status'
    parameter_name = 'attendance_status'
    
    def lookups(self, request, model_admin):
        return AttendanceRecord.STATUS_CHOICES
    
    def queryset(self, request, queryset):
        if self.value():
            return queryset.filter(status=self.value())
        return queryset

class ManualEntryFilter(SimpleListFilter):
    title = 'Entry Type'
    parameter_name = 'entry_type'
    
    def lookups(self, request, model_admin):
        return [
            ('auto', 'Automatic (QR)'),
            ('manual', 'Manual Entry'),
        ]
    
    def queryset(self, request, queryset):
        if self.value() == 'auto':
            return queryset.filter(is_manual=False)
        elif self.value() == 'manual':
            return queryset.filter(is_manual=True)
        return queryset

@admin.register(AttendanceRecord)
class AttendanceRecordAdmin(admin.ModelAdmin):
    list_display = (
        'student', 'get_session_info', 'get_status_display', 'marked_at', 
        'get_timing_info', 'get_location_info', 'get_entry_type'
    )
    list_filter = (
        AttendanceStatusFilter, ManualEntryFilter, 'session__course', 
        'session__teacher', 'marked_at', 'location_verified', 'updated_at'
    )
    search_fields = (
        'student__username', 'student__first_name', 'student__last_name',
        'session__title', 'session__course__code', 'ip_address', 'notes'
    )
    readonly_fields = (
        'marked_at', 'updated_at', 'get_verification_details', 'minutes_after_start'
    )
    raw_id_fields = ('session', 'student', 'marked_by')
    list_per_page = 30
    date_hierarchy = 'marked_at'
    
    fieldsets = (
        ('Basic Information', {
            'fields': ('session', 'student', 'status')
        }),
        ('Timing Information', {
            'fields': ('marked_at', 'minutes_after_start'),
            'classes': ('wide',)
        }),
        ('Location & Security', {
            'fields': (
                'ip_address', 'location_verified', 'geo_location',
                'user_agent'
            ),
            'classes': ('wide',)
        }),
        ('Manual Entry Info', {
            'fields': ('is_manual', 'marked_by', 'notes'),
            'classes': ('collapse',)
        }),
        ('Verification Details', {
            'fields': ('get_verification_details',),
            'classes': ('collapse',)
        }),
        ('System Information', {
            'fields': ('updated_at',),
            'classes': ('collapse',)
        }),
    )
    
    def get_queryset(self, request):
        return super().get_queryset(request).select_related(
            'student', 'session', 'session__course', 'session__teacher', 'marked_by'
        )
    
    def get_session_info(self, obj):
        return format_html(
            '<strong>{}</strong><br><small>{}</small>',
            obj.session.course.code,
            obj.session.title
        )
    get_session_info.short_description = 'Session'
    get_session_info.admin_order_field = 'session__course__code'
    
    def get_status_display(self, obj):
        status_colors = {
            'present': 'green',
            'late': 'orange',
            'excused': 'blue'
        }
        color = status_colors.get(obj.status, 'black')
        icon = '\u2713' if obj.status == 'present' else '\u26A0' if obj.status == 'late' else '\u2139'
        
        return format_html(
            '<span style="color: {}; font-weight: bold;">{} {}</span>',
            color, icon, obj.get_status_display()
        )
    get_status_display.short_description = 'Status'
    get_status_display.admin_order_field = 'status'
    
    def get_timing_info(self, obj):
        minutes_late = obj.minutes_after_start
        if minutes_late == 0:
            return format_html('<span style="color: green;">On time</span>')
        elif minutes_late > 0:
            return format_html(
                '<span style="color: orange;">+{} min</span>',
                minutes_late
            )
        else:
            return format_html(
                '<span style="color: blue;">{} min early</span>',
                abs(minutes_late)
            )
    get_timing_info.short_description = 'Timing'
    get_timing_info.admin_order_field = 'marked_at'
    
    def get_location_info(self, obj):
        if obj.location_verified:
            icon = '\u2713'
            color = 'green'
            text = 'Verified'
        else:
            icon = '\u26A0'
            color = 'red'
            text = 'Not Verified'
        
        location_text = f'{icon} {text}'
        if obj.geo_location:
            location_text += f'<br><small>{obj.geo_location}</small>'
        
        return format_html(
            '<span style="color: {};">{}</span>',
            color, location_text
        )
    get_location_info.short_description = 'Location'
    get_location_info.admin_order_field = 'location_verified'
    
    def get_entry_type(self, obj):
        if obj.is_manual:
            marked_by = obj.marked_by.get_full_name() if obj.marked_by else 'Unknown'
            return format_html(
                '<span style="color: blue; font-weight: bold;">\u270E Manual</span><br>'
                '<small>by {}</small>',
                marked_by
            )
        return format_html(
            '<span style="color: green;">\u26A1 Automatic</span><br>'
            '<small>QR Code</small>'
        )
    get_entry_type.short_description = 'Entry Type'
    get_entry_type.admin_order_field = 'is_manual'
    
    def get_verification_details(self, obj):
        info = obj.get_verification_info()
        return format_html(
            '<strong>IP Address:</strong> {}<br>'
            '<strong>Location Verified:</strong> {}<br>'
            '<strong>Geographic Location:</strong> {}<br>'
            '<strong>User Agent:</strong> {}<br>'
            '<strong>Entry Type:</strong> {}<br>'
            '<strong>Marked By:</strong> {}',
            info['ip_address'],
            '\u2713 Yes' if info['location_verified'] else '\u2717 No',
            info['geo_location'] or 'Not available',
            info['user_agent'] or 'Not available',
            'Manual' if info['is_manual'] else 'Automatic (QR)',
            info['marked_by']
        )
    get_verification_details.short_description = 'Verification Details'
    
    actions = [
        'mark_as_present', 'mark_as_late', 'mark_as_excused',
        'export_attendance_records', 'verify_locations'
    ]
    
    def mark_as_present(self, request, queryset):
        updated = queryset.update(status='present')
        self.message_user(request, f'{updated} records marked as present.')
    mark_as_present.short_description = "Mark as present"
    
    def mark_as_late(self, request, queryset):
        updated = queryset.update(status='late')
        self.message_user(request, f'{updated} records marked as late.')
    mark_as_late.short_description = "Mark as late"
    
    def mark_as_excused(self, request, queryset):
        updated = queryset.update(status='excused')
        self.message_user(request, f'{updated} records marked as excused.')
    mark_as_excused.short_description = "Mark as excused"
    
    def export_attendance_records(self, request, queryset):
        response = HttpResponse(content_type='text/csv')
        response['Content-Disposition'] = 'attachment; filename="detailed_attendance.csv"'
        
        writer = csv.writer(response)
        writer.writerow([
            'Date', 'Course', 'Session', 'Student ID', 'Student Name', 'Status',
            'Marked At', 'Minutes After Start', 'IP Address', 'Location Verified',
            'Entry Type', 'Marked By', 'Notes'
        ])
        
        for record in queryset.select_related('student', 'session', 'session__course', 'marked_by'):
            writer.writerow([
                record.session.start_time.strftime('%Y-%m-%d'),
                record.session.course.code,
                record.session.title,
                record.student.student_id or record.student.username,
                record.student.get_full_name(),
                record.get_status_display(),
                record.marked_at.strftime('%Y-%m-%d %H:%M:%S'),
                record.minutes_after_start,
                record.ip_address,
                'Yes' if record.location_verified else 'No',
                'Manual' if record.is_manual else 'Automatic',
                record.marked_by.get_full_name() if record.marked_by else 'System',
                record.notes or '-'
            ])
        
        return response
    export_attendance_records.short_description = "Export detailed attendance records"
    
    def verify_locations(self, request, queryset):
        # This would implement location verification logic
        self.message_user(
            request,
            "Location verification feature will be implemented in advanced version.",
            level=messages.INFO
        )
    verify_locations.short_description = "Verify locations for selected records"
