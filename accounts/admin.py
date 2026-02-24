from django.contrib import admin
from django.contrib.auth.admin import UserAdmin as BaseUserAdmin
from django.contrib.admin import SimpleListFilter
from django.db.models import Count, Q
from django.urls import path
from django.shortcuts import render, redirect
from django.contrib import messages
from django.utils.html import format_html
from django import forms
from django.core.exceptions import ValidationError
import string
import random
from .models import User

class UserCreationForm(forms.ModelForm):
    """Custom form for creating users with role-specific handling"""
    password1 = forms.CharField(
        label='Password',
        widget=forms.PasswordInput(attrs={'class': 'form-control'}),
        help_text="Enter a secure password"
    )
    password2 = forms.CharField(
        label='Password confirmation',
        widget=forms.PasswordInput(attrs={'class': 'form-control'}),
        help_text="Enter the same password as before, for verification."
    )
    
    auto_generate_student_id = forms.BooleanField(
        required=False,
        initial=False,
        label="Auto-generate Student ID",
        help_text="Check this to automatically generate a Student ID for students"
    )
    
    set_staff_permissions = forms.BooleanField(
        required=False,
        initial=True,  # Default to True for better UX
        label="Set appropriate permissions",
        help_text="Automatically assign permissions based on role (Recommended)"
    )
    
    class Meta:
        model = User
        fields = (
            'username', 'first_name', 'last_name', 'email', 'role', 
            'student_id', 'phone_number', 'is_active'
        )
        widgets = {
            'role': forms.Select(attrs={'class': 'form-control', 'id': 'id_role'}),
            'student_id': forms.TextInput(attrs={'class': 'form-control', 'placeholder': 'e.g., STU12345'}),
            'username': forms.TextInput(attrs={'class': 'form-control'}),
            'email': forms.EmailInput(attrs={'class': 'form-control'}),
            'first_name': forms.TextInput(attrs={'class': 'form-control'}),
            'last_name': forms.TextInput(attrs={'class': 'form-control'}),
            'phone_number': forms.TextInput(attrs={'class': 'form-control'}),
        }
    
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        
        # Make email required
        self.fields['email'].required = True
        
        # Add CSS classes and improved help text
        self.fields['role'].help_text = (
            "👑 Admin: Full system access | 👨‍🏫 Teacher: Manage courses & attendance | 👨‍🎓 Student: Mark attendance"
        )
        
        # Make student_id not required initially (will be handled in clean method)
        self.fields['student_id'].required = False
        self.fields['student_id'].help_text = "Leave blank to auto-generate for students"
    
    def clean_password2(self):
        password1 = self.cleaned_data.get("password1")
        password2 = self.cleaned_data.get("password2")
        if password1 and password2 and password1 != password2:
            raise ValidationError("Passwords don't match")
        return password2
    
    def clean_student_id(self):
        student_id = self.cleaned_data.get('student_id')
        role = self.cleaned_data.get('role')
        auto_generate = self.cleaned_data.get('auto_generate_student_id')
        
        # If role is student and auto-generate is enabled
        if role == 'student' and auto_generate and not student_id:
            student_id = self.generate_student_id()
        
        # Validate student_id for students
        if role == 'student':
            if not student_id and not auto_generate:
                raise ValidationError("Student ID is required for students.")
            
            # Check uniqueness
            if student_id and User.objects.filter(
                student_id=student_id
            ).exclude(pk=self.instance.pk if self.instance else None).exists():
                raise ValidationError("This student ID is already taken.")
        
        elif role in ['teacher', 'admin'] and student_id:
            # Clear student_id for non-students
            student_id = None
        
        return student_id
    
    def generate_student_id(self):
        """Generate a unique student ID"""
        while True:
            # Generate format: STU + 5 digits
            student_id = 'STU' + ''.join(random.choices(string.digits, k=5))
            if not User.objects.filter(student_id=student_id).exists():
                return student_id
    
    def save(self, commit=True):
        user = super().save(commit=False)
        
        # Set password
        if self.cleaned_data.get('password1'):
            user.set_password(self.cleaned_data["password1"])
        
        # Set permissions based on role and checkbox
        if self.cleaned_data.get('set_staff_permissions'):
            if user.role == 'admin':
                user.is_staff = True
                user.is_superuser = True
            elif user.role == 'teacher':
                user.is_staff = True
                user.is_superuser = False
            else:  # student
                user.is_staff = False
                user.is_superuser = False
        
        if commit:
            user.save()
            self.save_m2m()
        
        return user

class UserChangeForm(forms.ModelForm):
    """Custom form for changing users with role-specific handling"""
    
    class Meta:
        model = User
        fields = '__all__'
        widgets = {
            'role': forms.Select(attrs={'class': 'form-control', 'id': 'id_role'}),
            'student_id': forms.TextInput(attrs={'class': 'form-control', 'placeholder': 'e.g., STU12345'}),
        }
    
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        
        # Make email required
        self.fields['email'].required = True
        
        # Add improved help text for role
        self.fields['role'].help_text = (
            "👑 Admin: Full system access | 👨‍🏫 Teacher: Manage courses & attendance | 👨‍🎓 Student: Mark attendance"
        )
        
        # Conditionally show/hide student_id based on role
        if self.instance and self.instance.pk:
            if self.instance.role != 'student':
                self.fields['student_id'].help_text = "⚠️ Only applicable to students (will be cleared if role changes)"
                self.fields['student_id'].required = False
            else:
                self.fields['student_id'].help_text = "🎫 Unique identifier for the student"
                self.fields['student_id'].required = True
    
    def clean_student_id(self):
        student_id = self.cleaned_data.get('student_id')
        role = self.cleaned_data.get('role')
        
        # Validate student_id for students
        if role == 'student' and not student_id:
            raise ValidationError("Student ID is required for students.")
        
        elif role in ['teacher', 'admin'] and student_id:
            # Clear student_id for non-students
            student_id = None
        
        # Check uniqueness
        if student_id and User.objects.filter(
            student_id=student_id
        ).exclude(pk=self.instance.pk if self.instance else None).exists():
            raise ValidationError("This student ID is already taken.")
        
        return student_id

class RoleFilter(SimpleListFilter):
    title = 'Role'
    parameter_name = 'role'
    
    def lookups(self, request, model_admin):
        return User.ROLE_CHOICES
    
    def queryset(self, request, queryset):
        if self.value():
            return queryset.filter(role=self.value())
        return queryset

class StudentIdFilter(SimpleListFilter):
    title = 'Student ID Status'
    parameter_name = 'student_id_status'
    
    def lookups(self, request, model_admin):
        return [
            ('has_id', 'Has Student ID'),
            ('no_id', 'No Student ID'),
        ]
    
    def queryset(self, request, queryset):
        if self.value() == 'has_id':
            return queryset.filter(student_id__isnull=False, student_id__gt='')
        elif self.value() == 'no_id':
            return queryset.filter(Q(student_id__isnull=True) | Q(student_id=''))
        return queryset

class UserAdmin(BaseUserAdmin):
    form = UserChangeForm
    add_form = UserCreationForm
    
    list_display = (
        'username', 'email', 'get_full_name_display', 'get_role_display_with_icon', 'student_id', 
        'phone_number', 'get_permission_status', 'is_active', 'last_login', 'date_joined'
    )
    list_filter = (
        RoleFilter, 'is_active', 'is_staff', 'is_superuser', 
        StudentIdFilter, 'date_joined', 'last_login'
    )
    search_fields = ('username', 'email', 'first_name', 'last_name', 'student_id')
    list_per_page = 25
    list_select_related = True
    
    # Custom display methods
    def get_role_display_with_icon(self, obj):
        role_icons = {
            'admin': '👑',
            'teacher': '👨‍🏫',
            'student': '👨‍🎓'
        }
        icon = role_icons.get(obj.role, '👤')
        color = {
            'admin': 'purple',
            'teacher': 'blue', 
            'student': 'green'
        }.get(obj.role, 'black')
        
        return format_html(
            '<span style="color: {}; font-weight: bold;">{} {}</span>',
            color, icon, obj.get_role_display()
        )
    get_role_display_with_icon.short_description = 'Role'
    get_role_display_with_icon.admin_order_field = 'role'
    
    def get_permission_status(self, obj):
        if obj.is_superuser:
            return format_html(
                '<span style="color: red; font-weight: bold;">🔐 Superuser</span>'
            )
        elif obj.is_staff:
            return format_html(
                '<span style="color: orange; font-weight: bold;">👔 Staff</span>'
            )
        else:
            return format_html(
                '<span style="color: green;">👤 Regular</span>'
            )
    get_permission_status.short_description = 'Permissions'
    get_permission_status.admin_order_field = 'is_staff'
    
    # Enhanced fieldsets for editing existing users
    fieldsets = (
        (None, {'fields': ('username', 'password')}),
        ('Personal Information', {
            'fields': ('first_name', 'last_name', 'email', 'phone_number'),
            'classes': ('wide',)
        }),
        ('Role & Academic Information', {
            'fields': ('role', 'student_id'),
            'classes': ('wide',),
            'description': (
                'Role determines user permissions and available features. '
                'Student ID is only required for students.'
            )
        }),
        ('Permissions', {
            'fields': ('is_active', 'is_staff', 'is_superuser', 'groups', 'user_permissions'),
            'classes': ('collapse',)
        }),
        ('Important Dates', {
            'fields': ('last_login', 'date_joined'),
            'classes': ('collapse',)
        }),
    )
    
    # Enhanced fieldsets for creating new users
    add_fieldsets = (
        ('Authentication', {
            'classes': ('wide',),
            'fields': ('username', 'password1', 'password2'),
        }),
        ('Personal Information', {
            'classes': ('wide',),
            'fields': ('first_name', 'last_name', 'email', 'phone_number'),
        }),
        ('Role & Academic Information', {
            'classes': ('wide',),
            'fields': ('role', 'student_id', 'auto_generate_student_id'),
            'description': (
                'Select the appropriate role. For students, either provide a Student ID '
                'or check the auto-generate option.'
            )
        }),
        ('Permissions & Status', {
            'classes': ('wide',),
            'fields': ('is_active', 'set_staff_permissions'),
            'description': (
                'Set staff permissions automatically sets appropriate permissions based on role: '
                'Admin = Staff + Superuser, Teacher = Staff only, Student = Regular user'
            )
        }),
    )
    
    actions = [
        'activate_users', 'deactivate_users', 'make_teachers', 'make_students', 
        'make_admins', 'sync_permissions_with_roles', 'generate_student_ids',
        'reset_passwords', 'export_users_csv'
    ]
    
    def get_full_name_display(self, obj):
        full_name = obj.get_full_name()
        return full_name if full_name else '-'
    get_full_name_display.short_description = 'Full Name'
    get_full_name_display.admin_order_field = 'first_name'
    
    def get_queryset(self, request):
        queryset = super().get_queryset(request)
        # Add annotation for better performance
        return queryset.select_related().annotate(
            enrollment_count=Count('enrollments', distinct=True, filter=Q(enrollments__status='enrolled'))
        )
    
    def activate_users(self, request, queryset):
        updated = queryset.update(is_active=True)
        self.message_user(request, f'{updated} users were successfully activated.')
    activate_users.short_description = "Activate selected users"
    
    def deactivate_users(self, request, queryset):
        updated = queryset.update(is_active=False)
        self.message_user(request, f'{updated} users were successfully deactivated.')
    deactivate_users.short_description = "Deactivate selected users"
    
    def make_teachers(self, request, queryset):
        updated_count = 0
        for user in queryset:
            user.role = 'teacher'
            user.student_id = None  # Clear student_id for teachers
            user.save()
            updated_count += 1
        self.message_user(
            request, 
            f'{updated_count} users were changed to teachers. Student IDs were cleared.'
        )
    make_teachers.short_description = "Change selected users to teachers"
    
    def make_students(self, request, queryset):
        updated_count = 0
        students_needing_ids = 0
        for user in queryset:
            user.role = 'student'
            if not user.student_id:
                students_needing_ids += 1
            user.save()
            updated_count += 1
        
        message = f'{updated_count} users were changed to students.'
        if students_needing_ids > 0:
            message += f' {students_needing_ids} students need Student IDs assigned.'
        
        self.message_user(request, message)
    make_students.short_description = "Change selected users to students"
    
    def make_admins(self, request, queryset):
        updated_count = 0
        for user in queryset:
            user.role = 'admin'
            user.student_id = None  # Clear student_id for admins
            user.save()
            updated_count += 1
        self.message_user(
            request, 
            f'{updated_count} users were changed to admins. Student IDs were cleared.'
        )
    make_admins.short_description = "Change selected users to admins"
    
    def sync_permissions_with_roles(self, request, queryset):
        """Sync user permissions based on their current roles"""
        updated_count = 0
        for user in queryset:
            if user.role == 'admin':
                user.is_staff = True
                user.is_superuser = True
            elif user.role == 'teacher':
                user.is_staff = True
                user.is_superuser = False
            else:  # student
                user.is_staff = False
                user.is_superuser = False
            user.save()
            updated_count += 1
        
        self.message_user(
            request, 
            f'Permissions synchronized for {updated_count} users based on their roles.'
        )
    sync_permissions_with_roles.short_description = "Sync permissions with user roles"
    
    def generate_student_ids(self, request, queryset):
        """Generate student IDs for students who don't have one"""
        students = queryset.filter(role='student', student_id__isnull=True)
        generated_count = 0
        
        for student in students:
            # Generate unique student ID
            while True:
                student_id = 'STU' + ''.join(random.choices(string.digits, k=5))
                if not User.objects.filter(student_id=student_id).exists():
                    student.student_id = student_id
                    student.save()
                    generated_count += 1
                    break
        
        if generated_count > 0:
            self.message_user(
                request, 
                f'Generated Student IDs for {generated_count} students.'
            )
        else:
            self.message_user(
                request, 
                'No students found that needed Student IDs.',
                level=messages.INFO
            )
    generate_student_ids.short_description = "Generate Student IDs for students without them"
    
    def reset_passwords(self, request, queryset):
        # This would require additional implementation for security
        self.message_user(request, 
            "Password reset functionality requires additional security measures. "
            "Please use Django's built-in password reset or implement manually.", 
            level=messages.WARNING)
    reset_passwords.short_description = "Reset passwords for selected users"
    
    def export_users_csv(self, request, queryset):
        import csv
        from django.http import HttpResponse
        
        response = HttpResponse(content_type='text/csv')
        response['Content-Disposition'] = 'attachment; filename="users.csv"'
        
        writer = csv.writer(response)
        writer.writerow([
            'Username', 'Email', 'First Name', 'Last Name', 'Role', 
            'Student ID', 'Phone Number', 'Is Active', 'Date Joined'
        ])
        
        for user in queryset:
            writer.writerow([
                user.username, user.email, user.first_name, user.last_name,
                user.role, user.student_id or '', user.phone_number or '',
                user.is_active, user.date_joined.strftime('%Y-%m-%d %H:%M')
            ])
        
        return response
    export_users_csv.short_description = "Export selected users to CSV"
    
    def get_urls(self):
        urls = super().get_urls()
        custom_urls = [
            path('statistics/', self.admin_site.admin_view(self.user_statistics_view), name='user_statistics'),
        ]
        return custom_urls + urls
    
    def user_statistics_view(self, request):
        # User statistics view
        context = {
            'title': 'User Statistics',
            'total_users': User.objects.count(),
            'active_users': User.objects.filter(is_active=True).count(),
            'admins': User.objects.filter(role='admin').count(),
            'teachers': User.objects.filter(role='teacher').count(),
            'students': User.objects.filter(role='student').count(),
            'users_with_student_id': User.objects.filter(
                student_id__isnull=False, student_id__gt=''
            ).count(),
        }
        return render(request, 'admin/accounts/user_statistics.html', context)

admin.site.register(User, UserAdmin)
