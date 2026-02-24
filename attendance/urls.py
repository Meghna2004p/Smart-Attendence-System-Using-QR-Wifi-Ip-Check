from django.urls import path
from . import views
from . import admin_views

app_name = 'attendance'

urlpatterns = [
    # Dashboard routes
    path('dashboard/', views.dashboard, name='dashboard'),
    
    # Admin routes
    path('system-admin/dashboard/', views.admin_dashboard, name='admin_dashboard'),
    
    # Teacher routes
    path('teacher/dashboard/', views.teacher_dashboard, name='teacher_dashboard'),
    path('teacher/create-session/', views.create_session, name='create_session'),
    path('teacher/session/<uuid:session_id>/', views.session_detail, name='session_detail'),
    path('teacher/session/<uuid:session_id>/refresh-qr/', views.refresh_qr, name='refresh_qr'),
    path('teacher/session/<uuid:session_id>/export-pdf/', views.export_session_pdf, name='export_session_pdf'),
    path('teacher/session/<uuid:session_id>/live-updates/', views.live_attendance_updates, name='live_attendance_updates'),
    
    # Student routes
    path('student/dashboard/', views.student_dashboard, name='student_dashboard'),
    
    # Attendance marking (public endpoint for QR codes)
    path('mark/<uuid:session_id>/<str:token>/', views.mark_attendance, name='mark_attendance'),
    
    # Network Management (Admin only)
    path('network/dashboard/', admin_views.network_dashboard, name='network_dashboard'),
    path('network/detection/', admin_views.subnet_detection, name='subnet_detection'),
    path('network/monitoring/', admin_views.network_monitoring, name='network_monitoring'),
    path('network/test/', admin_views.NetworkTestView.as_view(), name='network_test'),
    
    # Network Management APIs
    path('api/detect-subnets/', admin_views.api_detect_subnets, name='api_detect_subnets'),
    path('api/network-info/', admin_views.api_network_info, name='api_network_info'),
    path('network/export-config/', admin_views.export_network_config, name='export_network_config'),
]
