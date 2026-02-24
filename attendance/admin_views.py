"""
Admin views for network management and subnet auto-configuration.
Provides web interface for network detection and subnet management.
"""

from django.shortcuts import render, redirect
from django.contrib.admin.views.decorators import staff_member_required
from django.contrib import messages
from django.http import JsonResponse, HttpResponse
from django.views.decorators.http import require_http_methods
from django.views.decorators.csrf import csrf_exempt
from django.utils.decorators import method_decorator
from django.views import View
from django.conf import settings
import json
from datetime import datetime, timedelta

from .network_utils import NetworkDetector, get_current_ip_config, suggest_subnet_configuration
from .models import CampusSubnet, AttendanceRecord
from .utils import get_subnet_recommendations, monitor_network_usage


@staff_member_required
def network_dashboard(request):
    """Main network management dashboard"""
    context = {
        'title': 'Network Management Dashboard',
        'current_config': [],
        'network_stats': {},
        'recent_activity': [],
    }
    
    try:
        # Get current subnet configuration
        context['current_config'] = CampusSubnet.objects.all().order_by('-is_active', 'name')
        
        # Get network statistics
        usage_stats = monitor_network_usage(hours_back=24)
        context['network_stats'] = usage_stats
        
        # Get recent attendance records for network analysis
        recent_records = AttendanceRecord.objects.select_related(
            'student', 'session__course'
        ).order_by('-marked_at')[:10]
        
        context['recent_activity'] = [{
            'student': record.student.username,
            'course': record.session.course.code,
            'ip_address': record.ip_address,
            'location_verified': record.location_verified,
            'timestamp': record.marked_at
        } for record in recent_records]
        
        # Get system network info
        try:
            detector = NetworkDetector()
            system_info = detector.get_system_network_info()
            context['system_info'] = {
                'hostname': system_info.get('hostname'),
                'platform': system_info.get('platform'),
                'interface_count': len(system_info.get('interfaces', [])),
                'active_interfaces': len([i for i in system_info.get('interfaces', []) if i['is_active']])
            }
        except Exception as e:
            context['system_info'] = {'error': str(e)}
    
    except Exception as e:
        messages.error(request, f'Error loading dashboard: {e}')
    
    return render(request, 'admin/network_dashboard.html', context)


@staff_member_required
def subnet_detection(request):
    """Subnet detection and configuration page"""
    context = {
        'title': 'Subnet Detection & Configuration',
        'detected_subnets': [],
        'recommendations': {},
        'current_interfaces': []
    }
    
    try:
        detector = NetworkDetector()
        
        # Get current network interfaces
        interfaces = detector.get_network_interfaces()
        context['current_interfaces'] = interfaces
        
        # Get subnet detection results
        confidence = float(request.GET.get('confidence', 0.7))
        detected = detector.detect_campus_subnets(confidence_threshold=confidence)
        context['detected_subnets'] = detected
        context['confidence_threshold'] = confidence
        
        # Get configuration recommendations
        context['recommendations'] = get_subnet_recommendations()
        
    except Exception as e:
        messages.error(request, f'Error during subnet detection: {e}')
    
    if request.method == 'POST':
        return handle_subnet_configuration(request, context)
    
    return render(request, 'admin/subnet_detection.html', context)


def handle_subnet_configuration(request, context):
    """Handle subnet configuration form submission"""
    action = request.POST.get('action')
    
    try:
        if action == 'auto_add':
            # Auto-add high-confidence subnets
            detector = NetworkDetector()
            results = detector.auto_configure_subnets(apply_changes=True)
            
            if results['success']:
                added_count = len(results['new_subnets'])
                if added_count > 0:
                    messages.success(request, f'Successfully added {added_count} subnet(s)')
                    for subnet in results['new_subnets']:
                        messages.info(request, f'Added: {subnet["name"]} ({subnet["subnet"]})')
                else:
                    messages.info(request, 'No new subnets to add - configuration is up to date')
                
                for warning in results['warnings']:
                    messages.warning(request, warning)
            else:
                messages.error(request, 'Failed to auto-configure subnets')
                for warning in results['warnings']:
                    messages.error(request, warning)
        
        elif action == 'add_manual':
            # Add subnet manually
            subnet = request.POST.get('subnet', '').strip()
            name = request.POST.get('name', '').strip()
            description = request.POST.get('description', '').strip()
            
            if not subnet or not name:
                messages.error(request, 'Subnet and name are required')
                return render(request, 'admin/subnet_detection.html', context)
            
            # Validate subnet format
            import ipaddress
            try:
                ipaddress.ip_network(subnet, strict=False)
            except ValueError as e:
                messages.error(request, f'Invalid subnet format: {e}')
                return render(request, 'admin/subnet_detection.html', context)
            
            # Create subnet
            campus_subnet, created = CampusSubnet.objects.get_or_create(
                subnet=subnet,
                defaults={
                    'name': name,
                    'description': description,
                    'is_active': True
                }
            )
            
            if created:
                messages.success(request, f'Added subnet: {subnet}')
            else:
                messages.warning(request, f'Subnet {subnet} already exists')
        
        elif action == 'toggle_subnet':
            # Toggle subnet active status
            subnet_id = request.POST.get('subnet_id')
            if subnet_id:
                try:
                    subnet = CampusSubnet.objects.get(id=subnet_id)
                    subnet.is_active = not subnet.is_active
                    subnet.save()
                    
                    status = 'enabled' if subnet.is_active else 'disabled'
                    messages.success(request, f'Subnet {subnet.subnet} {status}')
                except CampusSubnet.DoesNotExist:
                    messages.error(request, 'Subnet not found')
        
        elif action == 'delete_subnet':
            # Delete subnet
            subnet_id = request.POST.get('subnet_id')
            if subnet_id:
                try:
                    subnet = CampusSubnet.objects.get(id=subnet_id)
                    subnet_name = subnet.subnet
                    subnet.delete()
                    messages.success(request, f'Deleted subnet {subnet_name}')
                except CampusSubnet.DoesNotExist:
                    messages.error(request, 'Subnet not found')
    
    except Exception as e:
        messages.error(request, f'Error processing request: {e}')
    
    return redirect('attendance:subnet_detection')


@staff_member_required 
def network_monitoring(request):
    """Network monitoring and usage analysis page"""
    context = {
        'title': 'Network Monitoring',
        'usage_stats': {},
        'timeframe': request.GET.get('hours', '24')
    }
    
    try:
        hours_back = int(context['timeframe'])
        context['usage_stats'] = monitor_network_usage(hours_back=hours_back)
        
        # Additional analysis
        context['analysis'] = analyze_network_patterns(hours_back)
        
    except Exception as e:
        messages.error(request, f'Error loading monitoring data: {e}')
    
    return render(request, 'admin/network_monitoring.html', context)


def analyze_network_patterns(hours_back=24):
    """Analyze network usage patterns"""
    analysis = {
        'peak_hours': [],
        'frequent_ips': [],
        'subnet_usage': {},
        'security_alerts': []
    }
    
    try:
        from collections import Counter, defaultdict
        from django.utils import timezone
        
        # Get attendance records for analysis
        time_threshold = timezone.now() - timedelta(hours=hours_back)
        records = AttendanceRecord.objects.filter(
            marked_at__gte=time_threshold
        ).values('ip_address', 'marked_at', 'location_verified', 'user_agent')
        
        # Analyze by hour
        hour_counts = Counter()
        ip_counts = Counter()
        subnet_counts = defaultdict(int)
        
        for record in records:
            hour = record['marked_at'].hour
            hour_counts[hour] += 1
            
            ip = record['ip_address']
            ip_counts[ip] += 1
            
            # Determine subnet
            try:
                import ipaddress
                user_ip = ipaddress.ip_address(ip)
                
                # Check which configured subnet this belongs to
                for campus_subnet in CampusSubnet.objects.filter(is_active=True):
                    try:
                        network = ipaddress.ip_network(campus_subnet.subnet, strict=False)
                        if user_ip in network:
                            subnet_counts[campus_subnet.subnet] += 1
                            break
                    except ValueError:
                        continue
                
            except ValueError:
                continue
        
        # Get peak hours (top 3)
        analysis['peak_hours'] = [
            {'hour': hour, 'count': count}
            for hour, count in hour_counts.most_common(3)
        ]
        
        # Get frequent IPs (top 10)
        analysis['frequent_ips'] = [
            {'ip': ip, 'count': count}
            for ip, count in ip_counts.most_common(10)
        ]
        
        # Subnet usage
        analysis['subnet_usage'] = dict(subnet_counts)
        
        # Security alerts
        # Check for suspicious patterns
        for ip, count in ip_counts.items():
            if count > 50:  # More than 50 requests in timeframe
                analysis['security_alerts'].append(
                    f'High activity from IP {ip}: {count} requests'
                )
        
        # Check for invalid location attempts
        invalid_records = [r for r in records if not r['location_verified']]
        if len(invalid_records) > len(records) * 0.2:  # More than 20% invalid
            analysis['security_alerts'].append(
                f'High invalid location rate: {len(invalid_records)}/{len(records)} requests'
            )
    
    except Exception as e:
        analysis['error'] = str(e)
    
    return analysis


@require_http_methods(['POST'])
@staff_member_required
def api_detect_subnets(request):
    """API endpoint for subnet detection"""
    try:
        data = json.loads(request.body)
        confidence = float(data.get('confidence', 0.7))
        
        detector = NetworkDetector()
        detected = detector.detect_campus_subnets(confidence_threshold=confidence)
        
        return JsonResponse({
            'success': True,
            'detected_subnets': detected,
            'count': len(detected)
        })
    
    except Exception as e:
        return JsonResponse({
            'success': False,
            'error': str(e)
        }, status=400)


@require_http_methods(['GET'])
@staff_member_required
def api_network_info(request):
    """API endpoint for current network information"""
    try:
        info = get_current_ip_config()
        
        return JsonResponse({
            'success': True,
            'network_info': info
        })
    
    except Exception as e:
        return JsonResponse({
            'success': False,
            'error': str(e)
        }, status=500)


@require_http_methods(['GET'])
@staff_member_required
def export_network_config(request):
    """Export network configuration as JSON"""
    try:
        config = {
            'exported_at': datetime.now().isoformat(),
            'settings_subnets': getattr(settings, 'CAMPUS_SUBNETS', []),
            'database_subnets': [],
            'system_info': {}
        }
        
        # Get database subnets
        db_subnets = CampusSubnet.objects.all().values(
            'name', 'subnet', 'is_active', 'description', 'created_at', 'updated_at'
        )
        config['database_subnets'] = list(db_subnets)
        
        # Get system network info
        detector = NetworkDetector()
        config['system_info'] = detector.get_system_network_info()
        
        response = JsonResponse(config, indent=2)
        response['Content-Disposition'] = f'attachment; filename="network_config_{datetime.now().strftime("%Y%m%d_%H%M%S")}.json"'
        
        return response
    
    except Exception as e:
        return JsonResponse({
            'success': False,
            'error': str(e)
        }, status=500)


@method_decorator(staff_member_required, name='dispatch')
class NetworkTestView(View):
    """Test network connectivity and validation"""
    
    def get(self, request):
        """Show network test page"""
        context = {
            'title': 'Network Testing',
            'test_results': []
        }
        return render(request, 'admin/network_test.html', context)
    
    def post(self, request):
        """Run network tests"""
        context = {
            'title': 'Network Testing',
            'test_results': []
        }
        
        test_ip = request.POST.get('test_ip')
        if test_ip:
            context['test_results'] = self.run_ip_tests(test_ip)
        
        return render(request, 'admin/network_test.html', context)
    
    def run_ip_tests(self, ip_address):
        """Run comprehensive tests on an IP address"""
        results = []
        
        try:
            from .utils import validate_and_suggest_subnet, get_network_context
            from django.test import RequestFactory
            
            # Basic validation test
            validation_result = validate_and_suggest_subnet(ip_address, auto_add_if_detected=False)
            results.append({
                'test': 'Campus Subnet Validation',
                'passed': validation_result['is_valid'],
                'message': f"Valid: {validation_result['is_valid']}, Match: {validation_result.get('existing_match', 'None')}",
                'details': validation_result
            })
            
            # Network context test
            factory = RequestFactory()
            test_request = factory.get('/')
            test_request.META['REMOTE_ADDR'] = ip_address
            test_request.META['HTTP_USER_AGENT'] = 'Network Test Tool'
            
            network_context = get_network_context(test_request)
            results.append({
                'test': 'Network Context Analysis',
                'passed': network_context['auto_detection_available'],
                'message': f"Private IP: {network_context['is_private_ip']}, Detection Available: {network_context['auto_detection_available']}",
                'details': network_context
            })
            
            # Subnet suggestions test
            if validation_result['suggestions']:
                results.append({
                    'test': 'Subnet Suggestions',
                    'passed': True,
                    'message': f"Found {len(validation_result['suggestions'])} suggestion(s)",
                    'details': validation_result['suggestions']
                })
            else:
                results.append({
                    'test': 'Subnet Suggestions',
                    'passed': False,
                    'message': 'No subnet suggestions available',
                    'details': []
                })
            
            # IP format validation
            import ipaddress
            try:
                ip = ipaddress.ip_address(ip_address)
                results.append({
                    'test': 'IP Format Validation',
                    'passed': True,
                    'message': f'Valid {ip.version} address: {ip}',
                    'details': {
                        'version': f'IPv{ip.version}',
                        'is_private': ip.is_private,
                        'is_loopback': ip.is_loopback,
                        'is_multicast': ip.is_multicast
                    }
                })
            except ValueError as e:
                results.append({
                    'test': 'IP Format Validation',
                    'passed': False,
                    'message': f'Invalid IP format: {e}',
                    'details': {}
                })
        
        except Exception as e:
            results.append({
                'test': 'Error',
                'passed': False,
                'message': f'Test failed: {e}',
                'details': {}
            })
        
        return results