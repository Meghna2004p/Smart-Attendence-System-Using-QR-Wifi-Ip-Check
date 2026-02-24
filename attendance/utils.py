import hashlib
import secrets
import ipaddress
from datetime import datetime, timedelta
from django.conf import settings
from django.utils import timezone
import qrcode
from io import BytesIO
import base64

def generate_qr_token(session_id, timestamp=None):
    """Generate a unique, secure token for QR codes"""
    if timestamp is None:
        timestamp = timezone.now()
    
    # Create a unique token using session ID, timestamp, and a random component
    random_component = secrets.token_urlsafe(16)
    token_data = f"{session_id}-{timestamp.isoformat()}-{random_component}"
    
    # Hash the token for security
    token_hash = hashlib.sha256(token_data.encode()).hexdigest()
    return token_hash

def create_qr_code(data, size=10, border=4):
    """Create QR code image and return base64 encoded string"""
    qr = qrcode.QRCode(
        version=1,
        error_correction=qrcode.constants.ERROR_CORRECT_L,
        box_size=size,
        border=border,
    )
    qr.add_data(data)
    qr.make(fit=True)
    
    img = qr.make_image(fill_color="black", back_color="white")
    
    # Convert to base64 for embedding in HTML
    buffer = BytesIO()
    img.save(buffer, format='PNG')
    img_str = base64.b64encode(buffer.getvalue()).decode()
    
    return img_str

def validate_campus_subnet(ip_address):
    """Validate if IP address is within campus subnet ranges"""
    try:
        user_ip = ipaddress.ip_address(ip_address)
        
        # Check against configured campus subnets
        for subnet_str in settings.CAMPUS_SUBNETS:
            subnet = ipaddress.ip_network(subnet_str, strict=False)
            if user_ip in subnet:
                return True
        
        # Also check against database subnets
        from .models import CampusSubnet
        active_subnets = CampusSubnet.objects.filter(is_active=True)
        
        for campus_subnet in active_subnets:
            try:
                subnet = ipaddress.ip_network(campus_subnet.subnet, strict=False)
                if user_ip in subnet:
                    return True
            except ValueError:
                continue  # Skip invalid subnet configurations
        
        return False
    except ValueError:
        return False  # Invalid IP address

def get_client_ip(request):
    """Extract client IP address from request"""
    x_forwarded_for = request.META.get('HTTP_X_FORWARDED_FOR')
    if x_forwarded_for:
        ip = x_forwarded_for.split(',')[0]
    else:
        ip = request.META.get('REMOTE_ADDR')
    return ip

def get_user_agent(request):
    """Extract user agent from request"""
    return request.META.get('HTTP_USER_AGENT', '')

def get_network_context(request):
    """Get comprehensive network context for a request"""
    client_ip = get_client_ip(request)
    user_agent = get_user_agent(request)
    
    context = {
        'ip_address': client_ip,
        'user_agent': user_agent,
        'subnet_valid': validate_campus_subnet(client_ip),
        'is_private_ip': False,
        'detected_network': None,
        'auto_detection_available': True
    }
    
    try:
        import ipaddress
        ip = ipaddress.ip_address(client_ip)
        context['is_private_ip'] = ip.is_private
        
        # Try to detect which network this IP belongs to
        from .network_utils import NetworkDetector
        detector = NetworkDetector()
        interfaces = detector.get_network_interfaces()
        
        for interface in interfaces:
            if not interface['is_active']:
                continue
                
            for addr_info in interface['addresses']:
                if addr_info['type'] != 'IPv4':
                    continue
                
                try:
                    network = ipaddress.ip_network(addr_info['subnet'])
                    if ip in network:
                        context['detected_network'] = {
                            'interface': interface['name'],
                            'subnet': addr_info['subnet'],
                            'network_address': addr_info['network'],
                            'is_active': interface['is_active']
                        }
                        break
                except ValueError:
                    continue
    
    except Exception as e:
        context['auto_detection_available'] = False
        context['detection_error'] = str(e)
    
    return context

def is_token_valid(token, session_id, max_age_minutes=None):
    """Validate if a token is still valid for the given session"""
    if max_age_minutes is None:
        max_age_minutes = settings.QR_CODE_EXPIRY_MINUTES
    
    try:
        from .models import AttendanceSession
        session = AttendanceSession.objects.get(id=session_id)
        
        # Check if token matches
        if session.qr_token != token:
            return False
        
        # Check if session is still active
        if not session.is_active():
            return False
        
        # Check token expiry
        now = timezone.now()
        if now > session.qr_expires_at:
            return False
        
        return True
    except AttendanceSession.DoesNotExist:
        return False

def update_session_qr_token(session):
    """Generate and update QR token for a session"""
    new_token = generate_qr_token(session.id)
    expiry_time = timezone.now() + timedelta(minutes=settings.QR_CODE_EXPIRY_MINUTES)
    
    session.qr_token = new_token
    session.qr_expires_at = expiry_time
    session.save()
    
    return new_token

def validate_and_suggest_subnet(ip_address, auto_add_if_detected=False):
    """Validate IP and suggest subnet configuration if needed"""
    result = {
        'is_valid': False,
        'subnet_found': None,
        'suggestions': [],
        'auto_added': False,
        'existing_match': None
    }
    
    # First check existing validation
    if validate_campus_subnet(ip_address):
        result['is_valid'] = True
        
        # Find which subnet matched
        try:
            user_ip = ipaddress.ip_address(ip_address)
            
            # Check settings subnets
            for subnet_str in settings.CAMPUS_SUBNETS:
                try:
                    subnet = ipaddress.ip_network(subnet_str, strict=False)
                    if user_ip in subnet:
                        result['existing_match'] = subnet_str
                        break
                except ValueError:
                    continue
            
            # Check database subnets
            if not result['existing_match']:
                from .models import CampusSubnet
                active_subnets = CampusSubnet.objects.filter(is_active=True)
                
                for campus_subnet in active_subnets:
                    try:
                        subnet = ipaddress.ip_network(campus_subnet.subnet, strict=False)
                        if user_ip in subnet:
                            result['existing_match'] = campus_subnet.subnet
                            break
                    except ValueError:
                        continue
        except ValueError:
            pass
        
        return result
    
    # IP not valid - try to find suggestions
    try:
        from .network_utils import NetworkDetector, validate_ip_with_detection
        
        # Try auto-detection with current network interfaces
        is_valid, subnet_added = validate_ip_with_detection(ip_address, auto_add_if_detected)
        
        if is_valid:
            result['is_valid'] = True
            if subnet_added:
                result['auto_added'] = True
                result['subnet_found'] = subnet_added
        
        # Generate suggestions for manual configuration
        detector = NetworkDetector()
        detected_subnets = detector.detect_campus_subnets(confidence_threshold=0.5)
        
        user_ip = ipaddress.ip_address(ip_address)
        
        for subnet_info in detected_subnets:
            try:
                network = ipaddress.ip_network(subnet_info['subnet'])
                if user_ip in network:
                    result['suggestions'].append({
                        'subnet': subnet_info['subnet'],
                        'interface': subnet_info['interface'],
                        'confidence': subnet_info['confidence'],
                        'network_type': subnet_info['network_type'],
                        'reason': 'IP matches detected network interface'
                    })
                else:
                    # Suggest nearby networks
                    if subnet_info['confidence'] > 0.7:
                        result['suggestions'].append({
                            'subnet': subnet_info['subnet'],
                            'interface': subnet_info['interface'],
                            'confidence': subnet_info['confidence'],
                            'network_type': subnet_info['network_type'],
                            'reason': 'High-confidence network detected on system'
                        })
            except ValueError:
                continue
    
    except Exception as e:
        result['detection_error'] = str(e)
    
    return result

def get_subnet_recommendations():
    """Get subnet configuration recommendations for the system"""
    recommendations = {
        'current_config': [],
        'detected_networks': [],
        'suggestions': [],
        'warnings': [],
        'success': False
    }
    
    try:
        from .network_utils import suggest_subnet_configuration
        from .models import CampusSubnet
        
        # Get current configuration
        current_subnets = list(CampusSubnet.objects.filter(is_active=True).values(
            'name', 'subnet', 'description', 'created_at'
        ))
        recommendations['current_config'] = current_subnets
        
        # Get auto-detection suggestions
        detection_results = suggest_subnet_configuration()
        
        if detection_results['success']:
            recommendations['detected_networks'] = detection_results['detected_subnets']
            recommendations['suggestions'] = detection_results['new_subnets']
            recommendations['warnings'].extend(detection_results['warnings'])
            recommendations['success'] = True
            
            # Add actionable recommendations
            if detection_results['new_subnets']:
                high_confidence = [s for s in detection_results['new_subnets'] if s['confidence'] > 0.8]
                if high_confidence:
                    recommendations['suggestions'].insert(0, {
                        'type': 'auto_add',
                        'message': f'Consider auto-adding {len(high_confidence)} high-confidence subnet(s)',
                        'action': 'Run: python manage.py detect_subnets --auto-add'
                    })
            
            if not current_subnets:
                recommendations['warnings'].append(
                    'No subnets configured in database. Consider running subnet detection.'
                )
        else:
            recommendations['warnings'].append('Network detection failed')
    
    except Exception as e:
        recommendations['warnings'].append(f'Error getting recommendations: {e}')
    
    return recommendations

def monitor_network_usage(session_id=None, hours_back=24):
    """Monitor network usage patterns for better subnet detection"""
    usage_stats = {
        'ip_addresses': {},
        'subnets': {},
        'validation_stats': {
            'valid': 0,
            'invalid': 0,
            'total': 0
        },
        'recommendations': []
    }
    
    try:
        from .models import AttendanceRecord, AttendanceSession
        from collections import defaultdict
        import ipaddress
        
        # Get recent attendance records
        time_threshold = timezone.now() - timedelta(hours=hours_back)
        
        queryset = AttendanceRecord.objects.filter(
            marked_at__gte=time_threshold
        ).select_related('session__course')
        
        if session_id:
            queryset = queryset.filter(session_id=session_id)
        
        records = queryset.values(
            'ip_address', 'location_verified', 'session__title', 'marked_at'
        )
        
        ip_counts = defaultdict(int)
        subnet_usage = defaultdict(list)
        
        for record in records:
            ip = record['ip_address']
            ip_counts[ip] += 1
            
            usage_stats['validation_stats']['total'] += 1
            
            if record['location_verified']:
                usage_stats['validation_stats']['valid'] += 1
            else:
                usage_stats['validation_stats']['invalid'] += 1
                
                # Try to determine which subnet this invalid IP belongs to
                try:
                    user_ip = ipaddress.ip_address(ip)
                    from .network_utils import NetworkDetector
                    detector = NetworkDetector()
                    interfaces = detector.get_network_interfaces()
                    
                    for interface in interfaces:
                        for addr_info in interface['addresses']:
                            if addr_info['type'] != 'IPv4':
                                continue
                            try:
                                network = ipaddress.ip_network(addr_info['subnet'])
                                if user_ip in network:
                                    subnet_usage[addr_info['subnet']].append({
                                        'ip': ip,
                                        'timestamp': record['marked_at'],
                                        'session': record['session__title'],
                                        'interface': interface['name']
                                    })
                                    break
                            except ValueError:
                                continue
                except ValueError:
                    continue
        
        usage_stats['ip_addresses'] = dict(ip_counts)
        usage_stats['subnets'] = dict(subnet_usage)
        
        # Generate recommendations based on usage patterns
        if usage_stats['validation_stats']['invalid'] > 0:
            invalid_ratio = usage_stats['validation_stats']['invalid'] / usage_stats['validation_stats']['total']
            
            if invalid_ratio > 0.1:  # More than 10% invalid
                usage_stats['recommendations'].append(
                    f'High invalid IP ratio ({invalid_ratio:.1%}). Consider running subnet detection.'
                )
            
            # Check for frequently used invalid subnets
            frequent_subnets = [(subnet, len(usage)) for subnet, usage in subnet_usage.items() if len(usage) > 1]
            
            if frequent_subnets:
                frequent_subnets.sort(key=lambda x: x[1], reverse=True)
                top_subnet = frequent_subnets[0]
                
                usage_stats['recommendations'].append(
                    f'Subnet {top_subnet[0]} has {top_subnet[1]} invalid attempts. Consider adding to allowed subnets.'
                )
    
    except Exception as e:
        usage_stats['error'] = str(e)
    
    return usage_stats
