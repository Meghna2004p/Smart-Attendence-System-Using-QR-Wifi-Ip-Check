"""
Django management command to auto-detect and configure campus subnets.

Usage:
    python manage.py detect_subnets --scan              # Scan and display detected subnets
    python manage.py detect_subnets --auto-add          # Auto-add high-confidence subnets
    python manage.py detect_subnets --interactive       # Interactive subnet configuration
    python manage.py detect_subnets --export            # Export network info to JSON
    python manage.py detect_subnets --current-config    # Show current subnet configuration
"""

import json
from django.core.management.base import BaseCommand, CommandError
from django.conf import settings
from attendance.network_utils import NetworkDetector, get_current_ip_config
from attendance.models import CampusSubnet


class Command(BaseCommand):
    help = 'Auto-detect and configure campus subnets for attendance validation'

    def add_arguments(self, parser):
        parser.add_argument(
            '--scan',
            action='store_true',
            help='Scan and display detected subnets without making changes'
        )
        
        parser.add_argument(
            '--auto-add',
            action='store_true',
            help='Automatically add high-confidence detected subnets'
        )
        
        parser.add_argument(
            '--interactive',
            action='store_true',
            help='Interactive mode for subnet configuration'
        )
        
        parser.add_argument(
            '--export',
            action='store_true',
            help='Export network information to JSON file'
        )
        
        parser.add_argument(
            '--current-config',
            action='store_true',
            help='Show current subnet configuration'
        )
        
        parser.add_argument(
            '--confidence',
            type=float,
            default=0.7,
            help='Confidence threshold for subnet detection (0.0-1.0, default: 0.7)'
        )
        
        parser.add_argument(
            '--export-file',
            type=str,
            help='Custom filename for network information export'
        )
        
        parser.add_argument(
            '--dry-run',
            action='store_true',
            help='Show what would be changed without actually making changes'
        )
        
        parser.add_argument(
            '--force',
            action='store_true',
            help='Force actions without confirmation prompts'
        )

    def handle(self, *args, **options):
        """Main command handler"""
        self.detector = NetworkDetector()
        self.options = options
        
        # Set verbosity level
        self.verbosity = options.get('verbosity', 1)
        
        # Validate confidence threshold
        confidence = options['confidence']
        if not 0.0 <= confidence <= 1.0:
            raise CommandError("Confidence threshold must be between 0.0 and 1.0")
        
        try:
            # Execute the appropriate action
            if options['current_config']:
                self.show_current_config()
            elif options['export']:
                self.export_network_info()
            elif options['scan']:
                self.scan_subnets()
            elif options['auto_add']:
                self.auto_add_subnets()
            elif options['interactive']:
                self.interactive_mode()
            else:
                self.show_help_and_scan()
        
        except KeyboardInterrupt:
            self.stdout.write(self.style.WARNING('\nOperation cancelled by user.'))
        except Exception as e:
            self.stderr.write(self.style.ERROR(f'Error: {e}'))
            if self.verbosity >= 2:
                import traceback
                traceback.print_exc()
            raise CommandError(f"Command failed: {e}")

    def show_help_and_scan(self):
        """Show help information and perform a basic scan"""
        self.stdout.write(self.style.SUCCESS('🌐 Smart Attendance - Subnet Auto-Detection'))
        self.stdout.write('')
        self.stdout.write('Available actions:')
        self.stdout.write('  --scan              Scan and display detected subnets')
        self.stdout.write('  --auto-add          Auto-add high-confidence subnets')
        self.stdout.write('  --interactive       Interactive configuration mode')
        self.stdout.write('  --export            Export network info to JSON')
        self.stdout.write('  --current-config    Show current configuration')
        self.stdout.write('')
        
        # Perform a basic scan
        self.stdout.write(self.style.WARNING('Performing basic network scan...'))
        self.scan_subnets()

    def show_current_config(self):
        """Display current subnet configuration"""
        self.stdout.write(self.style.SUCCESS('📋 Current Subnet Configuration'))
        self.stdout.write('=' * 50)
        
        # Show settings.py configuration
        self.stdout.write(self.style.HTTP_INFO('Settings.py subnets:'))
        if hasattr(settings, 'CAMPUS_SUBNETS'):
            for i, subnet in enumerate(settings.CAMPUS_SUBNETS, 1):
                self.stdout.write(f'  {i}. {subnet}')
        else:
            self.stdout.write('  No CAMPUS_SUBNETS defined in settings.py')
        
        self.stdout.write('')
        
        # Show database configuration
        self.stdout.write(self.style.HTTP_INFO('Database subnets:'))
        db_subnets = CampusSubnet.objects.all().order_by('name')
        
        if db_subnets:
            for subnet in db_subnets:
                status = '✅' if subnet.is_active else '❌'
                self.stdout.write(f'  {status} {subnet.name}: {subnet.subnet}')
                if subnet.description:
                    self.stdout.write(f'      {subnet.description}')
        else:
            self.stdout.write('  No subnets configured in database')
        
        self.stdout.write('')
        self.stdout.write(f'Total active subnets: {db_subnets.filter(is_active=True).count()}')

    def export_network_info(self):
        """Export network information to JSON file"""
        self.stdout.write(self.style.SUCCESS('📤 Exporting Network Information'))
        
        filename = self.options.get('export_file')
        result = self.detector.export_network_info(filename)
        
        self.stdout.write(result)
        
        if self.verbosity >= 2:
            # Show summary of exported data
            info = self.detector.get_system_network_info()
            self.stdout.write(f"Hostname: {info.get('hostname')}")
            self.stdout.write(f"Platform: {info.get('platform')}")
            self.stdout.write(f"Interfaces: {len(info.get('interfaces', []))}")
            self.stdout.write(f"Routes: {len(info.get('routes', []))}")

    def scan_subnets(self):
        """Scan and display detected subnets"""
        self.stdout.write(self.style.SUCCESS('🔍 Scanning Network Interfaces'))
        self.stdout.write('=' * 50)
        
        # Get system info
        if self.verbosity >= 2:
            info = self.detector.get_system_network_info()
            self.stdout.write(f"Hostname: {info['hostname']}")
            self.stdout.write(f"Platform: {info['platform']}")
            self.stdout.write('')
        
        # Get interfaces
        interfaces = self.detector.get_network_interfaces()
        
        if not interfaces:
            self.stdout.write(self.style.WARNING('No network interfaces detected.'))
            return
        
        # Display interfaces
        self.stdout.write(self.style.HTTP_INFO('Network Interfaces:'))
        for interface in interfaces:
            status = '🟢' if interface['is_active'] else '🔴'
            self.stdout.write(f'{status} {interface["name"]}')
            
            for addr in interface['addresses']:
                if addr['type'] == 'IPv4':
                    privacy = '🔒' if addr['is_private'] else '🌐'
                    self.stdout.write(f'    {privacy} IPv4: {addr["address"]}/{addr["prefix_length"]}')
                    self.stdout.write(f'         Subnet: {addr["subnet"]}')
        
        self.stdout.write('')
        
        # Detect campus subnets
        self.stdout.write(self.style.HTTP_INFO('Detected Campus Subnets:'))
        confidence = self.options['confidence']
        detected_subnets = self.detector.detect_campus_subnets(confidence)
        
        if not detected_subnets:
            self.stdout.write(self.style.WARNING(f'No subnets detected with confidence >= {confidence}'))
            self.stdout.write('Try lowering the confidence threshold with --confidence option')
            return
        
        for i, subnet in enumerate(detected_subnets, 1):
            confidence_bar = '█' * int(subnet['confidence'] * 10) + '░' * (10 - int(subnet['confidence'] * 10))
            self.stdout.write(f'{i}. {subnet["subnet"]} ({subnet["interface"]})')
            self.stdout.write(f'   Confidence: {subnet["confidence"]:.2f} [{confidence_bar}]')
            self.stdout.write(f'   Type: {subnet["network_type"].title()}')
            self.stdout.write(f'   Reasons: {", ".join(subnet["reasons"])}')
            self.stdout.write('')
        
        # Check against existing configuration
        self.check_against_existing(detected_subnets)

    def check_against_existing(self, detected_subnets):
        """Check detected subnets against existing configuration"""
        existing_subnets = set()
        
        # Add settings.py subnets
        if hasattr(settings, 'CAMPUS_SUBNETS'):
            existing_subnets.update(settings.CAMPUS_SUBNETS)
        
        # Add database subnets
        db_subnets = CampusSubnet.objects.filter(is_active=True)
        for subnet in db_subnets:
            existing_subnets.add(subnet.subnet)
        
        if existing_subnets:
            new_subnets = []
            existing_matches = []
            
            for detected in detected_subnets:
                if detected['subnet'] in existing_subnets:
                    existing_matches.append(detected['subnet'])
                else:
                    new_subnets.append(detected)
            
            if existing_matches:
                self.stdout.write(self.style.SUCCESS('✅ Already configured subnets:'))
                for subnet in existing_matches:
                    self.stdout.write(f'   {subnet}')
                self.stdout.write('')
            
            if new_subnets:
                self.stdout.write(self.style.WARNING('🆕 New subnets detected:'))
                for subnet in new_subnets:
                    self.stdout.write(f'   {subnet["subnet"]} (confidence: {subnet["confidence"]:.2f})')
                self.stdout.write('')
                self.stdout.write('Use --auto-add to automatically add high-confidence subnets')
                self.stdout.write('Use --interactive for manual configuration')

    def auto_add_subnets(self):
        """Automatically add high-confidence subnets"""
        self.stdout.write(self.style.SUCCESS('🤖 Auto-Adding Subnets'))
        self.stdout.write('=' * 40)
        
        dry_run = self.options['dry_run']
        force = self.options['force']
        
        if dry_run:
            self.stdout.write(self.style.WARNING('DRY RUN MODE - No changes will be made'))
            self.stdout.write('')
        
        # Get configuration results
        results = self.detector.auto_configure_subnets(apply_changes=False)
        
        if not results['success']:
            self.stderr.write(self.style.ERROR('Failed to detect subnets'))
            for warning in results['warnings']:
                self.stderr.write(f'  {warning}')
            return
        
        if not results['new_subnets']:
            self.stdout.write(self.style.SUCCESS('No new subnets to add - configuration is up to date'))
            return
        
        # Show what will be added
        self.stdout.write(self.style.HTTP_INFO('Subnets to be added:'))
        for subnet in results['new_subnets']:
            self.stdout.write(f'  ✨ {subnet["name"]}')
            self.stdout.write(f'     Subnet: {subnet["subnet"]}')
            self.stdout.write(f'     Confidence: {subnet["confidence"]:.2f}')
            self.stdout.write(f'     Reasons: {", ".join(subnet["reasons"])}')
            self.stdout.write('')
        
        # Confirm before adding
        if not dry_run and not force:
            confirm = input(f'Add {len(results["new_subnets"])} subnet(s) to database? [y/N]: ')
            if confirm.lower() != 'y':
                self.stdout.write(self.style.WARNING('Operation cancelled'))
                return
        
        if not dry_run:
            # Actually add the subnets
            final_results = self.detector.auto_configure_subnets(apply_changes=True)
            
            if final_results['success']:
                self.stdout.write(self.style.SUCCESS(f'✅ Successfully added {len(final_results["new_subnets"])} subnet(s)'))
                
                # Show any warnings
                for warning in final_results['warnings']:
                    self.stdout.write(self.style.WARNING(f'⚠️  {warning}'))
            else:
                self.stderr.write(self.style.ERROR('Failed to add subnets'))
        
        # Show recommendations
        if results['recommendations']:
            self.stdout.write('')
            self.stdout.write(self.style.HTTP_INFO('Recommendations:'))
            for rec in results['recommendations']:
                self.stdout.write(f'  💡 {rec}')

    def interactive_mode(self):
        """Interactive subnet configuration mode"""
        self.stdout.write(self.style.SUCCESS('🎯 Interactive Subnet Configuration'))
        self.stdout.write('=' * 50)
        
        while True:
            self.stdout.write('')
            self.stdout.write('Options:')
            self.stdout.write('  1. Scan network interfaces')
            self.stdout.write('  2. Show detected subnets')
            self.stdout.write('  3. Add subnet manually')
            self.stdout.write('  4. Auto-add high-confidence subnets')
            self.stdout.write('  5. Show current configuration')
            self.stdout.write('  6. Remove subnet')
            self.stdout.write('  7. Export network info')
            self.stdout.write('  8. Exit')
            
            try:
                choice = input('\nSelect option [1-8]: ').strip()
                
                if choice == '1':
                    self.scan_interfaces_interactive()
                elif choice == '2':
                    self.show_detected_subnets_interactive()
                elif choice == '3':
                    self.add_subnet_manually()
                elif choice == '4':
                    self.auto_add_interactive()
                elif choice == '5':
                    self.show_current_config()
                elif choice == '6':
                    self.remove_subnet_interactive()
                elif choice == '7':
                    self.export_network_info()
                elif choice == '8':
                    self.stdout.write(self.style.SUCCESS('Goodbye! 👋'))
                    break
                else:
                    self.stdout.write(self.style.WARNING('Invalid choice. Please select 1-8.'))
            
            except (EOFError, KeyboardInterrupt):
                self.stdout.write('')
                self.stdout.write(self.style.WARNING('Exiting interactive mode...'))
                break

    def scan_interfaces_interactive(self):
        """Scan interfaces in interactive mode"""
        self.stdout.write(self.style.HTTP_INFO('Scanning network interfaces...'))
        interfaces = self.detector.get_network_interfaces()
        
        if not interfaces:
            self.stdout.write(self.style.WARNING('No network interfaces found.'))
            return
        
        self.stdout.write(f'Found {len(interfaces)} interface(s):')
        for i, interface in enumerate(interfaces, 1):
            status = '🟢 Active' if interface['is_active'] else '🔴 Inactive'
            self.stdout.write(f'  {i}. {interface["name"]} ({status})')
            
            for addr in interface['addresses']:
                if addr['type'] == 'IPv4':
                    self.stdout.write(f'     IP: {addr["address"]}, Subnet: {addr["subnet"]}')

    def show_detected_subnets_interactive(self):
        """Show detected subnets in interactive mode"""
        confidence = float(input('Enter confidence threshold (0.0-1.0, default 0.7): ') or '0.7')
        
        detected = self.detector.detect_campus_subnets(confidence)
        
        if not detected:
            self.stdout.write(self.style.WARNING('No subnets detected with the specified confidence.'))
            return
        
        self.stdout.write(f'Detected {len(detected)} subnet(s):')
        for i, subnet in enumerate(detected, 1):
            self.stdout.write(f'  {i}. {subnet["subnet"]} (confidence: {subnet["confidence"]:.2f})')
            self.stdout.write(f'     Interface: {subnet["interface"]}, Type: {subnet["network_type"]}')

    def add_subnet_manually(self):
        """Add subnet manually in interactive mode"""
        self.stdout.write(self.style.HTTP_INFO('Manual subnet addition:'))
        
        try:
            subnet = input('Enter subnet in CIDR format (e.g., 192.168.1.0/24): ').strip()
            name = input('Enter descriptive name: ').strip()
            description = input('Enter description (optional): ').strip()
            
            if not subnet or not name:
                self.stdout.write(self.style.ERROR('Subnet and name are required.'))
                return
            
            # Validate subnet format
            import ipaddress
            ipaddress.ip_network(subnet, strict=False)
            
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
                self.stdout.write(self.style.SUCCESS(f'✅ Added subnet: {subnet}'))
            else:
                self.stdout.write(self.style.WARNING(f'Subnet {subnet} already exists.'))
        
        except ValueError as e:
            self.stdout.write(self.style.ERROR(f'Invalid subnet format: {e}'))
        except Exception as e:
            self.stdout.write(self.style.ERROR(f'Error adding subnet: {e}'))

    def auto_add_interactive(self):
        """Auto-add subnets in interactive mode"""
        self.stdout.write(self.style.HTTP_INFO('Auto-adding high-confidence subnets...'))
        
        results = self.detector.auto_configure_subnets(apply_changes=False)
        
        if not results['new_subnets']:
            self.stdout.write(self.style.SUCCESS('No new subnets to add.'))
            return
        
        self.stdout.write(f'Found {len(results["new_subnets"])} new subnet(s):')
        for subnet in results['new_subnets']:
            self.stdout.write(f'  • {subnet["subnet"]} (confidence: {subnet["confidence"]:.2f})')
        
        confirm = input('Add these subnets? [y/N]: ')
        if confirm.lower() == 'y':
            final_results = self.detector.auto_configure_subnets(apply_changes=True)
            if final_results['success']:
                self.stdout.write(self.style.SUCCESS('✅ Subnets added successfully!'))
            else:
                self.stdout.write(self.style.ERROR('Failed to add some subnets.'))

    def remove_subnet_interactive(self):
        """Remove subnet in interactive mode"""
        subnets = CampusSubnet.objects.all().order_by('name')
        
        if not subnets:
            self.stdout.write(self.style.WARNING('No subnets to remove.'))
            return
        
        self.stdout.write('Current subnets:')
        subnet_list = list(subnets)
        for i, subnet in enumerate(subnet_list, 1):
            status = '✅' if subnet.is_active else '❌'
            self.stdout.write(f'  {i}. {status} {subnet.name}: {subnet.subnet}')
        
        try:
            choice = int(input(f'Select subnet to remove [1-{len(subnet_list)}]: '))
            if 1 <= choice <= len(subnet_list):
                subnet = subnet_list[choice - 1]
                confirm = input(f'Remove "{subnet.name}" ({subnet.subnet})? [y/N]: ')
                if confirm.lower() == 'y':
                    subnet.delete()
                    self.stdout.write(self.style.SUCCESS('✅ Subnet removed.'))
                else:
                    self.stdout.write('Operation cancelled.')
            else:
                self.stdout.write(self.style.ERROR('Invalid selection.'))
        except (ValueError, IndexError):
            self.stdout.write(self.style.ERROR('Invalid input.'))