from django.core.management.base import BaseCommand
from investigation.models import AnalysedFile
from django.utils import timezone

class Command(BaseCommand):
    help = 'Populates the database with dummy forensic analysis results.'

    def handle(self, *args, **options):
        # Create Dummy Analyzed Files
        dummy_data = [
            {
                "filename": "suspicious_config.env",
                "file_type": ".env",
                "risk_score": 95,
                "risk_category": "HIGH",
                "risk_explanation": "Extremely high entropy detected. Potential private keys or secrets found in file content.",
                "metadata": {"size": "450 bytes", "author": "admin", "permissions": "0600"},
                "emails_found": ["admin@darknet.org"],
                "urls_found": ["http://secret-proxy.com"],
                "ips_found": ["185.22.11.1"]
            },
            {
                "filename": "evidence_image.jpg",
                "file_type": ".jpg",
                "risk_score": 30,
                "risk_category": "LOW",
                "risk_explanation": "Standard image file with common EXIF metadata. No suspicious patterns found.",
                "metadata": {"camera": "iPhone 13", "location": "40.7128° N, 74.0060° W", "size": "2.4 MB"},
                "emails_found": [],
                "urls_found": [],
                "ips_found": []
            },
            {
                "filename": "log_report.txt",
                "file_type": ".txt",
                "risk_score": 60,
                "risk_category": "MEDIUM",
                "risk_explanation": "Multiple IP addresses from flagged regions detected in log sequences.",
                "metadata": {"size": "15 KB", "timestamp": "2026-03-20T10:00:00"},
                "emails_found": ["sysadmin@corp.com"],
                "urls_found": ["https://malicious-update.net"],
                "ips_found": ["103.212.11.4", "45.1.2.3"]
            }
        ]

        for data in dummy_data:
            AnalysedFile.objects.get_or_create(
                filename=data['filename'],
                defaults={
                    "file_type": data['file_type'],
                    "risk_score": data['risk_score'],
                    "risk_category": data['risk_category'],
                    "risk_explanation": data['risk_explanation'],
                    "metadata": data['metadata'],
                    "emails_found": data['emails_found'],
                    "urls_found": data['urls_found'],
                    "ips_found": data['ips_found'],
                }
            )
        
        self.stdout.write(self.style.SUCCESS('Successfully seeded dummy forensic data!'))
