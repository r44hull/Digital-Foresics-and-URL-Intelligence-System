from django.db import models
from django.utils import timezone
from django.contrib.auth.models import User

class AnalysedFile(models.Model):
    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name='analysed_files', null=True, blank=True)
    RISK_LEVELS = [
        ('LOW', 'Low Risk'),
        ('MEDIUM', 'Medium Risk'),
        ('HIGH', 'High Risk'),
    ]

    file = models.FileField(upload_to='uploads/%Y/%m/%d/')
    filename = models.CharField(max_length=255)
    file_type = models.CharField(max_length=50)
    
    # Analysis results
    risk_score = models.IntegerField(default=0)
    risk_category = models.CharField(max_length=10, choices=RISK_LEVELS, default='LOW')
    risk_explanation = models.TextField(blank=True)
    
    # Detailed metadata stored as JSON
    metadata = models.JSONField(default=dict)
    
    # Detected patterns
    emails_found = models.JSONField(default=list)
    urls_found = models.JSONField(default=list)
    ips_found = models.JSONField(default=list)
    
    created_at = models.DateTimeField(default=timezone.now)

    def __str__(self):
        return f"{self.filename} - {self.risk_category}"

    class Meta:
        ordering = ['-created_at']

class UserActivity(models.Model):
    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name='activities', null=True, blank=True)
    file_uploaded = models.CharField(max_length=255)
    file_type = models.CharField(max_length=50)
    timestamp = models.DateTimeField(default=timezone.now)
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    status = models.CharField(max_length=50, default='Pending')

    def __str__(self):
        return f"{self.user} - {self.file_uploaded} - {self.status}"

    class Meta:
        ordering = ['-timestamp']

class SearchHistory(models.Model):
    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name='search_histories', null=True, blank=True)
    query = models.CharField(max_length=255)
    result_summary = models.TextField()
    risk_score = models.IntegerField(default=0)
    created_at = models.DateTimeField(default=timezone.now)

    def __str__(self):
        return f"{self.user} searched {self.query}"

    class Meta:
        ordering = ['-created_at']

class Report(models.Model):
    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name='reports', null=True, blank=True)
    file = models.ForeignKey(AnalysedFile, on_delete=models.CASCADE, related_name='reports', null=True, blank=True)
    risk_class = models.CharField(max_length=50)
    score = models.IntegerField(default=0)
    detailed_result = models.JSONField(default=dict)
    created_at = models.DateTimeField(default=timezone.now)

    def __str__(self):
        return f"Report for {self.file} by {self.user}"

    class Meta:
        ordering = ['-created_at']


class URLAnalysis(models.Model):
    RISK_LEVELS = [
        ('LOW', 'Low Risk'),
        ('MEDIUM', 'Medium Risk'),
        ('HIGH', 'High Risk'),
    ]

    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name='url_analyses')
    url = models.URLField(max_length=2048)
    risk_score = models.IntegerField(default=0)
    risk_category = models.CharField(max_length=10, choices=RISK_LEVELS, default='LOW')
    analysis_result = models.TextField(blank=True)
    created_at = models.DateTimeField(default=timezone.now)

    def __str__(self):
        return f"{self.url} - {self.risk_category}"

    class Meta:
        ordering = ['-created_at']
        verbose_name_plural = 'URL analyses'


class ContactMessage(models.Model):
    name = models.CharField(max_length=255)
    email = models.EmailField()
    subject = models.CharField(max_length=255)
    message = models.TextField()
    created_at = models.DateTimeField(default=timezone.now)

    def __str__(self):
        return f"Message from {self.name} - {self.subject}"

    class Meta:
        ordering = ['-created_at']
