from django.contrib import admin
from .models import AnalysedFile, URLAnalysis, ContactMessage

@admin.register(AnalysedFile)
class AnalysedFileAdmin(admin.ModelAdmin):
    list_display = ('filename', 'file_type', 'risk_category', 'risk_score', 'created_at')
    list_filter = ('risk_category', 'file_type', 'created_at')
    search_fields = ('filename', 'risk_explanation')
    readonly_fields = ('created_at',)
    fieldsets = (
        ('Basic Information', {
            'fields': ('file', 'filename', 'file_type', 'created_at')
        }),
        ('Analysis Results', {
            'fields': ('risk_score', 'risk_category', 'risk_explanation')
        }),
        ('Extracted Data', {
            'fields': ('metadata', 'emails_found', 'urls_found', 'ips_found')
        }),
    )


@admin.register(URLAnalysis)
class URLAnalysisAdmin(admin.ModelAdmin):
    list_display = ('url', 'user', 'risk_category', 'risk_score', 'created_at')
    list_filter = ('risk_category', 'created_at')
    search_fields = ('url', 'analysis_result', 'user__username')
    readonly_fields = ('created_at',)
    fieldsets = (
        ('Scan Information', {
            'fields': ('user', 'url', 'created_at')
        }),
        ('Threat Assessment', {
            'fields': ('risk_score', 'risk_category', 'analysis_result')
        }),
    )


@admin.register(ContactMessage)
class ContactMessageAdmin(admin.ModelAdmin):
    list_display = ('name', 'email', 'subject', 'created_at')
    list_filter = ('created_at',)
    search_fields = ('name', 'email', 'subject', 'message')
    readonly_fields = ('created_at',)
