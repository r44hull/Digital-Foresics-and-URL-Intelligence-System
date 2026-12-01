from django.views.generic import ListView, DetailView, CreateView, TemplateView, View, FormView
from django.urls import reverse_lazy
from django.contrib.auth.mixins import LoginRequiredMixin, UserPassesTestMixin
from django.contrib.auth.forms import UserCreationForm
from django.contrib.auth.views import LoginView, LogoutView
from django.shortcuts import get_object_or_404, redirect
from django.contrib.auth.models import User
from .models import AnalysedFile, UserActivity, SearchHistory, Report, URLAnalysis, ContactMessage
from .forms import URLAnalysisForm
from .utils import perform_forensic_analysis, analyze_url
import os

class DashboardView(LoginRequiredMixin, ListView):
    model = AnalysedFile
    template_name = 'investigation/dashboard.html'
    context_object_name = 'results'

    def get_queryset(self):
        qs = AnalysedFile.objects.filter(user=self.request.user).order_by('-created_at')
        
        # Risk Category Filter
        risk = self.request.GET.get('risk')
        if risk in ['HIGH', 'MEDIUM', 'LOW']:
            qs = qs.filter(risk_category=risk)
            
        # File Extension Filter
        ext = self.request.GET.get('ext')
        if ext:
            if not ext.startswith('.'):
                ext = '.' + ext
            qs = qs.filter(file_type=ext.lower())
            
        # Search Query
        q = self.request.GET.get('q')
        if q:
            qs = qs.filter(filename__icontains=q)
            
        return qs

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        full_qs = AnalysedFile.objects.filter(user=self.request.user)
        context['total_files'] = full_qs.count()
        context['high_risk_count'] = full_qs.filter(risk_category='HIGH').count()
        context['url_scans_count'] = URLAnalysis.objects.filter(user=self.request.user).count()
        
        # Current filters
        context['selected_risk'] = self.request.GET.get('risk', '')
        context['selected_ext'] = self.request.GET.get('ext', '')
        context['search_query'] = self.request.GET.get('q', '')
        
        # Unique file extensions (remove empty and dots for display)
        raw_exts = full_qs.values_list('file_type', flat=True).distinct()
        context['file_types'] = sorted([e for e in raw_exts if e])
        return context

class ResultDetailView(LoginRequiredMixin, DetailView):
    model = AnalysedFile
    template_name = 'investigation/result_detail.html'
    context_object_name = 'result'

    def get_queryset(self):
        return AnalysedFile.objects.filter(user=self.request.user)

class FileUploadView(LoginRequiredMixin, CreateView):
    model = AnalysedFile
    fields = ['file']
    template_name = 'investigation/analyze_form.html'
    success_url = reverse_lazy('investigation:dashboard')

    def form_valid(self, form):
        obj = form.save(commit=False)
        obj.user = self.request.user
        obj.filename = form.cleaned_data['file'].name
        obj.file_type = os.path.splitext(obj.filename)[1].lower()
        obj.save()

        # Real Forensic Analysis
        file_path = obj.file.path
        if os.path.exists(file_path):
            analysis = perform_forensic_analysis(file_path)
            obj.risk_score = analysis['risk_score']
            obj.risk_category = analysis['risk_category']
            obj.risk_explanation = analysis['risk_explanation']
            obj.metadata = analysis['metadata']
            obj.emails_found = analysis['emails']
            obj.urls_found = analysis['urls']
            obj.ips_found = analysis['ips']
            obj.save()

            # Log Activity
            ip_addr = self.request.META.get('REMOTE_ADDR')
            UserActivity.objects.create(
                user=self.request.user,
                file_uploaded=obj.filename,
                file_type=obj.file_type,
                ip_address=ip_addr,
                status='Processed'
            )
            # Log Search History
            SearchHistory.objects.create(
                user=self.request.user,
                query=obj.filename,
                result_summary=analysis.get('risk_explanation', 'Analyzed successfully.')[:100],
                risk_score=analysis.get('risk_score', 0)
            )
            # Log Report
            Report.objects.create(
                user=self.request.user,
                file=obj,
                risk_class=analysis.get('risk_category', 'UNKNOWN'),
                score=analysis.get('risk_score', 0),
                detailed_result=analysis
            )
        
        return super().form_valid(form)


class URLAnalyzerView(LoginRequiredMixin, FormView):
    form_class = URLAnalysisForm
    template_name = 'investigation/url_analyzer.html'

    def form_valid(self, form):
        url = form.cleaned_data['url']
        result = analyze_url(url)

        analysis = URLAnalysis.objects.create(
            user=self.request.user,
            url=result['url'],
            risk_score=result['risk_score'],
            risk_category=result['risk_category'],
            analysis_result=result['analysis_result'],
        )

        SearchHistory.objects.create(
            user=self.request.user,
            query=result['url'][:255],
            result_summary=(
                f"{result['risk_category']} risk ({result['risk_score']}%) — URL threat scan"
            )[:255],
            risk_score=result['risk_score'],
        )

        return redirect('investigation:url_analysis_result', pk=analysis.pk)


class URLAnalysisResultView(LoginRequiredMixin, DetailView):
    model = URLAnalysis
    template_name = 'investigation/url_analysis_result.html'
    context_object_name = 'analysis'

    def get_queryset(self):
        return URLAnalysis.objects.filter(user=self.request.user)


class SignupView(CreateView):
    form_class = UserCreationForm
    template_name = 'registration/signup.html'
    success_url = reverse_lazy('login')

# ==========================================
# ADMIN CONTROL SYSTEM VIEWS
# ==========================================

class AdminRequiredMixin(UserPassesTestMixin):
    def test_func(self):
        return self.request.user.is_authenticated and self.request.user.is_staff

class CustomAdminLoginView(LoginView):
    template_name = 'custom_admin/login.html'
    
    def get_success_url(self):
        if self.request.user.is_staff:
            return reverse_lazy('investigation:admin_dashboard')
        return reverse_lazy('investigation:dashboard')

class AdminDashboardView(AdminRequiredMixin, TemplateView):
    template_name = 'custom_admin/dashboard.html'
    
    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        # Stats
        context['total_users'] = User.objects.count()
        context['total_scans'] = AnalysedFile.objects.count()
        context['total_reports'] = Report.objects.count()
        context['active_users'] = User.objects.filter(is_active=True).count()
        context['total_url_scans'] = URLAnalysis.objects.count()
        context['high_risk_urls'] = URLAnalysis.objects.filter(risk_category='HIGH').count()
        context['recent_url_scans'] = URLAnalysis.objects.select_related('user').order_by('-created_at')[:10]
        
        # All Data as requested
        context['users'] = User.objects.order_by('-date_joined')
        context['activities'] = UserActivity.objects.select_related('user').order_by('-timestamp')
        context['reports'] = Report.objects.select_related('user', 'file').order_by('-created_at')
        context['search_history'] = SearchHistory.objects.select_related('user').order_by('-created_at')
        context['contact_messages'] = ContactMessage.objects.order_by('-created_at')
        return context

class AdminUserListView(AdminRequiredMixin, ListView):
    model = User
    template_name = 'custom_admin/users.html'
    context_object_name = 'users'
    paginate_by = 20
    
    def get_queryset(self):
        qs = User.objects.all().order_by('-date_joined')
        
        # Active Status Filter
        status = self.request.GET.get('status')
        if status == 'active':
            qs = qs.filter(is_active=True)
        elif status == 'blocked':
            qs = qs.filter(is_active=False)
            
        # Role Filter
        role = self.request.GET.get('role')
        if role == 'staff':
            qs = qs.filter(is_staff=True)
        elif role == 'customer':
            qs = qs.filter(is_staff=False)
            
        # Search Query
        q = self.request.GET.get('q')
        if q:
            qs = qs.filter(username__icontains=q) | qs.filter(email__icontains=q)
            
        return qs

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        context['selected_status'] = self.request.GET.get('status', '')
        context['selected_role'] = self.request.GET.get('role', '')
        context['search_query'] = self.request.GET.get('q', '')
        return context

class AdminUserDetailView(AdminRequiredMixin, DetailView):
    model = User
    template_name = 'custom_admin/user_detail.html'
    context_object_name = 'target_user'
    
    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        user_obj = self.get_object()
        context['uploads'] = AnalysedFile.objects.filter(user=user_obj).order_by('-created_at')
        context['searches'] = SearchHistory.objects.filter(user=user_obj).order_by('-created_at')
        context['reports'] = Report.objects.filter(user=user_obj).order_by('-created_at')
        return context

class AdminToggleBlockUserView(AdminRequiredMixin, View):
    def post(self, request, pk, *args, **kwargs):
        user = get_object_or_404(User, pk=pk)
        # Prevent admin from blocking themselves
        if user != request.user:
            user.is_active = not user.is_active
            user.save()
        return redirect('investigation:admin_users')

class AdminDeleteUserView(AdminRequiredMixin, View):
    def post(self, request, pk, *args, **kwargs):
        user = get_object_or_404(User, pk=pk)
        if user != request.user:
            user.delete()
        return redirect('investigation:admin_users')

class AdminReportListView(AdminRequiredMixin, ListView):
    model = Report
    template_name = 'custom_admin/reports.html'
    context_object_name = 'reports'
    paginate_by = 20
    
    def get_queryset(self):
        qs = Report.objects.select_related('user', 'file').order_by('-created_at')
        
        # Risk Class Filter (High/Medium/Low)
        risk = self.request.GET.get('risk')
        if risk in ['HIGH', 'MEDIUM', 'LOW']:
            qs = qs.filter(risk_class=risk)
            
        # User Filter
        username = self.request.GET.get('username')
        if username:
            qs = qs.filter(user__username__icontains=username)
            
        # Search Query (filename search)
        q = self.request.GET.get('q')
        if q:
            qs = qs.filter(file__filename__icontains=q)
            
        return qs

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        context['selected_risk'] = self.request.GET.get('risk', '')
        context['selected_username'] = self.request.GET.get('username', '')
        context['search_query'] = self.request.GET.get('q', '')
        return context

class AdminReportDetailView(AdminRequiredMixin, DetailView):
    model = Report
    template_name = 'custom_admin/report_detail.html'
    context_object_name = 'report'
    
    def get_queryset(self):
        return Report.objects.select_related('user', 'file')

class AdminSearchHistoryView(AdminRequiredMixin, ListView):
    model = SearchHistory
    template_name = 'custom_admin/search_history.html'
    context_object_name = 'history'
    paginate_by = 20
    
    def get_queryset(self):
        return SearchHistory.objects.select_related('user').order_by('-created_at')


from django.views.generic import UpdateView
from django.contrib.auth.views import PasswordChangeView
from django.contrib.messages.views import SuccessMessageMixin
from .forms import UserProfileForm

class ProfileView(LoginRequiredMixin, SuccessMessageMixin, UpdateView):
    model = User
    form_class = UserProfileForm
    template_name = 'investigation/profile.html'
    success_url = reverse_lazy('investigation:profile')
    success_message = "Your profile has been updated successfully."

    def get_object(self, queryset=None):
        return self.request.user

class CustomPasswordChangeView(LoginRequiredMixin, SuccessMessageMixin, PasswordChangeView):
    template_name = 'investigation/password_change.html'
    success_url = reverse_lazy('investigation:profile')
    success_message = "Your password has been changed successfully."


from django.views.generic import TemplateView, CreateView
from .models import ContactMessage
from .forms import ContactForm

class AboutView(TemplateView):
    template_name = 'investigation/about.html'

class ContactView(SuccessMessageMixin, CreateView):
    model = ContactMessage
    form_class = ContactForm
    template_name = 'investigation/contact.html'
    success_url = reverse_lazy('investigation:contact')
    success_message = "Your inquiry has been logged successfully. Forensic Nexus response team will reach out to you shortly."


