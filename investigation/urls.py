from django.urls import path
from . import views

app_name = 'investigation'

urlpatterns = [
    path('', views.DashboardView.as_view(), name='dashboard'),
    path('analyze/', views.FileUploadView.as_view(), name='analyze'),
    path('url-analyzer/', views.URLAnalyzerView.as_view(), name='url_analyzer'),
    path('url-analyzer/<int:pk>/', views.URLAnalysisResultView.as_view(), name='url_analysis_result'),
    path('detail/<int:pk>/', views.ResultDetailView.as_view(), name='result_detail'),
    path('signup/', views.SignupView.as_view(), name='signup'),
    path('profile/', views.ProfileView.as_view(), name='profile'),
    path('password-change/', views.CustomPasswordChangeView.as_view(), name='password_change'),
    path('about/', views.AboutView.as_view(), name='about'),
    path('contact/', views.ContactView.as_view(), name='contact'),
    
    # Admin Routes
    path('admin-login/', views.CustomAdminLoginView.as_view(), name='admin_login'),
    path('admin-dashboard/', views.AdminDashboardView.as_view(), name='admin_dashboard'),
    path('admin-users/', views.AdminUserListView.as_view(), name='admin_users'),
    path('admin-user/<int:pk>/', views.AdminUserDetailView.as_view(), name='admin_user_detail'),
    path('admin-user/<int:pk>/toggle-block/', views.AdminToggleBlockUserView.as_view(), name='admin_toggle_block_user'),
    path('admin-user/<int:pk>/delete/', views.AdminDeleteUserView.as_view(), name='admin_delete_user'),
    path('admin-reports/', views.AdminReportListView.as_view(), name='admin_reports'),
    path('admin-report/<int:pk>/', views.AdminReportDetailView.as_view(), name='admin_report_detail'),
    path('admin-search-history/', views.AdminSearchHistoryView.as_view(), name='admin_search_history'),
]
