from django.contrib.auth.views import LoginView, LogoutView
from django.urls import path

from . import api, views
from .forms import LoginForm

urlpatterns = [
    path('', views.home, name='home'),
    path('guide/', views.guide, name='guide'),
    path('login/', LoginView.as_view(authentication_form=LoginForm, redirect_authenticated_user=True), name='login'),
    path('logout/', LogoutView.as_view(), name='logout'),
    path('password/', views.ChangePassword.as_view(), name='password_change'),
    path('check/', views.check, name='check'),
    path('check/<int:pk>/details/', views.check_details, name='check_details'),
    path('log/', views.shared_log, name='log'),
    path('log/export/', views.log_export, name='log_export'),
    path('reports/', views.reports, name='reports'),
    path('reports/add/', views.report_add, name='report_add'),
    path('reports/export/', views.reports_export, name='reports_export'),
    path('reports/<int:pk>/', views.report, name='report'),
    path('reports/<int:pk>/review/', views.report_review, name='report_review'),
    path('reports/<int:pk>/share/', views.report_share, name='report_share'),
    path('alerts/', views.alerts, name='alerts'),
    path('lists/', views.rules, name='rules'),
    path('lists/<int:pk>/delete/', views.rule_delete, name='rule_delete'),
    path('dashboard/', views.dashboard, name='dashboard'),
    path('dashboard/data/', views.dashboard_data, name='dashboard_data'),
    path('feeds/', views.feed_list, name='feeds'),
    path('feeds/<int:pk>/', views.feed_events, name='feed'),
    path('feeds/<int:pk>/action/', views.feed_action, name='feed_action'),
    path('api/', views.api_keys, name='api_keys'),
    path('api/keys/<int:pk>/delete/', views.api_key_delete, name='api_key_delete'),
    path('api/v1/check', api.check, name='api_check'),
    path('api/v1/reports', api.reports, name='api_reports'),
    path('api/v1/log', api.log, name='api_log'),
    path('api/v1/indicators', api.indicators, name='api_indicators'),
    path('api/v1/stats', api.statistics, name='api_stats'),
    path('failed-logins/', views.failed_logins, name='failed_logins'),
    path('employees/', views.employees, name='employees'),
    path('employees/add/', views.employee_add, name='employee_add'),
    path('employees/<int:pk>/', views.employee_edit, name='employee_edit'),
    path('employees/<int:pk>/password/', views.employee_password, name='employee_password'),
]
