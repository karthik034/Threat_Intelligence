from django.contrib.auth.views import LoginView, LogoutView
from django.urls import path

from . import views
from .forms import LoginForm

urlpatterns = [
    path('', views.home, name='home'),
    path('login/', LoginView.as_view(authentication_form=LoginForm, redirect_authenticated_user=True), name='login'),
    path('logout/', LogoutView.as_view(), name='logout'),
    path('password/', views.ChangePassword.as_view(), name='password_change'),
    path('check/', views.check, name='check'),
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
    path('failed-logins/', views.failed_logins, name='failed_logins'),
    path('employees/', views.employees, name='employees'),
    path('employees/add/', views.employee_add, name='employee_add'),
    path('employees/<int:pk>/', views.employee_edit, name='employee_edit'),
    path('employees/<int:pk>/password/', views.employee_password, name='employee_password'),
]
