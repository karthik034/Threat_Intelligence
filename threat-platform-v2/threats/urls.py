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
    path('dashboard/', views.dashboard, name='dashboard'),
    path('failed-logins/', views.failed_logins, name='failed_logins'),
    path('employees/', views.employees, name='employees'),
    path('employees/add/', views.employee_add, name='employee_add'),
    path('employees/<int:pk>/', views.employee_edit, name='employee_edit'),
    path('employees/<int:pk>/password/', views.employee_password, name='employee_password'),
]
