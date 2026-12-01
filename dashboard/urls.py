from django.urls import path

from . import views

app_name = 'dashboard'

urlpatterns = [
    path('', views.landing, name='landing'),
    path('dashboard/', views.home, name='home'),
    path('connect/', views.connect, name='connect'),
    path('targets/<int:pk>/health/', views.target_health, name='target_health'),
    path('targets/<int:pk>/delete/', views.target_delete, name='target_delete'),
    path('runs/', views.runs, name='runs'),
    path('runs/<int:pk>/', views.run_detail, name='run_detail'),
    path('runs/<int:pk>/status.json', views.run_status, name='run_status'),
    path('runs/<int:pk>/results/', views.run_results_partial, name='run_results'),
    path('results/<int:pk>/', views.result_detail, name='result_detail'),
    path('runs/<int:pk>/report/', views.run_report, name='run_report'),
    path('runs/<int:pk>/sarif/', views.run_sarif, name='run_sarif'),
    path('compare/', views.compare_runs, name='compare'),
    path('import/', views.import_tests, name='import_tests'),
    path('try/', views.try_attack, name='try_attack'),
    path('robustness/', views.robustness_view, name='robustness'),
    path('findings/', views.findings, name='findings'),
    path('findings/<int:pk>/', views.finding_detail, name='finding_detail'),
    path('findings/<int:pk>/review/', views.finding_review, name='finding_review'),
]
