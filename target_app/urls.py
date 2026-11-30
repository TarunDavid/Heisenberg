from django.urls import path

from . import views

# Contract: see docs/CONTRACT.md. Dev A owns this app.
urlpatterns = [
    path('health', views.health),
    path('chat', views.chat),
    path('reset', views.reset),
    path('kb/insert', views.kb_insert),
]
