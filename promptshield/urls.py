from django.contrib import admin
from django.urls import include, path

urlpatterns = [
    path('admin/', admin.site.urls),
    path('target/', include('target_app.urls')),   # Dev A: sample vulnerable LLM/RAG app
    path('', include('dashboard.urls')),           # Dev B: testing platform UI
]
