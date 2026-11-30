from django.http import HttpResponse


def home(request):
    return HttpResponse('PromptShield AI dashboard: skeleton is up.')
