from django.urls import include, path

from utilities.urls import get_model_urls

from . import views  # noqa: F401 - registers the model views

APP = 'netbox_fortigate_importer'

urlpatterns = [
    path('fortigates/', include(get_model_urls(APP, 'fortigatebinding', detail=False))),
    path('fortigates/<int:pk>/', include(get_model_urls(APP, 'fortigatebinding'))),
    # Outside runs/, so the menu does not highlight Import Runs as well.
    path('upload/', views.ImportRunUploadView.as_view(), name='importrun_upload'),
    # The page's address before 0.12.0, kept for bookmarks and scripts.
    path('runs/upload/', views.ImportRunUploadView.as_view()),
    path('runs/', include(get_model_urls(APP, 'importrun', detail=False))),
    path('runs/<int:pk>/', include(get_model_urls(APP, 'importrun'))),
    path('changes/<int:pk>/', include(get_model_urls(APP, 'plannedchange'))),
]
