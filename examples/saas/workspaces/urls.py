from django.urls import path

from workspaces import views

urlpatterns = [
    path("projects/", views.project_list, name="project-list"),
    path("projects/<int:project_id>/", views.project_detail, name="project-detail"),
    path("projects/<int:project_id>/rename/", views.project_rename, name="project-rename"),
    path("invoices/", views.invoice_list, name="invoice-list"),
]
