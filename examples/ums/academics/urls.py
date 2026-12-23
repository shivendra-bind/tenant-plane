from django.urls import path

from academics import views

urlpatterns = [
    path("offerings/", views.offering_list, name="offering-list"),
    path("offerings/<int:offering_id>/", views.offering_detail, name="offering-detail"),
    path("offerings/<int:offering_id>/roster/", views.offering_roster, name="offering-roster"),
    path(
        "offerings/<int:offering_id>/enrollments/<int:enrollment_id>/grade/",
        views.grade_update,
        name="grade-update",
    ),
    path("enrollments/", views.enrollment_list, name="enrollment-list"),
    path("enrollments/<int:enrollment_id>/", views.enrollment_detail, name="enrollment-detail"),
]
