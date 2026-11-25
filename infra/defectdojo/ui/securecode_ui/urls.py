from django.urls import path


def _view(name):
    def dispatch(request, *args, **kwargs):
        from . import views

        return getattr(views, name)(request, *args, **kwargs)

    return dispatch


urlpatterns = [
    path("securecode/projects/<int:product_id>/cases/", _view("case_groups"), name="securecode_case_groups"),
    path("securecode/help/", _view("help_page"), name="securecode_help"),
    path("securecode/problems/<int:finding_id>/review/", _view("review_problem"), name="securecode_review_problem"),
    path("securecode/projects/<int:product_id>/commits/<str:commit_key>/runs/<str:run_key>/observations/",
         _view("observations"), name="securecode_observations"),
    path("securecode/overview/", _view("overview"), name="securecode_overview"),
    path("securecode/", _view("inbox"), name="securecode_inbox"),
    path("securecode/projects/<int:product_id>/commits/<str:commit_key>/runs/<str:run_key>/archive/",
         _view("archive_report"), name="securecode_archive_report"),
    path("securecode/projects/", _view("projects"), name="securecode_projects"),
    path("securecode/projects/<int:product_id>/", _view("project"), name="securecode_project"),
    path("securecode/projects/<int:product_id>/commits/<str:commit_key>/",
         _view("commit"), name="securecode_commit"),
    path("securecode/projects/<int:product_id>/commits/<str:commit_key>/runs/<str:run_key>/",
         _view("run"), name="securecode_run"),
    path("securecode/projects/<int:product_id>/commits/<str:commit_key>/runs/<str:run_key>/findings/<str:scanner_key>/",
         _view("findings"), name="securecode_findings"),
    path("securecode/checks/", _view("checks"), name="securecode_checks"),
]
