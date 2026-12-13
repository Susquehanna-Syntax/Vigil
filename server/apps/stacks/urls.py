from django.urls import path

from . import git_views, registries, views, views_edge

urlpatterns = [
    path("", views.stack_index, name="stack-index"),
    path("edge/<uuid:host_id>/", views_edge.edge_host, name="stack-edge-host"),
    path("adopt/", views.stack_adopt, name="stack-adopt"),
    path("validate/", views.stack_validate, name="stack-validate"),
    path("git-credentials/", git_views.git_credential_index, name="stack-git-credentials"),
    path("git-credentials/<uuid:cred_id>/", git_views.git_credential_detail,
         name="stack-git-credential-detail"),
    path("registries/", registries.registry_index, name="stack-registries"),
    path("registries/<uuid:cred_id>/", registries.registry_detail, name="stack-registry-detail"),
    path("<uuid:stack_id>/", views.stack_detail, name="stack-detail"),
    path("<uuid:stack_id>/revisions/", views.stack_revisions, name="stack-revisions"),
    path("<uuid:stack_id>/revisions/prune/", views.stack_revisions_prune, name="stack-revisions-prune"),
    path("<uuid:stack_id>/revisions/<int:number>/", views.stack_revision_name, name="stack-revision-name"),
    path("<uuid:stack_id>/env/reveal/", views.stack_env_reveal, name="stack-env-reveal"),
    path("<uuid:stack_id>/deploy/", views.stack_deploy, name="stack-deploy"),
    path("<uuid:stack_id>/pull/", git_views.stack_pull, name="stack-pull"),
    path("<uuid:stack_id>/remove/", views.stack_remove, name="stack-remove"),
    path("<uuid:stack_id>/domains/", views_edge.domains, name="stack-domains"),
    path("<uuid:stack_id>/domains/<uuid:domain_id>/", views_edge.domain_detail,
         name="stack-domain-detail"),
]
