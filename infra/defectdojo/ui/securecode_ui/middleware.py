"""Send the native dashboard entry to the scoped SecureCode overview."""
from django.http import HttpResponseRedirect
from django.urls import reverse
from django.utils.deprecation import MiddlewareMixin


class DashboardRedirect(MiddlewareMixin):
    def process_view(self, request, view_func, view_args, view_kwargs):
        if (request.method in ('GET', 'HEAD') and request.resolver_match
                and request.resolver_match.url_name == 'view_finding'
                and request.GET.get('technical') != '1'):
            finding_id = view_kwargs.get('finding_id') or (view_args[0] if view_args else None)
            if finding_id is not None:
                return HttpResponseRedirect(reverse('securecode_review_problem', args=(finding_id,)))
        if request.method in ('GET','HEAD') and request.resolver_match and request.resolver_match.url_name == 'dashboard':
            return HttpResponseRedirect(reverse('securecode_overview'))
        return None
