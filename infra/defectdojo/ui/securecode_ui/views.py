"""SecureCode navigation over DefectDojo's current products and import history."""
from collections import defaultdict
import re
import json
from urllib.parse import urlsplit

from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.core.paginator import Paginator
from django.db.models import Q
from django.db.models.functions import Substr
from django.http import Http404
from django.shortcuts import get_object_or_404, render
from django.urls import reverse

from dojo.authorization.authorization import user_has_permission
from dojo.authorization.roles_permissions import Permissions
from dojo.models import Finding, Product, Test, Test_Import, Test_Import_Finding_Action


PROJECT_METADATA_FIELDS = {"id", "repository", "responsible_team", "default_branch"}
SAFE_RUN_ID = re.compile(r"^[A-Za-z0-9._-]{1,120}$")
SEVERITIES = ("Critical", "High", "Medium", "Low", "Info")
STATUS_LABELS = {
    "open": "Активная",
    "under_review": "На проверке",
    "fixed": "Исправлена",
    "false_positive": "Ложное срабатывание",
    "risk_accepted": "Риск принят",
    "inactive": "Неактивная",
    "duplicate": "Дубликат",
    "out_of_scope": "Вне области",
}
SCANNER_LABELS = {
    "sast": "OpenGrep / SAST",
    "sca": "Trivy / SCA",
    "secrets": "Gitleaks / Secrets",
    "findsecbugs": "FindSecBugs",
    "dast": "ZAP / DAST",
    "context": "SecureCode / API policies",
    "other": "Другие сканеры",
}
SECURECODE_PRODUCT_TYPE = "SecureCode"


def _provenance(row):
    description = getattr(row.test, "description", "") or ""
    if not description.startswith("securecode-provenance-v1\n"):
        return {}
    try:
        data = json.loads(description.split("\n", 1)[1])
        if not isinstance(data, dict) or data.get("commit") != row.commit_hash:
            return {}
        result = {k: v for k, v in data.items() if isinstance(v, (str, int))}
        for key in ("pipeline_url", "job_url"):
            value = result.get(key)
            if value:
                parsed = urlsplit(str(value))
                if not ((parsed.scheme == "https" or parsed.scheme == "http" and parsed.hostname in ("127.0.0.1", "localhost")) and parsed.hostname and not parsed.username and not parsed.password and not parsed.query and not parsed.fragment):
                    result.pop(key, None)
        if result.get('change_title'):
            result['commit_subject'] = result.get('subject', '')
            result['subject'] = result['change_title']
        return result
    except (ValueError, TypeError):
        return {}


def _signal_delta(previous, current):
    return {"new": len(current - previous), "retained": len(current & previous),
            "absent": len(previous - current)}


def _comparison(user, all_imports, selected):
    """Compare saved signal sets, never infer remediation or commit ancestry."""
    meta = _provenance(selected[0])
    required = ("profile", "rules_sha256")
    if meta.get("scan_status") != "complete" or not all(meta.get(k) for k in required):
        return None
    latest_ids = _current_import_ids(all_imports)
    if not all(row.pk in latest_ids for row in selected):
        return None
    selected_time = min(row.created for row in selected)
    candidates = [rows for rows in _group_runs(all_imports).values()
                  if max(row.created for row in rows) < selected_time
                  and all(row.branch_tag == selected[0].branch_tag for row in rows)]
    if not candidates:
        return None
    previous = max(candidates, key=lambda rows: max(row.created for row in rows))
    previous_meta = _provenance(previous[0])
    if previous_meta.get("scan_status") != "complete" or any(previous_meta.get(k) != meta[k] for k in required):
        return None
    if not all(row.pk in latest_ids for row in previous):
        return None
    if {_scanner(row.test)[0] for row in previous} != {_scanner(row.test)[0] for row in selected}:
        return None
    def identities(rows):
        result = set()
        for finding in Finding.objects.filter(test_id__in={row.test_id for row in rows}, archived_at__isnull=True).select_related("test").defer("test__description"):
            if not user_has_permission(user, finding, Permissions.Finding_View):
                continue
            result.add((_scanner(finding.test)[0], finding.vuln_id_from_tool or finding.title,
                        finding.file_path, finding.line, finding.component_name, finding.component_version))
        return result
    result = _signal_delta(identities(previous), identities(selected))
    result["previous_commit"] = previous[0].commit_hash
    return result


def _metadata(product):
    values = {}
    for line in (product.description or "").splitlines():
        key, separator, value = line.partition(": ")
        if separator and key in PROJECT_METADATA_FIELDS:
            values[key] = value
    return values


def _can_view_product(user, product):
    return user_has_permission(user, product, Permissions.Product_View)


def _visible_products(user):
    return [
        product for product in Product.objects.filter(
            archived_at__isnull=True,
            prod_type__name=SECURECODE_PRODUCT_TYPE,
        ).order_by("name", "id")
        if _can_view_product(user, product)
    ]


def _get_product(request, product_id):
    product = get_object_or_404(
        Product,
        pk=product_id,
        archived_at__isnull=True,
        prod_type__name=SECURECODE_PRODUCT_TYPE,
    )
    if not _can_view_product(request.user, product):
        raise PermissionDenied
    return product


def _visible_imports(user, product):
    imports = (
        Test_Import.objects.filter(
            test__engagement__product=product,
            test__archived_at__isnull=True,
            archived_at__isnull=True,
        )
        .exclude(test__title__startswith="SecureCode SAST Problems v1")
        .select_related("test", "test__engagement")
        .order_by("-created", "-id")
    )
    return [
        row for row in imports
        if user_has_permission(user, row.test, Permissions.Test_View)
    ]


def _commit_key(test_import):
    commit_hash = str(test_import.commit_hash or "")
    if re.fullmatch(r"[a-fA-F0-9]{7,128}", commit_hash):
        return commit_hash
    return f"unknown-{test_import.pk}"


def _run_key(test_import):
    build_id = str(test_import.build_id or "")
    if SAFE_RUN_ID.fullmatch(build_id):
        return build_id
    return f"import-{test_import.pk}"


def _current_import_ids(imports):
    latest = {}
    for row in sorted(imports, key=lambda item: (item.created, item.pk)):
        latest[row.test_id] = row.pk
    return set(latest.values())


def _scanner(test):
    value = f"{test.scan_type or ''} {test.title or ''}".lower()
    if "securecode-context" in value:
        key = "context"
    elif "zap scan" in value or "dast-" in value:
        key = "dast"
    elif "findsecbugs" in value:
        key = "findsecbugs"
    elif "semgrep" in value or "opengrep" in value:
        key = "sast"
    elif "trivy" in value:
        key = "sca"
    elif "gitleaks" in value:
        key = "secrets"
    else:
        key = "other"
    return key, SCANNER_LABELS[key]


def _status(finding):
    if finding.risk_accepted:
        from django.utils import timezone
        manager=getattr(finding,'risk_acceptance_set',None)
        acceptances=list(manager.all()) if manager is not None else []
        if acceptances and all(a.expiration_date and a.expiration_date<=timezone.now() for a in acceptances):
            return 'under_review', 'Срок принятия риска истёк — требуется разбор'
        return "risk_accepted", STATUS_LABELS["risk_accepted"]
    if finding.false_p:
        return "false_positive", STATUS_LABELS["false_positive"]
    if finding.duplicate:
        return "duplicate", STATUS_LABELS["duplicate"]
    if finding.out_of_scope:
        return "out_of_scope", STATUS_LABELS["out_of_scope"]
    if finding.is_mitigated:
        return "fixed", STATUS_LABELS["fixed"]
    if not finding.active:
        return "inactive", STATUS_LABELS["inactive"]
    if finding.under_review:
        return "under_review", STATUS_LABELS["under_review"]
    return "open", STATUS_LABELS["open"]


def _product_summary(user, product):
    visible_imports = _visible_imports(user, product)
    latest_import = max((row.created for row in visible_imports), default=None)
    latest_test_ids = {row.test_id for row in _latest_run_imports(visible_imports)}
    current_findings = Finding.objects.filter(
        test_id__in=latest_test_ids,
        test__archived_at__isnull=True,
        archived_at__isnull=True,
        active=True,
        duplicate=False,
    ).select_related("test").defer("test__description")
    visible_findings = sum(
        user_has_permission(user, finding.test, Permissions.Test_View)
        and user_has_permission(user, finding, Permissions.Finding_View)
        for finding in current_findings
    )
    return {
        "product": product,
        "metadata": _metadata(product),
        "last_import": latest_import,
        "active_findings": visible_findings,
    }


def _group_runs(imports):
    groups = {}
    for row in imports:
        key = (_commit_key(row), _run_key(row))
        groups.setdefault(key, []).append(row)
    return groups


def _latest_run_imports(imports):
    groups = _group_runs(imports)
    if not groups:
        return []
    return max(
        groups.values(),
        key=lambda rows: max((row.created, row.pk) for row in rows),
    )


def _scanner_groups(imports, current_import_ids):
    groups = {}
    for row in imports:
        key, label = _scanner(row.test)
        group = groups.setdefault(key, {
            "key": key,
            "label": label,
            "imports": [],
            "is_current": True,
        })
        group["imports"].append(row)
    for group in groups.values():
        latest_by_test = {
            row.test_id: row.pk for row in group["imports"]
            if row.pk in current_import_ids
        }
        group["is_current"] = {
            row.test_id for row in group["imports"]
        } == set(latest_by_test)
    return sorted(groups.values(), key=lambda item: (item["key"], item["label"]))


@login_required
def projects(request):
    include_tests = request.GET.get('include_tests') == '1'
    visible = _visible_products(request.user)
    if not include_tests:
        visible = [p for p in visible if not _metadata(p).get('id','').startswith('ui-acceptance-')]
    summaries = [_product_summary(request.user, product) for product in visible]
    query = request.GET.get("q", "").strip()
    if query:
        needle = query.casefold()
        summaries = [
            item for item in summaries
            if needle in item["product"].name.casefold()
            or needle in item["metadata"].get("repository", "").casefold()
            or needle in item["metadata"].get("responsible_team", "").casefold()
        ]
    return render(request, "securecode/projects.html", {
        "projects": summaries,
        "include_tests": include_tests,
        "query": query,
    })


@login_required
def project(request, product_id):
    selected_product = _get_product(request, product_id)
    imports = _visible_imports(request.user, selected_product)
    from .dashboard import metrics, card_signal_counts
    from .work_queue import RESOLVED
    default_branch = _metadata(selected_product).get('default_branch') or 'main'
    queue, project_warnings, _ = _queue_data(request.user, [selected_product])
    queue = [g for g in queue if g['product']==selected_product.pk and g['branch']==default_branch]
    opened = [g for g in queue if g['status'] not in RESOLVED]
    from .case_cards import summarize_cases
    from .case_cards import sca_totals
    project_sca=sca_totals([g for g in opened if g['scanner']=='sca'])
    category_count=len(summarize_cases(opened))
    scanner_rows=[]
    for key,label in SCANNER_LABELS.items():
        rows=[g for g in opened if g['scanner']==key]
        if rows:
            totals=card_signal_counts(rows)
            if key=='sca':totals['cards']=sca_totals(rows)['components']
            scanner_rows.append(dict(key=key,label=label,**totals))
    latest = next((r for r in imports if r.branch_tag==default_branch),None)
    commits = {}
    for row in imports:
        key = _commit_key(row)
        item = commits.setdefault(key, {
            "key": key,
            "sha": row.commit_hash,
            "branch": row.branch_tag,
            "imports": [],
            "runs": set(),
            "branches": set(),
            "last_import": row.created,
            "meta": _provenance(row),
        })
        item["imports"].append(row)
        item["runs"].add(_run_key(row))
        if row.branch_tag:
            item["branches"].add(row.branch_tag)
        item["last_import"] = max(item["last_import"], row.created)
        if not item["branch"] and row.branch_tag:
            item["branch"] = row.branch_tag
    commit_rows = sorted(commits.values(), key=lambda item: item["last_import"], reverse=True)
    query = request.GET.get("q", "").strip()
    if query:
        needle = query.casefold()
        commit_rows = [item for item in commit_rows if needle in " ".join([
            str(item["sha"] or ""), " ".join(item["branches"]),
            str(item["meta"].get("author", "")), str(item["meta"].get("subject", "")),
        ]).casefold()]
    for item in commit_rows:
        item["branch"] = ", ".join(sorted(item["branches"]))
    page_obj = Paginator(commit_rows, 50).get_page(request.GET.get("page"))
    return render(request, "securecode/project.html", {
        "project_sca": project_sca, "project_metrics": _card_metrics(queue), "project_category_count": category_count, "project_scanners": scanner_rows,
        "default_branch": default_branch, "project_warnings": project_warnings,
        "last_project_run": reverse('securecode_run', args=(selected_product.pk,_commit_key(latest),_run_key(latest))) if latest else None,
        "last_project_at": latest.created if latest else None,
        "product": selected_product,
        "metadata": _metadata(selected_product),
        "commits": page_obj,
        "page_obj": page_obj,
        "query": query,
        "history_available": bool(imports),
    })


@login_required
def commit(request, product_id, commit_key):
    selected_product = _get_product(request, product_id)
    imports = [
        row for row in _visible_imports(request.user, selected_product)
        if _commit_key(row) == commit_key
    ]
    if not imports:
        raise Http404
    run_groups = _group_runs(imports)
    runs = []
    for (stored_commit_key, run_key), rows in run_groups.items():
        runs.append({
            "key": run_key,
            "commit_key": stored_commit_key,
            "build_id": rows[0].build_id,
            "meta": _provenance(rows[0]),
            "branch": next((row.branch_tag for row in rows if row.branch_tag), ""),
            "imports": rows,
            "imported_at": max(row.created for row in rows),
        })
    runs.sort(key=lambda item: item["imported_at"], reverse=True)
    return render(request, "securecode/commit.html", {
        "product": selected_product,
        "commit_key": commit_key,
        "sha": imports[0].commit_hash,
        "meta": _provenance(imports[0]),
        "runs": runs,
    })


@login_required
def run(request, product_id, commit_key, run_key):
    selected_product = _get_product(request, product_id)
    product_imports = _visible_imports(request.user, selected_product)
    imports = [
        row for row in product_imports
        if _commit_key(row) == commit_key and _run_key(row) == run_key
    ]
    if not imports:
        raise Http404
    current_import_ids = _current_import_ids(product_imports)
    scanner_groups = _scanner_groups(imports, current_import_ids)
    for group in scanner_groups:
        group["tests"] = sorted({row.test_id for row in group["imports"]})
        group["count"] = Finding.objects.filter(test_id__in=group["tests"], archived_at__isnull=True).count() if group["is_current"] else None
        group["card_count"] = group["count"]
        if group['key']=='sast' and group['is_current']:
            linked_ids={x['finding_id'] for x in _observation_links(group['imports'])}
            linked=Finding.objects.filter(pk__in=linked_ids,test__engagement__product=selected_product,archived_at__isnull=True).select_related('test')
            group['card_count']=sum(user_has_permission(request.user,f,Permissions.Finding_View) for f in linked) if linked_ids else None
        group['unit']='случаев' if group['key']=='sast' else 'записей'
        if group['key']=='sca' and group['is_current']:
            from .case_cards import sca_totals
            candidates=Finding.objects.filter(test_id__in=group['tests'],archived_at__isnull=True).select_related('test')
            records=[_sca_row(f,selected_product.pk) for f in candidates if user_has_permission(request.user,f,Permissions.Finding_View)]
            group['sca']=sca_totals(records);group['card_count']=group['sca']['components'];group['unit']='компонентов'
        group["finding_url"] = reverse("securecode_findings", args=(
            selected_product.pk, commit_key, run_key, group["key"],
        )) if group["is_current"] else None
        group["test_links"] = [
            {
                "id": test_id,
                "url": reverse("view_test", args=(test_id,)),
                "history_url": reverse("view_test", args=(test_id,)) + "#import_history",
            }
            for test_id in group["tests"]
        ]
    return render(request, "securecode/run.html", {
        "product": selected_product,
        "commit_key": commit_key,
        "sha": imports[0].commit_hash,
        "run_key": run_key,
        "meta": _provenance(imports[0]),
        "build_id": imports[0].build_id,
        "branch": next((row.branch_tag for row in imports if row.branch_tag), ""),
        "imported_at": max(row.created for row in imports),
        "scanner_groups": scanner_groups,
        "comparison": _comparison(request.user, product_imports, imports),
        "historical_only": not any(group["is_current"] for group in scanner_groups),
    })


@login_required
def checks(request):
    rows = []
    for product in _visible_products(request.user):
        imports = _visible_imports(request.user, product)
        for (commit_key, run_key), run_imports in _group_runs(imports).items():
            scanner_labels = {
                key: label for key, label in (_scanner(row.test) for row in run_imports)
            }
            rows.append({
                "product": product,
                "commit_key": commit_key,
                "sha": run_imports[0].commit_hash,
                "run_key": run_key,
                "build_id": run_imports[0].build_id,
                "meta": _provenance(run_imports[0]),
                "branch": next((row.branch_tag for row in run_imports if row.branch_tag), ""),
                "imported_at": max(row.created for row in run_imports),
                "scanners": [scanner_labels[key] for key in sorted(scanner_labels)],
                "url": reverse("securecode_run", args=(product.pk, commit_key, run_key)),
                "archived": _archived(run_imports),
                "can_archive": all(user_has_permission(request.user, r.test, Permissions.Test_Edit) for r in run_imports),
                "archive_url": reverse("securecode_archive_report", args=(product.pk, commit_key, run_key)),
            })
    archived_view = request.GET.get("archive") == "1"
    rows = [row for row in rows if row["archived"] == archived_view]
    rows.sort(key=lambda item: item["imported_at"], reverse=True)
    query = request.GET.get("q", "").strip()
    if query:
        needle = query.casefold()
        rows = [
            item for item in rows
            if needle in item["product"].name.casefold()
            or needle in str(item["sha"] or "").casefold()
            or needle in str(item["branch"] or "").casefold()
        ]
    page_obj = Paginator(rows, 50).get_page(request.GET.get("page"))
    return render(request, "securecode/checks.html", {
        "page_obj": page_obj,
        "query": query,
        "archive_view": archived_view,
    })


@login_required
def findings(request, product_id, commit_key, run_key, scanner_key):
    selected_product = _get_product(request, product_id)
    product_imports = _visible_imports(request.user, selected_product)
    current_import_ids = _current_import_ids(product_imports)
    imports = [
        row for row in product_imports
        if _commit_key(row) == commit_key
        and _run_key(row) == run_key
        and _scanner(row.test)[0] == scanner_key
    ]
    if not imports:
        raise Http404
    current_imports = [row for row in imports if row.pk in current_import_ids]
    if {row.test_id for row in current_imports} != {row.test_id for row in imports}:
        return render(request, "securecode/findings.html", {
            "product": selected_product,
            "commit_key": commit_key,
            "run_key": run_key,
            "scanner_label": _scanner(imports[0].test)[1],
            "historical_only": True,
            "groups": [],
            "page_obj": None,
            "query": "",
            "severity_filter": "",
            "status_filter": "",
            "severities": SEVERITIES,
            "statuses": STATUS_LABELS,
        })
    tests = list({row.test_id: row.test for row in current_imports}.values())
    for test in tests:
        if not user_has_permission(request.user, test, Permissions.Test_View):
            raise PermissionDenied
    findings_queryset = (
        Finding.objects.filter(
            test__in=tests,
            archived_at__isnull=True,
        )
        .select_related("test").defer("test__description")
        .order_by("severity", "title", "id")
    )

    severity_filter = request.GET.get("severity", "")
    if severity_filter in SEVERITIES:
        findings_queryset = findings_queryset.filter(severity=severity_filter)
    else:
        severity_filter = ""

    status_filter = request.GET.get("status", "")
    if scanner_key in ("sast", "secrets"):
        if status_filter not in STATUS_LABELS:
            status_filter = ""
    elif status_filter == "open":
        findings_queryset = findings_queryset.filter(
            active=True, duplicate=False, risk_accepted=False,
            false_p=False, is_mitigated=False, out_of_scope=False,
        )
    elif status_filter == "under_review":
        findings_queryset = findings_queryset.filter(active=True, under_review=True)
    elif status_filter == "fixed":
        findings_queryset = findings_queryset.filter(is_mitigated=True)
    elif status_filter == "false_positive":
        findings_queryset = findings_queryset.filter(false_p=True)
    elif status_filter == "risk_accepted":
        findings_queryset = findings_queryset.filter(risk_accepted=True)
    elif status_filter == "inactive":
        findings_queryset = findings_queryset.filter(active=False)
    elif status_filter == "duplicate":
        findings_queryset = findings_queryset.filter(duplicate=True)
    elif status_filter == "out_of_scope":
        findings_queryset = findings_queryset.filter(out_of_scope=True)
    elif status_filter:
        status_filter = ""

    query = request.GET.get("q", "").strip()
    if query:
        findings_queryset = findings_queryset.filter(
            Q(title__icontains=query)
            | Q(vuln_id_from_tool__icontains=query)
            | Q(cve__icontains=query)
            | Q(file_path__icontains=query)
        )

    visible_findings = [
        finding for finding in findings_queryset
        if user_has_permission(request.user, finding, Permissions.Finding_View)
    ]
    if scanner_key=='sca':
        from .case_cards import summarize_cases,sca_totals
        records=[_sca_row(f,selected_product.pk) for f in visible_findings]
        cards=summarize_cases(records);page=Paginator(cards,20).get_page(request.GET.get('page'))
        return render(request,'securecode/sca_findings.html',dict(product=selected_product,commit_key=commit_key,run_key=run_key,
            page_obj=page,sca= sca_totals(records),query=query,severity_filter=severity_filter,status_filter=status_filter,
            severities=SEVERITIES,statuses=STATUS_LABELS))
    linked_cases = {}
    case_findings = {}
    if scanner_key == 'sast':
        from .signal_decisions import case_index
        mappings = _observation_links(current_imports)
        candidates = Finding.objects.filter(
            pk__in={x['finding_id'] for x in mappings},
            test__engagement__product=selected_product,
            archived_at__isnull=True,
        ).select_related('test').prefetch_related('risk_acceptance_set')
        case_findings = {f.pk: f for f in candidates
                         if user_has_permission(request.user, f, Permissions.Finding_View)}
        linked_cases = case_index(mappings, set(case_findings))
    secret_cases = _secret_case_bindings(request.user, selected_product, product_imports) if scanner_key == 'secrets' else {}
    records = []
    for finding in visible_findings:
        key, label = _scanner(finding.test)
        observation_key = (finding.vuln_id_from_tool or finding.title, finding.file_path, finding.line)
        case = secret_cases.get(finding.pk) if scanner_key == 'secrets' else case_findings.get(linked_cases.get(observation_key))
        status_key, status_label = _status(case if case is not None else finding)
        if scanner_key in ('sast','secrets') and status_filter and status_key != status_filter:
            continue
        records.append({
            "finding": finding,
            "name": "Потенциальная утечка секрета" if key == "secrets" else finding.title,
            "rule": finding.vuln_id_from_tool or finding.cve or finding.cwe,
            "status": status_key,
            "status_label": status_label,
            "verified": (case if case is not None else finding).verified,
            "id": finding.pk, "severity": finding.severity,
            "case_linked": case is not None,
            "decision_inherited": case is not None and case.pk != finding.pk,
            "is_sast": scanner_key in ('sast','secrets'),
            "scanner_key": key, "scanner_label": label,
            "url": reverse("securecode_review_problem", args=((case.pk if case is not None else finding.pk),)),
        })
    from .finding_sections import section, ordered_findings, LABELS, SORT_OPTIONS
    sort = request.GET.get('sort', 'severity')
    if sort not in SORT_OPTIONS:
        sort = 'severity'
    records = ordered_findings(records, sort)
    section_counts = [dict(label=label,count=sum(section(r)==i for r in records)) for i,label in enumerate(LABELS)]
    page_obj = Paginator(records, 50).get_page(request.GET.get("page"))
    groups = defaultdict(list)
    for record in page_obj.object_list:
        groups[section(record)].append(record)

    return render(request, "securecode/findings.html", {
        "product": selected_product,
        "commit_key": commit_key,
        "run_key": run_key,
        "scanner_label": _scanner(tests[0])[1],
        "section_counts": section_counts,
        "historical_only": False,
        "groups": [
            {"label": LABELS[index], "resolved": index==2, "rows": values}
            for index, values in sorted(groups.items())
        ],
        "page_obj": page_obj,
        "query": query,
        "severity_filter": severity_filter,
        "status_filter": status_filter,
        "sort": sort,
        "sort_options": SORT_OPTIONS,
        "severities": SEVERITIES,
        "statuses": STATUS_LABELS,
    })


ARCHIVE_KEY = '_securecode_ui_archive'


def _archived(rows):
    return bool(rows) and all(
        isinstance(getattr(row, 'import_settings', None), dict)
        and isinstance(row.import_settings.get(ARCHIVE_KEY), dict)
        and row.import_settings[ARCHIVE_KEY].get('archived') is True
        for row in rows)


def _sca_fields(finding,description):
    match=re.search(r'(?:\*\*)?Type:(?:\*\*)?\s*([^\s*]+)',description or '')
    kind=match.group(1).lower() if match else ''
    ecosystems={'pom':'maven','jar':'maven','gradle':'maven','npm':'npm','yarn':'npm','pnpm':'npm','pip':'pypi','poetry':'pypi','python-pkg':'pypi','nuget':'nuget','gomod':'golang','gobinary':'golang','cargo':'cargo'}
    cve=finding.cve or ''
    if not cve:
        m=re.search(r'\bCVE-\d{4}-\d{4,}\b',description or '')
        cve=m.group(0) if m else ''
    return dict(ecosystem=ecosystems.get(kind,'unknown'),cve=cve)


def _sca_row(f,product_id):
    return dict(id=f.pk,product=product_id,branch=f.test.branch_tag or '',scanner='sca',scanner_label=SCANNER_LABELS['sca'],
        component=f.component_name or '',version=f.component_version or '',rule=f.vuln_id_from_tool or f.title,cwe=f.cwe,
        file=f.file_path or '',severity=f.severity,status=_status(f)[0],status_label=_status(f)[1],title=f.title,
        signal_count=1,url=reverse('securecode_review_problem',args=(f.pk,)),**_sca_fields(f,f.description))


def _queue_data(user, visible):
    from .work_queue import summarize
    latest_runs, records, warnings, histories, canonical_groups = {}, [], [], {}, []
    for product in visible:
        imports = _visible_imports(user, product)
        histories[product.pk] = imports
        latest_ids = _current_import_ids(imports)
        # Reused old Tests are not reliable snapshots; count only the latest import for each Test.
        rows = [r for r in imports if r.pk in latest_ids]
        canonical = _canonical_sast(user, product, imports)
        canonical_branches = {r['branch'] for r in canonical} if canonical is not None else set()
        if canonical is not None:
            canonical_groups.extend(canonical)
        rows_by_test = {r.test_id: r for r in rows if not (_scanner(r.test)[0]=='sast' and r.branch_tag in canonical_branches)}
        for row in rows:
            key = (product.pk, row.branch_tag or '', _scanner(row.test)[0])
            latest_runs.setdefault(key, _run_key(row))
        last = _latest_run_imports(imports)
        if last and _provenance(last[0]).get('scan_status') != 'complete':
            warnings.append(product.name + ': полный технический статус последней проверки не подтверждён.')
        findings = Finding.objects.filter(test_id__in=rows_by_test, archived_at__isnull=True).annotate(queue_heading=Substr('description', 1, 220)).defer('description', 'mitigation', 'impact', 'references').select_related('test', 'test__engagement').defer('test__description').order_by('id')
        secret_bindings = _secret_case_bindings(user, product, imports)
        for f in findings:
            if not user_has_permission(user, f, Permissions.Finding_View):
                continue
            row = rows_by_test[f.test_id]
            scanner = _scanner(row.test)[0]
            decision_finding = secret_bindings.get(f.pk, f) if scanner == "secrets" else f
            status, status_label = _status(decision_finding)
            meta = _provenance(row)
            heading = (f.queue_heading or '').split('\n', 1)[0]
            label = heading if scanner == 'sast' and heading.startswith(('Возможная ', 'Возможное ', 'Возможно ')) else f.title
            records.append(dict(product=product.pk, project_name=product.name,
                branch=row.branch_tag or '', scanner=scanner, scanner_label=_scanner(row.test)[1],
                rule=f.vuln_id_from_tool or f.title, file=f.file_path or '', line=f.line, cwe=f.cwe,
                component=f.component_name or '', version=f.component_version or '',
                **(_sca_fields(f,f.queue_heading) if scanner=='sca' else {}),
                run=_run_key(row), id=decision_finding.pk, severity=f.severity, status=status,
                status_label=status_label, verified=decision_finding.verified, imported=row.created,
                title='Возможный секрет: ' + (f.vuln_id_from_tool or 'проверить вручную') if scanner == 'secrets' else label,
                author=meta.get('author', ''), subject=meta.get('subject', ''),
                url=reverse('securecode_review_problem', args=(decision_finding.pk,)),
                run_url=reverse('securecode_run', args=(product.pk, _commit_key(row), _run_key(row))),
                archived_report=_archived([row])))
    groups = summarize(records, latest_runs)
    groups.extend(canonical_groups)
    groups.sort(key=lambda r:(not r['priority'],not r['verified'],r['severity'],r['id']))
    return groups, warnings, histories


def _display_queue(rows):
    from .case_cards import summarize_cases
    from urllib.parse import urlencode
    result=[r for r in rows if r['scanner']!='sca']
    for card in summarize_cases([r for r in rows if r['scanner']=='sca']):
        from .work_queue import RESOLVED,SEVERITY_ORDER
        row=dict(min(card['cases'],key=lambda r:(r['status'] in RESOLVED,not r['verified'],SEVERITY_ORDER.get(r['severity'],99),r['id'])))
        row['priority']=any(r['priority'] for r in card['cases'])
        row['verified']=any(r['verified'] and r['status'] not in RESOLVED for r in card['cases'])
        row['is_new']=any(r['is_new'] for r in card['cases'])
        row.update(is_component=True,title=card['label'],component_card=card,
                   url=reverse('securecode_case_groups',args=(row['product'],))+'?'+urlencode(dict(scanner='sca',component=card['component'],version=card['version'],ecosystem=card['ecosystem'],branch=row['branch'])))
        if not card['component'] or not card['version'] or card['ecosystem']=='unknown':row['url']+='&record='+str(row['id'])
        result.append(row)
    return sorted(result,key=lambda r:(not r['priority'],r['severity'],r['id']))


def _card_metrics(rows):
    from .dashboard import metrics
    result=metrics(_display_queue(rows))
    from .dashboard import card_signal_counts
    result['signal_totals']=card_signal_counts([r for r in rows if r['status'] not in {'false_positive','risk_accepted','fixed','inactive','duplicate','out_of_scope'}])
    return result


@login_required
def inbox(request):
    from .work_queue import summarize, RESOLVED
    from .dashboard import has_review_result, card_signal_counts
    visible = _visible_products(request.user)
    selected = request.GET.get('project', '')
    if selected:
        visible = [p for p in visible if str(p.pk) == selected]
    scope = request.GET.get('scope', '')
    include_tests = request.GET.get('include_tests') == '1'
    if scope == 'default' and not selected and not include_tests:
        visible = [p for p in visible if not _metadata(p).get('id','').startswith('ui-acceptance-')]
    groups, warnings, histories = _queue_data(request.user, visible)
    branch = request.GET.get('branch', '').strip()
    if scope == 'default':
        defaults = {p.pk: _metadata(p).get('default_branch') or 'main' for p in visible}
        if selected and visible and branch:
            product = visible[0]
            branches = {row.branch_tag for row in histories[product.pk] if row.branch_tag}
            if branch in branches:
                defaults[product.pk] = branch
            else:
                branch = ''
        elif not selected or not visible:
            branch = ''
        groups = [g for g in groups if g['branch'] == defaults[g['product']]]
    else:
        branch = ''
    buckets = {'open': [r for r in groups if r['status'] not in RESOLVED],
               'reviewed': [r for r in groups if has_review_result(r)],
               'priority': [r for r in groups if r['priority']],
               'review': [r for r in groups if not r['priority'] and r['status'] not in RESOLVED],
               'decided': [r for r in groups if r['status'] in RESOLVED],
               'new': [r for r in groups if r['is_new'] and r['status'] not in RESOLVED]}
    tab = request.GET.get('tab', 'priority')
    if tab not in buckets:
        tab = 'priority'
    rows = buckets[tab]
    rule_filter = request.GET.get('rule', '').strip()
    if rule_filter:
        rows = [r for r in rows if r['rule'] == rule_filter]
    query = request.GET.get('q', '').strip()
    scanner = request.GET.get('scanner', '')
    if scanner in SCANNER_LABELS:
        rows = [r for r in rows if r['scanner'] == scanner]
    if query:
        needle = query.casefold()
        rows = [r for r in rows if needle in ' '.join(str(r.get(k, '')) for k in ('title', 'file', 'rule', 'project_name', 'branch', 'author')).casefold()]
    return render(request, 'securecode/inbox.html', dict(
        page_obj=Paginator(_display_queue(rows), 40).get_page(request.GET.get('page')), counts={k: len(_display_queue(v)) for k,v in buckets.items()}, display_count=len(_display_queue(rows)),
        tab=tab, query=query, scanner=scanner, scanners=SCANNER_LABELS, rule_filter=rule_filter,
        projects=_visible_products(request.user), selected_project=selected,
        warnings=warnings, total=len(groups), signal_totals=card_signal_counts(rows), scope=scope,
        include_tests=include_tests, branch=branch))


@login_required
def archive_report(request, product_id, commit_key, run_key):
    from django.db import transaction
    from django.shortcuts import redirect
    if request.method != 'POST':
        from django.http import HttpResponseNotAllowed
        return HttpResponseNotAllowed(['POST'])
    product = _get_product(request, product_id)
    rows = [r for r in _visible_imports(request.user, product)
            if _commit_key(r) == commit_key and _run_key(r) == run_key]
    if not rows:
        raise Http404
    if not all(user_has_permission(request.user, r.test, Permissions.Test_Edit) for r in rows):
        from django.http import HttpResponseForbidden
        return HttpResponseForbidden('Недостаточно прав для архивирования отчёта.')
    action = request.POST.get('action')
    if action not in ('archive', 'restore'):
        from django.http import HttpResponseBadRequest
        return HttpResponseBadRequest('Недопустимое действие')
    with transaction.atomic():
        from django.utils import timezone
        for row in Test_Import.objects.select_for_update().filter(pk__in=[r.pk for r in rows]):
            data = dict(row.import_settings or {})
            data[ARCHIVE_KEY] = {'archived': action == 'archive', 'user_id': request.user.pk,
                                 'at': timezone.now().isoformat()}
            row.import_settings = data
            row.save(update_fields=['import_settings'])
    return redirect(reverse('securecode_checks') + ('?archive=1' if action == 'archive' else ''))


@login_required
def overview(request):
    from .dashboard import (
        activity_chart,
        coverage_chart,
        cwe_chart,
        metrics,
        project_state,
        scanner_chart,
        severity_chart,
    )
    projects = _visible_products(request.user)
    include_tests = request.GET.get('include_tests') == '1'
    if not include_tests:
        projects = [p for p in projects if not _metadata(p).get('id','').startswith('ui-acceptance-')]
    selected = request.GET.get('project', '')
    visible = [p for p in projects if str(p.pk) == selected] if selected else projects
    groups, warnings, histories = _queue_data(request.user, visible)
    defaults = {p.pk: _metadata(p).get('default_branch') or 'main' for p in visible}
    branch_options = []
    selected_branch = ''
    if selected and visible:
        product = visible[0]
        branch_options = sorted({row.branch_tag for row in histories[product.pk] if row.branch_tag})
        if defaults[product.pk] not in branch_options:
            branch_options.insert(0, defaults[product.pk])
        selected_branch = request.GET.get('branch', '').strip()
        if selected_branch not in branch_options:
            selected_branch = defaults[product.pk]
        defaults[product.pk] = selected_branch
    requested_period = request.GET.get('period', '14')
    period = int(requested_period) if requested_period in {'7', '14', '30'} else 14
    groups = [g for g in groups if g['branch'] == defaults[g['product']]]
    project_rows, activity, scan_runs, successful_runs = [], [], [], []
    labels = {'no_data': 'Нет опубликованных проверок', 'unknown': 'Технический статус не подтверждён',
              'partial': 'Нет полного набора отчётов', 'fast': 'Только быстрый профиль',
              'reported': 'Опубликованы SAST, SCA и Secrets'}
    for p in visible:
        imports = [r for r in histories[p.pk] if r.branch_tag == defaults[p.pk]]
        runs = sorted(_group_runs(imports).values(), key=lambda rs: max(r.created for r in rs), reverse=True)
        scan_runs.extend(runs)
        latest = runs[0] if runs else []
        meta = _provenance(latest[0]) if latest else {}
        successful_runs.extend(
            max(row.created for row in run)
            for run in runs
            if run and _provenance(run[0]).get('scan_status') == 'complete'
        )
        state = project_state([dict(status=meta.get('scan_status'), profile=meta.get('profile'),
                                    scanners={_scanner(r.test)[0] for r in latest})] if latest else [])
        counts = _card_metrics([g for g in groups if g['product']==p.pk])
        project_rows.append(dict(product=p, branch=defaults[p.pk], counts=counts, state=state,
                                 state_label=labels[state], meta=meta,
                                 at=max((r.created for r in latest), default=None),
                                 url=reverse('securecode_run',args=(p.pk,_commit_key(latest[0]),_run_key(latest[0]))) if latest else None))
        for rows in runs[:6]:
            if _archived(rows):
                continue
            r=rows[0]
            activity.append(dict(project=p, at=max(r.created for r in rows), meta=_provenance(r),
                                 sha=r.commit_hash, branch=r.branch_tag,
                                 url=reverse('securecode_run',args=(p.pk,_commit_key(r),_run_key(r)))))
    project_rows.sort(key=lambda r:(r['state']=='reported',-r['counts']['priority'],r['product'].name))
    activity.sort(key=lambda r:r['at'],reverse=True)
    from .case_cards import sca_totals
    sca_summary=sca_totals([g for g in groups if g['scanner']=='sca' and g['status'] not in {'false_positive','risk_accepted','fixed','inactive','duplicate','out_of_scope'}])
    run_activity = activity_chart(scan_runs, days=period)
    return render(request,'securecode/overview.html',dict(
        sca_summary=sca_summary,
        metrics=_card_metrics(groups), projects=projects, project_rows=project_rows,
        selected_project=selected, include_tests=include_tests, activity=activity[:6],
        selected_branch=selected_branch, branch_options=branch_options, period=period,
        latest_success=max(successful_runs, default=None),
        charts=dict(
            severity=severity_chart(groups),
            scanners=scanner_chart(groups, SCANNER_LABELS),
            cwe=cwe_chart(groups),
            coverage=coverage_chart(project_rows, {
                'reported': 'Полный набор',
                'fast': 'Только fast',
                'partial': 'Неполный набор',
                'unknown': 'Статус неизвестен',
                'no_data': 'Нет публикаций',
            }),
            runs=run_activity,
        ),
        attention_projects=sum(r['state']!='reported' for r in project_rows),
        monitored=len(project_rows), warnings=warnings))


def _canonical_sast(user, product, imports):
    from django.db.models import Count
    from .work_queue import RESOLVED
    tests = Test.objects.filter(engagement__product=product, title__startswith='SecureCode SAST Problems v1', archived_at__isnull=True).select_related('engagement').order_by('-updated','-id')
    result=[];seen=set()
    for test in tests:
        if not user_has_permission(user,test,Permissions.Test_View):
            continue
        description=test.description or ''
        if not description.startswith('securecode-problems-v1\n'):
            continue
        try:meta=json.loads(description.split('\n',1)[1])
        except ValueError:continue
        superseded = test.branch_tag in seen
        seen.add(test.branch_tag)
        links=Test_Import_Finding_Action.objects.filter(test_import__test=test).values('finding_id').order_by().annotate(n=Count('test_import_id',distinct=True))
        counts={r['finding_id']:r['n'] for r in links}
        source_rows=[r for r in imports if _run_key(r)==meta.get('source_run') and _scanner(r.test)[0]=='sast' and r.branch_tag==test.branch_tag]
        observed=_observation_links(source_rows)
        signal_counts=defaultdict(int)
        for link in observed:
            signal_counts[link['finding_id']]+=1
        for f in Finding.objects.filter(test=test,archived_at__isnull=True).defer('description','impact','references','mitigation'):
            f.test = test
            if not user_has_permission(user,f,Permissions.Finding_View):continue
            state=meta.get('states',{}).get(f.unique_id_from_tool,'unknown')
            case=meta.get('cases',{}).get(f.unique_id_from_tool,{})
            status,label=_status(f)
            if superseded and (not f.verified or status in RESOLVED):
                continue
            current=not superseded and state in ('new','observed','returned')
            if meta.get('case_schema')==2 and not current and not f.verified:
                continue
            result.append(dict(product=product.pk,project_name=product.name,branch=test.branch_tag,
                scanner='sast',scanner_label='OpenGrep / постоянная проблема',
                rule=f.vuln_id_from_tool or f.title,file=f.file_path or '',line=f.line,
                component='',version='',run=meta.get('source_run',''),id=f.pk,
                severity=f.severity,status=status,status_label=label,verified=f.verified,
                imported=test.updated,title=f.title,author=meta.get('author',''),subject=meta.get('subject',''),
                url=reverse('securecode_review_problem',args=(f.pk,)),
                run_url=reverse('securecode_run',args=(product.pk,meta['commit'],meta['source_run'])),
                archived_report=False,occurrences=counts.get(f.pk,1),is_new=state=='new',
                not_seen_latest=not current,priority=status not in RESOLVED and (f.verified or f.severity in ('Critical','High')),
                signal_count=(0 if not current else signal_counts.get(f.pk,0) if observed else None),
                persistent=True,lifecycle_state=state,category=case.get('category') or ('CWE-'+str(f.cwe) if f.cwe else f.vuln_id_from_tool or f.title),
                case_rules=case.get('rules') or [f.vuln_id_from_tool or f.title],case_schema=case.get('case_schema'),case_guard=case.get('source_guard')))
    return result if seen else None


def _secret_case_bindings(user, product, imports):
    from .secret_cases import secret_case_map
    by_test = {}
    for row in imports:
        if _scanner(row.test)[0] == 'secrets':
            by_test.setdefault(row.test_id, row)
    candidates = Finding.objects.filter(test_id__in=by_test, archived_at__isnull=True).select_related('test').prefetch_related('risk_acceptance_set')
    allowed = {f.pk:f for f in candidates if user_has_permission(user,f,Permissions.Finding_View)}
    reviewed_ids = set(Finding.objects.filter(pk__in=allowed, notes__entry__startswith="Результат разбора SecureCode:").values_list("pk", flat=True))
    records = []
    for f in allowed.values():
        imported = by_test[f.test_id]
        meta = _provenance(imported)
        records.append(dict(id=f.pk,branch=imported.branch_tag or '',
            guard=meta.get('secret_source_guard'),policy=meta.get('secret_policy'),
            rule=f.vuln_id_from_tool or f.title,path=f.file_path,line=f.line,hash=f.hash_code,
            reviewed=bool(f.pk in reviewed_ids or f.risk_accepted or f.false_p or f.is_mitigated or f.verified)))
    return {source:allowed[target] for source,target in secret_case_map(records).items()}


def _observation_links(rows):
    links=[]
    for row in rows:
        description=row.test.description or ''
        if not description.startswith('securecode-provenance-v1\n'):continue
        try:data=json.loads(description.split('\n',1)[1])
        except ValueError:continue
        if data.get('commit')!=row.commit_hash:continue
        links.extend(data.get('sast_problem_links',[]))
    return [r for r in links if isinstance(r,dict) and isinstance(r.get('finding_id'),int)]


@login_required
def observations(request,product_id,commit_key,run_key):
    product=_get_product(request,product_id)
    rows=[r for r in _visible_imports(request.user,product) if _commit_key(r)==commit_key and _run_key(r)==run_key]
    if not rows:raise Http404
    links=_observation_links(rows)
    candidates=Finding.objects.filter(pk__in={r['finding_id'] for r in links},test__engagement__product=product).select_related('test','test__engagement').defer('description','mitigation','impact','references','test__description')
    findings={f.pk:f for f in candidates if user_has_permission(request.user,f,Permissions.Finding_View)}
    records=[]
    for link in links:
        finding=findings.get(link['finding_id'])
        if finding is None:continue
        status,label=_status(finding)
        records.append(dict(rule=link.get('rule'),path=link.get('path'),line=link.get('line'),
                            ambiguous=link.get('ambiguous'),title=finding.title,status=label,
                            url=reverse('securecode_review_problem',args=(finding.pk,))))
    return render(request,'securecode/observations.html',dict(product=product,commit_key=commit_key,
        run_key=run_key,page_obj=Paginator(records,50).get_page(request.GET.get('page')),total=len(records)))


def _case_info(finding):
    if not (finding.test.title or '').startswith('SecureCode SAST Problems v1'):
        return {}
    description=finding.test.description or ''
    if not description.startswith('securecode-problems-v1\n'):return {}
    try:
        meta=json.loads(description.split('\n',1)[1])
        case=meta.get('cases',{}).get(finding.unique_id_from_tool,{})
        if not isinstance(case,dict) or case.get('case_schema')!=2:return {}
        case=dict(case)
        pipeline=case.get('pipeline_url') or ''
        parsed=urlsplit(pipeline)
        commit=case.get('source_commit','')
        if ((parsed.scheme=='https' or parsed.scheme=='http' and parsed.hostname in ('127.0.0.1','localhost'))
                and parsed.hostname and not parsed.username and not parsed.password and not parsed.query and not parsed.fragment
                and '/-/pipelines/' in parsed.path and re.fullmatch('[a-f0-9]{40}',commit)):
            from urllib.parse import quote
            path=str(case.get('path',''))
            if not path.startswith('/') and '..' not in path.split('/'):
                case['code_url']=pipeline.split('/-/pipelines/',1)[0]+'/-/blob/'+commit+'/'+quote(path,safe='/')+'#L'+str(int(case.get('line',1)))
        return case
    except (ValueError,TypeError,AttributeError):return {}


def _decision_revision(finding):
    import hashlib
    values=[finding.unique_id_from_tool,_case_info(finding).get('source_guard'),finding.active,finding.verified,finding.false_p,finding.is_mitigated,
            finding.risk_accepted,finding.out_of_scope,finding.duplicate,finding.under_review,
            str(finding.mitigated),finding.notes.count()]
    return hashlib.sha256(json.dumps(values).encode()).hexdigest()


@login_required
def review_problem(request,finding_id):
    from django.db import transaction
    from django.http import HttpResponseForbidden
    from django.shortcuts import redirect
    from django.utils import timezone
    from dojo.models import Notes,Risk_Acceptance
    from .decision_form import DecisionForm,CHOICES
    finding=get_object_or_404(Finding.objects.select_related('test','test__engagement','test__engagement__product'),pk=finding_id,
        archived_at__isnull=True)
    if not user_has_permission(request.user,finding,Permissions.Finding_View):
        return HttpResponseForbidden('Нет права просмотра проблемы.')
    can_edit=user_has_permission(request.user,finding,Permissions.Finding_Edit)
    product=finding.test.engagement.product
    can_accept=(user_has_permission(request.user,finding.test.engagement,Permissions.Risk_Acceptance)
                and getattr(product,'enable_full_risk_acceptance',False))
    status_code=200
    if request.method=='POST':
        if not can_edit:return HttpResponseForbidden('Нет права изменения решения.')
        form=DecisionForm(request.POST)
        if form.is_valid():
            with transaction.atomic():
                locked=Finding.objects.select_for_update().get(pk=finding.pk)
                if form.cleaned_data.get('revision')!=_decision_revision(locked):
                    form.add_error(None,'Карточка изменилась. Обновите страницу и проверьте текущее решение.');status_code=409
                elif locked.risk_accepted:
                    form.add_error(None,'Уже действует принятие риска. Сначала завершите или отзовите его в штатной карточке Dojo.');status_code=400
                elif form.cleaned_data['decision']=='accepted' and not can_accept:
                    return HttpResponseForbidden('Нет полномочий принятия риска или эта возможность отключена в проекте.')
                else:
                    decision=form.cleaned_data['decision'];reason=form.cleaned_data['reason']
                    locked.last_reviewed=timezone.now()
                    locked.last_reviewed_by=request.user
                    if decision=='accepted':
                        from dojo.risk_acceptance.helper import add_findings_to_risk_acceptance
                        acceptance=Risk_Acceptance.objects.create(name='SecureCode: problem '+str(locked.pk),
                            owner=request.user,accepted_by=request.user.get_username(),
                            decision='A',decision_details=reason,expiration_date=form.cleaned_data['expires_at'],
                            reactivate_expired=True,restore_verified_expired=True)
                        finding.test.engagement.risk_acceptance.add(acceptance)
                        add_findings_to_risk_acceptance(request.user,acceptance,[locked])
                    else:
                        locked.false_p=decision=='false_positive';locked.is_mitigated=decision=='fixed'
                        locked.active=decision=='confirmed';locked.verified=decision!='false_positive'
                        locked.out_of_scope=False;locked.duplicate=False;locked.under_review=False
                        locked.mitigated=timezone.now() if decision=='fixed' else None
                        locked.mitigated_by=request.user if decision=='fixed' else None
                        locked.save(dedupe_option=False)
                    entry='Результат разбора SecureCode: '+dict(CHOICES)[decision]+'\nОбоснование: '+reason
                    case=_case_info(finding)
                    if case: entry+='\nСлучай: '+finding.unique_id_from_tool+'\nСнимок контекста: '+str(case.get('source_guard',''))
                    if decision=='accepted':entry+='\nСрок: '+form.cleaned_data['expires_at'].isoformat()
                    locked.notes.add(Notes.objects.create(author=request.user,entry=entry,private=False))
                    from django.contrib import messages
                    messages.success(request,'Решение сохранено. Автор, время и обоснование доступны в истории решений.')
                    return redirect('securecode_review_problem',finding_id=locked.pk)
        else:status_code=400
    elif request.method=='GET':
        form=DecisionForm(initial={'revision':_decision_revision(finding)})
    else:
        from django.http import HttpResponseNotAllowed
        return HttpResponseNotAllowed(['GET','POST'])
    form.fields['decision'].widget.allow_risk=can_accept
    notes=finding.notes.filter(entry__startswith='Результат разбора SecureCode:')
    if not request.user.is_superuser:
        notes=notes.filter(Q(private=False)|Q(author=request.user))
    notes=notes.select_related('author').order_by('-date','-pk')[:20]
    scanner_key, scanner_label = _scanner(finding.test)
    persistent = ((finding.test.title or '').startswith('SecureCode SAST Problems v1')
                  and (finding.test.description or '').startswith('securecode-problems-v1\n'))
    if persistent: scanner_key, scanner_label = 'sast', 'OpenGrep / постоянная SAST-проблема'
    summaries = {
        'sca': ('Возможная уязвимость зависимости', 'Сканер сопоставил компонент и версию с базой известных уязвимостей. Нужно проверить фактическую сборку и применимость CVE.', [
            'Убедитесь, что указанная библиотека и версия входят в поставляемое приложение, а не только в тестовый пример.',
            'Сверьте условия уязвимости с официальным advisory и конфигурацией приложения.',
            'Для подтверждённой проблемы выберите совместимое актуальное исправление, проверьте сборку и повторите сканирование.']),
        'secrets': ('Возможный секрет в файле', 'Детектор обнаружил значение или конструкцию, похожую на секрет. Это ещё не подтверждает, что ключ действующий.', [
            'Проверьте назначение значения: действующий секрет, тестовый пример или ложный сигнал.',
            'Если секрет действующий и раскрыт, организуйте его отзыв или ротацию. Удаление строки само по себе ключ не отзывает.',
            'Не вставляйте секрет в обоснование решения; укажите только безопасные сведения для проверки.']),
    }
    heading, explanation, steps = summaries.get(scanner_key, (
        'Потенциальная проблема в коде', 'Анализатор отметил конструкцию или поток данных. Применимость зависит от контекста приложения.', [
            'Откройте указанное место и проверьте происхождение входных данных и действующие проверки.',
            'Изучите пояснение правила и рекомендации ниже.',
            'Сохраните результат разбора с обоснованием; при исправлении повторите проверку.']))
    fixed = re.search(r'(?im)^Fixed version:[ \t]*([^\r\n]+)', finding.description or '')
    return render(request,'securecode/review_problem.html',dict(finding=finding,form=form,can_edit=can_edit,
        persistent=persistent, case_info=_case_info(finding), scanner_label=scanner_label, summary_heading=heading,
        summary_explanation=explanation, review_steps=steps,
        fixed_versions=fixed.group(1).strip() if fixed else '',
        can_accept=can_accept,decision_notes=notes,status_label=_status(finding)[1],
        native_url=reverse('view_finding',args=(finding.pk,))+'?technical=1'),status=status_code)


@login_required
def help_page(request):
    return render(request, "securecode/help.html")


@login_required
def case_groups(request,product_id):
    from .case_cards import summarize_cases
    product=_get_product(request,product_id)
    branch=request.GET.get('branch') or _metadata(product).get('default_branch') or 'main'
    rows,warnings,_=_queue_data(request.user,[product])
    rows=[r for r in rows if r['product']==product.pk and r['branch']==branch]
    query=request.GET.get('q','').strip()
    if request.GET.get('scanner')=='sca':rows=[r for r in rows if r['scanner']=='sca']
    for field in ('component','version','ecosystem'):
        if request.GET.get(field):rows=[r for r in rows if r.get(field)==request.GET[field]]
    if request.GET.get('record'):rows=[r for r in rows if str(r['id'])==request.GET['record']]
    cards=summarize_cases(rows)
    if query:
        cards=[card for card in cards if query.casefold() in (card['label']+' '+ ' '.join(str(r.get('file',''))+' '+r['title'] for r in card['cases'])).casefold()]
    filters=request.GET.copy();filters.pop('page',None)
    return render(request,'securecode/case_groups.html',dict(product=product,branch=branch,
        page_obj=Paginator(cards,20).get_page(request.GET.get('page')),query=query,warnings=warnings,filter_query=filters.urlencode(),
        cards_total=len(cards),cases_total=sum(len(c['cases']) for c in cards)))
