"""The menu. The sidebar, the breadcrumbs and the command palette are all built from this list."""
from django.urls import reverse

# (group, [(url name, label, icon, administrators only, pages below it)])
MENU = [
    ('Operations', [
        ('dashboard', 'Dashboard', 'dashboard', True, ()),
        ('check', 'Indicator lookup', 'search', False, ('find',)),
        ('alerts', 'Alerts', 'bell', False, ()),
    ]),
    ('Intelligence', [
        ('reports', 'Threat reports', 'flag', False, ('report', 'report_add')),
        ('log', 'Activity log', 'log', False, ('event',)),
        ('feeds', 'Threat feeds', 'feed', True, ('feed',)),
    ]),
    ('Administration', [
        ('rules', 'Block and allow lists', 'shield', True, ()),
        ('employees', 'Users', 'users', True, ('employee_add', 'employee_edit', 'employee_password')),
        ('failed_logins', 'Failed sign-ins', 'user-x', True, ()),
    ]),
    ('Resources', [
        ('api_keys', 'API access', 'key', False, ()),
        ('guide', 'User guide', 'guide', False, ()),
    ]),
]


def menu(user, here):
    """Return (groups for the sidebar, where the open page sits in them)."""
    groups, place = [], None
    for name, items in MENU:
        shown = []
        for url_name, label, icon, staff_only, below in items:
            if staff_only and not user.is_staff:
                continue
            item = {'name': url_name, 'label': label, 'icon': icon, 'url': reverse(url_name),
                    'current': here == url_name, 'inside': here in below}
            shown.append(item)
            if item['current'] or item['inside']:
                place = {'group': name, 'item': item}
        if shown:
            groups.append({'name': name, 'items': shown})
    return groups, place
