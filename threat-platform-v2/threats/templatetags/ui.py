"""Building blocks for the templates: icons, verdict and severity marks, score meters and sortable headings."""
import hashlib
from functools import lru_cache

from django import template
from django.conf import settings
from django.contrib.staticfiles import finders
from django.templatetags.static import static
from django.utils.html import format_html, format_html_join
from django.utils.safestring import mark_safe

register = template.Library()

ICONS = {
    'dashboard': '<rect x="3" y="3" width="7" height="9" rx="1.5"/><rect x="14" y="3" width="7" height="5" rx="1.5"/><rect x="14" y="12" width="7" height="9" rx="1.5"/><rect x="3" y="16" width="7" height="5" rx="1.5"/>',
    'search': '<circle cx="11" cy="11" r="7"/><path d="m20.5 20.5-4.5-4.5"/>',
    'log': '<path d="M8 6h13M8 12h13M8 18h13M3.5 6h.01M3.5 12h.01M3.5 18h.01"/>',
    'flag': '<path d="M5 21V4M5 4h13l-2.5 4.5L18 13H5"/>',
    'bell': '<path d="M6 9a6 6 0 0 1 12 0c0 6 2.5 7.5 2.5 7.5h-17S6 15 6 9M10 20.5a2.3 2.3 0 0 0 4 0"/>',
    'feed': '<path d="M4 11a9 9 0 0 1 9 9M4 4a16 16 0 0 1 16 16"/><circle cx="5" cy="19" r="1"/>',
    'shield': '<path d="M12 2.5 20 5.5v6c0 5-3.3 8.3-8 10-4.7-1.7-8-5-8-10v-6Z"/>',
    'users': '<circle cx="9" cy="8" r="3.5"/><path d="M2.5 20c0-3.6 2.9-6 6.5-6s6.5 2.4 6.5 6M16 4.8a3.5 3.5 0 0 1 0 6.4M18.5 14.6c1.9.9 3 2.8 3 5.4"/>',
    'user-x': '<circle cx="9" cy="8" r="3.5"/><path d="M2.5 20c0-3.6 2.9-6 6.5-6s6.5 2.4 6.5 6M17 8l4.5 4.5M21.5 8 17 12.5"/>',
    'key': '<circle cx="8" cy="15.5" r="4.5"/><path d="m11.3 12.2 8.7-8.7M16 7.5l3 3"/>',
    'lock': '<rect x="4" y="10.5" width="16" height="10.5" rx="2"/><path d="M8 10.5V7a4 4 0 0 1 8 0v3.5"/>',
    'theme': '<circle cx="12" cy="12" r="9"/><path d="M12 3v18a9 9 0 0 0 0-18Z" fill="currentColor"/>',
    'logout': '<path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4M16 16.5l4.5-4.5L16 7.5M20.5 12H9"/>',
    'guide': '<path d="M12 6.5C10 5 7 4.5 3 4.5v14c4 0 7 .5 9 2 2-1.5 5-2 9-2v-14c-4 0-7 .5-9 2ZM12 6.5v14"/>',
    'plus': '<path d="M12 5v14M5 12h14"/>',
    'download': '<path d="M12 3.5v12M7 11l5 5 5-5M4 20.5h16"/>',
    'back': '<path d="M19 12H5M11 18l-6-6 6-6"/>',
    'next': '<path d="m9 5.5 6.5 6.5L9 18.5"/>',
    'check': '<path d="m5 12.5 4.5 4.5L19.5 7"/>',
    'x': '<path d="M6 6l12 12M18 6 6 18"/>',
    'warning': '<path d="M12 4 2.5 20h19ZM12 10v4.5M12 17.2v.01"/>',
    'question': '<path d="M8.5 9a3.5 3.5 0 1 1 5.3 3c-1.2.7-1.8 1.3-1.8 2.5M12 18v.01"/>',
    'refresh': '<path d="M20 11a8 8 0 0 0-14.5-4L3.5 9M3.5 4v5h5M4 13a8 8 0 0 0 14.5 4l2-2M20.5 20v-5h-5"/>',
    'menu': '<path d="M4 7h16M4 12h16M4 17h16"/>',
    'copy': '<rect x="8.5" y="8.5" width="12" height="12" rx="2"/><path d="M15.5 8.5v-3a2 2 0 0 0-2-2h-8a2 2 0 0 0-2 2v8a2 2 0 0 0 2 2h3"/>',
    'external': '<path d="M14 4h6v6M20 4l-9 9M18 14v4.5a1.5 1.5 0 0 1-1.5 1.5h-11A1.5 1.5 0 0 1 4 18.5v-11A1.5 1.5 0 0 1 5.5 6H10"/>',
    'share': '<circle cx="18" cy="5" r="2.5"/><circle cx="6" cy="12" r="2.5"/><circle cx="18" cy="19" r="2.5"/><path d="m8.2 10.7 7.6-4.4M8.2 13.3l7.6 4.4"/>',
    'edit': '<path d="M4 20h4L19.5 8.5l-4-4L4 16ZM13 7l4 4"/>',
    'chevron': '<path d="m6 9.5 6 6 6-6"/>',
    'help': '<circle cx="12" cy="12" r="9"/><path d="M9.5 9.5a2.6 2.6 0 1 1 3.8 2.3c-.9.5-1.3 1-1.3 1.9M12 16.5v.01"/>',
    'clock': '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3.5 2"/>',
    'comment': '<path d="M4 4.5h16v12H11l-4.5 4v-4H4Z"/>',
    'octagon': '<path d="M8 3h8l5 5v8l-5 5H8l-5-5V8ZM9 9l6 6M15 9l-6 6"/>',
    'diamond': '<path d="M12 2.5 21.5 12 12 21.5 2.5 12ZM12 8v4.5M12 15.7v.01"/>',
    'info': '<circle cx="12" cy="12" r="9"/><path d="M12 11v5M12 8v.01"/>',
    'shield-check': '<path d="M12 2.5 20 5.5v6c0 5-3.3 8.3-8 10-4.7-1.7-8-5-8-10v-6ZM8.5 12l2.5 2.5 4.5-5"/>',
    'up': '<path d="m6 14.5 6-6 6 6"/>',
    'double-up': '<path d="m6 11.5 6-6 6 6M6 18.5l6-6 6 6"/>',
    'equal': '<path d="M6 9.5h12M6 14.5h12"/>',
    'sort': '<path d="m8 10 4-4 4 4M8 14l4 4 4-4"/>',
    'panel': '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M9 4v16"/>',
    'sun': '<circle cx="12" cy="12" r="4"/><path d="M12 2.5v2M12 19.5v2M4.2 4.2l1.5 1.5M18.3 18.3l1.5 1.5M2.5 12h2M19.5 12h2M4.2 19.8l1.5-1.5M18.3 5.7l1.5-1.5"/>',
    'moon': '<path d="M20.5 14A8.5 8.5 0 0 1 10 3.5 8.5 8.5 0 1 0 20.5 14Z"/>',
    'columns': '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M9 4v16M15 4v16"/>',
    'rows': '<path d="M4 6h16M4 10h16M4 14h16M4 18h16"/>',
    'eye': '<path d="M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12Z"/><circle cx="12" cy="12" r="2.5"/>',
    'eye-off': '<path d="M9.9 5.8c.7-.2 1.4-.3 2.1-.3 6 0 9.5 6.5 9.5 6.5a16 16 0 0 1-2.7 3.3M6.2 7.2A15 15 0 0 0 2.5 12S6 18.5 12 18.5c1.7 0 3.2-.5 4.5-1.2M4 4l16 16"/>',
    'server': '<rect x="3.5" y="4" width="17" height="7" rx="2"/><rect x="3.5" y="13" width="17" height="7" rx="2"/><path d="M7.5 7.5h.01M7.5 16.5h.01"/>',
    'globe': '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c2.5 2.5 3.8 5.5 3.8 9s-1.3 6.5-3.8 9c-2.5-2.5-3.8-5.5-3.8-9S9.5 5.5 12 3Z"/>',
    'link': '<path d="M10 13.5a4 4 0 0 0 5.7.4l3-3a4 4 0 0 0-5.7-5.7l-1.5 1.5M14 10.5a4 4 0 0 0-5.7-.4l-3 3a4 4 0 0 0 5.7 5.7l1.5-1.5"/>',
    'hash': '<path d="M5 9h15M4 15h15M10 4 8 20M16 4l-2 16"/>',
    'graph': '<circle cx="12" cy="12" r="3"/><circle cx="4.5" cy="5" r="2"/><circle cx="19.5" cy="5" r="2"/><circle cx="19.5" cy="19" r="2"/><circle cx="4.5" cy="19" r="2"/><path d="m6 6.4 3.7 3.5M18 6.4l-3.7 3.5M18 17.6l-3.7-3.5M6 17.6l3.7-3.5"/>',
    'activity': '<path d="M3 12h4l3-8 4 16 3-8h4"/>',
    'enter': '<path d="M20 5v7a3 3 0 0 1-3 3H5M9 11l-4 4 4 4"/>',
    'minus': '<path d="M6 12h12"/>',
}

# Every level has its own shape as well as its own colour.
VERDICT_ICONS = {'malicious': 'octagon', 'suspicious': 'warning', 'caution': 'diamond', 'low': 'info', 'safe': 'shield-check'}
SEVERITY_ICONS = {'critical': 'octagon', 'high': 'double-up', 'medium': 'equal', 'low': 'chevron'}
STATE_ICONS = {'approved': 'check', 'rejected': 'x', 'failed': 'x', 'blocked': 'x', 'pending': 'clock', 'info': 'info', 'off': 'minus'}
TYPE_ICONS = {'domain': 'globe', 'ip': 'server', 'url': 'link', 'hash': 'hash'}


def draw(name, extra=''):
    return format_html('<svg class="icon{}" aria-hidden="true" focusable="false"><use href="#i-{}"/></svg>', extra, name)


@register.simple_tag
def icon(name):
    return draw(name)


@register.simple_tag
def icon_sheet():
    """All icons, once per page. The page and its scripts refer to them by name."""
    return format_html(
        '<svg class="sheet" aria-hidden="true">{}</svg>',
        format_html_join('', '<symbol id="i-{}" viewBox="0 0 24 24">{}</symbol>',
                         ((name, mark_safe(shape)) for name, shape in ICONS.items())))


@lru_cache(maxsize=None)
def fingerprint(path):
    found = finders.find(path)
    with open(found, 'rb') as file:
        return hashlib.sha256(file.read()).hexdigest()[:10]


@register.simple_tag
def asset(path):
    """The address of a static file. It changes with the content, so browsers can keep the file for a year."""
    path = f'threats/{path}'
    return static(path) if settings.DEBUG else f'{static(path)}?v={fingerprint(path)}'


@register.simple_tag
def verdict_tag(verdict, label):
    return format_html('<span class="tag {}">{}{}</span>', verdict, draw(VERDICT_ICONS.get(verdict, 'question')), label)


@register.simple_tag
def severity_tag(severity, label):
    return format_html('<span class="severity {}">{}{}</span>', severity, draw(SEVERITY_ICONS.get(severity, 'minus')), label)


@register.simple_tag
def state_tag(state, label):
    return format_html('<span class="state {}">{}{}</span>', state, draw(STATE_ICONS.get(state, 'minus')), label)


@register.simple_tag
def type_icon(kind):
    return draw(TYPE_ICONS.get(kind, 'question'))


@register.simple_tag
def meter(score, verdict):
    """The number with a small bar, for tables."""
    if score is None:
        return ''
    return format_html(
        '<span class="meter {}"><b>{}</b><svg viewBox="0 0 100 4" preserveAspectRatio="none" aria-hidden="true">'
        '<rect class="rail" width="100" height="4"/><rect width="{}" height="4"/></svg></span>', verdict, score, score)


@register.simple_tag(takes_context=True)
def sort_head(context, column, label, css='', first='', name=''):
    """A table heading that sorts by its column. first is the minus sign when high or new values should lead.

    name lets people hide the column."""
    request = context['request']
    now = getattr(request, 'sorted_by', '')
    active = now.lstrip('-') == column
    target = (column if now.startswith('-') else '-' + column) if active else first + column
    query = request.GET.copy()
    query.pop('page', None)
    query['sort'] = target
    order = ('descending' if now.startswith('-') else 'ascending') if active else 'none'
    symbol = ('chevron' if now.startswith('-') else 'up') if active else 'sort'
    return format_html(
        '<th scope="col" class="{}" aria-sort="{}"{}><a class="sort" href="?{}">{}{}</a></th>',
        css, order, format_html(' data-name="{}"', name) if name else '', query.urlencode(), label, draw(symbol))


@register.filter
def initials(user):
    """Two letters for the round badge beside a person's name."""
    if user is None:
        return '?'
    letters = (user.first_name[:1] + user.last_name[:1]) or user.username[:2]
    return letters.upper()


@register.filter
def words(text):
    return text.split()


@register.simple_tag
def scale(score):
    """The risk scale: 0 to 100, with the two limits where a verdict changes."""
    score = score or 0
    ticks = ''.join(f'M{x * 4} 22v{8 if x in (30, 70) else 4}' for x in range(0, 101, 5))
    words = format_html_join('', '<text x="{}" y="42" text-anchor="{}">{}</text>',
                             ((0, 'start', 0), (120, 'middle', 30), (280, 'middle', 70), (400, 'end', 100)))
    return format_html(
        '<svg class="scale" viewBox="0 0 400 44" aria-hidden="true"><rect class="track" y="10" width="400" height="8" rx="2"/>'
        '<rect class="reach" y="10" width="{}" height="8" rx="2"/><path class="ticks" d="{}"/>{}'
        '<path class="pin" d="M{} 12l-6-10h12Z"/></svg>', score * 4, ticks, words, score * 4)
