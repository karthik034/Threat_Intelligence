"""Icons for the templates. They are drawn inline, so no icon font or outside file is needed."""
from django import template
from django.utils.html import format_html
from django.utils.safestring import mark_safe

register = template.Library()

ICONS = {
    'dashboard': '<rect x="3" y="3" width="7" height="9" rx="1.5"/><rect x="14" y="3" width="7" height="5" rx="1.5"/><rect x="14" y="12" width="7" height="9" rx="1.5"/><rect x="3" y="16" width="7" height="5" rx="1.5"/>',
    'search': '<circle cx="11" cy="11" r="7"/><path d="m20.500 20.500-4.500-4.500"/>',
    'log': '<path d="M8 6h13M8 12h13M8 18h13M3.500 6h.01M3.500 12h.01M3.500 18h.01"/>',
    'flag': '<path d="M5 21V4M5 4h13l-2.500 4.500L18 13H5"/>',
    'bell': '<path d="M6 9a6 6 0 0 1 12 0c0 6 2.500 7.500 2.500 7.500h-17S6 15 6 9M10 20.500a2.300 2.300 0 0 0 4 0"/>',
    'feed': '<path d="M4 11a9 9 0 0 1 9 9M4 4a16 16 0 0 1 16 16"/><circle cx="5" cy="19" r="1"/>',
    'shield': '<path d="M12 2.500 20 5.500v6c0 5-3.300 8.300-8 10-4.700-1.700-8-5-8-10v-6Z"/>',
    'users': '<circle cx="9" cy="8" r="3.500"/><path d="M2.500 20c0-3.600 2.900-6 6.500-6s6.500 2.400 6.500 6M16 4.800a3.500 3.500 0 0 1 0 6.400M18.500 14.600c1.900.900 3 2.800 3 5.400"/>',
    'user-x': '<circle cx="9" cy="8" r="3.500"/><path d="M2.500 20c0-3.600 2.900-6 6.500-6s6.500 2.400 6.500 6M17 8l4.500 4.500M21.500 8 17 12.500"/>',
    'key': '<circle cx="8" cy="15.500" r="4.500"/><path d="m11.300 12.200 8.700-8.700M16 7.500l3 3"/>',
    'lock': '<rect x="4" y="10.500" width="16" height="10.500" rx="2"/><path d="M8 10.500V7a4 4 0 0 1 8 0v3.500"/>',
    'theme': '<circle cx="12" cy="12" r="9"/><path d="M12 3v18a9 9 0 0 0 0-18Z" fill="currentColor"/>',
    'logout': '<path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4M16 16.500l4.500-4.500L16 7.500M20.500 12H9"/>',
    'guide': '<path d="M12 6.500C10 5 7 4.500 3 4.500v14c4 0 7 .500 9 2 2-1.500 5-2 9-2v-14c-4 0-7 .500-9 2ZM12 6.500v14"/>',
    'plus': '<path d="M12 5v14M5 12h14"/>',
    'download': '<path d="M12 3.500v12M7 11l5 5 5-5M4 20.500h16"/>',
    'back': '<path d="M19 12H5M11 18l-6-6 6-6"/>',
    'next': '<path d="m9 5.500 6.500 6.500L9 18.500"/>',
    'check': '<path d="m5 12.500 4.500 4.500L19.500 7"/>',
    'x': '<path d="M6 6l12 12M18 6 6 18"/>',
    'warning': '<path d="M12 4 2.500 20h19ZM12 10v4.500M12 17.200v.01"/>',
    'question': '<path d="M8.500 9a3.500 3.500 0 1 1 5.300 3c-1.200.700-1.800 1.300-1.800 2.500M12 18v.01"/>',
    'refresh': '<path d="M20 11a8 8 0 0 0-14.500-4L3.500 9M3.500 4v5h5M4 13a8 8 0 0 0 14.500 4l2-2M20.500 20v-5h-5"/>',
    'menu': '<path d="M4 7h16M4 12h16M4 17h16"/>',
    'copy': '<rect x="8.500" y="8.500" width="12" height="12" rx="2"/><path d="M15.500 8.500v-3a2 2 0 0 0-2-2h-8a2 2 0 0 0-2 2v8a2 2 0 0 0 2 2h3"/>',
    'external': '<path d="M14 4h6v6M20 4l-9 9M18 14v4.500a1.500 1.500 0 0 1-1.500 1.500h-11A1.500 1.500 0 0 1 4 18.500v-11A1.500 1.500 0 0 1 5.500 6H10"/>',
    'share': '<circle cx="18" cy="5" r="2.500"/><circle cx="6" cy="12" r="2.500"/><circle cx="18" cy="19" r="2.500"/><path d="m8.200 10.700 7.600-4.400M8.200 13.300l7.600 4.400"/>',
    'edit': '<path d="M4 20h4L19.500 8.500l-4-4L4 16ZM13 7l4 4"/>',
    'chevron': '<path d="m6 9.500 6 6 6-6"/>',
    'help': '<circle cx="12" cy="12" r="9"/><path d="M9.500 9.500a2.600 2.600 0 1 1 3.800 2.300c-.900.500-1.300 1-1.300 1.900M12 16.500v.01"/>',
    'clock': '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3.500 2"/>',
    'comment': '<path d="M4 4.500h16v12H11l-4.500 4v-4H4Z"/>',
}


@register.simple_tag
def icon(name):
    return format_html(
        '<svg class="icon" viewBox="0 0 24 24" aria-hidden="true" focusable="false">{}</svg>',
        mark_safe(ICONS[name]))


@register.filter
def initials(user):
    """Two letters for the round badge beside a person's name."""
    if user is None:
        return '?'
    letters = (user.first_name[:1] + user.last_name[:1]) or user.username[:2]
    return letters.upper()
